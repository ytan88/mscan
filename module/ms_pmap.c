// SPDX-License-Identifier: GPL-2.0-only
/*
 * ms_pmap.c - a process's memory map: VMA lines, the pmap file (VMAs and
 * their physical extents) and the vtop file (one address, level by level).
 *
 * Copyright (C) 2026 Yiping Tan
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/mmap_lock.h>
#include <linux/hugetlb.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/kdev_t.h>
#include <linux/limits.h>
#include <linux/memory_hotplug.h>
#include <linux/pagemap.h>
#include <linux/pfn.h>
#include <linux/rcupdate.h>
#include <linux/rcupdate_wait.h>	/* cond_resched_rcu() */
#include <linux/seq_file.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/shmem_fs.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/swap.h>		/* must precede leafops.h (SWP_HWPOISON) */
#include <linux/xarray.h>
#include <linux/leafops.h>
#include <asm/cpufeature.h>

#include "pmscan.h"

#define MS_PMAP_PER_PAGE	100		/* worst case: one extent line per page */
#define MS_PMAP_PER_VMA		300

/* ------------------------------------------------------------ VMA lines */

/*
 * VMA lines. The VMAs live in the maple tree mm->mm_mt; VMA_ITERATOR and
 * for_each_vma walk it in address order under mmap_read_lock. Each line has
 * the fields of /proc/PID/maps (show_map_vma() in fs/proc/task_mmu.c), single
 * spaced, and the name escaped by ms_put_path() (maps escapes only '\n').
 * get_vma_name(), anon_vma_name() and get_gate_vma() are not exported, so the
 * naming is re-implemented here with inline helpers. The [vsyscall] gate VMA
 * is not in the tree and is not listed.
 */

/* Same order as get_vma_name(). Returns NULL for a plain anonymous mapping. */
static const char *ms_vma_name(struct vm_area_struct *vma, char *buf, size_t len)
{
	const struct anon_vma_name *anon = NULL;

#ifdef CONFIG_ANON_VMA_NAME
	anon = vma->anon_name;		/* what anon_vma_name() returns; mmap_lock held */
#endif
	if (vma->vm_file) {
		char *p;

		if (anon) {
			snprintf(buf, len, "[anon_shmem:%s]", anon->name);
			return buf;
		}
		p = d_path(file_user_path(vma->vm_file), buf, len);
		return IS_ERR(p) ? "?" : p;	/* escaped when printed */
	}

	if (vma->vm_ops && vma->vm_ops->name) {	/* [vdso], [vvar], [uprobes], ... */
		const char *name = vma->vm_ops->name(vma);

		if (name)
			return name;
	}
	if (vma_is_initial_heap(vma))
		return "[heap]";
	if (vma_is_initial_stack(vma))
		return "[stack]";
	if (anon) {
		snprintf(buf, len, "[anon:%s]", anon->name);
		return buf;
	}
	return NULL;
}

/* The maps line for @vma after @prefix. Caller holds mmap_read_lock. */
static void ms_vma_line(struct seq_file *m, const char *prefix,
			struct vm_area_struct *vma, char *pathbuf)
{
	vm_flags_t flags = vma->vm_flags;
	unsigned long long pgoff = 0;
	unsigned long ino = 0;
	const char *name;
	dev_t dev = 0;

	if (vma->vm_file) {
		const struct inode *inode = file_user_inode(vma->vm_file);

		dev = inode->i_sb->s_dev;
		ino = inode->i_ino;
		pgoff = ((loff_t)vma->vm_pgoff) << PAGE_SHIFT;
	}
	name = ms_vma_name(vma, pathbuf, PATH_MAX);

	seq_printf(m, "%s%08lx-%08lx %c%c%c%c %08llx %02x:%02x %lu",
		   prefix, vma->vm_start, vma->vm_end,
		   flags & VM_READ ? 'r' : '-',
		   flags & VM_WRITE ? 'w' : '-',
		   flags & VM_EXEC ? 'x' : '-',
		   flags & VM_MAYSHARE ? 's' : 'p',
		   pgoff, MAJOR(dev), MINOR(dev), ino);
	if (name) {
		seq_putc(m, ' ');
		ms_put_path(m, name);
	}
	seq_putc(m, '\n');
}

/* ------------------------------------------------------------ pmap */

/*
 * pmap (request "pid=N [start= exec=] [summary=1]"; without a request the
 * pmap_pid parameter, 0 = the reader). All under one mmap_read_lock hold, so
 * the VMA list is one snapshot; the page tables are not frozen (faults,
 * reclaim and migration go on), and without summary=1 each VMA is walked
 * twice (counts, then extents), so its counts and extents may differ slightly:
 *
 *   id pid=N start=T exec=E
 *   # pmap pid=N comm=C mm=.. pgd=.. pgd_pa=..              (comm escaped: ms_escape())
 *   # ...                                                   (two legend lines)
 *   vma START-END PERM PGOFF DEV INO [NAME]   (as /proc/PID/maps; NAME: ms_put_path())
 *     hugetlb VMA: not walked                 (hugetlb VMAs only)
 *     @ flags=F present=P private=Q swap=S    (pages)
 *     VA_START-VA_END -> TARGET COUNT x SIZE KIND FLAGS [zero-page]   (not with summary=1)
 *   # total ...
 *
 * present counts the pages the mm's RSS counters count (smaps Rss also counts
 * hwpoison entries), private the anonymous pages: all of present in an
 * anonymous VMA, else the anonymous folios mapped by present entries (smaps
 * Anonymous also counts those behind migration, device and hwpoison entries),
 * swap those smaps counts in Swap (for shmem, also the object's swapped
 * pages, which have no swap PTE: ms_vma_swap()).
 * Attribute flags (F, comma separated, "-" for none):
 *   deleted      the file was unlinked (never for pseudo files: memfd, shared
 *                anonymous memory, SysV shm)
 *   anon_shared  shared anonymous memory or SysV shm (a private shmem inode)
 *   memfd        a memfd_create() file
 *   shmem        the file is shmem (shmem_file()): memfd, tmpfs, /dev/shm,
 *                SysV shm, shared anonymous memory
 *   anon         an anonymous VMA (vma_is_anonymous()), also private /dev/zero
 *   wx           writable and executable
 *   pfnmap       VM_IO or VM_PFNMAP
 *   hugetlb      a hugetlb VMA
 *   noread       never read by mem (ms_vma_readable())
 * TARGET: PA_START-PA_END for present/migr/devp/hwpoison entries,
 * swap:TYPE:OFFSET for swap (first slot; slots are consecutive), "-" for
 * markers and other entries (bad entries, unknown types). COUNT x SIZE: the
 * page-table entries and what each maps: 4K, or 2M/1G for a PMD/PUD entry,
 * present or not (a THP under migration is 1 x 2M migr). An entry only partly
 * inside the VMA (a 1G entry left across a VMA split) counts as one; the
 * range shows the part inside. A bad upper-level entry is counted in 4K
 * pages. FLAGS Z: the zero page (any VMA), or the huge zero folio (also a DAX
 * hole; not recognised in VM_PFNMAP VMAs or VM_MIXEDMAP VMAs of non-DAX files).
 */

/* The size each entry of an extent maps (struct ms_ext order) */
static const char *ms_size_str(unsigned int order)
{
	return order == PMD_SHIFT - PAGE_SHIFT ? "2M" :
	       order == PUD_SHIFT - PAGE_SHIFT ? "1G" : "4K";
}

/* Called from the walker, possibly under rcu_read_lock: no sleeping. */
static void ms_pmap_emit(struct ms_ptw *w, const struct ms_ext *x)
{
	struct seq_file *m = w->priv;
	unsigned long va_end = x->va + x->nr * PAGE_SIZE;
	unsigned int order = x->order;
	/*
	 * Entries the run touches: a PUD leaf can stick out of its VMA (a VMA
	 * split splits only PMD leaves), so the run holds part of an entry.
	 */
	unsigned long count = ((va_end - 1) >> (PAGE_SHIFT + order)) -
			      (x->va >> (PAGE_SHIFT + order)) + 1;
	char bits[MS_PTB_NR + 1];
	char target[48];

	/* overflow: the response is rendered again into a larger buffer, so stop now */
	if (seq_has_overflowed(m)) {
		w->stop = true;
		return;
	}
	ms_ext_bits_str(x->bits, bits);

	switch (x->kind) {
	case MS_EXT_PTE:
	case MS_EXT_PMD:
	case MS_EXT_PUD:
	case MS_EXT_MIGR:
	case MS_EXT_DEVP:
	case MS_EXT_HWPOISON: {
		/* a zero-page run maps one frame (or one huge zero folio) many times */
		unsigned long frames = x->bits & MS_PTB_Z ? 1UL << order : x->nr;
		unsigned long long pa = PFN_PHYS(x->pfn);
		unsigned long long pa_end = PFN_PHYS(x->pfn + frames);

		snprintf(target, sizeof(target), "%012llx-%012llx", pa, pa_end);
		break;
	}
	case MS_EXT_SWAP:
		snprintf(target, sizeof(target), "swap:%u:%#lx", x->swap_type, x->pfn);
		break;
	default:
		strscpy(target, "-");
		break;
	}

	seq_printf(m, "  %012lx-%012lx -> %s %6lu x %s %-8s %s%s\n",
		   x->va, va_end, target, count, ms_size_str(order),
		   ms_ext_kind_name(x->kind), bits,
		   x->bits & MS_PTB_Z ? " zero-page" : "");
}

/* Pages of @vma that /proc/PID/smaps counts as Anonymous. */
static unsigned long ms_vma_private(struct mm_struct *mm, struct vm_area_struct *vma,
				    unsigned long rss)
{
	if (vma_is_anonymous(vma))
		return rss;			/* every page it maps is anonymous */
	return ms_vma_anon_pages(mm, vma);	/* the private copies among file/shmem pages */
}

/*
 * Swapped pages of shmem object @mapping at file pages [@start, @end): its
 * value entries (as mm/shmem.c's shmem_partial_swap_usage(), not exported).
 * Lockless under RCU, as there: a racy count is fine for a report.
 */
static unsigned long ms_shmem_swapped(struct address_space *mapping, pgoff_t start, pgoff_t end)
{
	XA_STATE(xas, &mapping->i_pages, start);
	struct folio *folio;
	unsigned long n = 0;
	pgoff_t max = end - 1;

	if (end <= start)
		return 0;
	rcu_read_lock();
	xas_for_each(&xas, folio, max) {
		if (xas_retry(&xas, folio))
			continue;
		if (xa_is_value(folio))
			n += 1UL << xas_get_order(&xas);
		if (xas.xa_index == max)
			break;
		if (need_resched()) {
			xas_pause(&xas);
			cond_resched_rcu();
		}
	}
	rcu_read_unlock();
	return n;
}

/*
 * Swap of @vma as /proc/PID/smaps counts it (show_smap, smap_gather_stats).
 * A swapped-out shmem page (tmpfs, memfd, SysV shm, shared anonymous) leaves
 * no swap PTE: only a value entry in its object's page cache. So for shmem:
 * shared or read-only mappings, or objects with no swap, add the object's
 * swapped pages in the VMA's range to the swap PTEs; private writable ones
 * add those under PTE holes only (a written page is the process's own); a
 * range with no page tables at all is one hole (smaps_pte_hole()). Unlike
 * smaps, a uffd-wp marker also counts as a hole (ms_frame_read() says NOPTE:
 * the process reads the object's page there). Stops early on a fatal signal.
 * Caller holds mmap_read_lock.
 */
static unsigned long ms_vma_swap(struct mm_struct *mm, struct vm_area_struct *vma,
				 unsigned long swap_ptes)
{
	struct address_space *mapping;
	unsigned long va, next, p, pfn, n = 0;

	if (!vma->vm_file || !shmem_mapping(vma->vm_file->f_mapping))
		return swap_ptes;
	mapping = vma->vm_file->f_mapping;
	if (!READ_ONCE(SHMEM_I(mapping->host)->swapped))
		return swap_ptes;
	if ((vma->vm_flags & VM_SHARED) || !(vma->vm_flags & VM_WRITE))
		return swap_ptes + ms_shmem_swapped(mapping, vma->vm_pgoff,
						    vma->vm_pgoff + vma_pages(vma));
	if (!ms_vma_readable(vma))
		return swap_ptes;
	for (va = vma->vm_start; va < vma->vm_end; va = next) {
		next = ms_pt_hole_end(mm, va, vma->vm_end);
		if (next > va) {		/* no page tables: every page is a hole */
			n += ms_shmem_swapped(mapping, linear_page_index(vma, va),
					      linear_page_index(vma, next));
		} else {			/* a PMD entry: probe each page under it */
			next = pmd_addr_end(va, vma->vm_end);
			for (p = va; p < next; p += PAGE_SIZE) {
				pgoff_t idx = linear_page_index(vma, p);

				if (ms_frame_read(mm, vma, p, NULL, &pfn, NULL) == MS_PG_NOPTE &&
				    xa_is_value(xa_load(&mapping->i_pages, idx)))
					n++;
			}
		}
		if (fatal_signal_pending(current))
			break;
		cond_resched();
	}
	return swap_ptes + n;
}

/* The "@" line: attribute flags and page counts (the VMA line gives dev and ino). */
static void ms_vma_attrs(struct seq_file *m, struct mm_struct *mm,
			 struct vm_area_struct *vma, const struct ms_pt_stats *st)
{
	const char *f[8];		/* one per test below, at most */
	unsigned int n = 0, i;
	unsigned long rss = ms_pt_rss(st);
	struct file *file = vma->vm_file;

	if (file) {
		/* d_unlinked() is false for pseudo files (IS_ROOT): memfd, shared anon */
		if (d_unlinked(file_user_path(file)->dentry))
			f[n++] = "deleted";
		if (ms_vma_anon_shared(vma))
			f[n++] = "anon_shared";
		else if (ms_file_memfd(file))
			f[n++] = "memfd";
		if (shmem_file(file))
			f[n++] = "shmem";
	}
	if (vma_is_anonymous(vma))
		f[n++] = "anon";
	if ((vma->vm_flags & (VM_WRITE | VM_EXEC)) == (VM_WRITE | VM_EXEC))
		f[n++] = "wx";
	if (vma->vm_flags & (VM_IO | VM_PFNMAP))
		f[n++] = "pfnmap";
	if (is_vm_hugetlb_page(vma))
		f[n++] = "hugetlb";
	if (!ms_vma_readable(vma))
		f[n++] = "noread";

	seq_puts(m, "  @ flags=");
	if (!n)
		seq_putc(m, '-');
	for (i = 0; i < n; i++)
		seq_printf(m, "%s%s", i ? "," : "", f[i]);
	seq_printf(m, " present=%lu private=%lu swap=%lu\n", rss,
		   ms_vma_private(mm, vma, rss), ms_vma_swap(mm, vma, st->swap));
}

/*
 * Per-VMA counters: the walker's totals after the VMA minus before (the
 * fields ms_vma_attrs() uses).
 */
static void ms_stats_sub(struct ms_pt_stats *d, const struct ms_pt_stats *a,
			 const struct ms_pt_stats *b)
{
	memset(d, 0, sizeof(*d));
	d->present = a->present - b->present;
	d->special = a->special - b->special;
	d->migr = a->migr - b->migr;
	d->devp = a->devp - b->devp;
	d->swap = a->swap - b->swap;
}

/* The walkers of one pmap response (heap: about 600 bytes). */
struct ms_pmap_walk {
	struct ms_ptw w;			/* all VMAs: totals, and the extents */
	struct ms_ptw cw;			/* one VMA, counts only (before its extents) */
	struct ms_pt_stats before, d;		/* summary=1: one VMA's share of w's counts */
};

size_t ms_pmap_size_hint(struct ms_target *t, bool summary)
{
	size_t size = SZ_64K;

	if (ms_target_mm(t))
		return size;
	size += (size_t)READ_ONCE(t->mm->map_count) * MS_PMAP_PER_VMA;
	if (!summary)
		size += (get_mm_rss(t->mm) + get_mm_counter(t->mm, MM_SWAPENTS)) *
			MS_PMAP_PER_PAGE;
	mmput(t->mm);
	return size;
}

int ms_show_pmap(struct seq_file *m, struct ms_target *t, bool summary)
{
	struct mm_struct *mm = t->mm;
	struct vm_area_struct *vma;
	const struct ms_pt_stats *st;
	unsigned long rss, swapents;
	phys_addr_t pgd_pa;
	struct ms_pmap_walk *pw;
	struct ms_ptw *w;
	char *pathbuf;
	char comm[MS_COMM_ESC];
	int map_count, ret;

	ret = ms_target_mm(t);
	if (ret)
		return ret;
	pathbuf = kmalloc(PATH_MAX, GFP_KERNEL);
	pw = kmalloc(sizeof(*pw), GFP_KERNEL);
	if (!pathbuf || !pw) {
		ret = -ENOMEM;
		goto out;
	}
	w = &pw->w;

	pgd_pa = __pa(mm->pgd);
	ms_target_id(m, t);
	ms_escape_comm(comm, t->comm);
	seq_printf(m, "# pmap pid=%d comm=%s mm=%px pgd=%px pgd_pa=%pa\n",
		   t->nr, comm, mm, mm->pgd, &pgd_pa);
	seq_puts(m, "# VA_START-VA_END -> PA_START-PA_END|swap:TYPE:OFFSET|- COUNT x SIZE KIND FLAGS [zero-page]\n"
		    "# FLAGS: W write, A accessed, D dirty, X exec, S special, Z zero page,"
		    " s soft-dirty, n NUMA hint (prot none), i VM_IO/VM_PFNMAP\n");

	if (mmap_read_lock_killable(mm)) {
		ret = -EINTR;
		goto out;
	}
	ms_ptw_init(w, mm, summary ? NULL : ms_pmap_emit, m);
	{
		VMA_ITERATOR(vmi, mm, 0);

		for_each_vma(vmi, vma) {
			ms_vma_line(m, "vma ", vma, pathbuf);
			if (is_vm_hugetlb_page(vma))
				seq_puts(m, "  hugetlb VMA: not walked\n");
			if (summary) {
				/* attributes before the extents; without extents, after the walk */
				pw->before = w->st;
				ms_ptw_vma(w, vma);
				ms_stats_sub(&pw->d, &w->st, &pw->before);
				ms_vma_attrs(m, mm, vma, &pw->d);
			} else {
				/* count first (no output), then print attributes, then extents */
				ms_ptw_init(&pw->cw, mm, NULL, NULL);
				ms_ptw_vma(&pw->cw, vma);
				ms_vma_attrs(m, mm, vma, &pw->cw.st);
				ms_ptw_vma(w, vma);
			}
			if (w->stop || seq_has_overflowed(m) || fatal_signal_pending(current))
				break;
		}
	}
	rss = get_mm_counter_sum(mm, MM_ANONPAGES) +
	      get_mm_counter_sum(mm, MM_FILEPAGES) +
	      get_mm_counter_sum(mm, MM_SHMEMPAGES);
	swapents = get_mm_counter_sum(mm, MM_SWAPENTS);
	map_count = mm->map_count;
	mmap_read_unlock(mm);
	if (fatal_signal_pending(current)) {
		ret = -EINTR;			/* counts cut short: never report them */
		goto out;
	}

	st = &w->st;
	seq_printf(m, "# total vmas=%u map_count=%d extents=%lu present=%lu pte=%lu pmd=%lu pud=%lu"
		   " zero=%lu special=%lu io=%lu numa=%lu swap=%lu migr=%lu devp=%lu hwpoison=%lu"
		   " marker=%lu other=%lu hugetlb_vmas=%u pt_rss=%lu rss=%lu swapents=%lu\n",
		   st->vmas, map_count, st->extents, st->present, st->pte, st->pmd,
		   st->pud, st->zero, st->special, st->io, st->numa, st->swap,
		   st->migr, st->devp, st->hwpoison, st->marker, st->other,
		   st->hugetlb_vmas, ms_pt_rss(st), rss, swapents);
out:
	kfree(pw);
	kfree(pathbuf);
	mmput(mm);
	return ret;
}

/* ------------------------------------------------------------ vtop */

/*
 * vtop (request "pid=N addr=0xV [start= exec=]"): the walk from mm->pgd to
 * the leaf for one address, inside the VMA found under mmap_read_lock. Each
 * level: index, entry physical address, raw value, decoded flags, next
 * table. Then the PTI user copy of the PGD entry, and the frame's facts
 * under a pin (GUP-fast protocol, as ms_mem.c). folio->mapping is only
 * tested and compared with the VMA file's mapping, never dereferenced:
 *
 *   frame pa=PA kind=anon|file mapcount=M refcount=R index=I same_file=0|1
 *   frame pa=PA kind=kernel mapcount=M refcount=R
 *         (no address_space: the [vdso], or a driver's page)
 *   frame pa=PA kind=zero|special|nopage|busy
 */

#define MS_LV_PS	BIT(0)	/* bit 7 is PS (PUD, PMD); in a PTE it is PAT */
#define MS_LV_PROTNONE	BIT(1)	/* bit 8 without P is PROT_NONE (PMD, PTE) */

/*
 * Hardware flags of a raw x86 page-table entry. A non-zero entry with P clear
 * (and not PROT_NONE) holds software bits (swap, migration, ...): not decoded.
 * Except at a PS level with PS set: a huge leaf whose P bit pmdp_invalidate()
 * cleared while it is split or changed (pmd_present() is still true; no swap
 * entry ever has PS set), decoded and marked "invalidated".
 */
static void ms_pt_flags(struct seq_file *m, u64 v, unsigned int lv)
{
	static const struct {
		u64 bit;
		const char *name;
	} fl[] = {
		{ _PAGE_PRESENT, "P" }, { _PAGE_RW, "W" }, { _PAGE_USER, "U" },
		{ _PAGE_PWT, "PWT" }, { _PAGE_PCD, "PCD" }, { _PAGE_ACCESSED, "A" },
		{ _PAGE_DIRTY, "D" }, { _PAGE_PSE, "PS" }, { _PAGE_GLOBAL, "G" },
		{ _PAGE_NX, "NX" },
	};
	bool protnone = (lv & MS_LV_PROTNONE) && !(v & _PAGE_PRESENT) && (v & _PAGE_PROTNONE);
	bool invalid = (lv & MS_LV_PS) && !(v & _PAGE_PRESENT) && !protnone && (v & _PAGE_PSE);
	unsigned int i, n = 0;

	if (v && !(v & _PAGE_PRESENT) && !protnone && !invalid) {
		seq_puts(m, " flags=notpresent\n");
		return;
	}
	seq_puts(m, " flags=");
	for (i = 0; i < ARRAY_SIZE(fl); i++) {
		const char *name = fl[i].name;

		if (fl[i].bit == _PAGE_PSE && !(lv & MS_LV_PS))
			continue;
		if (fl[i].bit == _PAGE_GLOBAL && protnone)
			name = "PROTNONE";	/* _PAGE_PROTNONE is the same bit */
		if (v & fl[i].bit)
			seq_printf(m, "%s%s", n++ ? "," : "", name);
	}
	if (invalid)
		seq_printf(m, "%sinvalidated", n++ ? "," : "");
	if (!n)
		seq_putc(m, '-');
	seq_putc(m, '\n');
}

/* One level: "PGD idx=.. entry_pa=.. val=.. [next_pa=..] flags=..". */
static void ms_pt_level(struct seq_file *m, const char *name, unsigned long idx,
			const void *entry, u64 val, bool table, unsigned int lv)
{
	phys_addr_t epa = __pa(entry);

	seq_printf(m, "%s idx=%#lx entry_pa=%pa val=%#018llx", name, idx, &epa, val);
	if (table)
		seq_printf(m, " next_pa=%#llx", val & PTE_PFN_MASK);
	ms_pt_flags(m, val, lv);
}

/* A non-present PTE or PMD entry, by its software type. */
static void ms_vtop_softleaf(struct seq_file *m, const char *level, softleaf_t e)
{
	if (softleaf_is_swap(e))
		seq_printf(m, "leaf level=%s kind=swap type=%u offset=%#lx\n",
			   level, swp_type(e), swp_offset(e));
	else
		seq_printf(m, "leaf level=%s kind=%s\n", level,
			   softleaf_is_migration(e) ? "migration" :
			   softleaf_is_device_private(e) || softleaf_is_device_exclusive(e) ?
			   "device" :
			   softleaf_is_hwpoison(e) ? "hwpoison" :
			   softleaf_is_marker(e) ? "marker" : "other");
}

/* The frame behind @pfn, pinned as in ms_mem.c. RCU read lock held; drops it. */
static void ms_vtop_frame(struct seq_file *m, struct vm_area_struct *vma,
			  unsigned long addr, unsigned long pfn, pmd_t *pmdp, pmd_t pmd,
			  pte_t *ptep, pte_t pte)
{
	struct page *page = pfn_to_online_page(pfn);
	phys_addr_t pa = PFN_PHYS(pfn) + (addr & ~PAGE_MASK);
	struct folio *folio;
	bool changed, same = false, nofile = false;
	int mapcount, refcount;
	unsigned long index;
	const char *kind;

	if (is_zero_pfn(pfn)) {
		rcu_read_unlock();
		seq_printf(m, "frame pa=%pa kind=zero\n", &pa);
		return;
	}
	if (!page) {
		rcu_read_unlock();
		seq_printf(m, "frame pa=%pa kind=nopage\n", &pa);
		return;
	}
	folio = page_folio(page);
	if (!folio_try_get(folio)) {
		rcu_read_unlock();
		seq_printf(m, "frame pa=%pa kind=busy\n", &pa);
		return;
	}
	changed = page_folio(page) != folio ||
		  pmd_val(pmdp_get_lockless(pmdp)) != pmd_val(pmd) ||
		  (ptep && pte_val(ptep_get(ptep)) != pte_val(pte));
	rcu_read_unlock();
	if (changed) {
		folio_put(folio);
		seq_printf(m, "frame pa=%pa kind=busy\n", &pa);
		return;
	}
	if (folio_test_anon(folio)) {
		kind = "anon";
	} else if (!folio->mapping) {
		/*
		 * No address_space: a kernel page. The [vdso] (kernel image
		 * data, vdso_fault()), or a page a driver inserted with
		 * vm_insert_page() (io_uring and AF_PACKET rings, TCP zerocopy
		 * receive). Its index means nothing. mem reads it in a VMA with
		 * no file (the vDSO) as kind file, else as noread.
		 */
		kind = "kernel";
		nofile = true;
	} else {
		kind = "file";
		/* compare only: mapping->host is never dereferenced */
		same = vma->vm_file && folio->mapping == vma->vm_file->f_mapping;
	}
	mapcount = folio_mapcount(folio);
	refcount = folio_ref_count(folio) - 1;		/* our pin not counted */
	index = folio->index + folio_page_idx(folio, page);
	folio_put(folio);
	seq_printf(m, "frame pa=%pa kind=%s mapcount=%d refcount=%d", &pa, kind, mapcount, refcount);
	if (!nofile)
		seq_printf(m, " index=%lu same_file=%d", index, same);
	seq_putc(m, '\n');
}

/* The leaf at @addr, level by level. Caller holds mm_users and mmap_read_lock. */
static void ms_vtop_walk(struct seq_file *m, struct mm_struct *mm,
			 struct vm_area_struct *vma, unsigned long addr)
{
	pgd_t *pgdp = pgd_offset(mm, addr), pgd = pgdp_get(pgdp);
	bool l5 = pgtable_l5_enabled(), top_none;
	pte_t *ptep, pte;
	p4d_t *p4dp, p4d;
	pud_t *pudp, pud;
	pmd_t *pmdp, pmd;

	/* 4-level paging folds the P4D into the PGD: pgd_none() is then always 0 */
	top_none = l5 ? pgd_none(pgd) : p4d_none(p4dp_get(p4d_offset(pgdp, addr)));
	ms_pt_level(m, "PGD", pgd_index(addr), pgdp, pgd_val(pgd), !top_none, 0);
#ifdef CONFIG_MITIGATION_PAGE_TABLE_ISOLATION
	if (boot_cpu_has(X86_FEATURE_PTI)) {
		pgd_t *upgdp = kernel_to_user_pgdp(pgdp);
		phys_addr_t upa = __pa(kernel_to_user_pgdp(mm->pgd)), epa = __pa(upgdp);

		seq_printf(m, "pti user_pgd_pa=%pa entry_pa=%pa val=%#018llx\n", &upa, &epa,
			   (u64)pgd_val(pgdp_get(upgdp)));
	}
#endif
	if (top_none || pgd_bad(pgd)) {
		seq_printf(m, "leaf level=PGD kind=%s\n", top_none ? "none" : "bad");
		return;
	}
	p4dp = p4d_offset(pgdp, addr);
	p4d = p4dp_get(p4dp);
	if (l5)
		ms_pt_level(m, "P4D", p4d_index(addr), p4dp, p4d_val(p4d), !p4d_none(p4d), 0);
	if (p4d_none(p4d) || p4d_bad(p4d)) {
		seq_printf(m, "leaf level=%s kind=%s\n", l5 ? "P4D" : "PGD",
			   p4d_none(p4d) ? "none" : "bad");
		return;
	}
	pudp = pud_offset(p4dp, addr);
	pud = pudp_get(pudp);
	ms_pt_level(m, "PUD", pud_index(addr), pudp, pud_val(pud),
		    !pud_none(pud) && !pud_leaf(pud), MS_LV_PS);
	if (pud_none(pud)) {
		seq_puts(m, "leaf level=PUD kind=none\n");
		return;
	}
	if (pud_leaf(pud)) {
		phys_addr_t pa = PFN_PHYS(pud_pfn(pud)) + (addr & ~PUD_MASK);

		seq_printf(m, "leaf level=PUD kind=huge1g pa=%pa\n", &pa);
		return;
	}
	if (!pud_present(pud) || pud_bad(pud)) {
		seq_puts(m, "leaf level=PUD kind=other\n");
		return;
	}
	pmdp = pmd_offset(pudp, addr);

	rcu_read_lock();		/* PTE tables can be freed under mmap_read_lock */
	pmd = pmdp_get_lockless(pmdp);
	ms_pt_level(m, "PMD", pmd_index(addr), pmdp, pmd_val(pmd),
		    !pmd_none(pmd) && pmd_present(pmd) && !pmd_leaf(pmd),
		    MS_LV_PS | MS_LV_PROTNONE);
	if (pmd_none(pmd)) {
		rcu_read_unlock();
		seq_puts(m, "leaf level=PMD kind=none\n");
		return;
	}
	if (!pmd_present(pmd)) {
		rcu_read_unlock();
		ms_vtop_softleaf(m, "PMD", softleaf_from_pmd(pmd));	/* migration, device */
		return;
	}
	if (pmd_leaf(pmd)) {
		unsigned long pfn = pmd_pfn(pmd) + ((addr & ~PMD_MASK) >> PAGE_SHIFT);
		phys_addr_t pa = PFN_PHYS(pfn) + (addr & ~PAGE_MASK);

		seq_printf(m, "leaf level=PMD kind=huge2m pfn=%#lx pa=%pa\n", pfn, &pa);
		if (pmd_special(pmd)) {
			rcu_read_unlock();
			seq_printf(m, "frame pa=%pa kind=%s\n", &pa,
				   ms_pmd_special_is_zero(vma) ? "zero" : "special");
			return;
		}
		ms_vtop_frame(m, vma, addr, pfn, pmdp, pmd, NULL, __pte(0));
		return;
	}
	if (pmd_bad(pmd)) {
		rcu_read_unlock();
		seq_puts(m, "leaf level=PMD kind=bad\n");
		return;
	}
	ptep = pte_offset_kernel(&pmd, addr);
	pte = ptep_get(ptep);
	ms_pt_level(m, "PTE", pte_index(addr), ptep, pte_val(pte), false, MS_LV_PROTNONE);
	if (pte_none(pte)) {
		rcu_read_unlock();
		seq_puts(m, "leaf level=PTE kind=none\n");
		return;
	}
	if (!pte_present(pte)) {
		softleaf_t e = softleaf_from_pte(pte);

		rcu_read_unlock();
		ms_vtop_softleaf(m, "PTE", e);
		return;
	}
	{
		unsigned long pfn = pte_pfn(pte);
		phys_addr_t pa = PFN_PHYS(pfn) + (addr & ~PAGE_MASK);

		seq_printf(m, "leaf level=PTE kind=present pfn=%#lx pa=%pa\n", pfn, &pa);
		if (pte_special(pte) && !is_zero_pfn(pfn)) {
			rcu_read_unlock();
			seq_printf(m, "frame pa=%pa kind=special\n", &pa);
			return;
		}
		ms_vtop_frame(m, vma, addr, pfn, pmdp, pmd, ptep, pte);
	}
}

int ms_show_vtop(struct seq_file *m, struct ms_target *t, unsigned long addr)
{
	struct mm_struct *mm = t->mm;
	struct vm_area_struct *vma, *prev = NULL, *next;
	char *pathbuf;
	int ret;

	ret = ms_target_mm(t);
	if (ret)
		return ret;
	pathbuf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!pathbuf) {
		ret = -ENOMEM;
		goto out;
	}
	if (mmap_read_lock_killable(mm)) {
		ret = -EINTR;
		goto out;
	}
	ms_target_id(m, t);
	{
		phys_addr_t pgd_pa = __pa(mm->pgd);

		seq_printf(m, "paging levels=%d pti=%d pgd_pa=%pa addr=%#lx\n",
			   pgtable_l5_enabled() ? 5 : 4,
			   (int)boot_cpu_has(X86_FEATURE_PTI), &pgd_pa, addr);
	}
	vma = vma_lookup(mm, addr);
	if (!vma) {
		VMA_ITERATOR(vmi, mm, 0);

		/* find_vma_prev() is not exported */
		for_each_vma(vmi, next) {
			if (next->vm_start > addr)
				break;
			prev = next;
		}
		seq_printf(m, "gap prev_end=%#lx next_start=%#lx\n",
			   prev ? prev->vm_end : 0, next ? next->vm_start : 0);
	} else {
		ms_vma_line(m, "vma ", vma, pathbuf);
		if (is_vm_hugetlb_page(vma))
			seq_puts(m, "refused hugetlb\n");
		else if (vma->vm_flags & (VM_IO | VM_PFNMAP))
			seq_puts(m, "refused pfnmap\n");
		else
			ms_vtop_walk(m, mm, vma, addr);
	}
	mmap_read_unlock(mm);
out:
	kfree(pathbuf);
	mmput(mm);
	return ret;
}
