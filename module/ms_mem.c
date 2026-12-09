// SPDX-License-Identifier: GPL-2.0-only
/*
 * ms_mem.c - read user pages through their physical frames or the page cache,
 * never faulting anything in, and the mem file.
 *
 * Copyright (C) 2026 Yiping Tan
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/mmap_lock.h>
#include <linux/pgtable.h>
#include <linux/hugetlb.h>
#include <linux/highmem.h>
#include <linux/pagemap.h>
#include <linux/memory_hotplug.h>
#include <linux/magic.h>
#include <linux/shmem_fs.h>
#include <linux/rcupdate.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/fs.h>
#include <linux/kdev_t.h>
#include <linux/swap.h>		/* must precede leafops.h (SWP_HWPOISON) */
#include <linux/leafops.h>
#include <linux/xarray.h>
#include <linux/uaccess.h>

#include "pmscan.h"

#define MS_FRAME_TRIES	3	/* entry changed / folio frozen: retry this often */
#define MS_REC_HDR	64
#define MS_REC_SIZE	(MS_REC_HDR + PAGE_SIZE)
#define MS_MEM_BATCH	16	/* pages resolved and read per mmap_lock hold */

/* ------------------------------------------------------------ what may be read */

bool ms_vma_readable(struct vm_area_struct *vma)
{
	struct file *f = vma->vm_file;
	struct inode *inode;

	if (vma->vm_flags & (VM_IO | VM_PFNMAP))
		return false;			/* MMIO, raw frames ([vvar]) */
	if (is_vm_hugetlb_page(vma))
		return false;
	if (!f || vma_is_anonymous(vma))
		return true;			/* anonymous (also private /dev/zero), [vdso] */
	inode = file_inode(f);
	if (!S_ISREG(inode->i_mode))
		return false;			/* device, anon inode */
	if (mapping_inaccessible(f->f_mapping))
		return false;			/* AS_INACCESSIBLE: "no direct R/W access" */
	switch (inode->i_sb->s_magic) {
	case SECRETMEM_MAGIC:			/* frames removed from the direct map */
	case GUEST_MEMFD_MAGIC:
		return false;
	}
	if (shmem_file(f))
		return true;			/* memfd, /dev/shm, tmpfs, shared anonymous */
	if (IS_DAX(inode))
		return false;
	return f->f_mapping->a_ops && f->f_mapping->a_ops->read_folio;
}

/* ------------------------------------------------------------ one frame */

/*
 * ms_ptwalk.c answers "which frame backs this vaddr"; this file reads the
 * frame. The kernel maps all RAM linearly (the direct map), so a frame's
 * contents are at kmap_local_page(pfn_to_page(pfn)). That address is only
 * meaningful while the frame still belongs to the page we looked up: without
 * a reference it can be freed and reused at any time. So every read follows
 * the GUP-fast protocol (try_grab_folio_fast() + recheck in mm/gup.c, both
 * unexported):
 *
 *   read pgd..pud once each            stable under mmap_read_lock in a VMA
 *   rcu_read_lock                      PTE tables are RCU-freed
 *   read pmd once, pte once            lockless copies
 *   folio_try_get(page_folio(page))    fails if the folio is being freed/frozen
 *   page_folio(page) == folio          not split in between
 *   pmd/pte unchanged                  the folio was still mapped here
 *                                      when we took the reference
 *   rcu_read_unlock
 *   copy_mc_to_kernel(buf, kmap_local_page(page))   machine-check safe copy
 *   folio_put
 *
 * Never faults anything in, never takes a page-table lock, never writes an
 * entry: a page that has no PTE stays a hole (MS_PG_NOPTE), unless it is a
 * file page whose page-cache copy is in RAM (MS_PG_CACHE, never I/O). Only
 * VMAs that pass ms_vma_readable() are read.
 */

/* One attempt. Returns a kind, or -EAGAIN when the entry changed under us. */
static int ms_frame_try(struct mm_struct *mm, struct vm_area_struct *vma,
			unsigned long va, void *buf, unsigned long *pfnp, u8 *flp)
{
	pte_t *ptep = NULL, pte = __pte(0);
	struct folio *folio;
	struct page *page;
	unsigned long pfn;
	pgd_t *pgdp, pgd;
	p4d_t *p4dp, p4d;
	pud_t *pudp, pud;
	pmd_t *pmdp, pmd;
	bool changed;
	u8 fl = 0;
	void *src;
	int kind;

	pgdp = pgd_offset(mm, va);
	pgd = pgdp_get(pgdp);
	if (pgd_none(pgd))
		return MS_PG_NOPTE;
	if (pgd_bad(pgd))
		return MS_PG_OTHER;		/* bad entries: OTHER at every level */
	p4dp = p4d_offset(pgdp, va);
	p4d = p4dp_get(p4dp);
	if (p4d_none(p4d))
		return MS_PG_NOPTE;
	if (p4d_bad(p4d))
		return MS_PG_OTHER;
	pudp = pud_offset(p4dp, va);
	pud = pudp_get(pudp);
	if (pud_none(pud))
		return MS_PG_NOPTE;
	if (pud_leaf(pud))
		return MS_PG_NOREAD;		/* 1G leaf: DAX or pfnmap */
	if (!pud_present(pud) || pud_bad(pud))
		return MS_PG_OTHER;
	pmdp = pmd_offset(pudp, va);

	rcu_read_lock();
	pmd = pmdp_get_lockless(pmdp);
	if (pmd_none(pmd)) {
		kind = MS_PG_NOPTE;
		goto unlock;
	}
	if (!pmd_present(pmd)) {
		kind = MS_PG_OTHER;		/* THP migration or device-private entry */
		goto unlock;
	}
	if (pmd_leaf(pmd)) {			/* before pmd_bad(): x86 calls every PSE pmd bad */
		pfn = pmd_pfn(pmd) + ((va & ~PMD_MASK) >> PAGE_SHIFT);
		fl = MS_FR_HUGE | (pmd_write(pmd) ? MS_FR_WRITE : 0) |
		     (pmd_dirty(pmd) ? MS_FR_DIRTY : 0);
		if (pmd_special(pmd)) {
			kind = ms_pmd_special_is_zero(vma) ? MS_PG_ZERO : MS_PG_NOREAD;
			if (kind == MS_PG_ZERO)
				*pfnp = pfn;
			goto unlock;
		}
	} else if (pmd_bad(pmd)) {
		kind = MS_PG_OTHER;
		goto unlock;
	} else {
		ptep = pte_offset_kernel(&pmd, va);
		pte = ptep_get(ptep);
		if (pte_none(pte)) {
			kind = MS_PG_NOPTE;
			goto unlock;
		}
		if (!pte_present(pte)) {
			const softleaf_t e = softleaf_from_pte(pte);

			if (softleaf_is_swap(e))
				kind = MS_PG_SWAP;
			/*
			 * A uffd-wp marker is a missing page that was write-protected:
			 * the fault path treats it as pte_none (handle_pte_marker(),
			 * after the poison and guard bits, which win), so the process
			 * reads the file's page there, or zeros if anonymous.
			 */
			else if (softleaf_is_uffd_wp_marker(e) && !softleaf_is_poison_marker(e) &&
				 !softleaf_is_guard_marker(e))
				kind = MS_PG_NOPTE;
			else
				kind = MS_PG_OTHER;
			goto unlock;
		}
		pfn = pte_pfn(pte);
		fl = (pte_write(pte) ? MS_FR_WRITE : 0) | (pte_dirty(pte) ? MS_FR_DIRTY : 0);
		if (is_zero_pfn(pfn)) {
			*pfnp = pfn;
			kind = MS_PG_ZERO;
			goto unlock;
		}
		if (pte_special(pte)) {
			kind = MS_PG_NOREAD;	/* pfnmap, no struct page to pin */
			goto unlock;
		}
	}

	page = pfn_to_online_page(pfn);	/* NULL: offline memory, ZONE_DEVICE */
	if (!page) {
		kind = MS_PG_NOREAD;
		goto unlock;
	}
	folio = page_folio(page);
	if (!folio_try_get(folio)) {
		rcu_read_unlock();
		return -EAGAIN;		/* being freed, or frozen for split/migration */
	}
	changed = page_folio(page) != folio ||
		  pmd_val(pmdp_get_lockless(pmdp)) != pmd_val(pmd) ||
		  (ptep && pte_val(ptep_get(ptep)) != pte_val(pte));
	rcu_read_unlock();
	if (changed) {
		folio_put(folio);
		return -EAGAIN;
	}

	/*
	 * The reference keeps the frame ours; the process may still write it.
	 * anon: a private copy (CoW after a write); file: the page-cache folio
	 * itself, shared with every other mapping of the file. In a VMA with
	 * no file (the zero page was handled above) a non-anonymous folio
	 * with no mapping is a special mapping's kernel page, which the
	 * process reads too: on x86 only the [vdso] (kernel image data,
	 * vdso_fault()), as [uprobes] and [uprobes-trampoline] are VM_IO and
	 * never get here. It counts as FILE. Any other folio (a driver's
	 * vm_insert_page() in its file's VMA, or another file's page) is not
	 * what the VMA's file holds: not read. folio->mapping is only compared.
	 */
	if (folio_test_anon(folio))
		kind = MS_PG_ANON;
	else if (vma->vm_file ? folio->mapping == vma->vm_file->f_mapping : !folio->mapping)
		kind = MS_PG_FILE;
	else
		kind = MS_PG_NOREAD;
	if (kind == MS_PG_NOREAD || PageHWPoison(page)) {
		kind = MS_PG_NOREAD;
	} else if (buf) {		/* NULL: probe kind and frame only */
		src = kmap_local_page(page);
		if (copy_mc_to_kernel(buf, src, PAGE_SIZE))
			kind = MS_PG_NOREAD;	/* uncorrectable memory error */
		kunmap_local(src);
	}
	folio_put(folio);
	if (kind != MS_PG_NOREAD)
		*pfnp = pfn;		/* the frame only for FILE/ANON (and ZERO above) */
	if (flp)
		*flp = fl;
	return kind;

unlock:
	rcu_read_unlock();
	if (flp)
		*flp = fl;
	return kind;
}

int ms_frame_read(struct mm_struct *mm, struct vm_area_struct *vma,
		  unsigned long va, void *buf, unsigned long *pfn, u8 *flags)
{
	int kind = MS_PG_BUSY, i;

	*pfn = 0;
	if (flags)
		*flags = 0;
	va &= PAGE_MASK;
	if (va < vma->vm_start || va >= vma->vm_end)
		kind = MS_PG_NOVMA;
	else if ((vma->vm_flags & (VM_IO | VM_PFNMAP)) || is_vm_hugetlb_page(vma))
		kind = MS_PG_NOREAD;		/* MMIO / hugetlb: never read */
	else
		for (i = 0; i < MS_FRAME_TRIES; i++) {
			kind = ms_frame_try(mm, vma, va, buf, pfn, flags);
			if (kind != -EAGAIN)
				break;
			kind = MS_PG_BUSY;
			cond_resched();
		}

	if (buf && kind != MS_PG_FILE && kind != MS_PG_ANON)
		memset(buf, 0, PAGE_SIZE);	/* holes read as zeros */
	return kind;
}

unsigned long ms_pt_hole_end(struct mm_struct *mm, unsigned long va, unsigned long end)
{
	pgd_t *pgdp = pgd_offset(mm, va), pgd = pgdp_get(pgdp);
	p4d_t *p4dp, p4d;
	pud_t *pudp, pud;
	pmd_t pmd;

	if (pgd_none(pgd))
		return pgd_addr_end(va, end);
	if (pgd_bad(pgd))
		return va;			/* let the per-page probe classify it */
	p4dp = p4d_offset(pgdp, va);
	p4d = p4dp_get(p4dp);
	if (p4d_none(p4d))
		return p4d_addr_end(va, end);
	if (p4d_bad(p4d))
		return va;
	pudp = pud_offset(p4dp, va);
	pud = pudp_get(pudp);
	if (pud_none(pud))
		return pud_addr_end(va, end);
	if (pud_leaf(pud) || !pud_present(pud) || pud_bad(pud))
		return va;
	/* only the entry's value is tested: the PTE table it points to is never read */
	pmd = pmdp_get_lockless(pmd_offset(pudp, va));
	return pmd_none(pmd) ? pmd_addr_end(va, end) : va;
}

unsigned long ms_vma_anon_pages(struct mm_struct *mm, struct vm_area_struct *vma)
{
	unsigned long va, next, p, pfn, n = 0;

	if (!READ_ONCE(vma->anon_vma))
		return 0;			/* no anonymous folio can be mapped here */
	/*
	 * Counting reads no frame (buf == NULL), so ms_vma_readable() is not
	 * needed: a CoW copy in a private DAX or other noread file VMA counts,
	 * as in smaps. Only skip what ms_frame_read() would refuse page by page.
	 */
	if ((vma->vm_flags & (VM_IO | VM_PFNMAP)) || is_vm_hugetlb_page(vma))
		return 0;
	for (va = vma->vm_start; va < vma->vm_end; va = next) {
		next = ms_pt_hole_end(mm, va, vma->vm_end);
		if (next == va) {		/* a PMD entry: probe each page under it */
			next = pmd_addr_end(va, vma->vm_end);
			for (p = va; p < next; p += PAGE_SIZE)
				if (ms_frame_read(mm, vma, p, NULL, &pfn, NULL) == MS_PG_ANON)
					n++;
		}
		if (fatal_signal_pending(current))
			break;
		cond_resched();
	}
	return n;
}

/*
 * File page @index of @mapping from the page cache: what a process reads at a
 * file-backed address that has no PTE. Never starts I/O (no FGP_CREAT,
 * uptodate folios only). Returns 1 when cached (copied into @buf, PAGE_SIZE,
 * NULL = probe; *pfn set), 0 when not cached (@buf untouched, *pfn alone) or
 * -EIO on a memory error (poisoned page or failed copy: @buf zeroed).
 */
static int ms_frame_cache(struct address_space *mapping, pgoff_t index, void *buf,
			  unsigned long *pfn)
{
	struct folio *folio = filemap_get_folio(mapping, index);
	struct page *page;
	int ret = 0;
	void *src;

	if (IS_ERR(folio))
		return 0;			/* not cached (or a shmem swap entry) */
	if (folio_test_uptodate(folio)) {
		page = folio_file_page(folio, index);
		ret = PageHWPoison(page) ? -EIO : 1;
		if (ret > 0 && buf) {
			src = kmap_local_page(page);
			if (copy_mc_to_kernel(buf, src, PAGE_SIZE))
				ret = -EIO;	/* uncorrectable memory error */
			kunmap_local(src);
		}
		if (ret > 0)
			*pfn = page_to_pfn(page);
		else if (buf)
			memset(buf, 0, PAGE_SIZE);	/* memory error: zeros */
	}
	folio_put(folio);
	return ret;
}

/*
 * No page-cache folio at file page @index: is its slot a shmem swap entry? A
 * swapped-out shmem page (tmpfs, memfd, SysV shm, shared anonymous) leaves no
 * swap PTE, only this value entry in its object's page cache.
 */
static bool ms_shmem_swapped_page(struct address_space *mapping, pgoff_t index)
{
	return shmem_mapping(mapping) && xa_is_value(xa_load(&mapping->i_pages, index));
}

/* The page at @va as the process would read it: frame, then page cache. */
static int ms_mem_page(struct mm_struct *mm, struct vm_area_struct *vma,
		       unsigned long va, void *buf, unsigned long *pfn, u8 *flags,
		       bool pagecache)
{
	int kind;

	*pfn = 0;
	*flags = 0;
	if (!vma) {
		kind = MS_PG_NOVMA;
	} else if (!ms_vma_readable(vma)) {
		kind = MS_PG_NOREAD;
	} else {
		kind = ms_frame_read(mm, vma, va, buf, pfn, flags);
		/* pte_none in a file VMA: the process would read the file's page */
		if (kind == MS_PG_NOPTE && vma->vm_file && !vma_is_anonymous(vma)) {
			struct address_space *mapping = vma->vm_file->f_mapping;
			pgoff_t index = linear_page_index(vma, va);
			int cached = pagecache ? ms_frame_cache(mapping, index, buf, pfn) : 0;

			if (cached > 0)
				kind = MS_PG_CACHE;
			else if (cached < 0)
				kind = MS_PG_NOREAD;	/* memory error in the cached page */
			else if (ms_shmem_swapped_page(mapping, index))
				kind = MS_PG_SWAP;
		}
		return kind;
	}
	if (buf)
		memset(buf, 0, PAGE_SIZE);
	return kind;
}

int ms_mem_peek(struct mm_struct *mm, unsigned long va, void *buf)
{
	unsigned long pfn;
	u8 flags;

	va &= PAGE_MASK;
	return ms_mem_page(mm, vma_lookup(mm, va), va, buf, &pfn, &flags, true);
}

/* ------------------------------------------------------------ /proc/pmscan/mem */

/*
 * /proc/pmscan/mem. After the request "pid=N [start= exec=] [pagecache=0|file_at=0xV]",
 * pread(fd, buf, n * 4160, vaddr) returns up to n records, one per page:
 *
 *   u64 vaddr (file_at=: the file offset)   u64 pfn (0: none)
 *   u64 pgoff (file page; ~0 anonymous)
 *   u64 ino     u32 dev (new_encode_dev() of the superblock's s_dev, as in
 *               /proc/PID/maps; not stat's st_dev on btrfs)   u8 kind (enum ms_pg)
 *   u8 flags (MS_FR_*; MS_FR_EXE: the VMA maps the program file)   u8 pad[26]
 *   then the 4,096 page bytes (zeros for holes)
 *
 * Each page's source and bytes come from one mmap_lock hold, at most
 * MS_MEM_BATCH pages per hold, through a bounce buffer: never copy_to_user()
 * under the target's lock (it may be our own process). The file position is
 * the virtual address. pagecache=0: a file page that has no PTE is not
 * taken from the page cache (it reads as nopte, or swap for shmem). With
 * "file_at=0xV" the file mapped at V is read by file offset instead, from its
 * page cache only (kind cache, nopte, swap for a swapped-out shmem page, or
 * noread after a memory error); file_at= with pagecache=0 is EINVAL.
 */

struct ms_mem_rec {
	u64 vaddr;
	u64 pfn;
	u64 pgoff;
	u64 ino;
	u32 dev;
	u8 kind;
	u8 flags;
	u8 pad[26];
} __packed;
static_assert(sizeof(struct ms_mem_rec) == MS_REC_HDR);

/* One record for virtual page @va. Caller holds mm_users and mmap_read_lock. */
static void ms_mem_vrec(const struct ms_req *r, struct mm_struct *mm,
			unsigned long va, u8 *rec)
{
	struct ms_mem_rec *h = (void *)rec;
	struct vm_area_struct *vma = vma_lookup(mm, va);
	unsigned long pfn;
	u8 flags;

	memset(h, 0, sizeof(*h));
	h->vaddr = va;
	h->pgoff = ~0ULL;
	if (vma && vma->vm_file) {
		const struct inode *inode = file_user_inode(vma->vm_file);

		h->pgoff = linear_page_index(vma, va);
		h->ino = inode->i_ino;
		h->dev = new_encode_dev(inode->i_sb->s_dev);
		if (r->t.exe && inode == file_user_inode(r->t.exe))
			h->flags |= MS_FR_EXE;
	}
	h->kind = ms_mem_page(mm, vma, va, rec + MS_REC_HDR, &pfn, &flags, !r->nocache);
	h->pfn = pfn;
	h->flags |= flags;
}

/* One record for file page @pos of r->file: its page cache only, never I/O. */
static void ms_mem_frec(const struct ms_req *r, loff_t pos, u8 *rec)
{
	const struct inode *inode = file_user_inode(r->file);
	struct ms_mem_rec *h = (void *)rec;
	unsigned long pfn = 0;
	int cached;

	memset(h, 0, sizeof(*h));
	h->vaddr = pos;
	h->pgoff = pos >> PAGE_SHIFT;
	h->ino = inode->i_ino;
	h->dev = new_encode_dev(inode->i_sb->s_dev);
	cached = ms_frame_cache(r->file->f_mapping, pos >> PAGE_SHIFT, rec + MS_REC_HDR, &pfn);
	if (cached > 0) {
		h->kind = MS_PG_CACHE;
		h->pfn = pfn;
	} else {
		h->kind = cached < 0 ? MS_PG_NOREAD :
			  ms_shmem_swapped_page(r->file->f_mapping, pos >> PAGE_SHIFT) ?
			  MS_PG_SWAP : MS_PG_NOPTE;
		memset(rec + MS_REC_HDR, 0, PAGE_SIZE);
	}
}

loff_t ms_mem_size(const struct ms_req *r)
{
	if (r->file) {
		loff_t max = MAX_LFS_FILESIZE & PAGE_MASK, size = i_size_read(file_inode(r->file));

		return size > max ? max : PAGE_ALIGN(size);	/* PAGE_ALIGN() would overflow */
	}
	return r->t.mm ? r->t.mm->task_size : 0;
}

ssize_t ms_mem_read(struct ms_req *r, char __user *ubuf, size_t count, loff_t *ppos)
{
	size_t want = count / MS_REC_SIZE, done = 0, i, k;
	loff_t pos = *ppos, end = ms_mem_size(r);
	struct mm_struct *mm = r->t.mm;
	ssize_t ret = 0;
	u8 *buf;

	if (!want || pos < 0 || (pos & ~PAGE_MASK))
		return -EINVAL;
	if (pos >= end)
		return 0;
	want = min_t(u64, want, (end - pos) >> PAGE_SHIFT);

	buf = kvmalloc(MS_MEM_BATCH * MS_REC_SIZE, GFP_KERNEL_ACCOUNT);
	if (!buf)
		return -ENOMEM;
	ret = ms_target_mm(&r->t);	/* every read re-checks the pinned process, file_at= too */
	if (ret)
		goto out;

	while (done < want) {
		k = min_t(size_t, want - done, MS_MEM_BATCH);
		if (r->file) {
			for (i = 0; i < k; i++)
				ms_mem_frec(r, pos + i * PAGE_SIZE, buf + i * MS_REC_SIZE);
		} else {
			if (mmap_read_lock_killable(mm)) {
				ret = -EINTR;
				break;
			}
			for (i = 0; i < k; i++)
				ms_mem_vrec(r, mm, pos + i * PAGE_SIZE, buf + i * MS_REC_SIZE);
			mmap_read_unlock(mm);
		}
		if (copy_to_user(ubuf + done * MS_REC_SIZE, buf, k * MS_REC_SIZE)) {
			ret = -EFAULT;
			break;
		}
		done += k;
		pos += k * PAGE_SIZE;
		if (fatal_signal_pending(current))
			break;
		cond_resched();
	}
	mmput(mm);
out:
	kvfree(buf);
	*ppos = pos;
	return done ? done * MS_REC_SIZE : ret;
}
