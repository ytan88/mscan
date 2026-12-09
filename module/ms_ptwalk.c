// SPDX-License-Identifier: GPL-2.0-only
/*
 * ms_ptwalk.c - walk a process's page tables inside its VMAs, read only.
 *
 * Copyright (C) 2026 Yiping Tan
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/pgtable.h>
#include <linux/hugetlb.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/swap.h>		/* must precede leafops.h (SWP_HWPOISON) */
#include <linux/leafops.h>

#include "pmscan.h"

static const char *const ms_ext_kind_names[MS_EXT_NR] = {
	[MS_EXT_PTE]	  = "pte",
	[MS_EXT_PMD]	  = "pmd",
	[MS_EXT_PUD]	  = "pud",
	[MS_EXT_SWAP]	  = "swap",
	[MS_EXT_MIGR]	  = "migr",
	[MS_EXT_DEVP]	  = "devp",
	[MS_EXT_HWPOISON] = "hwpoison",
	[MS_EXT_MARKER]	  = "marker",
	[MS_EXT_OTHER]	  = "other",
};

const char *ms_ext_kind_name(unsigned int kind)
{
	return kind < MS_EXT_NR ? ms_ext_kind_names[kind] : "?";
}

void ms_ext_bits_str(u16 bits, char *buf)
{
	static const char letters[MS_PTB_NR] = "WADXSZsni";
	int i;

	for (i = 0; i < MS_PTB_NR; i++)
		buf[i] = bits & BIT(i) ? letters[i] : '-';
	buf[MS_PTB_NR] = '\0';
}

/*
 * Pages the mm's RSS counters should account for: present pages minus
 * special ones (zero page, pfnmap: do_anonymous_page() maps the zero page
 * with pte_mkspecial), plus migration and device entries, which keep their
 * RSS accounting (try_to_migrate_one() does not touch the counters).
 * /proc/PID/smaps Rss also counts hwpoison entries; this does not.
 */
unsigned long ms_pt_rss(const struct ms_pt_stats *st)
{
	return st->present - st->special + st->migr + st->devp;
}

void ms_ptw_init(struct ms_ptw *w, struct mm_struct *mm, ms_ext_emit_t emit, void *priv)
{
	memset(w, 0, sizeof(*w));
	w->mm = mm;
	w->emit = emit;
	w->priv = priv;
}

static void ms_ptw_flush(struct ms_ptw *w)
{
	if (!w->run.nr)
		return;
	w->st.extents++;
	if (w->emit && !w->stop)
		w->emit(w, &w->run);
	w->run.nr = 0;
}

static void ms_ptw_stats(struct ms_pt_stats *st, unsigned int kind,
			 unsigned long nr, u16 bits)
{
	switch (kind) {
	case MS_EXT_PTE:
		st->pte++;
		st->present += nr;
		break;
	case MS_EXT_PMD:
		st->pmd++;
		st->present += nr;
		break;
	case MS_EXT_PUD:
		st->pud++;
		st->present += nr;
		break;
	case MS_EXT_SWAP:
		st->swap += nr;
		break;
	case MS_EXT_MIGR:
		st->migr += nr;
		break;
	case MS_EXT_DEVP:
		st->devp += nr;
		break;
	case MS_EXT_HWPOISON:
		st->hwpoison += nr;
		break;
	case MS_EXT_MARKER:
		st->marker += nr;
		break;
	default:
		st->other += nr;
		break;
	}
	if (bits & MS_PTB_Z)
		st->zero += nr;
	if (bits & MS_PTB_S)
		st->special += nr;
	if (bits & MS_PTB_IO)
		st->io += nr;
	if (bits & MS_PTB_N)
		st->numa += nr;
}

/* Account one leaf and merge it into the current extent. Atomic-safe. */
static void ms_ptw_leaf(struct ms_ptw *w, unsigned long va, unsigned long pfn,
			unsigned long nr, unsigned int kind, unsigned int swap_type,
			u16 bits, unsigned int order)
{
	struct ms_ext *r = &w->run;

	ms_ptw_stats(&w->st, kind, nr, bits);

	if (r->nr && r->kind == kind && r->bits == bits && r->order == order &&
	    r->swap_type == swap_type && va == r->va + r->nr * PAGE_SIZE &&
	    (pfn == r->pfn + r->nr ||
	     ((bits & MS_PTB_Z) && pfn == r->pfn) ||	/* zero page: same frame */
	     kind == MS_EXT_MARKER || kind == MS_EXT_OTHER)) {	/* no frame at all */
		r->nr += nr;
		return;
	}
	ms_ptw_flush(w);
	r->va = va;
	r->pfn = pfn;
	r->nr = nr;
	r->kind = kind;
	r->swap_type = swap_type;
	r->bits = bits;
	r->order = order;
}

/*
 * Non-present, non-none entry, decoded via leafops.h: one PTE (order 0), or
 * one PMD (order PMD_ORDER: a THP migration or device-private entry).
 */
static void ms_ptw_softleaf(struct ms_ptw *w, unsigned long va, unsigned long nr,
			    softleaf_t e, bool soft_dirty, unsigned int order)
{
	u16 bits = soft_dirty ? MS_PTB_SD : 0;

	if (softleaf_is_swap(e))
		ms_ptw_leaf(w, va, swp_offset(e), nr, MS_EXT_SWAP, swp_type(e), bits, order);
	else if (softleaf_is_migration(e))
		ms_ptw_leaf(w, va, softleaf_to_pfn(e), nr, MS_EXT_MIGR, 0, bits, order);
	else if (softleaf_is_device_private(e) || softleaf_is_device_exclusive(e))
		ms_ptw_leaf(w, va, softleaf_to_pfn(e), nr, MS_EXT_DEVP, 0, bits, order);
	else if (softleaf_is_hwpoison(e))
		ms_ptw_leaf(w, va, softleaf_to_pfn(e), nr, MS_EXT_HWPOISON, 0, bits, order);
	else if (softleaf_is_marker(e))
		ms_ptw_leaf(w, va, 0, nr, MS_EXT_MARKER, 0, bits, order);
	else
		ms_ptw_leaf(w, va, 0, nr, MS_EXT_OTHER, 0, bits, order);
}

bool ms_pmd_special_is_zero(const struct vm_area_struct *vma)
{
	if (vma->vm_flags & VM_PFNMAP)
		return false;
	if (!(vma->vm_flags & VM_MIXEDMAP))
		return true;
	/* fs/dax.c maps data with real folios: its only special PMD is a hole */
	return vma->vm_file && IS_DAX(file_inode(vma->vm_file));
}

/* ------------------------------------------------------------ the walk */

/*
 * The VMA tree only says which virtual ranges exist. The vaddr->paddr
 * translations live in the page tables rooted at mm->pgd:
 *     pgd -> p4d -> pud -> pmd -> pte        (p4d folded at runtime on 4-level CPUs)
 * with leaves possible at pud (1G), pmd (2M THP) and pte (4K) level.
 *
 * walk_page_range(), __pte_offset_map() and vm_normal_page() are not
 * exported, so this is a hand-written walk built only from inline accessors.
 * Rules:
 *  - caller holds an mm_users ref + mmap_read_lock, and we only walk inside
 *    VMAs found under that lock: upper-level tables there cannot be freed;
 *  - PTE tables CAN be freed under mmap_read_lock (MADV_DONTNEED with
 *    CONFIG_PT_RECLAIM, khugepaged retract_page_tables); both free via RCU.
 *    So each PTE table is read like __pte_offset_map() does: rcu_read_lock,
 *    one lockless copy of the pmd, then pte_offset_kernel() on that copy;
 *  - every entry is read once (READ_ONCE semantics) and decoded from the copy;
 *  - read only: never write an entry (no pmd_clear_bad), never take the PTL,
 *    never touch the struct page/folio behind a frame (we hold no reference);
 *  - hugetlb VMAs are skipped (shared PMDs need the unexported hugetlb lock).
 * The result is a snapshot with the same guarantee as GUP-fast: each entry
 * was valid when read, the table as a whole is not frozen.
 */
/* @pmd is a stable copy; caller holds rcu_read_lock (PT_RECLAIM / retract). */
static void ms_walk_pte_range(struct ms_ptw *w, pmd_t *pmd, unsigned long addr,
			      unsigned long end, u16 vbits)
{
	pte_t *ptep = pte_offset_kernel(pmd, addr);

	for (; addr < end && !w->stop; addr += PAGE_SIZE, ptep++) {
		pte_t pte = ptep_get(ptep);
		unsigned long pfn;
		u16 bits = vbits;

		if (pte_none(pte))
			continue;
		if (!pte_present(pte)) {
			ms_ptw_softleaf(w, addr, 1, softleaf_from_pte(pte),
					pte_swp_soft_dirty(pte), 0);
			continue;
		}
		pfn = pte_pfn(pte);
		if (pte_write(pte))
			bits |= MS_PTB_W;
		if (pte_young(pte))
			bits |= MS_PTB_A;
		if (pte_dirty(pte))
			bits |= MS_PTB_D;
		if (pte_exec(pte))
			bits |= MS_PTB_X;
		if (pte_special(pte))
			bits |= MS_PTB_S;
		if (is_zero_pfn(pfn))
			bits |= MS_PTB_Z;
		if (pte_soft_dirty(pte))
			bits |= MS_PTB_SD;
		if (pte_protnone(pte))
			bits |= MS_PTB_N;
		ms_ptw_leaf(w, addr, pfn, 1, MS_EXT_PTE, 0, bits, 0);
	}
}

static void ms_walk_pmd_range(struct ms_ptw *w, pud_t *pudp, unsigned long addr,
			      unsigned long end, u16 vbits)
{
	pmd_t *pmdp = pmd_offset(pudp, addr);
	unsigned long next;

	for (; addr < end && !w->stop; pmdp++, addr = next) {
		pmd_t pmd;

		next = pmd_addr_end(addr, end);

		/* == __pte_offset_map(), minus pmd_clear_bad(): we never write */
		rcu_read_lock();
		pmd = pmdp_get_lockless(pmdp);
		if (pmd_none(pmd)) {
			/* nothing mapped in this 2M */
		} else if (!pmd_present(pmd)) {
			/* THP migration or device-private entry: one 2M entry */
			ms_ptw_softleaf(w, addr, (next - addr) >> PAGE_SHIFT,
					softleaf_from_pmd(pmd), pmd_swp_soft_dirty(pmd),
					PMD_SHIFT - PAGE_SHIFT);
		} else if (pmd_leaf(pmd)) {
			/* 2M leaf: THP, DAX, huge zero folio, pfnmap. Clip to [addr, next). */
			unsigned long pfn = pmd_pfn(pmd) + ((addr & ~PMD_MASK) >> PAGE_SHIFT);
			u16 bits = vbits;

			if (pmd_write(pmd))
				bits |= MS_PTB_W;
			if (pmd_young(pmd))
				bits |= MS_PTB_A;
			if (pmd_dirty(pmd))
				bits |= MS_PTB_D;
			if (!(pmd_flags(pmd) & _PAGE_NX))
				bits |= MS_PTB_X;
			if (pmd_special(pmd)) {
				bits |= MS_PTB_S;
				if (w->zero_pmd)
					bits |= MS_PTB_Z;
			}
			if (pmd_soft_dirty(pmd))
				bits |= MS_PTB_SD;
			if (pmd_protnone(pmd))
				bits |= MS_PTB_N;
			ms_ptw_leaf(w, addr, pfn, (next - addr) >> PAGE_SHIFT,
				    MS_EXT_PMD, 0, bits, PMD_SHIFT - PAGE_SHIFT);
		} else if (pmd_bad(pmd)) {
			ms_ptw_leaf(w, addr, 0, (next - addr) >> PAGE_SHIFT,
				    MS_EXT_OTHER, 0, vbits, 0);
		} else {
			ms_walk_pte_range(w, &pmd, addr, next, vbits);
		}
		rcu_read_unlock();

		cond_resched();		/* mmap_read_lock may be held across a sleep */
		if (fatal_signal_pending(current))
			w->stop = true;	/* the reader is dying: its output is never seen */
	}
}

static void ms_walk_pud_range(struct ms_ptw *w, p4d_t *p4dp, unsigned long addr,
			      unsigned long end, u16 vbits)
{
	pud_t *pudp = pud_offset(p4dp, addr);
	unsigned long next;

	for (; addr < end && !w->stop; pudp++, addr = next) {
		pud_t pud = pudp_get(pudp);

		next = pud_addr_end(addr, end);
		if (pud_none(pud))
			continue;
		if (pud_leaf(pud)) {
			/* 1G leaf: DAX or a pfnmap (hugetlb VMAs never get here) */
			unsigned long pfn = pud_pfn(pud) + ((addr & ~PUD_MASK) >> PAGE_SHIFT);
			u16 bits = vbits;

			if (pud_write(pud))
				bits |= MS_PTB_W;
			if (pud_young(pud))
				bits |= MS_PTB_A;
			if (pud_dirty(pud))
				bits |= MS_PTB_D;
			if (!(pud_flags(pud) & _PAGE_NX))
				bits |= MS_PTB_X;
			if (pud_special(pud))
				bits |= MS_PTB_S;
			ms_ptw_leaf(w, addr, pfn, (next - addr) >> PAGE_SHIFT,
				    MS_EXT_PUD, 0, bits, PUD_SHIFT - PAGE_SHIFT);
			continue;
		}
		if (!pud_present(pud) || pud_bad(pud)) {
			ms_ptw_leaf(w, addr, 0, (next - addr) >> PAGE_SHIFT,
				    MS_EXT_OTHER, 0, vbits, 0);
			continue;
		}
		ms_walk_pmd_range(w, pudp, addr, next, vbits);
	}
}

static void ms_walk_p4d_range(struct ms_ptw *w, pgd_t *pgdp, unsigned long addr,
			      unsigned long end, u16 vbits)
{
	p4d_t *p4dp = p4d_offset(pgdp, addr);	/* == pgdp when 4-level at runtime */
	unsigned long next;

	for (; addr < end && !w->stop; p4dp++, addr = next) {
		p4d_t p4d = p4dp_get(p4dp);

		next = p4d_addr_end(addr, end);
		if (p4d_none(p4d))
			continue;
		if (p4d_bad(p4d)) {		/* counted, as a bad pud or pmd is */
			ms_ptw_leaf(w, addr, 0, (next - addr) >> PAGE_SHIFT,
				    MS_EXT_OTHER, 0, vbits, 0);
			continue;
		}
		ms_walk_pud_range(w, p4dp, addr, next, vbits);
	}
}

void ms_ptw_vma(struct ms_ptw *w, struct vm_area_struct *vma)
{
	unsigned long addr = vma->vm_start, end = vma->vm_end, next;
	u16 vbits = 0;
	pgd_t *pgdp;

	w->st.vmas++;
	if (is_vm_hugetlb_page(vma)) {
		w->st.hugetlb_vmas++;
		return;
	}
	if (vma->vm_flags & (VM_IO | VM_PFNMAP))
		vbits |= MS_PTB_IO;
	w->zero_pmd = ms_pmd_special_is_zero(vma);

	pgdp = pgd_offset(w->mm, addr);
	for (; addr < end && !w->stop; pgdp++, addr = next) {
		pgd_t pgd = pgdp_get(pgdp);

		next = pgd_addr_end(addr, end);
		if (pgd_none(pgd))		/* never true with 4-level paging (folded) */
			continue;
		if (pgd_bad(pgd)) {
			ms_ptw_leaf(w, addr, 0, (next - addr) >> PAGE_SHIFT,
				    MS_EXT_OTHER, 0, vbits, 0);
			continue;
		}
		ms_walk_p4d_range(w, pgdp, addr, next, vbits);
	}
	ms_ptw_flush(w);	/* extents never span VMAs */
}
