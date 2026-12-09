// SPDX-License-Identifier: GPL-2.0-only
/*
 * ms_report.c - the system-wide files: anchors, tasks/lru/swap and xcheck.
 *
 * Copyright (C) 2026 Yiping Tan
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/limits.h>
#include <linux/kdev_t.h>
#include <linux/seq_file.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/sched/signal.h>
#include <linux/mm.h>
#include <linux/memcontrol.h>
#include <linux/cgroup.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <asm/cpufeature.h>

#include "pmscan.h"

#define K(pages)	((pages) << (PAGE_SHIFT - 10))
#define MS_XCHECK_SHOW	20	/* max offending entries printed per diff */

/* ------------------------------------------------------------ anchors */

/*
 * anchors: entry points into the mm graph.
 *   current->mm          the process reading /proc/pmscan/anchors;
 *                        always a live user mm, stable because it is our own.
 *   init_mm              the kernel's own mm (swapper_pg_dir), head of the
 *                        swap mmlist. Needs ms_ksym.
 *   init_task.active_mm  swapper/0's borrowed mm. Only == &init_mm at boot:
 *                        context_switch() lends the previous mm to a kernel
 *                        thread (lazy TLB) and sets active_mm = NULL when it
 *                        switches out. Printed as a raw pointer, never deref'd.
 *   paging               page-table levels and page-table isolation.
 */

static u64 ms_current_memcg_id(void)
{
	u64 id = 0;
#ifdef CONFIG_MEMCG
	struct mem_cgroup *memcg;

	if (mem_cgroup_disabled())
		return 0;
	rcu_read_lock();
	memcg = mem_cgroup_from_task(current);
	if (memcg)
		id = cgroup_id(memcg->css.cgroup);
	rcu_read_unlock();
#endif
	return id;
}

static bool ms_on_lru_list(struct mm_struct *mm)
{
#ifdef CONFIG_LRU_GEN_WALKS_MMU
	return !list_empty(&mm->lru_gen.list);
#else
	return false;
#endif
}

void ms_report_anchors(struct seq_file *m)
{
	struct mm_struct *cur = current->mm;
	struct mm_struct *init_am = READ_ONCE(init_task.active_mm);
	struct mm_struct *kmm = ms_k.init_mm;	/* the real init_mm, or NULL: unresolved */
	char comm[MS_COMM_ESC];

	ms_escape_comm(comm, current->comm);
	seq_puts(m, "== anchors ==\n");

	if (cur) {
		seq_printf(m, "anchor current: pid=%d comm=%s mm=%px pgd=%px users=%d count=%d map_count=%d on_lru=%d on_swaplist=%d memcg=%llu\n",
			   task_tgid_nr(current), comm, cur, cur->pgd,
			   atomic_read(&cur->mm_users), atomic_read(&cur->mm_count),
			   cur->map_count, ms_on_lru_list(cur),
			   !list_empty(&cur->mmlist), ms_current_memcg_id());
	} else {
		seq_printf(m, "anchor current: pid=%d comm=%s has no mm (kernel thread)\n",
			   task_tgid_nr(current), comm);
	}

	if (kmm) {
		phys_addr_t pgd_pa = __pa(kmm->pgd);

		seq_printf(m, "anchor init_mm: mm=%px via=%s pgd=%px pgd_pa=%pa users=%d count=%d map_count=%d swaplist_empty=%d\n",
			   kmm, ms_k.how, kmm->pgd, &pgd_pa,
			   atomic_read(&kmm->mm_users),
			   atomic_read(&kmm->mm_count), kmm->map_count,
			   list_empty(&kmm->mmlist));
	} else {
		seq_puts(m, "anchor init_mm: unresolved (load with scripts/load.sh)\n");
	}

	seq_printf(m, "anchor init_task(swapper/0): mm=%px active_mm=%px -> %s\n",
		   init_task.mm, init_am,
		   !init_am ? "NULL: swapper/0 is not running; its lazy mm was dropped at switch-out" :
		   !kmm ? "unknown: init_mm unresolved" :
		   init_am == kmm ? "init_mm" :
		   "a borrowed user mm (lazy TLB), not init_mm");

	seq_printf(m, "anchor paging: levels=%d pti=%d page_offset=%#lx task_size_max=%#lx\n",
		   pgtable_l5_enabled() ? 5 : 4, (int)boot_cpu_has(X86_FEATURE_PTI),
		   (unsigned long)PAGE_OFFSET, (unsigned long)TASK_SIZE_MAX);
}

/* ------------------------------------------------------------ tasks, lru, swap */

/*
 * tasks/lru/swap: one "key=value" line per snapshot entry (an mm seen twice
 * gets two lines, the second flagged D). exe= is always the last field (it
 * may contain raw spaces; control bytes and '\' are escaped by ms_put_path());
 * new keys are inserted before it. comm= and argv0= are escaped by
 * ms_escape(). Sizes are in kB. users= leaves out the snapshot's own
 * references to the mm (one per entry).
 *
 * Flags: L on MGLRU list, S on swap mmlist, K KSM, H THP (khugepaged),
 *        U uprobes, O OOM-skip, D duplicate mm in this snapshot
 *        (vfork child or memcg migration), X mmap_lock not taken (busy=1)
 */

static void ms_flags_str(const struct ms_entry *e, const struct ms_mminfo *mi,
			 char *buf)
{
	char *p = buf;

	*p++ = mi->on_lrulist ? 'L' : '-';
	*p++ = mi->on_swaplist ? 'S' : '-';
	*p++ = mi->ksm ? 'K' : '-';
	*p++ = mi->thp ? 'H' : '-';
	*p++ = mi->uprobes ? 'U' : '-';
	*p++ = mi->oom_skip ? 'O' : '-';
	*p++ = e->dup ? 'D' : '-';
	*p++ = mi->locked ? '-' : 'X';
	*p = '\0';
}

/* The "SRC pid=... exe=PATH" line for @e, from @mi. */
static void ms_report_entry(struct seq_file *m, enum ms_src src,
			    const struct ms_entry *e, const struct ms_mminfo *mi)
{
	char flags[9], comm[MS_COMM_ESC];
	int users;

	ms_flags_str(e, mi, flags);
	ms_escape_comm(comm, e->comm);
	/* our own references are not the process's (the snapshot holds them) */
	users = mi->mm_users - (int)e->pins;
	seq_printf(m,
		   "%s pid=%d tgid=%d ppid=%d uid=%u comm=%s mm=%px pgd=%px pgd_pa=%pa"
		   " users=%d count=%d mm_id=%u vmas=%d"
		   " vsz=%lu rss=%lu anon=%lu file=%lu shmem=%lu swap=%lu"
		   " hwm=%lu lck=%lu pin=%lld data_vm=%lu exec_vm=%lu stack_vm=%lu"
		   " code=%lx-%lx data=%lx-%lx brk=%lx-%lx stack=%lx args=%lx-%lx"
		   " mmap_base=%lx memcg=%llu flags=%s"
		   " thr=%u start=%llu vma_exec=%u vma_anon=%u vma_file=%u x_anon=%u wx=%u"
		   " code_priv=%lu ld_env=%s argv0=%s exe_flags=%s exe_dev=%02x:%02x exe_ino=%lu"
		   " uprobes=%d tracer=%d busy=%d exe=",
		   ms_src_name(src), e->pid, e->tgid, e->ppid, e->uid, comm,
		   e->mm, mi->pgd, &mi->pgd_pa,
		   users, mi->mm_count, mi->mm_id, mi->map_count,
		   K(mi->total_vm),
		   K(mi->rss_anon + mi->rss_file + mi->rss_shmem),
		   K(mi->rss_anon), K(mi->rss_file), K(mi->rss_shmem),
		   K(mi->swapents),
		   K(max(mi->hiwater_rss, mi->rss_anon + mi->rss_file + mi->rss_shmem)),
		   K(mi->locked_vm), (long long)K(mi->pinned_vm),
		   K(mi->data_vm), K(mi->exec_vm), K(mi->stack_vm),
		   mi->start_code, mi->end_code, mi->start_data, mi->end_data,
		   mi->start_brk, mi->brk, mi->start_stack, mi->arg_start, mi->arg_end,
		   mi->mmap_base, e->memcg_id, flags,
		   e->threads, e->start, mi->nvma_exec, mi->nvma_anon, mi->nvma_file,
		   mi->x_anon, mi->wx, mi->code_priv, mi->ld_env, mi->argv0, mi->exe_flags,
		   MAJOR(mi->exe_dev), MINOR(mi->exe_dev), mi->exe_ino,
		   mi->uprobes, e->tracer, mi->busy);
	ms_put_path(m, mi->exe);
	seq_putc(m, '\n');
}

static void ms_print_summary(struct seq_file *m, const struct ms_snap *s)
{
	seq_printf(m, "== %s: entries=%u unique_mm=%u lists=%u kthreads_skipped=%u no_mm=%u dead_skipped=%u%s ==\n",
		   ms_src_name(s->src), s->nr, s->uniq, s->n_lists, s->n_kthread,
		   s->n_nomm, s->n_dead, s->truncated ? " TRUNCATED (raise max_entries)" : "");
}

/* Walk @src and print one line per entry (the tasks, lru and swap files). */
int ms_dump(struct seq_file *m, enum ms_src src)
{
	struct ms_mminfo *mi = NULL;
	char *pathbuf = NULL;
	struct ms_snap s;
	unsigned int i;
	int ret;

	ret = ms_snap_init(&s, src, ms_max_entries);
	if (ret)
		return ret;

	mi = kmalloc(sizeof(*mi), GFP_KERNEL);
	pathbuf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!mi || !pathbuf) {
		ret = -ENOMEM;
		goto out;
	}

	ret = ms_collect(&s);			/* Phase 1 */
	if (ret) {
		seq_printf(m, "== %s: walker unavailable (%d) ==\n", ms_src_name(src), ret);
		ret = 0;
		goto out;
	}

	ms_snap_dedup(&s);
	ms_snap_sort_pid(&s);
	ms_print_summary(m, &s);

	for (i = 0; i < s.nr; i++) {		/* Phase 2 */
		if (seq_has_overflowed(m))
			break;			/* rendered again into a larger buffer */
		ms_mminfo_read(s.e[i].mm, mi, pathbuf);
		if (fatal_signal_pending(current)) {
			ret = -EINTR;		/* counts cut short: never report them */
			break;
		}
		ms_report_entry(m, src, &s.e[i], mi);
		cond_resched();
	}
out:
	kfree(pathbuf);
	kfree(mi);
	ms_snap_release(&s);
	return ret;
}

/* ------------------------------------------------------------ xcheck */

/* Entries of @s (sorted by mm: ms_snap_dedup) that hold @mm. */
static unsigned int ms_snap_pins(const struct ms_snap *s, const struct mm_struct *mm)
{
	unsigned int lo = 0, hi = s->nr, n = 0;

	while (lo < hi) {			/* the first entry >= mm */
		unsigned int mid = lo + (hi - lo) / 2;

		if ((uintptr_t)s->e[mid].mm < (uintptr_t)mm)
			lo = mid + 1;
		else
			hi = mid;
	}
	while (lo < s->nr && s->e[lo++].mm == mm)
		n++;
	return n;
}

/*
 * Print the unique mms of @s[@ia] that are not in @s[@ib]. Snapshots whose
 * walker worked (!@rc) are sorted by mm (ms_snap_dedup). All snapshots are
 * still pinned, so no pointer can be freed and reused while we compare;
 * users= leaves those references out.
 */
static void ms_diff(struct seq_file *m, const struct ms_snap *s, const int *rc,
		    int ia, int ib, const char *expect)
{
	const struct ms_snap *a = &s[ia], *b = &s[ib];
	unsigned int i = 0, j = 0, n = 0;

	seq_printf(m, "-- %s \\ %s (expected: %s)%s\n",
		   ms_src_name(a->src), ms_src_name(b->src), expect,
		   a->truncated || b->truncated ?
		   " TRUNCATED snapshot: differences are not meaningful" : "");

	while (i < a->nr) {
		const struct ms_entry *e = &a->e[i];

		while (j < b->nr && (uintptr_t)b->e[j].mm < (uintptr_t)e->mm)
			j++;
		if (j >= b->nr || b->e[j].mm != e->mm) {
			if (n < MS_XCHECK_SHOW) {
				char comm[MS_COMM_ESC];
				int users = atomic_read(&e->mm->mm_users), k;

				for (k = 0; k < MS_SRC_NR; k++)
					if (!rc[k])
						users -= ms_snap_pins(&s[k], e->mm);
				ms_escape_comm(comm, e->comm);
				seq_printf(m, "   mm=%px pid=%d comm=%s users=%d\n",
					   e->mm, e->pid, comm, users);
			}
			n++;
		}
		while (i < a->nr && a->e[i].mm == e->mm)
			i++;			/* skip duplicates */
	}
	seq_printf(m, "   count=%u%s\n", n, n > MS_XCHECK_SHOW ? " (list truncated)" : "");
}

int ms_report_xcheck(struct seq_file *m)
{
	struct ms_snap s[MS_SRC_NR];
	int rc[MS_SRC_NR];
	int src, ret = 0, ninit = 0;

	for (src = 0; src < MS_SRC_NR; src++) {
		ret = ms_snap_init(&s[src], src, ms_max_entries);
		if (ret)
			goto out;
		ninit++;
	}

	/* back-to-back to keep the window for fork/exit churn small */
	for (src = 0; src < MS_SRC_NR; src++)
		rc[src] = ms_collect(&s[src]);

	seq_puts(m, "== xcheck ==\n");
	for (src = 0; src < MS_SRC_NR; src++) {
		if (rc[src]) {
			seq_printf(m, "== %s: walker unavailable (%d) ==\n",
				   ms_src_name(src), rc[src]);
			continue;
		}
		ms_snap_dedup(&s[src]);
		ms_print_summary(m, &s[src]);
	}

	if (!rc[MS_SRC_TASKS] && !rc[MS_SRC_LRU]) {
		ms_diff(m, s, rc, MS_SRC_TASKS, MS_SRC_LRU,
			"0; >0 only for processes mid-fork/exec");
		ms_diff(m, s, rc, MS_SRC_LRU, MS_SRC_TASKS,
			"~0; mm kept alive briefly by a get_task_mm() user");
	}
	if (!rc[MS_SRC_SWAP] && !rc[MS_SRC_TASKS]) {
		ms_diff(m, s, rc, MS_SRC_SWAP, MS_SRC_TASKS,
			"~0; swap list is a subset of live processes");
		seq_printf(m, "-- swap mmlist covers %u of %u process mms\n",
			   s[MS_SRC_SWAP].uniq, s[MS_SRC_TASKS].uniq);
	}
out:
	for (src = 0; src < ninit; src++)
		ms_snap_release(&s[src]);
	return ret;
}
