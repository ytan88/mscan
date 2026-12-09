// SPDX-License-Identifier: GPL-2.0-only
/*
 * ms_walk.c - find processes: the three mm walks and the PID lookup.
 *
 * Copyright (C) 2026 Yiping Tan
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/file.h>
#include <linux/rcupdate.h>
#include <linux/spinlock.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/rwsem.h>
#include <linux/ptrace.h>
#include <linux/cred.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/uidgid.h>
#include <linux/user_namespace.h>
#include <linux/memcontrol.h>
#include <linux/cgroup.h>
#include <linux/seq_file.h>

#include "pmscan.h"

static const char *const ms_src_names[MS_SRC_NR] = {
	[MS_SRC_TASKS]	= "tasks",
	[MS_SRC_LRU]	= "lru",
	[MS_SRC_SWAP]	= "swap",
};

const char *ms_src_name(enum ms_src src)
{
	return src < MS_SRC_NR ? ms_src_names[src] : "?";
}

/* ------------------------------------------------------------ snapshots */

/*
 * Snapshots. A snapshot is a preallocated array of pinned mm pointers.
 * Walkers fill it in atomic context (no allocation, no sleeping), and
 * ms_snap_release() drops the references later from process context.
 */

int ms_snap_init(struct ms_snap *s, enum ms_src src, unsigned int cap)
{
	memset(s, 0, sizeof(*s));
	s->src = src;
	s->cap = cap;
	s->e = kvcalloc(cap, sizeof(*s->e), GFP_KERNEL);
	return s->e ? 0 : -ENOMEM;
}

/* @t must not be NULL; RCU read lock held. */
void ms_task_ident(struct task_struct *t, pid_t *ppid, uid_t *uid, unsigned int *threads,
		   pid_t *tracer)
{
	struct task_struct *tr = ptrace_parent(t);

	*ppid = task_tgid_nr(rcu_dereference(t->real_parent));
	*uid = from_kuid_munged(&init_user_ns, task_uid(t));
	*threads = get_nr_threads(t);
	*tracer = tr ? task_pid_nr(tr) : 0;
}

/*
 * Identity of @mm's owner @t (NULL: unknown). Atomic context; RCU read lock
 * held if @t is not NULL (t may be an mm->owner that is exiting; task_structs
 * are RCU-freed so reading its fields is safe).
 */
static void ms_entry_fill(struct ms_entry *e, struct mm_struct *mm, struct task_struct *t)
{
	memset(e, 0, sizeof(*e));
	e->mm = mm;
	if (!t) {
		strscpy(e->comm, "?");
		return;
	}
	e->pid = task_pid_nr(t);
	e->tgid = task_tgid_nr(t);
	e->start = t->start_boottime;
	ms_task_ident(t, &e->ppid, &e->uid, &e->threads, &e->tracer);
	get_task_comm(e->comm, t);
}

/* Walkers, atomic context. Preconditions: s->nr < s->cap; @mm pinned via mm_users. */
static void ms_snap_add(struct ms_snap *s, struct mm_struct *mm, struct task_struct *t)
{
	ms_entry_fill(&s->e[s->nr++], mm, t);
}

static int ms_walk_tasks(struct ms_snap *s);
static int ms_walk_lru(struct ms_snap *s);
static int ms_walk_swap(struct ms_snap *s);

int ms_collect(struct ms_snap *s)
{
	switch (s->src) {
	case MS_SRC_TASKS:
		return ms_walk_tasks(s);
	case MS_SRC_LRU:
		return ms_walk_lru(s);
	case MS_SRC_SWAP:
		return ms_walk_swap(s);
	default:
		return -EINVAL;
	}
}

static int ms_cmp_mm(const void *a, const void *b)
{
	const struct ms_entry *x = a, *y = b;
	uintptr_t mx = (uintptr_t)x->mm, my = (uintptr_t)y->mm;

	if (mx != my)
		return mx < my ? -1 : 1;
	return (x->pid > y->pid) - (x->pid < y->pid);
}

static int ms_cmp_pid(const void *a, const void *b)
{
	const struct ms_entry *x = a, *y = b;

	if (x->tgid != y->tgid)
		return (x->tgid > y->tgid) - (x->tgid < y->tgid);
	return ms_cmp_mm(a, b);
}

void ms_snap_dedup(struct ms_snap *s)
{
	unsigned int i, j, k;

	sort(s->e, s->nr, sizeof(*s->e), ms_cmp_mm, NULL);
	s->uniq = 0;
	for (i = 0; i < s->nr; i = j) {
		for (j = i + 1; j < s->nr && s->e[j].mm == s->e[i].mm; j++)
			;
		for (k = i; k < j; k++) {
			s->e[k].dup = k > i;
			s->e[k].pins = j - i;	/* each entry holds one mm_users reference */
		}
		s->uniq++;
	}
}

void ms_snap_sort_pid(struct ms_snap *s)
{
	sort(s->e, s->nr, sizeof(*s->e), ms_cmp_pid, NULL);
}

void ms_snap_release(struct ms_snap *s)
{
	unsigned int i;

	might_sleep();
	for (i = 0; i < s->nr; i++) {
		/* may run __mmput() if the process exited meanwhile */
		mmput(s->e[i].mm);
		if ((i & 63) == 63)
			cond_resched();
	}
	kvfree(s->e);
	s->e = NULL;
	s->nr = 0;
}

/* ------------------------------------------------------------ walker A: the task list */

/*
 * Walker A, the task list. for_each_process() iterates init_task.tasks
 * (thread-group leaders) and is RCU-safe, so the unexported tasklist_lock is
 * not needed. get_task_mm() pins task->mm under task_lock(), a spinlock,
 * which is fine inside RCU. A leader can be a zombie while its other threads
 * still run (leader->mm is NULL then), so fall back to the other threads like
 * find_lock_task_mm() does.
 */

/* The mm of process @p, from its first thread that has one. RCU read lock held. */
static struct mm_struct *ms_process_mm(struct task_struct *p)
{
	struct task_struct *t;
	struct mm_struct *mm;

	for_each_thread(p, t) {
		mm = get_task_mm(t);
		if (mm)
			return mm;
	}
	return NULL;
}

/*
 * Whether a thread of process @p still uses @mm (compared only, never
 * dereferenced; the caller's mmgrab() keeps any other mm off its address).
 * RCU read lock held. exit_mm() clears each thread's ->mm before its
 * mmput(), so an exited process has none, even while a CLONE_VM process
 * (a vfork child) keeps the mm itself alive.
 */
static bool ms_process_uses_mm(struct task_struct *p, struct mm_struct *mm)
{
	struct task_struct *t;

	for_each_thread(p, t)
		if (READ_ONCE(t->mm) == mm)
			return true;
	return false;
}

static int ms_walk_tasks(struct ms_snap *s)
{
	struct task_struct *p;

	rcu_read_lock();
	for_each_process(p) {
		struct mm_struct *mm;

		if (p->flags & PF_KTHREAD) {
			s->n_kthread++;
			continue;
		}
		/* check room BEFORE taking a ref: can't mmput() in atomic context */
		if (s->nr == s->cap) {
			s->truncated = true;
			break;
		}
		mm = ms_process_mm(p);
		if (!mm) {
			s->n_nomm++;	/* exiting / zombie process */
			continue;
		}
		ms_snap_add(s, mm, p);
	}
	rcu_read_unlock();
	return 0;
}

/* ------------------------------------------------------------ walker B: MGLRU mm lists */

/*
 * Walker B, the MGLRU mm lists. With CONFIG_LRU_GEN_WALKS_MMU every user
 * mm is linked through mm->lru_gen.list into the list of its memory cgroup,
 * memcg->mm_list.fifo, protected by memcg->mm_list.lock. It is added at fork
 * and exec and removed by lru_gen_del_mm() in __mmput(), before mmdrop(). So
 * while we hold mm_list.lock the mm memory is valid; mmget_not_zero() decides
 * whether its contents are still alive (as get_next_mm() in vmscan.c does).
 * mem_cgroup_iter() is not exported, so memcgs are visited with
 * css_for_each_descendant_pre() from root_mem_cgroup under RCU. An mm may
 * migrate between memcgs during the walk and be seen twice or missed; the
 * report dedups by pointer.
 */

#if IS_ENABLED(CONFIG_LRU_GEN_WALKS_MMU) && IS_ENABLED(CONFIG_MEMCG)
/*
 * Visit every memcg's mm list under its lock. @fn returns true to stop.
 * Atomic critical sections (no sleeping, no allocation); the lock keeps every
 * listed mm_struct allocated: lru_gen_del_mm() runs in __mmput() before
 * mmdrop().
 */
static int ms_lru_each(bool (*fn)(void *priv, struct mm_struct *mm, u64 memcg_id),
		       void *priv, unsigned int *n_lists)
{
	struct cgroup_subsys_state *css;
	bool stop = false;

	/* memcg off at boot => single static list inside vmscan.c, not reachable */
	if (mem_cgroup_disabled())
		return -EOPNOTSUPP;

	rcu_read_lock();
	css_for_each_descendant_pre(css, &root_mem_cgroup->css) {
		struct mem_cgroup *memcg = mem_cgroup_from_css(css);
		struct lru_gen_mm_list *ml = &memcg->mm_list;
		u64 memcg_id = cgroup_id(css->cgroup);
		struct mm_struct *mm;

		if (n_lists)
			(*n_lists)++;
		spin_lock(&ml->lock);
		list_for_each_entry(mm, &ml->fifo, lru_gen.list) {
			stop = fn(priv, mm, memcg_id);
			if (stop)
				break;
		}
		spin_unlock(&ml->lock);
		if (stop)
			break;	/* css iteration holds no references: safe */
	}
	rcu_read_unlock();
	return 0;
}

static bool ms_lru_add(void *priv, struct mm_struct *mm, u64 memcg_id)
{
	struct ms_snap *s = priv;

	if (s->nr == s->cap) {
		s->truncated = true;
		return true;
	}
	if (!mmget_not_zero(mm)) {
		s->n_dead++;	/* inside __mmput(), about to leave */
		return false;
	}
	/* owner may be NULL (mm_update_next_owner found nobody) */
	ms_snap_add(s, mm, rcu_dereference(mm->owner));
	s->e[s->nr - 1].memcg_id = memcg_id;
	return false;
}

static int ms_walk_lru(struct ms_snap *s)
{
	return ms_lru_each(ms_lru_add, s, &s->n_lists);
}

#else
static int ms_walk_lru(struct ms_snap *s)
{
	return -EOPNOTSUPP;
}

#endif

/* ------------------------------------------------------------ walker C: swap mmlist */

/*
 * Walker C, the swap mmlist hanging off init_mm. Today it only holds mms
 * that have had swap entries, until __mmput(). Same walk as swapoff's
 * unuse_mm loop: mmlist_lock + mmget_not_zero(). Needs ms_ksym.c.
 */

static int ms_walk_swap(struct ms_snap *s)
{
	struct mm_struct *mm;

	if (!ms_k.init_mm || !ms_k.mmlist_lock)
		return -ENOENT;

	rcu_read_lock();			/* for mm->owner */
	spin_lock(ms_k.mmlist_lock);
	list_for_each_entry(mm, &ms_k.init_mm->mmlist, mmlist) {
		if (s->nr == s->cap) {
			s->truncated = true;
			break;
		}
		if (!mmget_not_zero(mm)) {
			s->n_dead++;
			continue;
		}
#ifdef CONFIG_MEMCG
		ms_snap_add(s, mm, rcu_dereference(mm->owner));
#else
		ms_snap_add(s, mm, NULL);
#endif
	}
	spin_unlock(ms_k.mmlist_lock);
	rcu_read_unlock();
	return 0;
}

/* ------------------------------------------------------------ one process, by PID */

/*
 * One process. The per-process files look a process up by its
 * number in the initial PID namespace and keep its struct pid, its mm
 * (mm_count only) and its identity: start time and exec counter.
 */

struct file *ms_mm_exe_file(struct mm_struct *mm)
{
	struct file *f;

	rcu_read_lock();
	f = get_file_rcu(&mm->exe_file);
	rcu_read_unlock();
	return f;
}

int ms_target_get(pid_t nr, struct ms_target *t)
{
	struct task_struct *task, *cur;
	struct mm_struct *mm = NULL;
	struct pid *pid;
	int ret;

	memset(t, 0, sizeof(*t));
	if (nr <= 0)
		return -ESRCH;

	rcu_read_lock();
	pid = find_pid_ns(nr, &init_pid_ns);
	/* PIDTYPE_TGID: a thread's own ID names no process here */
	task = pid ? pid_task(pid, PIDTYPE_TGID) : NULL;
	if (task && !(task->flags & PF_KTHREAD)) {
		get_task_struct(task);
		pid = get_pid(pid);
	} else {
		task = NULL;
	}
	rcu_read_unlock();
	if (!task)
		return -ESRCH;

	/*
	 * As mm_access(): exec_mmap() swaps the mm and begin_new_exec() then
	 * increments self_exec_id, both with exec_update_lock held for writing
	 * (fs/exec.c), so under the read lock the mm and the exec ID belong to
	 * the same program. Without it, a vfork child's exec could pair its
	 * parent's mm (still alive) with the child's new exec ID. The task
	 * reference keeps ->signal (freed with the task_struct), which the
	 * whole thread group shares.
	 *
	 * The TGID task is resolved again under the lock: a non-leader exec
	 * moves the TGID to the exec'ing thread in de_thread(), BEFORE
	 * exec_mmap() takes the lock, so @task may by now be the released
	 * old leader whose exec ID never changes. The struct pid is
	 * referenced, so cur is NULL or a task of the same thread group.
	 */
	ret = down_read_killable(&task->signal->exec_update_lock);
	if (ret)
		goto out;
	rcu_read_lock();
	cur = pid_task(pid, PIDTYPE_TGID);
	mm = cur ? ms_process_mm(cur) : NULL;	/* a zombie leader's live threads count */
	if (mm) {
		t->start = cur->start_boottime;
		t->exec = READ_ONCE(cur->self_exec_id);
		get_task_comm(t->comm, cur);
	}
	rcu_read_unlock();
	up_read(&task->signal->exec_update_lock);
	ret = mm ? 0 : -ESRCH;
	if (ret)
		goto out;

	t->pid = pid;
	pid = NULL;
	t->nr = nr;
	t->exe = ms_mm_exe_file(mm);

	/* keep the mm_struct, not the address space (== proc_mem_open()) */
	mmgrab(mm);
	mmput(mm);
	t->mm = mm;
out:
	put_pid(pid);
	put_task_struct(task);
	return ret;
}

void ms_target_put(struct ms_target *t)
{
	if (t->exe)
		fput(t->exe);
	if (t->mm)
		mmdrop(t->mm);
	put_pid(t->pid);
	memset(t, 0, sizeof(*t));
}

int ms_target_mm(const struct ms_target *t)
{
	struct task_struct *task, *cur;
	int ret;

	rcu_read_lock();
	task = pid_task(t->pid, PIDTYPE_TGID);
	if (task)
		get_task_struct(task);
	rcu_read_unlock();
	if (!task)
		return -ESRCH;		/* the process is gone (its number may be reused) */

	/*
	 * As ms_target_get(): exec_mmap() swaps the mm (and mmput()s the old
	 * one) before begin_new_exec() increments self_exec_id, both under
	 * exec_update_lock held for writing. Under the read lock an unchanged
	 * exec ID means the process has not exec'd since ms_target_get(), so
	 * t->mm is its mm as long as one of its threads still uses it; an
	 * exec in progress waits here and then gives -ESTALE. After an exit
	 * the mm can outlive the process in a CLONE_VM process (a vfork
	 * child), and mmget_not_zero() alone would then succeed: hence the
	 * thread check. Callers hold no mmap lock (exec takes the old mm's
	 * mmap lock inside exec_update_lock).
	 *
	 * The TGID task found above only leads to ->signal (shared by the
	 * thread group): it is resolved again under the lock, because a
	 * non-leader exec moves the TGID to the exec'ing thread in
	 * de_thread() before exec_mmap() takes the lock, and the old
	 * leader's exec ID never changes.
	 */
	ret = down_read_killable(&task->signal->exec_update_lock);
	if (ret)
		goto out;
	rcu_read_lock();
	cur = pid_task(t->pid, PIDTYPE_TGID);
	if (cur != task)
		ret = cur ? -ESTALE : -ESRCH;	/* only de_thread() changes it */
	else if (READ_ONCE(task->self_exec_id) != t->exec)
		ret = -ESTALE;		/* it exec'd: another program now */
	else if (!ms_process_uses_mm(task, t->mm))
		ret = -ESRCH;		/* exited (a CLONE_VM process may keep the mm) */
	rcu_read_unlock();
	if (!ret && !mmget_not_zero(t->mm))
		ret = -ESRCH;		/* exiting */
	up_read(&task->signal->exec_update_lock);
out:
	put_task_struct(task);
	return ret;
}

void ms_target_id(struct seq_file *m, const struct ms_target *t)
{
	seq_printf(m, "id pid=%d start=%llu exec=%llu\n", t->nr, t->start, t->exec);
}
