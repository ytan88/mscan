// SPDX-License-Identifier: GPL-2.0-only
/*
 * ms_proc.c - facts about one process and its mm, and the proc file.
 *
 * Copyright (C) 2026 Yiping Tan
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/mmap_lock.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/dcache.h>
#include <linux/delay.h>
#include <linux/kdev_t.h>
#include <linux/limits.h>
#include <linux/magic.h>
#include <linux/rcupdate.h>
#include <linux/sched/mm.h>
#include <linux/seq_file.h>
#include <linux/shmem_fs.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/auxvec.h>
#include <linux/sched/signal.h>

#include "pmscan.h"

#define MS_ENV_MAX	SZ_256K		/* environment bytes scanned for LD_* */
#define MS_LOCK_TRIES	3		/* mmap_read_trylock attempts, 1 ms apart */

void ms_escape(char *dst, size_t size, const char *src, size_t len)
{
	size_t o = 0, i;

	if (!size)
		return;
	for (i = 0; i < len && src[i]; i++) {
		unsigned char c = src[i];

		if (c <= ' ' || c >= 0x7f || c == '\\') {
			if (o + 4 >= size)
				break;
			snprintf(dst + o, 5, "\\%03o", c);
			o += 4;
		} else {
			if (o + 1 >= size)
				break;
			dst[o++] = c;
		}
	}
	dst[o] = '\0';
}

void ms_put_path(struct seq_file *m, const char *s)
{
	for (; *s; s++) {
		unsigned char c = *s;

		if (c < 0x20 || c == 0x7f || c == '\\')
			seq_printf(m, "\\%03o", c);
		else
			seq_putc(m, c);
	}
}

bool ms_file_memfd(struct file *f)
{
	struct dentry *dentry = file_user_path(f)->dentry;
	struct name_snapshot n;
	bool memfd;

	/*
	 * memfds are pseudo dentries (alloc_file_pseudo()): /dev/shm/memfd:x is
	 * not one. MFD_HUGETLB ones live on hugetlbfs (hugetlb_file_setup()).
	 */
	if (!(shmem_file(f) || file_inode(f)->i_sb->s_magic == HUGETLBFS_MAGIC) ||
	    !IS_ROOT(dentry))
		return false;
	take_dentry_name_snapshot(&n, dentry);	/* stable against a concurrent rename */
	memfd = !strncmp(n.name.name, "memfd:", 6);
	release_dentry_name_snapshot(&n);
	return memfd;
}

/* ------------------------------------------------------------ the executable */

/* Flags of a mapped or executed file: deleted, memfd, memfs. */
static void ms_file_flags(struct file *f, char *buf, size_t size)
{
	const struct path *path = file_user_path(f);
	unsigned long magic = file_inode(f)->i_sb->s_magic;
	bool memfs = magic == TMPFS_MAGIC || magic == RAMFS_MAGIC || magic == HUGETLBFS_MAGIC;

	buf[0] = '\0';
	if (d_unlinked(path->dentry))
		strlcat(buf, "deleted,", size);
	if (ms_file_memfd(f))
		strlcat(buf, "memfd,", size);
	if (memfs)
		strlcat(buf, "memfs,", size);
	if (buf[0])
		buf[strlen(buf) - 1] = '\0';
	else
		strscpy(buf, "-", size);
}

static void ms_read_exe(struct mm_struct *mm, struct ms_mminfo *mi, char *pathbuf)
{
	const struct inode *inode;
	struct file *f;
	char *p;

	f = ms_mm_exe_file(mm);
	if (!f) {
		strscpy(mi->exe, "-");
		strscpy(mi->exe_flags, "-");
		return;
	}
	p = d_path(file_user_path(f), pathbuf, PATH_MAX);
	strscpy(mi->exe, IS_ERR(p) ? "?" : p);	/* fits: both PATH_MAX; escaped when printed */
	inode = file_user_inode(f);
	mi->exe_dev = inode->i_sb->s_dev;
	mi->exe_ino = inode->i_ino;
	mi->exe_size = i_size_read(file_inode(f));
	ms_file_flags(f, mi->exe_flags, sizeof(mi->exe_flags));
	fput(f);
}

/* ------------------------------------------------------------ environment and argv[0] */

/*
 * The environment and argv[0] hints are read passively from the process's
 * stack pages (ms_mem_peek(): its frames, never a fault). They are hints
 * only: the process can rewrite both, and pages that are swapped out read as
 * "?" ("unknown", never "none").
 */

struct ms_envscan {
	char head[24];			/* first bytes of the current string */
	unsigned int len;
	bool skip;			/* in a string whose start we did not see */
	bool p, a, l;
};

/* Does the current string, as far as it was read, start with a full "NAME="? */
static void ms_env_match(struct ms_envscan *s)
{
	if (s->skip)
		return;
	if (s->len >= 11 && !memcmp(s->head, "LD_PRELOAD=", 11))
		s->p = true;
	else if (s->len >= 9 && !memcmp(s->head, "LD_AUDIT=", 9))
		s->a = true;
	else if (s->len >= 16 && !memcmp(s->head, "LD_LIBRARY_PATH=", 16))
		s->l = true;
}

static void ms_env_end(struct ms_envscan *s)
{
	ms_env_match(s);
	s->len = 0;
	s->skip = false;
}

static void ms_env_feed(struct ms_envscan *s, const u8 *p, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++) {
		if (!p[i])
			ms_env_end(s);
		else if (s->len < sizeof(s->head))
			s->head[s->len++] = p[i];
	}
}

/* LD_* hints from [env_start, env_end). Caller holds mmap_read_lock; @page: scratch. */
static void ms_read_ldenv(struct mm_struct *mm, struct ms_mminfo *mi, u8 *page)
{
	struct ms_envscan s = {};
	unsigned long va, end;
	bool unknown = false;
	char *o = mi->ld_env;

	end = min(mi->env_end, mi->env_start + MS_ENV_MAX);
	if (mi->env_end > end)
		unknown = true;
	for (va = mi->env_start; va < end; ) {
		unsigned long off = va & ~PAGE_MASK;
		size_t n = min(end - va, PAGE_SIZE - off);

		if (ms_pg_has_data(ms_mem_peek(mm, va, page))) {
			ms_env_feed(&s, page + off, n);
		} else {
			unknown = true;
			ms_env_match(&s);	/* a name seen in full counts, whatever its value */
			s.len = 0;
			s.skip = true;		/* resynchronise at the next NUL */
		}
		va += n;
	}
	ms_env_end(&s);			/* an unterminated last string */

	if (s.p)
		*o++ = 'P';
	if (s.a)
		*o++ = 'A';
	if (s.l)
		*o++ = 'L';
	if (unknown)
		*o++ = '?';
	if (o == mi->ld_env)
		*o++ = '-';
	*o = '\0';
}

/* Base name of argv[0]. Caller holds mmap_read_lock; @page: scratch. */
static void ms_read_argv0(struct mm_struct *mm, struct ms_mminfo *mi, u8 *page)
{
	unsigned long off = mi->arg_start & ~PAGE_MASK;
	size_t n, len, i, base = 0;
	const char *s;

	strscpy(mi->argv0, "?");
	if (mi->arg_end <= mi->arg_start)
		return;
	if (!ms_pg_has_data(ms_mem_peek(mm, mi->arg_start, page)))
		return;
	n = min(mi->arg_end - mi->arg_start, PAGE_SIZE - off);
	s = page + off;
	len = strnlen(s, n);
	if (len == n && mi->arg_start + n < mi->arg_end)
		return;				/* continues on the next page: keep "?" */
	for (i = 0; i < len; i++)
		if (s[i] == '/')
			base = i + 1;
	if (base == len)
		base = 0;
	ms_escape(mi->argv0, sizeof(mi->argv0), s + base, len - base);
	if (!mi->argv0[0])
		strscpy(mi->argv0, "-");
}

/* ------------------------------------------------------------ the VMAs */

bool ms_vma_anon_shared(struct vm_area_struct *vma)
{
	struct file *f = vma->vm_file;

	return f && shmem_file(f) && IS_PRIVATE(file_inode(f));
}

/* Executable memory that is not a file: anonymous or shared anonymous, not [vdso]/[uprobes]. */
static bool ms_vma_xanon(struct vm_area_struct *vma)
{
	if (!(vma->vm_flags & VM_EXEC))
		return false;
	if (!vma->vm_file)
		return !(vma->vm_ops && vma->vm_ops->name);	/* named special mappings */
	if (vma_is_anonymous(vma))	/* private /dev/zero: vma_set_anonymous() keeps vm_file */
		return !(vma->vm_flags & (VM_IO | VM_PFNMAP));
	return ms_vma_anon_shared(vma);
}

/* Private (anonymous) pages in an executable file VMA: written code. May sleep. */
static unsigned long ms_code_priv(struct mm_struct *mm, struct vm_area_struct *vma)
{
	if (!vma->vm_file || vma_is_anonymous(vma) || !(vma->vm_flags & VM_EXEC) ||
	    ms_vma_anon_shared(vma))
		return 0;			/* not an executable file mapping */
	return ms_vma_anon_pages(mm, vma);
}

static bool ms_mmap_trylock(struct mm_struct *mm)
{
	int i;

	for (i = 0; i < MS_LOCK_TRIES; i++) {
		if (mmap_read_trylock(mm))
			return true;
		if (i + 1 < MS_LOCK_TRIES)
			usleep_range(1000, 2000);
	}
	return false;
}

/*
 * Caller holds an mm_users reference, so exit_mmap() cannot run and the VMA
 * tree, exe_file and counters stay valid. Counters are read the same way as
 * /proc/PID/status (task_mem() in fs/proc/task_mmu.c), so the tests can
 * compare them one to one.
 */
void ms_mminfo_read(struct mm_struct *mm, struct ms_mminfo *mi, char *pathbuf)
{
	struct vm_area_struct *vma;
	u8 *page;

	memset(mi, 0, sizeof(*mi));
	strscpy(mi->ld_env, "?");
	strscpy(mi->argv0, "?");

	/* lock-free fields */
	mi->mm_users = atomic_read(&mm->mm_users);
	mi->mm_count = atomic_read(&mm->mm_count);
	mi->pgd = mm->pgd;
	mi->pgd_pa = __pa(mm->pgd);
#ifdef CONFIG_MM_ID
	mi->mm_id = mm->mm_id;
#endif
	mi->rss_anon = get_mm_counter_sum(mm, MM_ANONPAGES);
	mi->rss_file = get_mm_counter_sum(mm, MM_FILEPAGES);
	mi->rss_shmem = get_mm_counter_sum(mm, MM_SHMEMPAGES);
	mi->swapents = get_mm_counter_sum(mm, MM_SWAPENTS);
	mi->pinned_vm = atomic64_read(&mm->pinned_vm);

	mi->ksm = mm_flags_test(MMF_VM_MERGEABLE, mm);
	mi->thp = mm_flags_test(MMF_VM_HUGEPAGE, mm);
	mi->uprobes = mm_flags_test(MMF_HAS_UPROBES, mm);
	mi->oom_skip = mm_flags_test(MMF_OOM_SKIP, mm);

	/* list membership: racy snapshot, informational only */
	mi->on_swaplist = !list_empty(&mm->mmlist);
#ifdef CONFIG_LRU_GEN_WALKS_MMU
	mi->on_lrulist = !list_empty(&mm->lru_gen.list);
#endif

	ms_read_exe(mm, mi, pathbuf);

	spin_lock(&mm->arg_lock);		/* prctl(PR_SET_MM) moves them */
	mi->arg_start = mm->arg_start;
	mi->arg_end = mm->arg_end;
	mi->env_start = mm->env_start;
	mi->env_end = mm->env_end;
	spin_unlock(&mm->arg_lock);

	page = kmalloc(PAGE_SIZE, GFP_KERNEL);	/* before the lock */
	if (!ms_mmap_trylock(mm)) {
		mi->busy = true;
		kfree(page);
		return;
	}

	mi->locked = true;
	mi->map_count = mm->map_count;
	mi->total_vm = mm->total_vm;
	mi->locked_vm = mm->locked_vm;
	mi->data_vm = mm->data_vm;
	mi->exec_vm = mm->exec_vm;
	mi->stack_vm = mm->stack_vm;
	mi->hiwater_rss = mm->hiwater_rss;
	mi->start_code = mm->start_code;
	mi->end_code = mm->end_code;
	mi->start_data = mm->start_data;
	mi->end_data = mm->end_data;
	mi->start_brk = mm->start_brk;
	mi->brk = mm->brk;
	mi->start_stack = mm->start_stack;
	mi->mmap_base = mm->mmap_base;
	mi->task_size = mm->task_size;

	{
		VMA_ITERATOR(vmi, mm, 0);
		unsigned int n = 0;

		for_each_vma(vmi, vma) {
			if (vma->vm_flags & VM_EXEC)
				mi->nvma_exec++;
			if (vma_is_anonymous(vma))
				mi->nvma_anon++;
			else
				mi->nvma_file++;
			if (ms_vma_xanon(vma))
				mi->x_anon++;
			if ((vma->vm_flags & (VM_WRITE | VM_EXEC)) == (VM_WRITE | VM_EXEC))
				mi->wx++;
			mi->code_priv += ms_code_priv(mm, vma);
			if ((++n & 63) == 0)
				cond_resched();
		}
	}

	if (page) {
		ms_read_ldenv(mm, mi, page);
		ms_read_argv0(mm, mi, page);
	}

	mmap_read_unlock(mm);
	kfree(page);
}

/* ------------------------------------------------------------ /proc/pmscan/proc */

static const struct {
	unsigned long type;
	const char *name;
} ms_auxv_names[] = {
	{ AT_PHDR, "AT_PHDR" }, { AT_PHENT, "AT_PHENT" }, { AT_PHNUM, "AT_PHNUM" },
	{ AT_PAGESZ, "AT_PAGESZ" }, { AT_BASE, "AT_BASE" }, { AT_FLAGS, "AT_FLAGS" },
	{ AT_ENTRY, "AT_ENTRY" }, { AT_UID, "AT_UID" }, { AT_EUID, "AT_EUID" },
	{ AT_GID, "AT_GID" }, { AT_EGID, "AT_EGID" }, { AT_PLATFORM, "AT_PLATFORM" },
	{ AT_HWCAP, "AT_HWCAP" }, { AT_CLKTCK, "AT_CLKTCK" }, { AT_SECURE, "AT_SECURE" },
	{ AT_RANDOM, "AT_RANDOM" }, { AT_HWCAP2, "AT_HWCAP2" }, { AT_EXECFN, "AT_EXECFN" },
	{ AT_MINSIGSTKSZ, "AT_MINSIGSTKSZ" },
#ifdef AT_SYSINFO_EHDR
	{ AT_SYSINFO_EHDR, "AT_SYSINFO_EHDR" },
#endif
};

/*
 * A 32-bit (ia32 or x32) program: exec set TIF_ADDR32, so setup_new_exec()
 * gave its mm task_size = IA32_PAGE_OFFSET (at most 4 GiB); a 64-bit one
 * gets TASK_SIZE_MAX. Its auxv was written by compat_binfmt_elf as u32 pairs.
 */
static bool ms_mm_compat(const struct mm_struct *mm)
{
	return mm->task_size <= SZ_4G;
}

static void ms_show_auxv(struct seq_file *m, struct mm_struct *mm)
{
	unsigned long auxv[AT_VECTOR_SIZE];
	const u32 *a32 = (const u32 *)auxv;
	bool compat = ms_mm_compat(mm);
	unsigned int i, j, n = compat ? 2 * AT_VECTOR_SIZE : AT_VECTOR_SIZE;

	/*
	 * Written at exec; prctl(PR_SET_MM_AUXV) rewrites it under task_lock and
	 * PR_SET_MM_MAP without a lock. Read unlocked, as /proc/PID/auxv does.
	 * The same raw words as /proc/PID/auxv: unsigned long pairs, or u32
	 * pairs for a 32-bit program. Printed the same way for both.
	 */
	memcpy(auxv, mm->saved_auxv, sizeof(auxv));
	seq_puts(m, "auxv");
	for (i = 0; i + 1 < n; i += 2) {
		unsigned long type = compat ? a32[i] : auxv[i];
		unsigned long val = compat ? a32[i + 1] : auxv[i + 1];
		const char *name = NULL;

		if (type == AT_NULL)
			break;
		for (j = 0; j < ARRAY_SIZE(ms_auxv_names); j++)
			if (ms_auxv_names[j].type == type)
				name = ms_auxv_names[j].name;
		if (name)
			seq_printf(m, " %s=%#lx", name, val);
		else
			seq_printf(m, " AT_%lu=%#lx", type, val);
	}
	seq_putc(m, '\n');
}

/*
 * The proc file. Unlike tasks/lru/swap (kB), rss= and swap= here are in pages.
 * comm= is escaped by ms_escape(), path= (the last field) by ms_put_path().
 * users= and count= leave out this file's own references (other open
 * /proc/pmscan files may still hold some).
 */
int ms_show_proc(struct seq_file *m, struct ms_target *t)
{
	struct task_struct *task;
	struct mm_struct *mm = t->mm;
	pid_t ppid = 0, tracer_nr = 0;
	unsigned int threads = 0;
	struct ms_mminfo *mi;
	char comm[MS_COMM_ESC];
	char *pathbuf;
	uid_t uid = 0;
	int ret;

	ret = ms_target_mm(t);
	if (ret)
		return ret;
	mi = kmalloc(sizeof(*mi), GFP_KERNEL);
	pathbuf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!mi || !pathbuf) {
		ret = -ENOMEM;
		goto out;
	}

	rcu_read_lock();
	task = pid_task(t->pid, PIDTYPE_TGID);
	if (task)
		ms_task_ident(task, &ppid, &uid, &threads, &tracer_nr);
	rcu_read_unlock();

	ms_mminfo_read(mm, mi, pathbuf);
	if (fatal_signal_pending(current)) {
		ret = -EINTR;			/* code_priv cut short: never report it */
		goto out;
	}
	ms_escape_comm(comm, t->comm);

	ms_target_id(m, t);
	seq_printf(m, "task comm=%s ppid=%d uid=%u threads=%u tracer=%d\n",
		   comm, ppid, uid, threads, tracer_nr);
	seq_printf(m, "mm addr=%px pgd_pa=%pa users=%d count=%d vmas=%d rss=%lu swap=%lu"
		   " lists=%c%c uprobes=%d busy=%d\n",
		   /* ms_target_mm()'s mm_users, ms_target_get()'s mm_count */
		   mm, &mi->pgd_pa, mi->mm_users - 1, mi->mm_count - 1, mi->map_count,
		   mi->rss_anon + mi->rss_file + mi->rss_shmem, mi->swapents,
		   mi->on_lrulist ? 'L' : '-', mi->on_swaplist ? 'S' : '-',
		   mi->uprobes, mi->busy);
	seq_printf(m, "exe dev=%02x:%02x ino=%lu size=%lld flags=%s path=",
		   MAJOR(mi->exe_dev), MINOR(mi->exe_dev), mi->exe_ino,
		   (long long)mi->exe_size, mi->exe_flags);
	ms_put_path(m, mi->exe);
	seq_putc(m, '\n');
	ms_show_auxv(m, mm);
	seq_printf(m, "ranges arg=%#lx-%#lx env=%#lx-%#lx code=%#lx-%#lx data=%#lx-%#lx"
		   " brk=%#lx-%#lx stack=%#lx mmap_base=%#lx task_size=%#lx\n",
		   mi->arg_start, mi->arg_end, mi->env_start, mi->env_end,
		   mi->start_code, mi->end_code, mi->start_data, mi->end_data,
		   mi->start_brk, mi->brk, mi->start_stack, mi->mmap_base, mi->task_size);
	seq_printf(m, "ldenv %s\n", mi->ld_env);
	seq_printf(m, "argv0 %s\n", mi->argv0);
	seq_printf(m, "vmas exec=%u anon=%u file=%u x_anon=%u wx=%u code_priv=%lu\n",
		   mi->nvma_exec, mi->nvma_anon, mi->nvma_file, mi->x_anon, mi->wx,
		   mi->code_priv);
out:
	kfree(pathbuf);
	kfree(mi);
	mmput(mm);
	return ret;
}
