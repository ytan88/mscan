/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * pmscan - read the kernel's own view of user processes. The module only
 * acquires data; every interpretation lives in user space (lib/pmscan/).
 *
 * Copyright (C) 2026 Yiping Tan
 */
#ifndef _PMSCAN_H
#define _PMSCAN_H

#include <linux/types.h>
#include <linux/limits.h>
#include <linux/sched.h>
#include <linux/mm_types.h>
#include <linux/spinlock_types.h>

struct seq_file;
struct file;
struct pid;

#define MS_PROC_DIR	"pmscan"
#define MS_VERSION	2	/* printed by /proc/pmscan/version */
#define MS_PROTOCOL	3	/* bumped on any incompatible format change */

/* ---- module parameters (ms_main.c) ---- */
extern unsigned int ms_max_entries;
extern int ms_pmap_pid;
extern int ms_proc_pid;
extern unsigned long ms_param_init_mm;
extern unsigned long ms_param_mmlist_lock;
extern unsigned long ms_param_swapper_pgd;

/* ---- kernel symbols that are not exported (ms_ksym.c) ---- */
struct ms_ksyms {
	struct mm_struct *init_mm;	/* the kernel's own mm */
	spinlock_t *mmlist_lock;	/* protects init_mm.mmlist */
	const char *how;		/* "kallsyms" (kprobe) or "params" (load.sh): one token */
};
extern struct ms_ksyms ms_k;
int ms_ksym_init(void);

/* ---- finding processes (ms_walk.c) ---- */

/*
 * Three ways to reach user mm_structs in a 7.0 kernel:
 *   A. task list      init_task.tasks -> task->mm               (RCU)
 *   B. MGLRU mm list  memcg->mm_list.fifo -> mm->lru_gen.list   (mm_list.lock)
 *   C. swap mmlist    init_mm.mmlist -> mm->mmlist              (mmlist_lock)
 * A and B reach every live user mm; C only those that have had swap entries.
 *
 * All walkers follow the same two-phase rule:
 *   Phase 1 (atomic: RCU / spinlock held): pin each mm (A: get_task_mm(),
 *           B and C: mmget_not_zero()) and copy cheap identity into a
 *           preallocated array.
 *   Phase 2 (sleepable): read metadata (mmap_lock, d_path) and mmput().
 */
enum ms_src {
	MS_SRC_TASKS,	/* A */
	MS_SRC_LRU,	/* B */
	MS_SRC_SWAP,	/* C */
	MS_SRC_NR,
};

struct ms_entry {
	struct mm_struct *mm;		/* holds ONE mm_users reference */
	pid_t pid;			/* 0 when the owner is unknown */
	pid_t tgid;
	pid_t ppid;
	uid_t uid;
	u64 memcg_id;			/* cgroup id of the list that held it */
	u64 start;			/* owner's start_boottime (ns since boot) */
	unsigned int threads;		/* owner's thread count */
	pid_t tracer;			/* TracerPid of the owner, 0: none */
	unsigned int pins;		/* entries of this snapshot that hold this mm (dedup) */
	bool dup;			/* mm already seen earlier in this snapshot */
	char comm[TASK_COMM_LEN];
};

struct ms_snap {
	enum ms_src src;
	struct ms_entry *e;
	unsigned int nr;		/* entries filled */
	unsigned int cap;		/* entries allocated */
	unsigned int uniq;		/* distinct mm pointers (after ms_snap_dedup) */
	unsigned int n_kthread;		/* tasks: kernel threads skipped */
	unsigned int n_nomm;		/* tasks: user processes without an mm */
	unsigned int n_dead;		/* lists: mm_users already 0 (in __mmput) */
	unsigned int n_lists;		/* lru: memcg lists visited */
	bool truncated;			/* ran out of capacity */
};

const char *ms_src_name(enum ms_src src);
int ms_snap_init(struct ms_snap *s, enum ms_src src, unsigned int cap);
int ms_collect(struct ms_snap *s);
void ms_snap_dedup(struct ms_snap *s);		/* sorts by mm, sets ->dup, ->pins, ->uniq */
void ms_snap_sort_pid(struct ms_snap *s);
void ms_snap_release(struct ms_snap *s);	/* mmput() all; may sleep */

/*
 * One process, pinned for the life of an open file.
 * The struct pid names the process itself, not its number: once the process
 * is gone, pid_task() returns NULL even if the number is reused. The mm is
 * held by mm_count only, like /proc/PID/mem; each use takes mm_users.
 */
struct ms_target {
	struct pid *pid;		/* PIDTYPE_TGID, referenced */
	struct mm_struct *mm;		/* mmgrab()ed */
	struct file *exe;		/* mm->exe_file at lookup, referenced, may be NULL */
	pid_t nr;			/* init-namespace thread-group ID */
	u64 start;			/* start_boottime of the leader, ns since boot */
	u64 exec;			/* self_exec_id of the leader */
	char comm[TASK_COMM_LEN];
};
/*
 * Look up process @nr in the initial PID namespace: 0, -ESRCH (none, no mm) or
 * -EINTR (fatal signal). Its mm and exec ID are read together, under the
 * process's exec_update_lock, from the thread-group leader as it is under
 * that lock (a non-leader exec replaces the leader first). May sleep.
 */
int ms_target_get(pid_t nr, struct ms_target *t);
void ms_target_put(struct ms_target *t);
/*
 * Still the same program? Then take mm_users: 0 (caller mmput()s t->mm),
 * -ESRCH, -ESTALE or -EINTR. Takes exec_update_lock: may sleep, no mmap lock held.
 */
int ms_target_mm(const struct ms_target *t);
/* "id pid=N start=T exec=E": the first line of every per-process response. */
void ms_target_id(struct seq_file *m, const struct ms_target *t);
/* mm->exe_file, referenced (caller fput()s it), or NULL: get_mm_exe_file() is not exported. */
struct file *ms_mm_exe_file(struct mm_struct *mm);
/*
 * Facts about the owner @t shown with every process (tasks/lru/swap, proc):
 * parent's tgid, uid, thread count and tracer (0: none). RCU read lock held.
 */
void ms_task_ident(struct task_struct *t, pid_t *ppid, uid_t *uid, unsigned int *threads,
		   pid_t *tracer);

/* ---- page-table walker (ms_ptwalk.c) ---- */
enum ms_ext_kind {
	MS_EXT_PTE,		/* present 4K leaf */
	MS_EXT_PMD,		/* present 2M leaf (THP, DAX, huge zero folio, pfnmap) */
	MS_EXT_PUD,		/* present 1G leaf (DAX, pfnmap) */
	MS_EXT_SWAP,		/* swap entry: pfn = swap offset */
	MS_EXT_MIGR,		/* migration entry: pfn = old frame */
	MS_EXT_DEVP,		/* device-private / device-exclusive entry */
	MS_EXT_HWPOISON,	/* hardware-poisoned frame */
	MS_EXT_MARKER,		/* PTE marker: guard region, uffd-wp, poison */
	MS_EXT_OTHER,		/* anything else (bad entry, unknown leaf type) */
	MS_EXT_NR,
};

#define MS_PTB_W	BIT(0)	/* writable */
#define MS_PTB_A	BIT(1)	/* accessed (young) */
#define MS_PTB_D	BIT(2)	/* dirty */
#define MS_PTB_X	BIT(3)	/* executable (NX clear) */
#define MS_PTB_S	BIT(4)	/* special: zero page, pfnmap; not counted in RSS */
#define MS_PTB_Z	BIT(5)	/* the shared zero page (4K or huge) */
#define MS_PTB_SD	BIT(6)	/* soft-dirty */
#define MS_PTB_N	BIT(7)	/* PROT_NONE: NUMA-balancing hint entry */
#define MS_PTB_IO	BIT(8)	/* VMA is VM_IO / VM_PFNMAP: frame may be MMIO */
#define MS_PTB_NR	9

/* A run of leaves: contiguous vaddr, contiguous frame (or all the zero page), same attributes. */
struct ms_ext {
	unsigned long va;	/* first vaddr */
	unsigned long pfn;	/* first frame; swap offset for MS_EXT_SWAP */
	unsigned long nr;	/* 4K pages covered */
	u16 bits;		/* MS_PTB_* */
	u8 kind;		/* enum ms_ext_kind */
	u8 swap_type;		/* MS_EXT_SWAP only */
	u8 order;		/* each entry maps 4K << order: 0, or a PMD/PUD entry's order */
};

/* Counts, in 4K pages unless noted. */
struct ms_pt_stats {
	unsigned long present;		/* pages mapped by present leaves */
	unsigned long pte, pmd, pud;	/* present leaves per level (count of entries) */
	unsigned long zero, special, io, numa;
	unsigned long swap, migr, devp, hwpoison, marker, other;
	unsigned long extents;
	unsigned int vmas, hugetlb_vmas;	/* hugetlb VMAs are not walked */
};

struct ms_ptw;
typedef void (*ms_ext_emit_t)(struct ms_ptw *w, const struct ms_ext *x);

struct ms_ptw {
	struct mm_struct *mm;
	ms_ext_emit_t emit;	/* NULL: count only. May be called under RCU: must not sleep */
	void *priv;
	bool stop;		/* set by emit (or a fatal signal) to end the walk early */
	bool zero_pmd;		/* a special PMD in the current VMA is the huge zero folio */
	struct ms_ext run;	/* extent being built */
	struct ms_pt_stats st;
};

void ms_ptw_init(struct ms_ptw *w, struct mm_struct *mm, ms_ext_emit_t emit, void *priv);
/*
 * Caller holds an mm_users ref and mmap_read_lock(w->mm). May sleep (between
 * PMDs); stops early (w->stop) on a fatal signal.
 */
void ms_ptw_vma(struct ms_ptw *w, struct vm_area_struct *vma);
const char *ms_ext_kind_name(unsigned int kind);
/*
 * Is a special PMD in @vma the huge zero folio? Yes unless the VMA is VM_PFNMAP
 * or VM_MIXEDMAP (vmf_insert_pfn_pmd() needs one of them; the other special
 * PMDs are huge zero folios: anonymous ones, and DAX holes). A VM_MIXEDMAP VMA
 * of a DAX file (virtiofs DAX) counts too: fs/dax.c maps data with
 * vmf_insert_folio_pmd() on real folios, never special, so its special PMDs
 * are holes (dax_pmd_load_hole()).
 */
bool ms_pmd_special_is_zero(const struct vm_area_struct *vma);
void ms_ext_bits_str(u16 bits, char *buf);	/* buf: MS_PTB_NR + 1 bytes */
unsigned long ms_pt_rss(const struct ms_pt_stats *st);	/* what the RSS counters should say */

/* ---- facts about one process (ms_proc.c) ---- */
struct ms_mminfo {
	int mm_users;
	int mm_count;
	int map_count;
	pgd_t *pgd;
	phys_addr_t pgd_pa;
	unsigned int mm_id;
	unsigned long total_vm, locked_vm, data_vm, exec_vm, stack_vm;
	unsigned long hiwater_rss;
	s64 pinned_vm;
	unsigned long rss_anon, rss_file, rss_shmem, swapents;	/* pages */
	unsigned long start_code, end_code, start_data, end_data;
	unsigned long start_brk, brk, start_stack;
	unsigned long arg_start, arg_end, env_start, env_end;
	unsigned long mmap_base, task_size;
	bool on_swaplist, on_lrulist, ksm, thp, uprobes, oom_skip;
	bool locked;			/* fields below valid: got mmap_lock */
	bool busy;			/* mmap_lock held by someone else: skipped */
	unsigned int nvma_exec, nvma_anon, nvma_file;
	unsigned int x_anon;		/* executable anonymous VMAs (incl. shared) */
	unsigned int wx;		/* writable and executable VMAs */
	unsigned long code_priv;	/* private pages in executable file VMAs */
	char ld_env[8];			/* P preload, A audit, L lib. path, - none, ? unreadable */
	char argv0[64];			/* base name of argv[0], escaped; ? unreadable */
	/* the executable (mm->exe_file) */
	unsigned int exe_dev;		/* user-visible inode's s_dev (kernel dev_t) */
	unsigned long exe_ino;
	loff_t exe_size;
	char exe_flags[24];		/* deleted, memfd, memfs or "-" */
	char exe[PATH_MAX];		/* raw d_path(); escaped when printed */
};

/*
 * Fill @mi for @mm (caller holds an mm_users reference). Takes the mmap lock
 * with a trylock: a process can hold its own lock for a long time (FUSE,
 * userfaultfd), so a busy mm is reported, not waited for. May sleep.
 */
void ms_mminfo_read(struct mm_struct *mm, struct ms_mminfo *mi, char *pathbuf);
/* Copy @src, at most @len bytes, as one token: control chars, space, '\' and >= 0x7f as \ooo. */
void ms_escape(char *dst, size_t size, const char *src, size_t len);
/* A comm escaped by ms_escape(): at most 4 bytes per character, and the NUL. */
#define MS_COMM_ESC	(4 * TASK_COMM_LEN)
static inline void ms_escape_comm(char dst[MS_COMM_ESC], const char comm[TASK_COMM_LEN])
{
	ms_escape(dst, MS_COMM_ESC, comm, TASK_COMM_LEN);
}
/*
 * Print path or name @s as the last field of a line: bytes < 0x20, 0x7f and
 * '\' as \ooo, every other byte (spaces too) raw. One line, never more.
 */
void ms_put_path(struct seq_file *m, const char *s);
/* Shared anonymous memory: MAP_SHARED|MAP_ANONYMOUS, SysV shm (a private shmem inode). */
bool ms_vma_anon_shared(struct vm_area_struct *vma);
/* A memfd_create() file: a shmem or hugetlbfs pseudo file (no parent) named "memfd:...". */
bool ms_file_memfd(struct file *f);
int ms_show_proc(struct seq_file *m, struct ms_target *t);	/* the proc file */

/* ---- VMA lines, pmap and vtop (ms_pmap.c) ---- */
int ms_show_pmap(struct seq_file *m, struct ms_target *t, bool summary);
int ms_show_vtop(struct seq_file *m, struct ms_target *t, unsigned long addr);
size_t ms_pmap_size_hint(struct ms_target *t, bool summary);

/* ---- output (ms_report.c) ---- */
void ms_report_anchors(struct seq_file *m);
int ms_dump(struct seq_file *m, enum ms_src src);
int ms_report_xcheck(struct seq_file *m);

/* ---- /proc/pmscan (ms_procfs.c) ---- */
int ms_procfs_init(void);
void ms_procfs_exit(void);

/* ---- reading page contents (ms_mem.c) ---- */
/* What backs one page, and what a read of it returned. Only FILE, ANON and CACHE carry data. */
enum ms_pg {
	MS_PG_FILE,	/* present, page-cache folio (the file's own page), or in a VMA
			 * with no file a special mapping's kernel page ([vdso]): copied */
	MS_PG_ANON,	/* present, anonymous folio (private CoW copy after a write): copied */
	MS_PG_ZERO,	/* the shared zero page: zeros */
	MS_PG_CACHE,	/* no PTE, copied from the file's page cache */
	MS_PG_NOPTE,	/* no PTE (or a uffd-wp marker): never touched, or reclaimed. zeros */
	MS_PG_SWAP,	/* swapped out (swap PTE, or a shmem page swapped from its object). zeros */
	MS_PG_OTHER,	/* migration / device / guard or poison marker / hwpoison / bad. zeros */
	MS_PG_BUSY,	/* the frame kept changing while we tried to pin it. zeros */
	MS_PG_NOREAD,	/* MMIO, pfnmap, hugetlb, no struct page, memory error, a
			 * driver's page (not the VMA's file page). zeros */
	MS_PG_NOVMA,	/* no VMA at that address. zeros */
	MS_PG_NR,	/* user space's own "gap" kind: a new kind needs a protocol bump */
};
static inline bool ms_pg_has_data(int kind)
{
	return kind == MS_PG_FILE || kind == MS_PG_ANON || kind == MS_PG_CACHE;
}

/* Flags of a present leaf, as ms_frame_read() reports them (also the mem record's flags). */
#define MS_FR_WRITE	BIT(0)	/* PTE (or PMD) writable */
#define MS_FR_DIRTY	BIT(1)
#define MS_FR_HUGE	BIT(2)	/* PMD leaf */
#define MS_FR_EXE	BIT(3)	/* mem record only: the VMA maps the program file */

/*
 * May the pages of @vma be read (frames, or the page cache of its file)? An
 * allowlist: anonymous memory, regular page-cache files, shmem. Never MMIO,
 * pfnmap, hugetlb, secretmem, guest_memfd (or any mapping marked
 * inaccessible), DAX, devices or anon inodes.
 */
bool ms_vma_readable(struct vm_area_struct *vma);
/*
 * Copy the page that maps @va into @buf (PAGE_SIZE; NULL = only classify).
 * Holes read as zeros. *pfn = the frame for FILE/ANON/ZERO, else 0. *flags
 * (may be NULL) gets MS_FR_* of a present leaf. A present page that is
 * neither anonymous nor in the page cache of the VMA's own file (a driver's
 * page) is NOREAD, except a kernel page (no mapping) in a VMA with no file:
 * the [vdso], read as FILE.
 * Caller holds an mm_users ref and mmap_read_lock; @vma contains @va (else NOVMA)
 * and passed ms_vma_readable(), or @buf is NULL (a probe takes a folio reference
 * as GUP-fast does but never touches the frame's bytes; VM_IO/VM_PFNMAP and
 * hugetlb are NOREAD, ZONE_DEVICE frames too).
 * Takes and drops a folio reference; may sleep between retries.
 */
int ms_frame_read(struct mm_struct *mm, struct vm_area_struct *vma,
		  unsigned long va, void *buf, unsigned long *pfn, u8 *flags);
/*
 * Page tables at @va (inside a VMA, @va < @end): if no PMD entry or higher
 * covers @va, the end of that empty range (at most @end), else @va. Lets
 * per-page probes skip address space that has no page tables. Caller holds
 * mm_users and mmap_read_lock (upper-level tables are stable inside a VMA).
 */
unsigned long ms_pt_hole_end(struct mm_struct *mm, unsigned long va, unsigned long end);
/*
 * Pages of @vma mapped by anonymous folios although the VMA is not anonymous:
 * private copies made by a write (CoW), through present entries only
 * (/proc/PID/smaps Anonymous also counts those behind migration, device and
 * hwpoison entries). Any VMA with an anon_vma, noread ones too, except VM_IO,
 * VM_PFNMAP and hugetlb. Probes only pages under PMD entries; stops early on
 * a fatal signal. Caller holds mm_users and mmap_read_lock. May sleep.
 */
unsigned long ms_vma_anon_pages(struct mm_struct *mm, struct vm_area_struct *vma);
/*
 * The page at @va as the process would read it, without faulting anything
 * in: its frame, or for a file page without a PTE the page cache. Caller
 * holds mm_users and mmap_read_lock. Returns enum ms_pg; @buf zeroed for holes.
 */
int ms_mem_peek(struct mm_struct *mm, unsigned long va, void *buf);

/* The mem file: one open file, one request (ms_procfs.c owns it). */
struct ms_req;
ssize_t ms_mem_read(struct ms_req *r, char __user *ubuf, size_t count, loff_t *ppos);
loff_t ms_mem_size(const struct ms_req *r);	/* lseek limit: TASK_SIZE or the file's size */

/* ---- the request carried by each open file (ms_procfs.c) ---- */
struct ms_file_def;
struct ms_req {
	const struct ms_file_def *def;	/* which file */
	struct mutex lock;		/* serialises write, read and lseek */
	bool requested;			/* the one write() happened */
	bool targeted;			/* t is valid (request, or the *_pid fallback) */
	unsigned long addr;		/* vtop: the address to explain */
	unsigned long file_at;		/* mem: read the file mapped here, by offset */
	bool summary;			/* pmap: no extents */
	bool nocache;			/* mem: pagecache=0 */
	struct ms_target t;
	struct file *file;		/* mem file_at: that file, referenced */
	char *text;			/* text files: the rendered response */
	size_t len;
	bool rendered;
};

#endif /* _PMSCAN_H */
