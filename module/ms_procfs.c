// SPDX-License-Identifier: GPL-2.0-only
/*
 * ms_procfs.c - the files under /proc/pmscan/: access control, requests and
 * text responses.
 *
 * Copyright (C) 2026 Yiping Tan
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/kernel.h>
#include <linux/capability.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/mmap_lock.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/pid_namespace.h>
#include <linux/proc_fs.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/seq_file.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <generated/utsrelease.h>

#include "pmscan.h"

#define MS_TEXT_MAX	(32UL << 20)	/* largest text response */
#define MS_REQ_MAX	256		/* largest request */
#define MS_TRUNC	"# truncated\n"

/* Request keys. */
enum {
	MS_K_PID	= BIT(0),
	MS_K_START	= BIT(1),
	MS_K_EXEC	= BIT(2),
	MS_K_ADDR	= BIT(3),
	MS_K_SUMMARY	= BIT(4),
	MS_K_PAGECACHE	= BIT(5),
	MS_K_FILE_AT	= BIT(6),
};
#define MS_K_ID		(MS_K_PID | MS_K_START | MS_K_EXEC)

struct ms_file_def {
	const char *name;
	/* text files: render the response; NULL for the binary mem file */
	int (*show)(struct seq_file *m, struct ms_req *r);
	size_t (*size_hint)(struct ms_req *r);
	unsigned int keys;	/* keys a request may carry (0: no requests) */
	unsigned int need;	/* keys it must carry */
	int *fallback_pid;	/* no request: this parameter names the process */
};

/*
 * Access. The files are 0600, and open() also requires CAP_SYS_ADMIN
 * and a caller in the initial PID namespace: the module bypasses ptrace
 * checks and LSMs, so root inside a container must not read host processes.
 */
static int ms_open_allowed(void)
{
	if (!capable(CAP_SYS_ADMIN) || task_active_pid_ns(current) != &init_pid_ns)
		return -EPERM;
	return 0;
}

/* ------------------------------------------------------------ file contents */

static int ms_show_version(struct seq_file *m, struct ms_req *r)
{
	seq_printf(m, "pmscan %d protocol %d kernel=%s srcversion=%s\n", MS_VERSION,
		   MS_PROTOCOL, UTS_RELEASE, THIS_MODULE->srcversion ?: "-");
	return 0;
}

static int ms_show_anchors(struct seq_file *m, struct ms_req *r)
{
	ms_report_anchors(m);
	return 0;
}

static int ms_show_tasks(struct seq_file *m, struct ms_req *r)
{
	return ms_dump(m, MS_SRC_TASKS);
}

static int ms_show_lru(struct seq_file *m, struct ms_req *r)
{
	return ms_dump(m, MS_SRC_LRU);
}

static int ms_show_swap(struct seq_file *m, struct ms_req *r)
{
	return ms_dump(m, MS_SRC_SWAP);
}

static int ms_show_xcheck(struct seq_file *m, struct ms_req *r)
{
	return ms_report_xcheck(m);
}

static int ms_show_proc_file(struct seq_file *m, struct ms_req *r)
{
	return ms_show_proc(m, &r->t);
}

static int ms_show_pmap_file(struct seq_file *m, struct ms_req *r)
{
	return ms_show_pmap(m, &r->t, r->summary);
}

static int ms_show_vtop_file(struct seq_file *m, struct ms_req *r)
{
	return ms_show_vtop(m, &r->t, r->addr);
}

static size_t ms_hint_tasks(struct ms_req *r)
{
	return SZ_1M;
}

static size_t ms_hint_pmap(struct ms_req *r)
{
	return ms_pmap_size_hint(&r->t, r->summary);
}

/*
 *   version  "pmscan 2 protocol 3 ..."; user space refuses another protocol
 *   anchors  init_mm, current->mm, init_task.active_mm, paging
 *   tasks    walker A (task list): one line per process
 *   lru      walker B (MGLRU per-memcg mm lists)
 *   swap     walker C (init_mm.mmlist)
 *   xcheck   set differences between the walkers
 *   proc     one process: identity, mm, executable, auxv, ranges, hints
 *   pmap     one process: VMAs, their attributes and vaddr->paddr extents
 *   vtop     one process, one address: the page-table walk, level by level
 *   mem      one process: per-page records (source + bytes), binary
 */
static const struct ms_file_def ms_files[] = {
	{ .name = "version", .show = ms_show_version },
	{ .name = "anchors", .show = ms_show_anchors },
	{ .name = "tasks",   .show = ms_show_tasks, .size_hint = ms_hint_tasks },
	{ .name = "lru",     .show = ms_show_lru,   .size_hint = ms_hint_tasks },
	{ .name = "swap",    .show = ms_show_swap,  .size_hint = ms_hint_tasks },
	{ .name = "xcheck",  .show = ms_show_xcheck },
	{ .name = "proc",    .show = ms_show_proc_file,
	  .keys = MS_K_ID, .need = MS_K_PID, .fallback_pid = &ms_proc_pid },
	{ .name = "pmap",    .show = ms_show_pmap_file, .size_hint = ms_hint_pmap,
	  .keys = MS_K_ID | MS_K_SUMMARY, .need = MS_K_PID, .fallback_pid = &ms_pmap_pid },
	{ .name = "vtop",    .show = ms_show_vtop_file,
	  .keys = MS_K_ID | MS_K_ADDR, .need = MS_K_PID | MS_K_ADDR },
	{ .name = "mem",     .show = NULL,		/* binary: ms_mem_read() */
	  .keys = MS_K_ID | MS_K_PAGECACHE | MS_K_FILE_AT, .need = MS_K_PID },
};

/* ------------------------------------------------------------ requests */

/*
 * Requests. Each open file carries its own request: after open(),
 * one write() of "key=value" pairs separated by spaces, at most 256 bytes,
 * optionally ending in a newline; a NUL byte anywhere is EINVAL (the request
 * would be cut there). A second write is EBUSY. The request pins
 * the process (ms_target): every later read describes that process, and a
 * process that exec'd or exited since gives ESTALE or ESRCH. Without a
 * request, proc and pmap fall back to their *_pid parameter (0 = the reader)
 * so that `cat` keeps working; vtop and mem need a request (EINVAL).
 */

static int ms_parse_key(struct ms_req *r, char *tok, unsigned int *got)
{
	static const struct {
		const char *name;
		unsigned int bit;
	} keys[] = {
		{ "pid", MS_K_PID }, { "start", MS_K_START }, { "exec", MS_K_EXEC },
		{ "addr", MS_K_ADDR }, { "summary", MS_K_SUMMARY },
		{ "pagecache", MS_K_PAGECACHE }, { "file_at", MS_K_FILE_AT },
	};
	char *val = strchr(tok, '=');
	unsigned int i, bit = 0;
	unsigned long ul;
	int ret;

	if (!val)
		return -EINVAL;
	*val++ = '\0';
	for (i = 0; i < ARRAY_SIZE(keys); i++)
		if (!strcmp(tok, keys[i].name))
			bit = keys[i].bit;
	if (!bit || !(r->def->keys & bit) || (*got & bit))
		return -EINVAL;			/* unknown, not for this file, or twice */
	*got |= bit;

	switch (bit) {
	case MS_K_PID:
		return kstrtoint(val, 10, &r->t.nr);
	case MS_K_START:
		return kstrtou64(val, 10, &r->t.start);
	case MS_K_EXEC:
		return kstrtou64(val, 10, &r->t.exec);
	case MS_K_ADDR:
		return kstrtoul(val, 0, &r->addr);
	case MS_K_FILE_AT:
		return kstrtoul(val, 0, &r->file_at);
	case MS_K_SUMMARY:
	case MS_K_PAGECACHE:
		ret = kstrtoul(val, 10, &ul);
		if (ret || ul > 1)
			return -EINVAL;
		if (bit == MS_K_SUMMARY)
			r->summary = ul;
		else
			r->nocache = !ul;
		return 0;
	}
	return -EINVAL;
}

/* mem with file_at=: pin the file mapped at that address, if it may be read. */
static int ms_req_file_at(struct ms_req *r)
{
	struct mm_struct *mm = r->t.mm;
	struct vm_area_struct *vma;
	int ret;

	ret = ms_target_mm(&r->t);
	if (ret)
		return ret;
	if (mmap_read_lock_killable(mm)) {
		mmput(mm);
		return -EINTR;
	}
	vma = vma_lookup(mm, r->file_at);
	if (!vma || !vma->vm_file || vma_is_anonymous(vma))
		ret = -ENXIO;	/* no file mapped there (private /dev/zero: anonymous) */
	else if (!ms_vma_readable(vma))
		ret = -EACCES;
	else
		r->file = get_file(vma->vm_file);	/* overlayfs: the backing file */
	mmap_read_unlock(mm);
	mmput(mm);
	return ret;
}

static int ms_req_parse(struct ms_req *r, char *buf)
{
	unsigned int got = 0;
	u64 start, exec;
	char *tok;
	pid_t nr;
	int ret;

	while ((tok = strsep(&buf, " ")) != NULL) {
		if (!*tok)
			continue;
		ret = ms_parse_key(r, tok, &got);
		if (ret)
			return -EINVAL;
	}
	if ((got & r->def->need) != r->def->need)
		return -EINVAL;
	if ((got & MS_K_ADDR) && r->addr >= TASK_SIZE_MAX)
		return -EINVAL;			/* a kernel address */
	if ((got & MS_K_FILE_AT) && r->nocache)
		return -EINVAL;			/* file_at= reads nothing but the page cache */

	nr = r->t.nr;
	start = r->t.start;
	exec = r->t.exec;
	ret = ms_target_get(nr, &r->t);
	if (ret)
		return ret;
	r->targeted = true;
	if (((got & MS_K_START) && start != r->t.start) ||
	    ((got & MS_K_EXEC) && exec != r->t.exec))
		return -ESTALE;			/* the PID now names another program */
	if (got & MS_K_FILE_AT)
		return ms_req_file_at(r);
	return 0;
}

static ssize_t ms_write(struct file *file, const char __user *ubuf, size_t count,
			loff_t *ppos)
{
	struct ms_req *r = file->private_data;
	char buf[MS_REQ_MAX + 1] = {};	/* {}: quiets a W=2 false positive (copy_from_user) */
	ssize_t ret;

	if (!r->def->keys)
		return -EINVAL;			/* this file takes no requests */
	if (!count || count > MS_REQ_MAX)
		return -EINVAL;
	if (copy_from_user(buf, ubuf, count))
		return -EFAULT;
	if (memchr(buf, '\0', count))
		return -EINVAL;			/* parsing would stop at the NUL */
	buf[count] = '\0';
	if (buf[count - 1] == '\n')
		buf[count - 1] = '\0';

	if (mutex_lock_killable(&r->lock))
		return -EINTR;
	if (r->requested || r->rendered || r->targeted) {
		/* targeted: a read already pinned the *_pid fallback (even if it then failed) */
		ret = -EBUSY;
	} else {
		r->requested = true;		/* one attempt per open, even a failed one */
		ret = ms_req_parse(r, buf);
		if (!ret)
			ret = count;
		else if (r->targeted)
			ms_target_put(&r->t);
		if (ret < 0)
			r->targeted = false;
	}
	mutex_unlock(&r->lock);
	return ret;
}

/* ------------------------------------------------------------ text responses */

/*
 * Text responses are rendered once, at the first read, into a private
 * buffer: a larger buffer is tried when the response does not fit, up to
 * MS_TEXT_MAX. Beyond that the response is cut at a line end and its last
 * line is "# truncated". Every read of one open file sees the same render.
 */

/* Cut a full buffer at its last complete line, leaving room for MS_TRUNC. */
static void ms_text_truncate(struct seq_file *m)
{
	size_t room = sizeof(MS_TRUNC) - 1, end = m->size - room;

	while (end && m->buf[end - 1] != '\n')
		end--;
	memcpy(m->buf + end, MS_TRUNC, room);
	m->count = end + room;
}

/*
 * The seq_file lives on the stack with m.file == NULL: show() must not use
 * seq_user_ns(), seq_file_path() or anything else that needs m->file.
 */
static int ms_text_render(struct ms_req *r)
{
	struct seq_file m;
	size_t size;
	int ret;

	if (r->def->keys && !r->targeted) {
		if (r->requested || !r->def->fallback_pid)
			return -EINVAL;		/* failed request, or vtop without one */
		ret = ms_target_get(READ_ONCE(*r->def->fallback_pid) ?: task_tgid_nr(current),
				    &r->t);
		if (ret)
			return ret;
		r->targeted = true;
	}
	size = r->def->size_hint ? r->def->size_hint(r) : SZ_64K;

	for (;;) {
		size = clamp_t(size_t, size, PAGE_SIZE, MS_TEXT_MAX);
		memset(&m, 0, sizeof(m));
		/*
		 * The last pass may be cut by ms_text_truncate(), which scans bytes a
		 * failed seq_puts()/seq_write() never wrote: zero them first.
		 */
		m.buf = size >= MS_TEXT_MAX ? kvzalloc(size, GFP_KERNEL_ACCOUNT) :
					      kvmalloc(size, GFP_KERNEL_ACCOUNT);
		if (!m.buf)
			return -ENOMEM;
		m.size = size;
		ret = r->def->show(&m, r);
		if (ret) {
			kvfree(m.buf);
			return ret;
		}
		if (!seq_has_overflowed(&m))
			break;
		if (size >= MS_TEXT_MAX) {
			ms_text_truncate(&m);
			break;
		}
		kvfree(m.buf);
		size *= 4;
	}
	r->text = m.buf;
	r->len = m.count;
	r->rendered = true;
	return 0;
}

static ssize_t ms_read(struct file *file, char __user *ubuf, size_t count, loff_t *ppos)
{
	struct ms_req *r = file->private_data;
	ssize_t ret;

	if (mutex_lock_killable(&r->lock))
		return -EINTR;
	if (!r->def->show) {
		ret = r->targeted ? ms_mem_read(r, ubuf, count, ppos) : -EINVAL;
	} else {
		ret = r->rendered ? 0 : ms_text_render(r);
		if (!ret)
			ret = simple_read_from_buffer(ubuf, count, ppos, r->text, r->len);
	}
	mutex_unlock(&r->lock);
	return ret;
}

static loff_t ms_lseek(struct file *file, loff_t offset, int whence)
{
	struct ms_req *r = file->private_data;
	loff_t ret;

	if (mutex_lock_killable(&r->lock))
		return -EINTR;
	if (!r->def->show) {
		ret = r->targeted ? fixed_size_llseek(file, offset, whence, ms_mem_size(r))
				  : -EINVAL;
	} else if (!r->rendered && (whence == SEEK_SET || whence == SEEK_CUR)) {
		/*
		 * Not rendered yet: don't render just to answer tell() (Python's
		 * open("r+b") calls lseek(fd, 0, SEEK_CUR) before its request). Reads
		 * past the response's end return 0.
		 */
		ret = fixed_size_llseek(file, offset, whence, MS_TEXT_MAX);
	} else {
		ret = r->rendered ? 0 : ms_text_render(r);
		if (!ret)
			ret = fixed_size_llseek(file, offset, whence, r->len);
	}
	mutex_unlock(&r->lock);
	return ret;
}

static int ms_open(struct inode *inode, struct file *file)
{
	struct ms_req *r;
	int ret;

	ret = ms_open_allowed();
	if (ret)
		return ret;
	r = kzalloc(sizeof(*r), GFP_KERNEL_ACCOUNT);
	if (!r)
		return -ENOMEM;
	r->def = pde_data(inode);
	mutex_init(&r->lock);
	file->private_data = r;
	return 0;
}

static int ms_release(struct inode *inode, struct file *file)
{
	struct ms_req *r = file->private_data;

	if (r->targeted)
		ms_target_put(&r->t);
	if (r->file)
		fput(r->file);
	kvfree(r->text);
	mutex_destroy(&r->lock);
	kfree(r);
	return 0;
}

static const struct proc_ops ms_proc_ops = {
	.proc_open	= ms_open,
	.proc_read	= ms_read,
	.proc_write	= ms_write,
	.proc_lseek	= ms_lseek,
	.proc_release	= ms_release,
};

/* ------------------------------------------------------------ registration */

static struct proc_dir_entry *ms_dir;

int ms_procfs_init(void)
{
	unsigned int i;

	ms_dir = proc_mkdir(MS_PROC_DIR, NULL);
	if (!ms_dir)
		return -ENOMEM;

	for (i = 0; i < ARRAY_SIZE(ms_files); i++) {
		const struct ms_file_def *d = &ms_files[i];

		if (!proc_create_data(d->name, 0600, ms_dir, &ms_proc_ops,
				      (void *)d)) {
			proc_remove(ms_dir);
			ms_dir = NULL;
			return -ENOMEM;
		}
	}
	return 0;
}

void ms_procfs_exit(void)
{
	proc_remove(ms_dir);	/* removes children, waits for active readers */
	ms_dir = NULL;
}
