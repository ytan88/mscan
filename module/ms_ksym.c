// SPDX-License-Identifier: GPL-2.0-only
/*
 * ms_ksym.c - find the unexported symbols init_mm and mmlist_lock, and
 * validate both before use.
 *
 * Copyright (C) 2026 Yiping Tan
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/kernel.h>
#include <linux/delay.h>
#include <linux/kallsyms.h>
#include <linux/kprobes.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>
#include <linux/mm_types.h>

#include "pmscan.h"

struct ms_ksyms ms_k;

/*
 * init_mm and mmlist_lock are not exported to modules, and neither is
 * kallsyms_lookup_name() (since 5.7). Two ways to get them:
 *
 *  1. kprobe trick: register_kprobe() resolves .symbol_name through kallsyms
 *     and leaves the address in kp.addr. Only safe without control-flow
 *     integrity: with x86 IBT kp.addr points past ENDBR and the indirect call
 *     would raise #CP; kCFI/FineIBT check the call target too. The module
 *     parameters, when given, must then agree with kallsyms.
 *  2. Module parameters filled from /proc/kallsyms by scripts/load.sh. Then
 *     sprint_symbol() (exported, a direct call) must name each address as
 *     the start of init_mm and of mmlist_lock.
 *
 * Whatever the source, the addresses are validated before use: all three lie
 * in the kernel image, init_mm's pgd equals swapper_pg_dir (mm/init-mm.c),
 * which on x86-64 is the symbol init_top_pgt, and mmlist_lock reads as an
 * unlocked spinlock. The probes use copy_from_kernel_nofault() so a bad
 * address cannot oops. Addresses never go to the kernel log (KASLR).
 */
typedef unsigned long (*ms_kln_t)(const char *name);

static ms_kln_t ms_get_kallsyms_lookup_name(void)
{
	struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };
	ms_kln_t fn;
	int ret;

	if (IS_ENABLED(CONFIG_X86_KERNEL_IBT) || IS_ENABLED(CONFIG_CFI) ||
	    IS_ENABLED(CONFIG_CFI_CLANG) || IS_ENABLED(CONFIG_FINEIBT)) {
		pr_info("IBT/CFI kernel: not calling kallsyms_lookup_name via kprobe address\n");
		return NULL;
	}

	ret = register_kprobe(&kp);
	if (ret < 0) {
		pr_info("kprobe on kallsyms_lookup_name failed (%d)\n", ret);
		return NULL;
	}
	fn = (ms_kln_t)(unsigned long)kp.addr;
	unregister_kprobe(&kp);
	return fn;
}

/* Read init_mm.pgd and init_mm.mmlist.{next,prev} without risking a fault. */
static int ms_validate_init_mm(struct mm_struct *mm, unsigned long swapper_pgd)
{
	struct list_head head, next_node;
	pgd_t *pgd;

	if (copy_from_kernel_nofault(&pgd, &mm->pgd, sizeof(pgd)))
		return -EFAULT;
	if ((unsigned long)pgd != swapper_pgd) {
		pr_err("init_mm candidate rejected: its pgd is not swapper_pg_dir\n");
		return -EINVAL;
	}

	/* mmlist is a circular list anchored in init_mm: next->prev must be head */
	if (copy_from_kernel_nofault(&head, &mm->mmlist, sizeof(head)))
		return -EFAULT;
	if (copy_from_kernel_nofault(&next_node, head.next, sizeof(next_node)))
		return -EFAULT;
	if (next_node.prev != &mm->mmlist) {
		/* can race with a concurrent list_add; report, don't fail */
		pr_warn("init_mm.mmlist looks inconsistent (racing update?)\n");
	}
	return 0;
}

/* A vmlinux text/data/bss address: where every kernel symbol lies, KASLR or not. */
static bool ms_in_image(unsigned long a)
{
	return a >= __START_KERNEL_map && a - __START_KERNEL_map < KERNEL_IMAGE_SIZE;
}

/*
 * mmlist_lock: an aligned address whose lock word reads as an unlocked
 * spinlock. The lock is held only briefly (swap-in, fork, exit, swapoff), so
 * try a few times before calling the address wrong.
 */
static int ms_validate_lock(spinlock_t *lock)
{
	spinlock_t copy;
	int i;

	if (!IS_ALIGNED((unsigned long)lock, __alignof__(spinlock_t)))
		return -EINVAL;
	for (i = 0; i < 5; i++) {
		if (copy_from_kernel_nofault(&copy, lock, sizeof(copy)))
			return -EFAULT;
		if (!spin_is_locked(&copy))
			return 0;
		usleep_range(1000, 2000);
	}
	pr_err("mmlist_lock candidate rejected: does not read as an unlocked spinlock\n");
	return -EINVAL;
}

/*
 * Does kallsyms name @a as the start of symbol @name ("NAME+0x0/SIZE")? For
 * addresses that come only from module parameters: a wrong address is then
 * refused instead of being locked or walked. Needs CONFIG_KALLSYMS_ALL, as
 * /proc/kallsyms (where load.sh found the address) does for data symbols.
 */
static bool ms_sym_is(unsigned long a, const char *name)
{
	size_t n = strlen(name);
	char *buf = kmalloc(KSYM_SYMBOL_LEN, GFP_KERNEL);
	bool ok;

	if (!buf)
		return false;
	sprint_symbol(buf, a);
	ok = !strncmp(buf, name, n) && !strncmp(buf + n, "+0x0/", 5);
	kfree(buf);
	return ok;
}

int ms_ksym_init(void)
{
	unsigned long a_mm = ms_param_init_mm;
	unsigned long a_lock = ms_param_mmlist_lock;
	unsigned long a_pgd = ms_param_swapper_pgd;
	ms_kln_t kln = ms_get_kallsyms_lookup_name();
	int ret;

	if (kln) {
		unsigned long k_mm = kln("init_mm");
		unsigned long k_lock = kln("mmlist_lock");
		unsigned long k_pgd = kln("swapper_pg_dir");

		/* x86-64: #define swapper_pg_dir init_top_pgt */
		if (!k_pgd)
			k_pgd = kln("init_top_pgt");

		if ((a_mm && a_mm != k_mm) || (a_lock && a_lock != k_lock) ||
		    (a_pgd && a_pgd != k_pgd)) {
			pr_err("module parameters disagree with kallsyms:%s%s%s\n",
			       a_mm && a_mm != k_mm ? " init_mm_addr" : "",
			       a_lock && a_lock != k_lock ? " mmlist_lock_addr" : "",
			       a_pgd && a_pgd != k_pgd ? " swapper_pgd_addr" : "");
			return -EINVAL;
		}
		a_mm = k_mm;
		a_lock = k_lock;
		a_pgd = k_pgd;
	}

	if (!a_mm || !a_lock || !a_pgd) {
		pr_warn("need init_mm, mmlist_lock and swapper_pg_dir addresses (run scripts/load.sh)\n");
		return -ENOENT;
	}

	if (!ms_in_image(a_mm) || !ms_in_image(a_lock) || !ms_in_image(a_pgd)) {
		pr_err("init_mm, mmlist_lock or swapper_pg_dir address outside the kernel image\n");
		return -EINVAL;
	}
	/* parameters only: swapper_pg_dir is checked through init_mm's pgd below */
	if (!kln && (!ms_sym_is(a_mm, "init_mm") || !ms_sym_is(a_lock, "mmlist_lock"))) {
		pr_err("init_mm_addr or mmlist_lock_addr is not that symbol's address (kallsyms)\n");
		return -EINVAL;
	}
	ret = ms_validate_init_mm((struct mm_struct *)a_mm, a_pgd);
	if (ret)
		return ret;
	ret = ms_validate_lock((spinlock_t *)a_lock);
	if (ret)
		return ret;

	ms_k.init_mm = (struct mm_struct *)a_mm;
	ms_k.mmlist_lock = (spinlock_t *)a_lock;
	ms_k.how = kln ? "kallsyms" : "params";

	/* no addresses here: the log is readable beyond root; /proc/pmscan/anchors has them */
	pr_info("init_mm, mmlist_lock and swapper_pg_dir resolved via %s\n",
		kln ? "kallsyms (kprobe)" : "module parameters (/proc/kallsyms)");
	return 0;
}
