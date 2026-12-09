// SPDX-License-Identifier: GPL-2.0-only
/*
 * ms_main.c - module init, exit and parameters.
 *
 * Copyright (C) 2026 Yiping Tan
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/stringify.h>

#include "pmscan.h"

unsigned int ms_max_entries = 8192;
module_param_named(max_entries, ms_max_entries, uint, 0444);
MODULE_PARM_DESC(max_entries, "Snapshot capacity per walker (default 8192)");

/*
 * The per-process files take their target from a request written to the open
 * file (ms_procfs.c). The *_pid parameters only serve `cat`.
 */
int ms_pmap_pid;
module_param_named(pmap_pid, ms_pmap_pid, int, 0600);	/* root only: who is examined */
MODULE_PARM_DESC(pmap_pid, "PID shown by /proc/pmscan/pmap without a request, 0 = the reading process (default 0)");

int ms_proc_pid;
module_param_named(proc_pid, ms_proc_pid, int, 0600);
MODULE_PARM_DESC(proc_pid, "PID shown by /proc/pmscan/proc without a request, 0 = the reading process (default 0)");

/* Fallbacks for kallsyms, filled in by scripts/load.sh from /proc/kallsyms */
unsigned long ms_param_init_mm;
module_param_named(init_mm_addr, ms_param_init_mm, ulong, 0400);
MODULE_PARM_DESC(init_mm_addr, "Address of init_mm (from /proc/kallsyms)");

unsigned long ms_param_mmlist_lock;
module_param_named(mmlist_lock_addr, ms_param_mmlist_lock, ulong, 0400);
MODULE_PARM_DESC(mmlist_lock_addr, "Address of mmlist_lock (from /proc/kallsyms)");

unsigned long ms_param_swapper_pgd;
module_param_named(swapper_pgd_addr, ms_param_swapper_pgd, ulong, 0400);
MODULE_PARM_DESC(swapper_pgd_addr, "Address of init_top_pgt/swapper_pg_dir, validates init_mm");

static int __init ms_init(void)
{
	int ret;

	if (ms_max_entries < 16 || ms_max_entries > (1U << 20)) {
		pr_err("max_entries must be in [16, 1048576]\n");
		return -EINVAL;
	}

	ret = ms_ksym_init();
	if (ret)
		pr_warn("init_mm/mmlist_lock not resolved (%d): swap walker and init_mm anchor disabled\n",
			ret);

	ret = ms_procfs_init();
	if (ret)
		return ret;

	pr_info("pmscan %d protocol %d ready: /proc/%s (init_mm %s)\n",
		MS_VERSION, MS_PROTOCOL, MS_PROC_DIR, ms_k.init_mm ? "found" : "not found");
	return 0;
}

static void __exit ms_exit(void)
{
	ms_procfs_exit();	/* waits for in-flight readers */
	pr_info("unloaded\n");
}

module_init(ms_init);
module_exit(ms_exit);

MODULE_LICENSE("GPL");
MODULE_VERSION(__stringify(MS_VERSION));
MODULE_DESCRIPTION("Read the kernel's own view of user processes: mm lists, VMAs, page tables, frames");
MODULE_AUTHOR("Yiping Tan");
