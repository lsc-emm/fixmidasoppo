// SPDX-License-Identifier: GPL-2.0
/*
 * ghost_midas.c - Return a ghost task for oplus_bsp_midas on NULL lookup
 *
 * Targets Linux 5.10 (arm64 / x86_64).
 *
 * This module installs a kretprobe on find_task_by_vpid(). When the
 * function returns NULL and the direct caller is the oplus_bsp_midas
 * module, the return value is rewritten to point at a static "ghost"
 * task derived from init_task. This prevents NULL-deref crashes in the
 * vendor BSP module.
 *
 * The module only *modifies* NULL returns. If find_task_by_vpid()
 * finds a real task, the return value is left untouched.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/pid.h>
#include <linux/version.h>
#include <linux/string.h>
#include <linux/refcount.h>
#include <linux/atomic.h>
#include <linux/ptrace.h>

/* ------------------------------------------------------------------ */
/* Ghost task                                                          */
/* ------------------------------------------------------------------ */

static struct task_struct ghost_task;
static bool ghost_ready __read_mostly = false;

static void init_ghost_task(void)
{
	memcpy(&ghost_task, &init_task, sizeof(struct task_struct));
	strscpy(ghost_task.comm, "ghost-task-sentinel", TASK_COMM_LEN);
	ghost_task.pid  = -1;
	ghost_task.tgid = -1;
	refcount_set(&ghost_task.usage, 1000);
}

/* ------------------------------------------------------------------ */
/* Debug switch & statistics                                           */
/* ------------------------------------------------------------------ */

static bool debug __read_mostly = false;
module_param(debug, bool, 0600);
MODULE_PARM_DESC(debug, "Verbose logging when an intercept hits (root only)");

static atomic64_t intercepted_cnt = ATOMIC64_INIT(0);
static atomic64_t replaced_cnt    = ATOMIC64_INIT(0);

/* ------------------------------------------------------------------ */
/* kretprobe                                                            */
/* ------------------------------------------------------------------ */

struct ghost_data {
	pid_t vnr;
};

static int ghost_entry_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct ghost_data *data = (struct ghost_data *)ri->data;

	data->vnr = (pid_t)regs_get_kernel_argument(regs, 0);
	return 0;
}

static int ghost_ret_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct ghost_data *data = (struct ghost_data *)ri->data;
	struct task_struct *ret = (struct task_struct *)regs_return_value(regs);
	unsigned long caller_ip = (unsigned long)ri->ret_addr;
	struct module *mod;
	char modname[64];
	bool matched = false;

	/* Only care about NULL returns */
	if (ret)
		return 0;

	atomic64_inc(&intercepted_cnt);

	/*
	 * Resolve the caller module while preemption is disabled.
	 * __module_address() requires either preempt_disable() or the
	 * module_mutex. Copy the name out before re-enabling preemption
	 * because struct module could theoretically go away afterwards.
	 */
	preempt_disable();
	mod = __module_address(caller_ip);
	if (mod) {
		strscpy(modname, mod->name, sizeof(modname));
		matched = (strcmp(mod->name, "oplus_bsp_midas") == 0);
	} else {
		strscpy(modname, "(core)", sizeof(modname));
	}
	preempt_enable();

	/* Not our target: stay completely silent */
	if (!matched)
		return 0;

	/* Target hit, but ghost not ready (should not happen after init) */
	if (!smp_load_acquire(&ghost_ready)) {
		pr_warn("[ghost_midas] HIT oplus_bsp_midas pid=%d caller=%pS "
			"but ghost_task NOT ready, left NULL\n",
			data->vnr, (void *)caller_ip);
		return 0;
	}

	/* Rewrite return value */
	regs_set_return_value(regs, (unsigned long)&ghost_task);
	atomic64_inc(&replaced_cnt);

	if (READ_ONCE(debug)) {
		pr_info("[ghost_midas] INTERCEPT pid=%d caller=%pS mod=%s "
			"-> ghost_task (comm=%s pid=%d tgid=%d usage=%d)\n",
			data->vnr, (void *)caller_ip, modname,
			ghost_task.comm, ghost_task.pid, ghost_task.tgid,
			refcount_read(&ghost_task.usage));
	}

	return 0;
}

static struct kretprobe ghost_krp = {
	.kp.symbol_name = "find_task_by_vpid",
	.entry_handler  = ghost_entry_handler,
	.handler        = ghost_ret_handler,
	.data_size      = sizeof(struct ghost_data),
	/*
	 * find_task_by_vpid() is a very hot path. A small maxactive
	 * causes silent misses (nmissed) under load. Use a generous
	 * value; each instance is tiny.
	 */
	.maxactive      = 1024,
};

/* ------------------------------------------------------------------ */
/* Module init / exit                                                   */
/* ------------------------------------------------------------------ */

static int __init ghost_midas_init(void)
{
	int ret;

	init_ghost_task();

	ret = register_kretprobe(&ghost_krp);
	if (ret < 0) {
		pr_err("ghost_midas: register_kretprobe(find_task_by_vpid) "
		       "failed: %d\n", ret);
		pr_err("ghost_midas: the symbol is likely unavailable on this "
		       "kernel/BSP build\n");
		return ret;
	}

	/* Publish ghost_task only after it is fully constructed */
	smp_store_release(&ghost_ready, true);

	pr_info("ghost_midas: installed on find_task_by_vpid "
		"(debug=%d, maxactive=%d)\n",
		READ_ONCE(debug), ghost_krp.maxactive);

	return 0;
}

static void __exit ghost_midas_exit(void)
{
	unregister_kretprobe(&ghost_krp);

	pr_info("ghost_midas: removed. stats: intercepted=%lld replaced=%lld "
		"nmissed=%lu\n",
		atomic64_read(&intercepted_cnt),
		atomic64_read(&replaced_cnt),
		ghost_krp.nmissed);
}

module_init(ghost_midas_init);
module_exit(ghost_midas_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Return ghost task for oplus_bsp_midas on NULL lookup (Linux 5.10)");
MODULE_AUTHOR("lscemm");
