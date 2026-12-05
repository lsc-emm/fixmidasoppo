// SPDX-License-Identifier: GPL-2.0
/*
 * midas_fix.c - Return a ghost task for oplus_bsp_midas on NULL lookup
 *
 * Linux 5.10 (arm64 / x86_64)
 *
 * 同时 hook find_task_by_vpid 和 find_get_task_by_vpid。
 * 前者在调用者为 find_get_task_by_vpid 时跳过，避免重复处理；
 * 后者直接匹配 oplus_bsp_midas。这样覆盖 BSP 模块两种常见的取任务方式。
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/pid.h>
#include <linux/string.h>
#include <linux/refcount.h>
#include <linux/atomic.h>
#include <linux/ptrace.h>
#include <linux/kallsyms.h>

/* ------------------------------------------------------------------ */
/* Debug                                                               */
/* ------------------------------------------------------------------ */

static bool debug __read_mostly = false;
module_param(debug, bool, 0600);
MODULE_PARM_DESC(debug, "Verbose logging on intercept");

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
/* Symbol matching                                                     */
/* ------------------------------------------------------------------ */

static char target_module[MODULE_NAME_LEN] = "oplus_bsp_midas";
module_param_string(target_module, target_module, sizeof(target_module), 0600);
MODULE_PARM_DESC(target_module, "Target module name (default: oplus_bsp_midas)");

static bool sym_matches(unsigned long ip, const char *name)
{
	char sym[128];
	int len = sprint_symbol(sym, ip);
	size_t nlen;

	if (len <= 0)
		return false;

	nlen = strlen(name);
	return (strncmp(sym, name, nlen) == 0 && sym[nlen] == '+');
}

static bool caller_is_target(unsigned long ip)
{
	return sym_matches(ip, target_module);
}

/* ------------------------------------------------------------------ */
/* kretprobe data                                                      */
/* ------------------------------------------------------------------ */

struct midas_data {
	pid_t vnr;
};

static int entry_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct midas_data *d = (struct midas_data *)ri->data;
	d->vnr = (pid_t)regs_get_kernel_argument(regs, 0);
	return 0;
}

/* find_task_by_vpid 的返回处理 */
static int vpid_ret_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct midas_data *d = (struct midas_data *)ri->data;
	struct task_struct *ret = (struct task_struct *)regs_return_value(regs);
	unsigned long caller = (unsigned long)ri->ret_addr;

	if (ret)
		return 0;

	/*
	 * 如果调用者是 find_get_task_by_vpid，跳过。
	 * 该函数自己的 kretprobe 会负责把 NULL 替换成 ghost_task。
	 */
	if (sym_matches(caller, "find_get_task_by_vpid"))
		return 0;

	if (!caller_is_target(caller))
		return 0;

	if (!smp_load_acquire(&ghost_ready))
		return 0;

	regs_set_return_value(regs, (unsigned long)&ghost_task);

	if (READ_ONCE(debug))
		pr_info("midas_fix: vpid INTERCEPT pid=%d caller=%pS\n",
			d->vnr, (void *)caller);

	return 0;
}

/* find_get_task_by_vpid 的返回处理 */
static int get_vpid_ret_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct midas_data *d = (struct midas_data *)ri->data;
	struct task_struct *ret = (struct task_struct *)regs_return_value(regs);
	unsigned long caller = (unsigned long)ri->ret_addr;

	if (ret)
		return 0;

	if (!caller_is_target(caller))
		return 0;

	if (!smp_load_acquire(&ghost_ready))
		return 0;

	/*
	 * 注意：find_get_task_by_vpid 的调用者在拿到返回值后会调用
	 * get_task_struct()，这会把 ghost_task.usage 加 1。我们初始
	 * usage 设为 1000，足够抵消后续的 get/put 配对。
	 */
	regs_set_return_value(regs, (unsigned long)&ghost_task);

	if (READ_ONCE(debug))
		pr_info("midas_fix: get_vpid INTERCEPT pid=%d caller=%pS\n",
			d->vnr, (void *)caller);

	return 0;
}

/* ------------------------------------------------------------------ */
/* kretprobe instances                                                 */
/* ------------------------------------------------------------------ */

static struct kretprobe krp_vpid = {
	.kp.symbol_name = "find_task_by_vpid",
	.entry_handler  = entry_handler,
	.handler        = vpid_ret_handler,
	.data_size      = sizeof(struct midas_data),
	.maxactive      = 1024,
};

static struct kretprobe krp_get_vpid = {
	.kp.symbol_name = "find_get_task_by_vpid",
	.entry_handler  = entry_handler,
	.handler        = get_vpid_ret_handler,
	.data_size      = sizeof(struct midas_data),
	.maxactive      = 1024,
};

/* ------------------------------------------------------------------ */
/* Init / exit                                                         */
/* ------------------------------------------------------------------ */

static int __init midas_fix_init(void)
{
	int ret;

	init_ghost_task();

	ret = register_kretprobe(&krp_vpid);
	if (ret < 0) {
		pr_err("midas_fix: register find_task_by_vpid failed: %d\n", ret);
		return ret;
	}

	ret = register_kretprobe(&krp_get_vpid);
	if (ret < 0) {
		pr_err("midas_fix: register find_get_task_by_vpid failed: %d\n", ret);
		unregister_kretprobe(&krp_vpid);
		return ret;
	}

	smp_store_release(&ghost_ready, true);

	pr_info("midas_fix: installed (target=%s debug=%d)\n",
		target_module, READ_ONCE(debug));
	return 0;
}

static void __exit midas_fix_exit(void)
{
	unregister_kretprobe(&krp_get_vpid);
	unregister_kretprobe(&krp_vpid);
	pr_info("midas_fix: removed\n");
}

module_init(midas_fix_init);
module_exit(midas_fix_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Ghost task for target module on NULL PID lookup (Linux 5.10)");
