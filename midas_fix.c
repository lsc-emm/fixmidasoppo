// SPDX-License-Identifier: GPL-2.0
/*
 * midas_fix.c - Return ghost task for oplus_bsp_midas on NULL PID lookup
 *
 * Linux 5.10 (arm64 / x86_64)
 *
 * 用 find_module() 定位目标模块的核心地址范围（mod->core_layout），
 * 比 sprint_symbol() 可靠——后者在裁剪过 kallsyms 的厂商内核上
 * 可能返回原始地址而非 "module+offset" 字符串。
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
/* Target module address range                                         */
/* ------------------------------------------------------------------ */

static char target_module[MODULE_NAME_LEN] = "oplus_bsp_midas";
module_param_string(target_module, target_module, sizeof(target_module), 0600);
MODULE_PARM_DESC(target_module, "Target module name (default: oplus_bsp_midas)");

static unsigned long target_base __read_mostly;
static unsigned long target_end  __read_mostly;

/*
 * 用 find_module() 解析目标模块的核心代码段范围。
 * find_module() 内部加 module_mutex，返回值在本函数内使用是安全的
 * （oplus_bsp_midas 是长期加载的厂商模块，init 期间不会并发卸载）。
 */
static int resolve_target_range(void)
{
	struct module *mod;
	unsigned long base = 0, size = 0;

	mod = find_module(target_module);
	if (mod && mod->core_layout.base) {
		base = (unsigned long)mod->core_layout.base;
		size = mod->core_layout.size;
	}

	if (!base || !size) {
		pr_info("midas_fix: '%s' not found at init\n", target_module);
		return -ENOENT;
	}

	WRITE_ONCE(target_base, base);
	WRITE_ONCE(target_end,  base + size);
	pr_info("midas_fix: resolved '%s' [%#lx - %#lx]\n",
		target_module, base, base + size);
	return 0;
}

static bool caller_is_target(unsigned long ip)
{
	unsigned long base = READ_ONCE(target_base);
	unsigned long end  = READ_ONCE(target_end);

	if (!base || !end)
		return false;
	return (ip >= base && ip < end);
}

/* ------------------------------------------------------------------ */
/* kretprobe                                                           */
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

static int common_ret_handler(struct kretprobe_instance *ri,
			      struct pt_regs *regs, const char *tag)
{
	struct midas_data *d = (struct midas_data *)ri->data;
	struct task_struct *ret = (struct task_struct *)regs_return_value(regs);
	unsigned long caller = (unsigned long)ri->ret_addr;

	/* 只关心 NULL 返回 */
	if (ret)
		return 0;

	/* 延迟解析：init 时目标模块尚未加载时，首次拦截再试一次 */
	if (!READ_ONCE(target_base)) {
		if (resolve_target_range() != 0)
			return 0;
	}

	if (!caller_is_target(caller))
		return 0;

	if (!smp_load_acquire(&ghost_ready))
		return 0;

	regs_set_return_value(regs, (unsigned long)&ghost_task);

	if (READ_ONCE(debug))
		pr_info("midas_fix: %s INTERCEPT pid=%d caller=%pS\n",
			tag, d->vnr, (void *)caller);

	return 0;
}

static int vpid_ret_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	return common_ret_handler(ri, regs, "vpid");
}

static int get_vpid_ret_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	return common_ret_handler(ri, regs, "get_vpid");
}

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
	resolve_target_range();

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
