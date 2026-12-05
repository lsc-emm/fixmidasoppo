// SPDX-License-Identifier: GPL-2.0
/*
 * midas_fix.c - Return a ghost task for oplus_bsp_midas on NULL lookup
 *
 * Linux 5.10 (arm64 / x86_64)
 *
 * 两种识别调用者的方案（可共存，手动参数优先）：
 *
 *   方案 A（手动）：insmod ghost_midas.ko target_base=0x... target_size=...
 *
 *   方案 B（自动）：默认自动遍历 modules 链表查找 oplus_bsp_midas，
 *                  读取其 module_core / core_size 作为地址范围。
 *                  若模块在 ghost_midas 之后才加载，可设置
 *                  auto_resolve=1，在首次拦截时重试解析。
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
#include <linux/list.h>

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
/* 目标模块解析：手动参数 + 自动遍历 modules 链表                        */
/* ------------------------------------------------------------------ */

static char target_module[MODULE_NAME_LEN] = "oplus_bsp_midas";
module_param_string(target_module, target_module, sizeof(target_module), 0600);
MODULE_PARM_DESC(target_module, "Module name to match (default: oplus_bsp_midas)");

static unsigned long target_base;
module_param(target_base, ulong, 0600);
MODULE_PARM_DESC(target_base, "Manual base address of target module (optional)");

static unsigned long target_size;
module_param(target_size, ulong, 0600);
MODULE_PARM_DESC(target_size, "Manual size of target module (optional)");

static bool auto_resolve;
module_param(auto_resolve, bool, 0600);
MODULE_PARM_DESC(auto_resolve,
		 "Retry auto-resolution on first intercept if init-time lookup failed");

/* 解析结果：均为 0 表示尚未解析成功 */
static unsigned long target_start __read_mostly;
static unsigned long target_end   __read_mostly;

/*
 * 自动解析：在持有 preempt_disable()（或 module_mutex）的前提下，
 * 遍历 modules 链表，找到目标模块并读取其核心地址范围。
 *
 * modules 链表本身在内核中始终可访问，无需依赖 find_module 的导出状态。
 */
static int auto_resolve_target(void)
{
	struct module *mod;
	bool found = false;
	unsigned long start = 0, size = 0;

	preempt_disable();
	list_for_each_entry_rcu(mod, &modules, list) {
		if (mod->state == MODULE_STATE_UNFORMED)
			continue;
		if (strcmp(mod->name, target_module) != 0)
			continue;

		start = (unsigned long)mod->module_core;
		size  = mod->core_size;
		found = true;
		break;
	}
	preempt_enable();

	if (!found || !start || !size) {
		pr_info("ghost_midas: auto-resolve failed for '%s' (not loaded?)\n",
			target_module);
		return -ENOENT;
	}

	WRITE_ONCE(target_start, start);
	WRITE_ONCE(target_end, start + size);
	pr_info("ghost_midas: auto-resolved '%s' [%#lx - %#lx]\n",
		target_module, target_start, target_end);
	return 0;
}

/*
 * 统一的解析入口：
 *   1. 若用户通过参数手动提供了 base/size，直接使用，不自动查找。
 *   2. 否则尝试自动遍历 modules 链表。
 */
static int resolve_target(void)
{
	/* 方案 A：手动参数优先 */
	if (target_base && target_size) {
		WRITE_ONCE(target_start, target_base);
		WRITE_ONCE(target_end, target_base + target_size);
		pr_info("ghost_midas: using manual range [%#lx - %#lx]\n",
			target_start, target_end);
		return 0;
	}
	if (target_base || target_size) {
		pr_warn("ghost_midas: target_base and target_size must both be set; "
			"falling back to auto-resolve\n");
	}

	/* 方案 B：自动遍历 modules */
	return auto_resolve_target();
}

static bool caller_is_target(unsigned long caller_ip)
{
	unsigned long start = READ_ONCE(target_start);
	unsigned long end   = READ_ONCE(target_end);

	if (!start || !end)
		return false;
	return (caller_ip >= start && caller_ip < end);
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
/* kretprobe                                                           */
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

	/* 只关心 NULL 返回 */
	if (ret)
		return 0;

	atomic64_inc(&intercepted_cnt);

	/*
	 * 如果目标范围尚未解析，且用户开启了 auto_resolve，
	 * 在首次拦截时重试一次（目标模块可能晚于 ghost_midas 加载）。
	 */
	if (!READ_ONCE(target_start) && READ_ONCE(auto_resolve)) {
		if (resolve_target() != 0)
			return 0; /* 仍解析失败，保持静默 */
	}

	if (!caller_is_target(caller_ip))
		return 0;

	if (!smp_load_acquire(&ghost_ready)) {
		pr_warn("ghost_midas: HIT target module pid=%d but ghost not ready\n",
			data->vnr);
		return 0;
	}

	regs_set_return_value(regs, (unsigned long)&ghost_task);
	atomic64_inc(&replaced_cnt);

	if (READ_ONCE(debug)) {
		pr_info("ghost_midas: INTERCEPT pid=%d caller=%pS "
			"-> ghost_task (comm=%s pid=%d tgid=%d usage=%d)\n",
			data->vnr, (void *)caller_ip,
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
	.maxactive      = 1024,
};

/* ------------------------------------------------------------------ */
/* Module init / exit                                                  */
/* ------------------------------------------------------------------ */

static int __init ghost_midas_init(void)
{
	int ret;

	init_ghost_task();

	/*
	 * 先解析目标范围。即使解析失败，kretprobe 仍然安装；
	 * 若 auto_resolve=1，后续拦截会重试。
	 */
	resolve_target();

	ret = register_kretprobe(&ghost_krp);
	if (ret < 0) {
		pr_err("ghost_midas: register_kretprobe(find_task_by_vpid) "
		       "failed: %d\n", ret);
		return ret;
	}

	smp_store_release(&ghost_ready, true);

	pr_info("ghost_midas: installed on find_task_by_vpid "
		"(target=%s range=[%#lx-%#lx] debug=%d auto_resolve=%d)\n",
		target_module, READ_ONCE(target_start), READ_ONCE(target_end),
		READ_ONCE(debug), READ_ONCE(auto_resolve));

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
MODULE_DESCRIPTION("Ghost task for target module on NULL find_task_by_vpid (Linux 5.10)");
