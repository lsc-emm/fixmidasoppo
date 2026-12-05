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
 *   方案 B（自动）：默认开启。通过 sprint_symbol() 将调用者地址解析为
 *                  符号字符串，若以 "oplus_bsp_midas+" 开头则判定命中。
 *                  此方案不依赖 modules 链表、__module_address 等
 *                  未导出符号，兼容性更好。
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
#include <linux/kallsyms.h> /* sprint_symbol */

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
/* 目标模块识别：手动参数 + sprint_symbol 自动解析                      */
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

/* 手动模式下的地址范围，自动模式下为 0 */
static unsigned long target_start __read_mostly;
static unsigned long target_end   __read_mostly;

static bool caller_is_target(unsigned long caller_ip)
{
	/* 方案 A：手动模式优先 */
	unsigned long start = READ_ONCE(target_start);
	unsigned long end   = READ_ONCE(target_end);
	if (start && end)
		return (caller_ip >= start && caller_ip < end);

	/* 方案 B：自动模式，使用 sprint_symbol 解析符号名 */
	{
		char sym[128];
		int len = sprint_symbol(sym, caller_ip);
		if (len <= 0)
			return false;

		/* sprint_symbol 输出格式形如 "oplus_bsp_midas+0x1a4/0x2f0" */
		if (strncmp(sym, target_module, strlen(target_module)) == 0 &&
		    sym[strlen(target_module)] == '+') {
			if (READ_ONCE(debug))
				pr_info("ghost_midas: auto-match by symbol: %s\n", sym);
			return true;
		}
	}
	return false;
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

	/* 手动模式：若提供了 base 和 size，则直接使用 */
	if (target_base && target_size) {
		WRITE_ONCE(target_start, target_base);
		WRITE_ONCE(target_end, target_base + target_size);
		pr_info("ghost_midas: using manual range [%#lx - %#lx]\n",
			target_start, target_end);
	} else if (target_base || target_size) {
		pr_warn("ghost_midas: target_base and target_size must both be set; "
			"falling back to auto-detect\n");
	}

	ret = register_kretprobe(&ghost_krp);
	if (ret < 0) {
		pr_err("ghost_midas: register_kretprobe(find_task_by_vpid) "
		       "failed: %d\n", ret);
		return ret;
	}

	smp_store_release(&ghost_ready, true);

	pr_info("ghost_midas: installed on find_task_by_vpid "
		"(target=%s mode=%s debug=%d)\n",
		target_module,
		(target_start ? "manual" : "auto"),
		READ_ONCE(debug));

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
