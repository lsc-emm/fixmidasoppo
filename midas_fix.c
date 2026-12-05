// SPDX-License-Identifier: GPL-2.0
/*
 * midas_fix.c - Fallback PID lookup to init_pid_ns for oplus_bsp_midas
 *
 * 必须在内核命名空间补丁模块（如 _patchHarmony / droid_lkm）之后加载，
 * 确保本模块的 kretprobe 能最后执行，覆盖其返回结果。
 *
 * 修复逻辑：hook find_task_by_vpid 的返回。若结果为 NULL（因当前进程
 * 处于子 PID namespace），则回退到 init_pid_ns 中再查一次。
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/pid.h>
#include <linux/ptrace.h>
#include <linux/rcupdate.h>

static bool debug __read_mostly = false;
module_param(debug, bool, 0600);
MODULE_PARM_DESC(debug, "Print fallback hits");

struct fix_data {
	pid_t vnr;
};

static int fix_entry_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct fix_data *d = (struct fix_data *)ri->data;

	d->vnr = (pid_t)regs_get_kernel_argument(regs, 0);
	return 0;
}

static int fix_ret_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct fix_data *d = (struct fix_data *)ri->data;
	struct task_struct *ret = (struct task_struct *)regs_return_value(regs);
	struct task_struct *fallback;

	/* 正常找到任务，不干预 */
	if (ret)
		return 0;

	/*
	 * 在 init_pid_ns 中重试。
	 * find_task_by_pid_ns 内部走 IDR 查找，是原子操作，
	 * 可以在 kretprobe 上下文中配合 rcu_read_lock 安全使用。
	 */
	rcu_read_lock();
	fallback = find_task_by_pid_ns(d->vnr, &init_pid_ns);
	rcu_read_unlock();

	if (!fallback)
		return 0;

	regs_set_return_value(regs, (unsigned long)fallback);

	if (READ_ONCE(debug))
		pr_info("midas_fix: fallback pid=%d -> %s\n",
			d->vnr, fallback->comm);

	return 0;
}

static struct kretprobe fix_krp = {
	.kp.symbol_name = "find_task_by_vpid",
	.entry_handler  = fix_entry_handler,
	.handler        = fix_ret_handler,
	.data_size      = sizeof(struct fix_data),
	.maxactive      = 1024,
};

static int __init midas_fix_init(void)
{
	int ret;

	ret = register_kretprobe(&fix_krp);
	if (ret < 0) {
		pr_err("midas_fix: register find_task_by_vpid failed: %d\n", ret);
		return ret;
	}

	pr_info("midas_fix: installed (debug=%d)\n", READ_ONCE(debug));
	return 0;
}

static void __exit midas_fix_exit(void)
{
	unregister_kretprobe(&fix_krp);
	pr_info("midas_fix: removed, nmissed=%lu\n", fix_krp.nmissed);
}

module_init(midas_fix_init);
module_exit(midas_fix_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("一些树外模块导致的问题解决");
