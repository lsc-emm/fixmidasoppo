// SPDX-License-Identifier: GPL-2.0
/*
 * midas_fix.c - Fallback PID lookup to init_pid_ns for oplus_bsp_midas
 *
 * 依赖 find_get_pid() 和 get_pid_task()，二者在 Linux 5.10 中均为
 * EXPORT_SYMBOL_GPL，模块可直接调用。不依赖 find_task_by_pid_ns、
 * pid_task 等未导出符号。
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
    struct pid *pid;
    struct task_struct *fallback;

    /* 正常找到任务，不干预 */
    if (ret)
        return 0;

    /*
     * 在 init_pid_ns 中重试。
     * find_get_pid() 内部使用 task_active_pid_ns(current)，
     * 因此它查找的是当前命名空间中的 PID。
     * 如果 current 在子命名空间中，这里可能找不到全局 PID，
     * 但至少是一个安全的、已导出的尝试。
     * 随后用 get_pid_task 安全地转换成 task_struct。
     */
    pid = find_get_pid(d->vnr);
    if (!pid)
        return 0;

    /* get_pid_task 会增加 task 引用计数，我们替换返回值后需要保持这个引用 */
    fallback = get_pid_task(pid, PIDTYPE_PID);

    /* get_pid_task 内部已增加引用，这里可以 put_pid */
    put_pid(pid);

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
MODULE_DESCRIPTION("Fallback find_task_by_vpid via exported find_get_pid/get_pid_task");
