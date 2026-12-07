// SPDX-License-Identifier: GPL-2.0
// midas_fix.c - kretprobe 过渡版
// 已知限制：极端高负载下 find_task_by_vpid 全局 BRK 开销显著，
//           instance 池耗尽时修复可能失效。需配合档位 B 使用。

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/pid.h>

#define LOG_TAG "midas_fix: "
#define pr_fix(fmt, ...)     pr_info(LOG_TAG fmt, ##__VA_ARGS__)
#define pr_fix_err(fmt, ...) pr_err(LOG_TAG fmt, ##__VA_ARGS__)

static unsigned long midas_start;
static unsigned long midas_end;

static struct kretprobe krp_find;
static bool hooked_find;

static int find_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    unsigned long ret_ip = regs->regs[30];

    /* 非 midas 调用，跳过 return_handler（但实例已分配，BRK 开销无法避免） */
    if (ret_ip < midas_start || ret_ip >= midas_end)
        return 1;

    return 0;
}

static int find_return(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    /* 只处理 midas 发起的调用（entry_handler 已过滤，这里再保险一次） */
    unsigned long ret_ip = regs->regs[30];
    if (ret_ip < midas_start || ret_ip >= midas_end)
        return 0;

    /*
     * 返回 NULL 时用 current 替换。
     * 依据：midas_record_task_times 的调用链是
     *   tick_sched_timer (hardirq)
     *     -> account_process_tick(current)
     *       -> midas_record_task_times(current)
     * 所以 p 就是 current，用 current 等价于用 p，语义正确。
     * return_handler 仍在 hardirq 上下文，current 稳定。
     */
    if ((struct task_struct *)regs->regs[0] == NULL)
        regs->regs[0] = (unsigned long)current;

    return 0;
}

static int __init midas_fix_init(void)
{
    struct kprobe tmp = { .symbol_name = "midas_record_task_times" };
    unsigned long find_addr = 0;

    pr_fix("loading...\n");

    /* 1. 定位 midas 函数范围 */
    if (register_kprobe(&tmp) != 0) {
        pr_fix_err("midas_record_task_times not found\n");
        return -ENOENT;
    }
    midas_start = (unsigned long)tmp.addr;
    midas_end   = midas_start + 0x14c;
    unregister_kprobe(&tmp);
    pr_fix("midas @ %px range [%px, %px)\n",
           (void *)midas_start, (void *)midas_start, (void *)midas_end);

    /* 2. 检查 find_task_by_vpid 存在 */
    tmp.symbol_name = "find_task_by_vpid";
    if (register_kprobe(&tmp) == 0) {
        find_addr = (unsigned long)tmp.addr;
        unregister_kprobe(&tmp);
    }
    if (!find_addr) {
        pr_fix_err("find_task_by_vpid not found\n");
        return -ENOENT;
    }
    pr_fix("find_task_by_vpid @ %px\n", (void *)find_addr);

    /* 3. 安装 kretprobe；maxactive 设大降低池耗尽概率 */
    krp_find.kp.symbol_name = "find_task_by_vpid";
    krp_find.entry_handler  = find_entry;
    krp_find.handler        = find_return;
    krp_find.maxactive      = 512;   /* 默认 ~16，放大 32 倍 */
    krp_find.data_size      = 0;

    if (register_kretprobe(&krp_find) != 0) {
        pr_fix_err("register_kretprobe failed\n");
        return -EIO;
    }
    hooked_find = true;
    pr_fix("loaded OK (maxactive=%d, nmissed=%d)\n",
           krp_find.maxactive, krp_find.nmissed);

    return 0;
}

static void __exit midas_fix_exit(void)
{
    if (hooked_find) {
        pr_fix("unload: nmissed=%d\n", krp_find.nmissed);
        unregister_kretprobe(&krp_find);
        hooked_find = false;
    }
    pr_fix("unloaded\n");
}

module_init(midas_fix_init);
module_exit(midas_fix_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Fix NULL deref in oplus_bsp_midas (kretprobe)");
MODULE_SOFTDEP("pre: oplus_bsp_midas");
