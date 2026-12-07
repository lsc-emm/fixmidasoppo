// SPDX-License-Identifier: GPL-2.0
// midas_fix.c - 修复 oplus_bsp_midas 的 strncpy(NULL->comm) 崩溃
//
// 崩溃链：
//   tick -> account_process_tick(p)
//     -> cpufreq_acct_update_power(p)
//       -> midas_record_task_times(p)
//         -> task_tgid_nr(p)                      // idle/跨ns 时返回 0
//           -> find_task_by_vpid(tgid)             // tgid=0 必返回 NULL
//             -> strncpy(name, task->comm, 16)     // task=NULL+0x790 崩溃
//
// 双防线：
//   [Hook 1] midas_record_task_times 入口：
//     - p 非法 / tgid==0 / 跨 pid namespace -> 跳过整个函数
//   [Hook 2] strncpy + strncpy.cfi_jt 入口：
//     - src < PAGE_SIZE（NULL+0x790 指纹）-> 替换为 current->comm
//     这是最终兜底，覆盖所有 find_task_by_vpid 返回 NULL 的路径

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/pid.h>
#include <linux/string.h>
#include <linux/atomic.h>

#define LOG_TAG "midas_fix: "
#define pr_fix(fmt, ...)     pr_info(LOG_TAG fmt, ##__VA_ARGS__)
#define pr_fix_err(fmt, ...) pr_err(LOG_TAG fmt, ##__VA_ARGS__)

#define PAGE_SIZE_4K    0x1000UL
#define KERNEL_ADDR_MIN 0xffff000000000000UL

/* ===== 诊断计数器 ===== */
static atomic64_t stat_record_calls = ATOMIC64_INIT(0);
static atomic64_t stat_skip_bad_p   = ATOMIC64_INIT(0);
static atomic64_t stat_skip_idle    = ATOMIC64_INIT(0);
static atomic64_t stat_skip_ns      = ATOMIC64_INIT(0);
static atomic64_t stat_sc_calls     = ATOMIC64_INIT(0);
static atomic64_t stat_sc_fixed     = ATOMIC64_INIT(0);
static unsigned long first_fix_lr;
static unsigned long first_fix_src;

/* =========================================================
 * [Hook 1] midas_record_task_times 入口
 * ========================================================= */
static int record_pre_handler(struct kprobe *kp, struct pt_regs *regs)
{
    struct task_struct *p = (struct task_struct *)regs->regs[2];
    pid_t tgid;

    atomic64_inc(&stat_record_calls);

    /* p 非法 */
    if (!p || (unsigned long)p < KERNEL_ADDR_MIN) {
        atomic64_inc(&stat_skip_bad_p);
        regs->pc = regs->regs[30];
        return 1;
    }

    /* idle 进程（tgid=0）会走 account_system_time -> 崩 */
    tgid = task_tgid_nr(p);
    if (tgid == 0) {
        atomic64_inc(&stat_skip_idle);
        regs->pc = regs->regs[30];
        return 1;
    }

    /* 跨 pid namespace 时 find_task_by_vpid 可能失败 */
    if (task_active_pid_ns(p) != task_active_pid_ns(current)) {
        atomic64_inc(&stat_skip_ns);
        regs->pc = regs->regs[30];
        return 1;
    }

    /* 安全，让原函数继续（strncpy hook 做最终兜底） */
    return 0;
}

/* =========================================================
 * [Hook 2] strncpy / strncpy.cfi_jt 入口
 * src < PAGE_SIZE 时，必是 task->comm 的 NULL 解引用（0x790）
 * ========================================================= */
static int strncpy_pre_handler(struct kprobe *kp, struct pt_regs *regs)
{
    unsigned long src = regs->regs[1];
    unsigned long lr  = regs->regs[30];

    atomic64_inc(&stat_sc_calls);

    /* 快速路径：99.99%+ 调用直接返回 */
    if (likely(src >= PAGE_SIZE_4K))
        return 0;

    /* 慢速路径：src 是 NULL 附近，原函数即将崩溃 */
    atomic64_inc(&stat_sc_fixed);
    if (!READ_ONCE(first_fix_lr)) {
        WRITE_ONCE(first_fix_lr, lr);
        WRITE_ONCE(first_fix_src, src);
    }

    /* 用 current->comm 兜底：合法字符串，strncpy 安全完成 */
    regs->regs[1] = (unsigned long)current->comm;
    return 0;
}

/* ===== kprobe 实例 ===== */
static struct kprobe kp_record __used;
static struct kprobe kp_sc     __used;
static struct kprobe kp_sc_jt  __used;
static bool hooked_record, hooked_sc, hooked_sc_jt;

/* =========================================================
 * 模块初始化
 * ========================================================= */
static int __init midas_fix_init(void)
{
    int ret;

    pr_fix("loading...\n");

    /* 1. hook midas_record_task_times（第一道防线） */
    kp_record.symbol_name = "midas_record_task_times";
    kp_record.pre_handler = record_pre_handler;
    ret = register_kprobe(&kp_record);
    if (ret == 0) {
        hooked_record = true;
        pr_fix("hooked midas_record_task_times @ %px\n", kp_record.addr);
    } else {
        pr_fix_err("midas_record_task_times hook failed ret=%d\n", ret);
    }

    /* 2. hook strncpy 本体 */
    kp_sc.symbol_name = "strncpy";
    kp_sc.pre_handler = strncpy_pre_handler;
    ret = register_kprobe(&kp_sc);
    if (ret == 0) {
        hooked_sc = true;
        pr_fix("hooked strncpy @ %px\n", kp_sc.addr);
    } else {
        pr_fix_err("strncpy hook failed ret=%d\n", ret);
    }

    /* 3. hook strncpy.cfi_jt（CFI 间接调用路径） */
    kp_sc_jt.symbol_name = "strncpy.cfi_jt";
    kp_sc_jt.pre_handler = strncpy_pre_handler;
    ret = register_kprobe(&kp_sc_jt);
    if (ret == 0) {
        hooked_sc_jt = true;
        if (hooked_sc && kp_sc_jt.addr == kp_sc.addr)
            pr_fix("strncpy.cfi_jt same addr as strncpy (%px), "
                   "single hook covers both\n", kp_sc_jt.addr);
        else
            pr_fix("hooked strncpy.cfi_jt @ %px\n", kp_sc_jt.addr);
    } else if (hooked_sc) {
        pr_fix("strncpy.cfi_jt hook skipped ret=%d\n", ret);
    }

    /* 至少需要 strncpy hook 才能保证安全 */
    if (!hooked_sc && !hooked_sc_jt) {
        pr_fix_err("strncpy hook failed, cannot guarantee safety\n");
        if (hooked_record) {
            unregister_kprobe(&kp_record);
            hooked_record = false;
        }
        return -EIO;
    }

    pr_fix("loaded OK (record=%d sc=%d sc_jt=%d)\n",
           hooked_record, hooked_sc, hooked_sc_jt);
    return 0;
}

static void __exit midas_fix_exit(void)
{
    if (hooked_sc_jt) {
        unregister_kprobe(&kp_sc_jt);
        hooked_sc_jt = false;
    }
    if (hooked_sc) {
        unregister_kprobe(&kp_sc);
        hooked_sc = false;
    }
    if (hooked_record) {
        unregister_kprobe(&kp_record);
        hooked_record = false;
    }

    pr_fix("stats: record=%lld skip_bad_p=%lld skip_idle=%lld "
           "skip_ns=%lld sc_calls=%lld sc_fixed=%lld\n",
           (long long)atomic64_read(&stat_record_calls),
           (long long)atomic64_read(&stat_skip_bad_p),
           (long long)atomic64_read(&stat_skip_idle),
           (long long)atomic64_read(&stat_skip_ns),
           (long long)atomic64_read(&stat_sc_calls),
           (long long)atomic64_read(&stat_sc_fixed));

    if (READ_ONCE(first_fix_lr))
        pr_fix("first fix: lr=%px src=0x%lx\n",
               (void *)READ_ONCE(first_fix_lr),
               READ_ONCE(first_fix_src));

    pr_fix("unloaded\n");
}

module_init(midas_fix_init);
module_exit(midas_fix_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Fix NULL deref in oplus_bsp_midas");
MODULE_SOFTDEP("pre: oplus_bsp_midas");
