// oplus_midas_fix.c
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/kprobes.h>
#include <linux/ptrace.h>
#include <linux/limits.h>

/*
 * ARM64 ABI: strncpy(dest=x0, src=x1, count=x2)
 * 崩溃特征: src = 0x790（空指针 + 偏移），远低于任何合法内核态地址。
 * 内核态 src < 0x1000 本身即为非法，修复它不会误伤合法调用。
 */
#define NULL_SRC_THRESHOLD  0x1000UL

static const char safe_str[] = "unknown_task";

/* 快速路径：仅比较，不修改 regs，不进 printk */
static int __kprobes strncpy_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
    unsigned long src, cnt;

    src = regs->regs[1];
    if (likely(src >= NULL_SRC_THRESHOLD))
        return 0;   /* 正常路径：零副作用 */

    /* 慢路径：仅在命中非法 src 时执行 */
    cnt = regs->regs[2];

    /*
     * 关键修正：长度必须取 min(原 count, safe_str 可拷字节数)，
     * 保证写入量 <= 调用者声明的 count，绝不越界。
     * count == 0 时 min 为 0，strncpy 不写，语义保持安全。
     */
    regs->regs[1] = (unsigned long)safe_str;
    regs->regs[2] = min_t(unsigned long, cnt, sizeof(safe_str) - 1);

    pr_err_ratelimited("oplus_midas_fix: intercepted bad strncpy src=0x%lx cnt=%lu, patched\n",
                       src, cnt);
    return 0;   /* 继续执行 strncpy，使用修补后的参数 */
}

static struct kprobe kp = {
    .symbol_name = "strncpy",
    .pre_handler = strncpy_pre_handler,
};

static int __init oplus_midas_fix_init(void)
{
    int ret;

    ret = register_kprobe(&kp);
    if (ret < 0) {
        /*
         * 拦截失败不能 panic：模块加载失败，系统保持未修复状态，
         * 由用户决定后续动作（换符号/走官方修复）。
         */
        pr_err("oplus_midas_fix: register_kprobe(strncpy) failed: %d\n", ret);
        return ret;
    }

    pr_info("oplus_midas_fix: attached to strncpy @ %px\n", kp.addr);
    return 0;
}

static void __exit oplus_midas_fix_exit(void)
{
    /* 5.10 中 unregister_kprobe 会同步等待所有 CPU 上正在执行的 handler 返回 */
    unregister_kprobe(&kp);
    pr_info("oplus_midas_fix: detached\n");
}

module_init(oplus_midas_fix_init);
module_exit(oplus_midas_fix_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Fix oplus_bsp_midas NULL-deref strncpy on ARM64 5.10");
