// oplus_midas_fix.c
// 修复 oplus_bsp_midas 在 cpufreq/irqtime 路径中 strncpy 空指针解引用
// 适用: ARM64, Linux 5.10.x (android12), CONFIG_KPROBES=y
//
// 使用:
//   insmod oplus_midas_fix.ko
//   cat /proc/oplus_midas_stat
//   rmmod oplus_midas_fix
//
// 判定:
//   hit_count 增长 & nmissed 不变   -> 拦截正常
//   hit_count 停滞 & nmissed 增长   -> kprobe 框架跳过 handler，需转 fentry/内核补丁

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/kprobes.h>
#include <linux/ptrace.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/atomic.h>
#include <linux/limits.h>

/*
 * ARM64 ABI: strncpy(dest=x0, src=x1, count=x2)
 * 崩溃现场: src = 0x790 (entry->name 空指针 + 偏移)
 * 内核态合法 src 必然 >= 0xffff...，阈值 0x1000 不会误伤。
 */
#define NULL_SRC_THRESHOLD  0x1000UL
#define MAX_SYMS            2

static const char safe_str[] = "unknown_task";

/* 命中并修补的次数（只在非法 src 时递增，排除正常调用噪声） */
static atomic64_t hit_count = ATOMIC64_INIT(0);

static int __kprobes strncpy_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
    unsigned long src, cnt;

    /* 快速路径：只读比较，不改 regs，不打印，无副作用 */
    src = regs->regs[1];
    if (likely(src >= NULL_SRC_THRESHOLD))
        return 0;

    /* 慢路径：命中非法源地址 */
    cnt = regs->regs[2];

    /*
     * 关键：长度取 min(原 count, safe_str 可拷字节数)，
     * 保证写入量 <= 调用者声明的 count，绝不越界。
     * count == 0 时 min 为 0，strncpy 不写，语义安全。
     */
    regs->regs[1] = (unsigned long)safe_str;
    regs->regs[2] = min_t(unsigned long, cnt, sizeof(safe_str) - 1);

    atomic64_inc(&hit_count);
    pr_err_ratelimited("oplus_midas_fix: patched bad strncpy src=0x%lx cnt=%lu\n",
                       src, cnt);
    return 0;
}

/*
 * 同时挂 strncpy 和 __strncpy：
 * 5.10 开启 FORTIFY 时部分调用点走 __strncpy，单挂 strncpy 可能覆盖不全。
 */
static struct kprobe kps[MAX_SYMS] = {
    { .symbol_name = "strncpy",   .pre_handler = strncpy_pre_handler, },
    { .symbol_name = "__strncpy", .pre_handler = strncpy_pre_handler, },
};

/* ---------------- /proc/oplus_midas_stat ---------------- */

static int midas_stat_show(struct seq_file *m, void *v)
{
    int i;

    seq_printf(m, "oplus_midas_fix statistics\n");
    seq_printf(m, "  hit_count (patched) : %lld\n", atomic64_read(&hit_count));
    seq_printf(m, "\n");

    for (i = 0; i < MAX_SYMS; i++) {
        if (!kps[i].addr)
            continue;
        seq_printf(m, "%s:\n", kps[i].symbol_name);
        seq_printf(m, "  addr     : %px\n", kps[i].addr);
        seq_printf(m, "  nmissed  : %lu\n", kps[i].nmissed);
        seq_printf(m, "\n");
    }

    return 0;
}

static int midas_stat_open(struct inode *inode, struct file *file)
{
    return single_open(file, midas_stat_show, NULL);
}

static const struct proc_ops midas_stat_ops = {
    .proc_open    = midas_stat_open,
    .proc_read    = seq_read,
    .proc_lseek   = seq_lseek,
    .proc_release = single_release,
};

static struct proc_dir_entry *midas_stat_entry;

/* ---------------- init / exit ---------------- */

static int __init oplus_midas_fix_init(void)
{
    int ret, i, registered = 0;

    for (i = 0; i < MAX_SYMS; i++) {
        ret = register_kprobe(&kps[i]);
        if (ret < 0) {
            pr_warn("oplus_midas_fix: %s not available (%d), skipping\n",
                    kps[i].symbol_name, ret);
            kps[i].addr = NULL;
        } else {
            pr_info("oplus_midas_fix: attached to %s @ %px\n",
                    kps[i].symbol_name, kps[i].addr);
            registered++;
        }
    }

    if (!registered) {
        pr_err("oplus_midas_fix: no probe registered, aborting\n");
        return -ENOENT;
    }

    midas_stat_entry = proc_create("oplus_midas_stat", 0444, NULL,
                                   &midas_stat_ops);
    if (!midas_stat_entry)
        pr_warn("oplus_midas_fix: failed to create /proc/oplus_midas_stat\n");

    pr_info("oplus_midas_fix: loaded, %d probe(s) active\n", registered);
    return 0;
}

static void __exit oplus_midas_fix_exit(void)
{
    int i;

    /*
     * 顺序很重要：先移除 proc 入口，确保用户空间不再读取 nmissed，
     * 再注销 kprobe。unregister_kprobe 会同步等待所有 CPU 上正在执行的
     * handler 返回，之后才安全释放模块资源。
     */
    if (midas_stat_entry) {
        proc_remove(midas_stat_entry);
        midas_stat_entry = NULL;
    }

    for (i = 0; i < MAX_SYMS; i++) {
        if (kps[i].addr) {
            unregister_kprobe(&kps[i]);
            kps[i].addr = NULL;
        }
    }

    pr_info("oplus_midas_fix: unloaded\n");
}

module_init(oplus_midas_fix_init);
module_exit(oplus_midas_fix_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Fix oplus_bsp_midas NULL-deref strncpy on ARM64 Linux 5.10");
MODULE_AUTHOR("Kernel Fix");
MODULE_VERSION("1.0");
