// SPDX-License-Identifier: GPL-2.0
// midas_fix.c - 用 kretprobe 修复 oplus_bsp_midas 在 PID namespace
//              下 find_task_by_vpid 返回 NULL 导致的 strncpy 解引用崩溃
// Target: Android GKI 5.10, no BTF, no kallsyms address dependency

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/pid.h>
#include <linux/uaccess.h>

#define LOG_TAG "midas_fix: "
#define pr_fix(fmt, ...)     pr_info(LOG_TAG fmt, ##__VA_ARGS__)
#define pr_fix_err(fmt, ...) pr_err(LOG_TAG fmt, ##__VA_ARGS__)

/* midas_record_task_times 的地址范围，用于识别调用方 */
static unsigned long midas_start;
static unsigned long midas_end;

/* 每个 CPU 保存 midas_record_task_times 的 p 参数 */
static DEFINE_PER_CPU(struct task_struct *, saved_p);

static struct kprobe   kp_midas;    /* 挂 midas 入口，只保存 p，不跳过 */
static struct kretprobe krp_find;   /* 挂 find_task_by_vpid 返回，修 NULL */
static struct kprobe   kp_strncpy;  /* 兜底：find_task_by_vpid 真被内联时用 */

static bool hooked_midas, hooked_find, hooked_strncpy;

/* =========================================================
 * 反汇编：扫描函数体里是否有 bl <target>
 * ARM64 BL: 100101 imm26，target = pc + (sign_extend(imm26) << 2)
 * ========================================================= */
static bool has_bl_to(unsigned long start, size_t size, unsigned long target)
{
    size_t off;
    for (off = 0; off + 4 <= size; off += 4) {
        u32 insn;
        s64 imm;
        unsigned long tgt;
        if (copy_from_kernel_nofault(&insn, (void *)(start + off), 4))
            return false;
        if ((insn & 0xFC000000) != 0x94000000)
            continue;
        imm = insn & 0x03FFFFFF;
        if (imm & (1 << 25))
            imm |= ~((1LL << 26) - 1);
        tgt = start + off + (imm << 2);
        if (tgt == target)
            return true;
    }
    return false;
}

/* =========================================================
 * midas_record_task_times 入口：保存 p，不改变执行流
 * ARM64 ABI: x0=data x1=cputime x2=p x3=state
 * ========================================================= */
static int midas_pre_handler(struct kprobe *kp, struct pt_regs *regs)
{
    this_cpu_write(saved_p, (struct task_struct *)regs->regs[2]);
    return 0;   /* 返回 0 = 继续执行原函数 */
}

/* =========================================================
 * find_task_by_vpid 入口：记录调用者的返回地址（即 LR）
 * ========================================================= */
static int find_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    *(unsigned long *)ri->data = regs->regs[30];
    return 0;
}

/* =========================================================
 * find_task_by_vpid 返回：只在被 midas 调用且返回 NULL 时修正
 * ========================================================= */
static int find_return(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    unsigned long ret_ip = *(unsigned long *)ri->data;
    struct task_struct *p;

    /* 不是 midas_record_task_times 调用的，一律放过 */
    if (ret_ip < midas_start || ret_ip >= midas_end)
        return 0;

    /* 原函数正常返回了非 NULL，无需修正 */
    if ((struct task_struct *)regs->regs[0] != NULL)
        return 0;

    /* 修正：用 saved_p 替换 NULL；saved_p 在 tick 上下文保证有效 */
    p = this_cpu_read(saved_p);
    regs->regs[0] = (unsigned long)(p ? p : current);

    return 0;
}

/* =========================================================
 * 兜底 strncpy hook：只有 find_task_by_vpid 真被内联时才装
 * 仅当 LR 落在 midas 范围 且 src < PAGE_SIZE（NULL->comm）时修正
 * ========================================================= */
static int strncpy_pre_handler(struct kprobe *kp, struct pt_regs *regs)
{
    unsigned long lr = regs->regs[30];
    struct task_struct *p;

    if (lr < midas_start || lr >= midas_end)
        return 0;
    if (regs->regs[1] >= PAGE_SIZE)
        return 0;

    p = this_cpu_read(saved_p);
    regs->regs[1] = (unsigned long)(p ? p->comm : current->comm);
    return 0;
}

/* =========================================================
 * 模块初始化
 * ========================================================= */
static int __init midas_fix_init(void)
{
    unsigned long find_addr = 0;
    bool find_inlined = false;

    pr_fix("loading...\n");

    /* 1. 挂 midas_record_task_times 的 kprobe（保存 p） */
    kp_midas.symbol_name = "midas_record_task_times";
    kp_midas.pre_handler = midas_pre_handler;
    if (register_kprobe(&kp_midas) != 0) {
        pr_fix_err("midas_record_task_times not found\n");
        return -ENOENT;
    }
    hooked_midas = true;
    midas_start = (unsigned long)kp_midas.addr;
    midas_end   = midas_start + 0x14c;   /* 崩溃栈给出的大小：+0x98/0x14c */
    pr_fix("midas @ %px, range [%px, %px)\n",
           (void *)midas_start, (void *)midas_start, (void *)midas_end);

    /* 2. 解析 find_task_by_vpid 地址（用于内联检测） */
    {
        struct kprobe tmp = { .symbol_name = "find_task_by_vpid" };
        if (register_kprobe(&tmp) == 0) {
            find_addr = (unsigned long)tmp.addr;
            unregister_kprobe(&tmp);
            pr_fix("find_task_by_vpid @ %px\n", (void *)find_addr);

            /* 3. 检测是否被内联 */
            find_inlined = !has_bl_to(midas_start,
                                      midas_end - midas_start,
                                      find_addr);
            pr_fix("find_task_by_vpid inlined into midas: %d\n",
                   find_inlined);
        } else {
            pr_fix_err("find_task_by_vpid not found in kallsyms\n");
        }
    }

    /* 4. 优先：find_task_by_vpid 没被内联 -> 挂 kretprobe */
    if (find_addr && !find_inlined) {
        krp_find.kp.symbol_name = "find_task_by_vpid";
        krp_find.entry_handler  = find_entry;
        krp_find.handler        = find_return;
        krp_find.data_size      = sizeof(unsigned long);

        if (register_kretprobe(&krp_find) == 0) {
            hooked_find = true;
            pr_fix("find_task_by_vpid kretprobe installed\n");
        } else {
            pr_fix_err("register_kretprobe failed\n");
        }
    }

    /* 5. 兜底：find_task_by_vpid 被内联 -> 挂 strncpy */
    if (!hooked_find) {
        kp_strncpy.symbol_name = "strncpy";
        kp_strncpy.pre_handler = strncpy_pre_handler;
        if (register_kprobe(&kp_strncpy) == 0) {
            hooked_strncpy = true;
            pr_fix("strncpy fallback hook installed\n");
        } else {
            pr_fix_err("strncpy hook failed\n");
            goto fail;
        }
    }

    if (!hooked_find && !hooked_strncpy) {
        pr_fix_err("no fix hook installed, aborting\n");
        goto fail;
    }

    pr_fix("loaded OK (find=%d strncpy=%d)\n",
           hooked_find, hooked_strncpy);
    return 0;

fail:
    if (hooked_strncpy) { unregister_kprobe(&kp_strncpy); hooked_strncpy = false; }
    if (hooked_find)    { unregister_kretprobe(&krp_find); hooked_find = false; }
    if (hooked_midas)   { unregister_kprobe(&kp_midas);   hooked_midas = false; }
    return -EIO;
}

static void __exit midas_fix_exit(void)
{
    if (hooked_strncpy) { unregister_kprobe(&kp_strncpy);   hooked_strncpy = false; }
    if (hooked_find)    { unregister_kretprobe(&krp_find);  hooked_find = false; }
    if (hooked_midas)   { unregister_kprobe(&kp_midas);     hooked_midas = false; }
    pr_fix("unloaded\n");
}

module_init(midas_fix_init);
module_exit(midas_fix_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Fix NULL deref in oplus_bsp_midas under PID namespaces");
MODULE_SOFTDEP("pre: oplus_bsp_midas");
