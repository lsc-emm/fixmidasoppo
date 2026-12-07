// SPDX-License-Identifier: GPL-2.0
// midas_fix.c - 修复 oplus_bsp_midas 在 PID namespace 下的 NULL 解引用
// Target: Android GKI 5.10, no BTF, kprobe-based, 符号缺失时走反汇编提取

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/pid.h>
#include <linux/spinlock.h>
#include <linux/rcupdate.h>
#include <linux/list.h>
#include <linux/uidgid.h>
#include <linux/cred.h>
#include <linux/user_namespace.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>

#define LOG_TAG "midas_fix: "
#define pr_fix(fmt, ...)     pr_info(LOG_TAG fmt, ##__VA_ARGS__)
#define pr_fix_err(fmt, ...) pr_err(LOG_TAG fmt, ##__VA_ARGS__)

/* ===== 从原模块调用代码反推的结构体定义（ABI 必须一致） ===== */
#define TYPE_PROCESS   0
#define TYPE_APP       1
#define ID_UID         0
#define ID_PID         1
#define ID_TGID        2
#define NAME_SLOTS     3
#define ENTRY_MAX      64
#define POOL_BUF_MAX   8
#define TIME_STATE_MAX 4
#ifndef TASK_COMM_LEN
#define TASK_COMM_LEN  16
#endif

struct entry {
    unsigned int type;
    unsigned int id[NAME_SLOTS];
    char         name[NAME_SLOTS][TASK_COMM_LEN];
    u64          time_in_state[TIME_STATE_MAX];
};

struct cpu_mmap_data {
    unsigned int cnt;
    struct entry entrys[ENTRY_MAX];
};

struct cpu_mmap_pool {
    struct cpu_mmap_data buf[POOL_BUF_MAX];
};

struct midas_priv_info {
    struct list_head list;
    spinlock_t       lock;
    bool             removing;
    void            *mmap_addr;
    int              type;
    unsigned int     avail;
};

#define MMAP_CPU 0

/* ===== 全局状态 ===== */
static struct list_head *(*fn_get_user_list)(void);
static spinlock_t       *(*fn_get_user_lock)(void);
static void              (*fn_query_pid_name)(struct task_struct *, char *);

static unsigned long extracted_list_addr;
static unsigned long extracted_lock_addr;
static bool use_extracted;

static struct kprobe kp_body __used;
static struct kprobe kp_jt __used;
static bool hooked_body, hooked_jt;

/* =========================================================
 * 辅助：安全读取内核内存
 * ========================================================= */
static inline int safe_read(void *dst, const void *src, size_t n)
{
    return copy_from_kernel_nofault(dst, src, n);
}

/* =========================================================
 * 符号解析：register_kprobe 内部走 kallsyms_lookup_name，
 * 绕过 /proc/kallsyms 地址被 kptr_restrict 清零的问题
 * ========================================================= */
static unsigned long resolve_symbol(const char *name)
{
    struct kprobe kp = { .symbol_name = name };
    unsigned long addr = 0;
    if (register_kprobe(&kp) == 0) {
        addr = (unsigned long)kp.addr;
        unregister_kprobe(&kp);
    }
    return addr;
}

static unsigned long resolve_symbol_multi(const char **names, int n)
{
    int i;
    for (i = 0; i < n; i++) {
        unsigned long a = resolve_symbol(names[i]);
        if (a) return a;
    }
    return 0;
}

/* =========================================================
 * ARM64 指令解码：从函数体中提取 adrp+add 对
 *   ADRP:  op=1 immlo(2) 10000 immhi(19) Rd(5)
 *   ADD Xd, Xn, #imm12:  sf=1 op=0 S=0 100010 sh=0 imm12 Rn Rd
 * ========================================================= */
static int extract_adrp_add_pairs(unsigned long func_addr, int max_insns,
                                  unsigned long *targets, int max_targets)
{
    u32 insn1, insn2;
    u32 rd1, rd2, rn2;
    s64 imm_adrp, imm_add;
    unsigned long pc, base, target;
    int i, n = 0;

    for (i = 0; i < max_insns - 1 && n < max_targets; i++) {
        pc = func_addr + (unsigned long)i * 4;
        if (safe_read(&insn1, (void *)pc, 4)) break;
        if (safe_read(&insn2, (void *)(pc + 4), 4)) break;

        /* ADRP: bit31=1, bits[28:24]=10000 */
        if ((insn1 & 0x9F000000) != 0x90000000) continue;

        rd1 = insn1 & 0x1F;
        imm_adrp = ((s64)((insn1 >> 5) & 0x7FFFF) << 2) |
                   ((insn1 >> 29) & 0x3);
        if (imm_adrp & (1LL << 20))
            imm_adrp |= ~((1LL << 21) - 1);     /* 符号扩展到 64-bit */
        base = (pc & ~0xFFFULL) + (imm_adrp << 12);

        /* ADD Xd, Xn, #imm12（sf=1, op=0, S=0, sh=0） */
        if ((insn2 & 0xFFC00000) != 0x91000000) continue;

        rd2 = insn2 & 0x1F;
        rn2 = (insn2 >> 5) & 0x1F;
        if (rd2 != rd1 || rn2 != rd1) continue;

        imm_add = (insn2 >> 10) & 0xFFF;
        target  = base + imm_add;
        targets[n++] = target;
    }
    return n;
}

/* =========================================================
 * 验证一个地址是否为 struct list_head
 *   空链表: next == prev == head
 *   非空:   next->prev == head && prev->next == head
 * ========================================================= */
static bool validate_list_head(unsigned long addr)
{
    unsigned long next, prev, tmp;

    if (!addr || (addr & 0x7)) return false;
    if (safe_read(&next, (void *)addr, 8))       return false;
    if (safe_read(&prev, (void *)(addr + 8), 8)) return false;

    if (next == addr && prev == addr)
        return true;                 /* 空链表，最强特征 */

    if ((next & 0x7) || (prev & 0x7))
        return false;
    if (safe_read(&tmp, (void *)(next + 8), 8) || tmp != addr)
        return false;
    if (safe_read(&tmp, (void *)prev, 8) || tmp != addr)
        return false;
    return true;
}

static bool is_module_addr(unsigned long addr, unsigned long sample)
{
    return addr && ((addr >> 24) == (sample >> 24));
}

/* =========================================================
 * 安全实现：完全等价于原 update_entry_locked，修三处缺陷
 * ========================================================= */
static noinline void safe_update_entry_locked(uid_t uid, struct task_struct *p,
                                              u64 cputime, unsigned int state,
                                              struct cpu_mmap_data *buf,
                                              unsigned int type)
{
    unsigned int id_cnt, index, id;
    struct task_struct *task = NULL;
    int i;

    if (!buf || !p) return;
    if (state >= TIME_STATE_MAX) return;

    id_cnt = buf->cnt;
    if (id_cnt > ENTRY_MAX) id_cnt = ENTRY_MAX;

    index = (type == TYPE_PROCESS) ? ID_PID : ID_UID;
    id    = (type == TYPE_PROCESS) ? task_pid_nr(p) : uid;

    for (i = 0; i < id_cnt; i++) {
        if (buf->entrys[i].type == type &&
            buf->entrys[i].id[index] == id) {
            if ((type == TYPE_PROCESS && buf->entrys[i].id[ID_UID] == uid) ||
                (type == TYPE_APP)) {
                buf->entrys[i].time_in_state[state] +=
                    DIV_ROUND_CLOSEST(cputime, NSEC_PER_MSEC);
                return;
            }
        }
    }
    if (i >= ENTRY_MAX) return;

    buf->entrys[i].id[ID_UID] = uid;
    buf->entrys[i].type       = type;

    if (type == TYPE_PROCESS) {
        buf->entrys[i].id[ID_PID]  = task_pid_nr(p);
        buf->entrys[i].id[ID_TGID] = task_tgid_nr(p);

        if (fn_query_pid_name) {
            fn_query_pid_name(p, buf->entrys[i].name[ID_PID]);
        } else {
            strncpy(buf->entrys[i].name[ID_PID], p->comm, TASK_COMM_LEN - 1);
            buf->entrys[i].name[ID_PID][TASK_COMM_LEN - 1] = '\0';
        }

        /* 修复 1：兄弟 namespace 下 task_tgid_nr 返回 0，直接跳过 */
        if (buf->entrys[i].id[ID_TGID] != 0) {
            rcu_read_lock();
            task = find_task_by_vpid(buf->entrys[i].id[ID_TGID]);
            if (task) {
                /* 修复 2：strncpy 在 RCU 临界区内 */
                strncpy(buf->entrys[i].name[ID_TGID],
                        task->comm, TASK_COMM_LEN - 1);
                buf->entrys[i].name[ID_TGID][TASK_COMM_LEN - 1] = '\0';
            }
            rcu_read_unlock();
        }

        /* 修复 3：task == NULL 时用 p->comm 兜底 */
        if (!task) {
            strncpy(buf->entrys[i].name[ID_TGID],
                    p->comm, TASK_COMM_LEN - 1);
            buf->entrys[i].name[ID_TGID][TASK_COMM_LEN - 1] = '\0';
        }
    }

    buf->entrys[i].time_in_state[state] +=
        DIV_ROUND_CLOSEST(cputime, NSEC_PER_MSEC);
    buf->cnt = ((id_cnt + 1) > ENTRY_MAX) ? ENTRY_MAX : (id_cnt + 1);
}

static inline struct list_head *get_head(void)
{
    if (use_extracted)  return (struct list_head *)extracted_list_addr;
    if (fn_get_user_list) return fn_get_user_list();
    return NULL;
}

static inline spinlock_t *get_lock(void)
{
    if (use_extracted)  return (spinlock_t *)extracted_lock_addr;
    if (fn_get_user_lock) return fn_get_user_lock();
    return NULL;
}

static noinline void safe_midas_record_task_times(void *data, u64 cputime,
                                                  struct task_struct *p,
                                                  unsigned int state)
{
    unsigned long flags, user_flags;
    struct midas_priv_info *info;
    struct list_head *head;
    spinlock_t *user_lock;
    struct cpu_mmap_pool *pool;
    uid_t uid;
    unsigned int avail;

    (void)data;
    if (!p) return;

    head      = get_head();
    user_lock = get_lock();
    if (!head || !user_lock) return;

    uid = from_kuid_munged(current_user_ns(), task_uid(p));

    spin_lock_irqsave(user_lock, user_flags);
    list_for_each_entry(info, head, list) {
        if (!info) continue;

        spin_lock_irqsave(&info->lock, flags);
        if (info->removing || !info->mmap_addr || info->type != MMAP_CPU) {
            spin_unlock_irqrestore(&info->lock, flags);
            continue;
        }
        avail = info->avail;
        if (avail >= POOL_BUF_MAX) {
            spin_unlock_irqrestore(&info->lock, flags);
            continue;
        }
        pool = (struct cpu_mmap_pool *)info->mmap_addr;
        if (!pool) {
            spin_unlock_irqrestore(&info->lock, flags);
            continue;
        }

        safe_update_entry_locked(uid, p, cputime, state,
                                 &pool->buf[avail], TYPE_APP);
        safe_update_entry_locked(uid, p, cputime, state,
                                 &pool->buf[avail], TYPE_PROCESS);

        spin_unlock_irqrestore(&info->lock, flags);
    }
    spin_unlock_irqrestore(user_lock, user_flags);
}

/* =========================================================
 * kprobe pre_handler：执行安全实现后跳过原函数
 * ARM64 ABI: x0=data x1=cputime x2=p x3=state
 * ========================================================= */
static int midas_pre_handler(struct kprobe *kp, struct pt_regs *regs)
{
    safe_midas_record_task_times(
        (void *)regs->regs[0],
        (u64)regs->regs[1],
        (struct task_struct *)regs->regs[2],
        (unsigned int)regs->regs[3]);
    regs->pc = regs->regs[30];   /* 等价于函数立即返回 */
    return 1;
}

/* =========================================================
 * init：先符号，再反汇编
 * ========================================================= */
static int __init midas_fix_init(void)
{
    static const char *list_names[] = {
        "get_user_list", "oplus_get_user_list",
        "midas_get_user_list", "oplus_midas_get_user_list"
    };
    static const char *lock_names[] = {
        "get_user_lock", "oplus_get_user_lock",
        "midas_get_user_lock", "oplus_midas_get_user_lock"
    };
    static const char *name_names[] = {
        "query_pid_name", "oplus_query_pid_name",
        "midas_query_pid_name", "oplus_midas_query_pid_name"
    };
    unsigned long targets[16];
    int n, i, j;

    pr_fix("loading...\n");

    /* 1. 先注册 body kprobe（后续反汇编需要 kp_body.addr） */
    kp_body.symbol_name = "midas_record_task_times";
    kp_body.pre_handler = midas_pre_handler;
    if (register_kprobe(&kp_body) != 0) {
        pr_fix_err("body kprobe failed, midas not loaded?\n");
        return -ENOENT;
    }
    hooked_body = true;
    pr_fix("body @ %px\n", kp_body.addr);

    /* 2. 尝试符号解析 */
    fn_get_user_list  = (void *)resolve_symbol_multi(list_names,
                                                     ARRAY_SIZE(list_names));
    fn_get_user_lock  = (void *)resolve_symbol_multi(lock_names,
                                                     ARRAY_SIZE(lock_names));
    fn_query_pid_name = (void *)resolve_symbol_multi(name_names,
                                                     ARRAY_SIZE(name_names));
    pr_fix("symbols: list=%px lock=%px name=%px\n",
           fn_get_user_list, fn_get_user_lock, fn_query_pid_name);

    /* 3. 符号缺失 → 反汇编提取 */
    if (!fn_get_user_list || !fn_get_user_lock) {
        pr_fix("aux symbols missing, extracting via disassembly\n");

        n = extract_adrp_add_pairs((unsigned long)kp_body.addr, 512,
                                   targets, ARRAY_SIZE(targets));
        pr_fix("adrp+add targets: %d\n", n);
        for (i = 0; i < n; i++)
            pr_fix("  [%d] %px\n", i, (void *)targets[i]);

        /* 3a. 验证 list head */
        for (i = 0; i < n; i++) {
            if (validate_list_head(targets[i])) {
                extracted_list_addr = targets[i];
                pr_fix("list head @ %px\n", (void *)targets[i]);
                break;
            }
        }

        /* 3b. 剩下的模块内地址作为 lock */
        if (extracted_list_addr) {
            for (j = 0; j < n; j++) {
                u32 tmp;
                if (targets[j] == extracted_list_addr) continue;
                if (!is_module_addr(targets[j],
                                    (unsigned long)kp_body.addr)) continue;
                if (safe_read(&tmp, (void *)targets[j], 4)) continue;
                extracted_lock_addr = targets[j];
                pr_fix("lock @ %px\n", (void *)targets[j]);
                break;
            }
        }

        if (!extracted_list_addr || !extracted_lock_addr) {
            pr_fix_err("disassembly extraction failed "
                       "(list=%d lock=%d)\n",
                       !!extracted_list_addr, !!extracted_lock_addr);
            unregister_kprobe(&kp_body);
            hooked_body = false;
            return -ENOENT;
        }
        use_extracted = true;
    }

    /* 4. 尝试 hook .cfi_jt（间接调用路径，常与 body 同地址） */
    kp_jt.symbol_name = "midas_record_task_times.cfi_jt";
    kp_jt.pre_handler = midas_pre_handler;
    if (register_kprobe(&kp_jt) == 0) {
        hooked_jt = true;
        if (kp_jt.addr == kp_body.addr)
            pr_fix("cfi_jt same as body, single hook covers both\n");
        else
            pr_fix("cfi_jt @ %px\n", kp_jt.addr);
    }

    pr_fix("loaded OK (mode=%s)\n",
           use_extracted ? "extracted" : "symbol");
    return 0;
}

static void __exit midas_fix_exit(void)
{
    if (hooked_jt)   { unregister_kprobe(&kp_jt);   hooked_jt = false; }
    if (hooked_body) { unregister_kprobe(&kp_body); hooked_body = false; }
    pr_fix("unloaded\n");
}

module_init(midas_fix_init);
module_exit(midas_fix_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Fix NULL deref in oplus_bsp_midas under PID namespaces");
MODULE_SOFTDEP("pre: oplus_bsp_midas");
