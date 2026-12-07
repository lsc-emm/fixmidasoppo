// SPDX-License-Identifier: GPL-2.0
// midas_fix.c - Fix NULL deref in oplus_bsp_midas under PID namespaces
// Target: Android GKI 5.10, no BTF, kprobe-based, high-load safe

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

#define LOG_TAG "midas_fix: "
#define pr_fix(fmt, ...)     pr_info(LOG_TAG fmt, ##__VA_ARGS__)
#define pr_fix_err(fmt, ...) pr_err(LOG_TAG fmt, ##__VA_ARGS__)

/* =========================================================
 * !!! 重要 !!!
 * 以下结构体定义完全基于原模块调用代码反推。
 * 如果与原模块源码不一致，会导致内存损坏。
 * 必须从原模块源码或反汇编中确认以下字段：
 *   - struct entry.id[] 大小
 *   - struct entry.name[][] 大小
 *   - struct entry.time_in_state[] 大小
 *   - struct cpu_mmap_data.entrys[] 大小（ENTRY_MAX）
 *   - struct cpu_mmap_pool.buf[] 大小（POOL_BUF_MAX）
 *   - struct midas_priv_info 字段顺序
 * ========================================================= */
#define TYPE_PROCESS   0
#define TYPE_APP       1
#define ID_UID         0
#define ID_PID         1
#define ID_TGID        2
#define NAME_SLOTS     3          /* id/name 第二维大小 */
#define ENTRY_MAX      64         /* cpu_mmap_data.entrys[] 大小 */
#define POOL_BUF_MAX   8          /* cpu_mmap_pool.buf[] 大小 */
#define TIME_STATE_MAX 4          /* time_in_state[] 大小 */
#ifndef TASK_COMM_LEN
#define TASK_COMM_LEN   16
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

/* 原模块辅助函数（通过 kprobe 解析符号地址） */
static struct list_head *(*fn_get_user_list)(void);
static spinlock_t       *(*fn_get_user_lock)(void);
static void              (*fn_query_pid_name)(struct task_struct *p, char *buf);

/* =========================================================
 * 符号解析：register_kprobe 内部调用 kallsyms_lookup_name，
 * 绕过 kptr_restrict 导致的 /proc/kallsyms 地址为 0 问题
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
        if (a)
            return a;
    }
    return 0;
}

/* =========================================================
 * 安全实现：替换有缺陷的 update_entry_locked
 * 修复三处：
 *   (1) tgid==0 时不调用 find_task_by_vpid
 *   (2) strncpy 移入 RCU 临界区
 *   (3) task==NULL 时用 p->comm 兜底
 * ========================================================= */
static noinline void safe_update_entry_locked(uid_t uid, struct task_struct *p,
                                              u64 cputime, unsigned int state,
                                              struct cpu_mmap_data *buf,
                                              unsigned int type)
{
    unsigned int id_cnt, index, id;
    struct task_struct *task = NULL;
    int i;

    if (!buf || !p)
        return;

    id_cnt = buf->cnt;
    if (id_cnt > ENTRY_MAX)
        id_cnt = ENTRY_MAX;

    if (state >= TIME_STATE_MAX)
        return;

    index = (type == TYPE_PROCESS) ? ID_PID : ID_UID;
    id    = (type == TYPE_PROCESS) ? task_pid_nr(p) : uid;

    /* 尝试命中已有 entry */
    for (i = 0; i < id_cnt; i++) {
        if (buf->entrys[i].type == type &&
            buf->entrys[i].id[index] == id) {
            if ((type == TYPE_PROCESS &&
                 buf->entrys[i].id[ID_UID] == uid) ||
                (type == TYPE_APP)) {
                buf->entrys[i].time_in_state[state] +=
                    DIV_ROUND_CLOSEST(cputime, NSEC_PER_MSEC);
                return;
            }
        }
    }

    if (i >= ENTRY_MAX)
        return;

    /* 创建新 entry */
    buf->entrys[i].id[ID_UID] = uid;
    buf->entrys[i].type       = type;

    if (type == TYPE_PROCESS) {
        buf->entrys[i].id[ID_PID]  = task_pid_nr(p);
        buf->entrys[i].id[ID_TGID] = task_tgid_nr(p);

        /* 修复 ⑧：query_pid_name 不存在时手动填 p->comm */
        if (fn_query_pid_name) {
            fn_query_pid_name(p, buf->entrys[i].name[ID_PID]);
        } else {
            strncpy(buf->entrys[i].name[ID_PID],
                    p->comm, TASK_COMM_LEN - 1);
            buf->entrys[i].name[ID_PID][TASK_COMM_LEN - 1] = '\0';
        }

        /* 修复 (1)：兄弟 PID namespace 下 task_tgid_nr 返回 0，
         *           find_task_by_vpid(0) 必然 NULL，直接跳过 */
        if (buf->entrys[i].id[ID_TGID] != 0) {
            rcu_read_lock();
            task = find_task_by_vpid(buf->entrys[i].id[ID_TGID]);
            if (task) {
                /* 修复 (2)：strncpy 在 RCU 临界区内完成 */
                strncpy(buf->entrys[i].name[ID_TGID],
                        task->comm, TASK_COMM_LEN - 1);
                buf->entrys[i].name[ID_TGID][TASK_COMM_LEN - 1] = '\0';
            }
            rcu_read_unlock();
        }

        /* 修复 (3)：task 为空时用 p->comm 兜底 */
        if (!task) {
            strncpy(buf->entrys[i].name[ID_TGID],
                    p->comm, TASK_COMM_LEN - 1);
            buf->entrys[i].name[ID_TGID][TASK_COMM_LEN - 1] = '\0';
        }
    }

    /* 修复 ⑤：用回原三元运算，避免 min() 类型不匹配 */
    buf->entrys[i].time_in_state[state] +=
        DIV_ROUND_CLOSEST(cputime, NSEC_PER_MSEC);
    buf->cnt = ((id_cnt + 1) > ENTRY_MAX) ? ENTRY_MAX : (id_cnt + 1);
}

/* =========================================================
 * 安全实现：替换 midas_record_task_times
 * ========================================================= */
static noinline void safe_midas_record_task_times(void *data, u64 cputime,
                                                  struct task_struct *p,
                                                  unsigned int state)
{
    unsigned long flags, user_flags;
    uid_t uid;
    struct midas_priv_info *info;
    unsigned int avail;
    struct list_head *head;
    spinlock_t *user_lock;
    struct cpu_mmap_pool *pool;

    (void)data;   /* 修复 ⑥：抑制 unused-parameter 警告 */

    if (!p || !fn_get_user_list || !fn_get_user_lock)
        return;

    uid  = from_kuid_munged(current_user_ns(), task_uid(p));
    head = fn_get_user_list();
    user_lock = fn_get_user_lock();
    if (!head || !user_lock)
        return;

    spin_lock_irqsave(user_lock, user_flags);
    list_for_each_entry(info, head, list) {
        if (!info)
            continue;

        spin_lock_irqsave(&info->lock, flags);
        if (info->removing || !info->mmap_addr || info->type != MMAP_CPU) {
            spin_unlock_irqrestore(&info->lock, flags);
            continue;
        }
        avail = info->avail;
        /* 修复 ⑨：越界保护，POOL_BUF_MAX 可调 */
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
 * kprobe pre_handler：执行安全逻辑，跳过原函数
 * ARM64 ABI: x0=data, x1=cputime, x2=p, x3=state
 * ========================================================= */
static int midas_pre_handler(struct kprobe *kp, struct pt_regs *regs)
{
    safe_midas_record_task_times(
        (void *)regs->regs[0],
        (u64)regs->regs[1],
        (struct task_struct *)regs->regs[2],
        (unsigned int)regs->regs[3]);

    /* 跳过原函数：PC = LR (x30)
     * 此时断点打在函数入口首指令，序言尚未执行，SP 与 LR 均为
     * 调用者状态，直接返回等价于函数立即返回，栈平衡 */
    regs->pc = regs->regs[30];
    return 1;
}

static struct kprobe kp_body __used = {
    .symbol_name = "midas_record_task_times",
    .pre_handler = midas_pre_handler,
};

static struct kprobe kp_jt __used = {
    .symbol_name = "midas_record_task_times.cfi_jt",
    .pre_handler = midas_pre_handler,
};

static bool hooked_body, hooked_jt;

/* =========================================================
 * 模块初始化
 * ========================================================= */
static int __init midas_fix_init(void)
{
    const char *list_names[] = {
        "get_user_list", "oplus_get_user_list",
        "midas_get_user_list", "oplus_midas_get_user_list"
    };
    const char *lock_names[] = {
        "get_user_lock", "oplus_get_user_lock",
        "midas_get_user_lock", "oplus_midas_get_user_lock"
    };
    const char *name_names[] = {
        "query_pid_name", "oplus_query_pid_name",
        "midas_query_pid_name", "oplus_midas_query_pid_name"
    };

    pr_fix("loading...\n");

    /* 1. 解析辅助函数 */
    fn_get_user_list = (void *)resolve_symbol_multi(list_names, ARRAY_SIZE(list_names));
    fn_get_user_lock = (void *)resolve_symbol_multi(lock_names, ARRAY_SIZE(lock_names));
    fn_query_pid_name = (void *)resolve_symbol_multi(name_names, ARRAY_SIZE(name_names));

    if (!fn_get_user_list || !fn_get_user_lock) {
        pr_fix_err("aux symbols missing: list=%px lock=%px\n",
                   fn_get_user_list, fn_get_user_lock);
        return -ENOENT;
    }
    pr_fix("aux: list=%px lock=%px name=%px\n",
           fn_get_user_list, fn_get_user_lock, fn_query_pid_name);

    /* 2. 先 hook 函数本体（直接调用路径） */
    if (register_kprobe(&kp_body) == 0) {
        hooked_body = true;
        pr_fix("hooked body @ %px\n", kp_body.addr);
    } else {
        pr_fix_err("body hook failed\n");
    }

    /* 3. 尝试 hook .cfi_jt（间接调用路径）
     *    注意：.cfi_jt 常与函数本体同地址，此时 register_kprobe
     *    返回 -EINVAL，属正常情况，不视为错误 */
    if (register_kprobe(&kp_jt) == 0) {
        hooked_jt = true;
        if (hooked_body && kp_jt.addr == kp_body.addr) {
            pr_fix("cfi_jt same addr as body (%px), single hook covers both\n",
                   kp_jt.addr);
        } else {
            pr_fix("hooked cfi_jt @ %px\n", kp_jt.addr);
        }
    } else if (hooked_body) {
        pr_fix("cfi_jt hook skipped (may share addr with body)\n");
    }

    if (!hooked_body && !hooked_jt) {
        pr_fix_err("no hook installed, aborting\n");
        return -EIO;
    }

    pr_fix("loaded OK (body=%d jt=%d)\n", hooked_body, hooked_jt);
    return 0;
}

static void __exit midas_fix_exit(void)
{
    if (hooked_jt) {
        unregister_kprobe(&kp_jt);
        hooked_jt = false;
    }
    if (hooked_body) {
        unregister_kprobe(&kp_body);
        hooked_body = false;
    }
    pr_fix("unloaded\n");
}

module_init(midas_fix_init);
module_exit(midas_fix_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Fix NULL deref in oplus_bsp_midas under PID namespaces");
MODULE_SOFTDEP("pre: oplus_bsp_midas");
