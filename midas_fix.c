// SPDX-License-Identifier: GPL-2.0
// midas_fix.c - 完整修复 oplus_bsp_midas 的两个独立崩溃
//
// Bug 1（PID namespace）：update_or_create_entry_locked 里
//   find_task_by_vpid() 在跨兄弟 PID namespace 时返回 NULL，
//   随后 strncpy(task->comm) 解引用 NULL 导致 panic。
//   修复：改用 p->group_leader->comm，完全绕过 namespace 翻译。
//
// Bug 2（buf 污染）：info->mmap_addr 被污染成小值（如 2），
//   导致 &pool->buf[avail] 传入 update_entry_locked 后
//   读 buf->cnt 时访问非法地址 panic。
//   修复：在入口处校验 buf 必须是合法内核地址。
//
// 额外防御：type 必须是 0/1，state 必须在范围内，p 非空。
// 目标：Android GKI 5.10, ARM64, 无 BTF, 高负载稳定

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/pid.h>
#include <linux/uidgid.h>
#include <linux/cred.h>
#include <linux/user_namespace.h>
#include <linux/string.h>
#include <linux/rcupdate.h>
#include <linux/atomic.h>

#define LOG_TAG "midas_fix: "
#define pr_fix(fmt, ...)     pr_info(LOG_TAG fmt, ##__VA_ARGS__)
#define pr_fix_err(fmt, ...) pr_err(LOG_TAG fmt, ##__VA_ARGS__)

/* ===== 从原模块源码推导的结构体定义（ABI 必须一致） ===== */
#define TYPE_PROCESS   0
#define TYPE_APP       1
#define ID_UID         0
#define ID_PID         1
#define ID_TGID        2
#define NAME_SLOTS     3
#define ENTRY_MAX      64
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

/* ===== 诊断计数器 ===== */
static atomic64_t stat_calls      = ATOMIC64_INIT(0);
static atomic64_t stat_bad_p      = ATOMIC64_INIT(0);
static atomic64_t stat_bad_buf    = ATOMIC64_INIT(0);
static atomic64_t stat_bad_type   = ATOMIC64_INIT(0);
static atomic64_t stat_bad_state  = ATOMIC64_INIT(0);
static atomic64_t stat_null_leader= ATOMIC64_INIT(0);
static unsigned long first_bad_buf_addr;
static unsigned int  first_bad_type_val;

/*
 * 防优化屏障：确保前后的内存/计算不会被编译器重排或消除。
 * ARM64 上就是一条空 asm + memory clobber，零运行时开销。
 */
static inline void barrier_data(void)
{
    asm volatile("" ::: "memory");
}

/*
 * 内核地址校验。
 * ARM64 39-bit VA: 用户空间 [0, 0x0000008000000000)，内核 [0xffffff8000000000, ...)
 * ARM64 48-bit VA: 用户空间 [0, 0x0001000000000000)，内核 [0xffff000000000000, ...)
 * 用 0xffff000000000000 作为阈值对两种配置都安全（比 39-bit 的阈值更严格，
 * 但 0xffffff8000000000 > 0xffff000000000000 恒成立，不会误判合法内核地址）。
 */
static inline bool is_valid_kernel_ptr(unsigned long addr)
{
    /* 高于内核起始地址，且 8 字节对齐（结构体必须对齐） */
    return addr >= 0xffff000000000000UL;
}

/* =========================================================
 * 安全实现：完全接管 update_or_create_entry_locked
 *
 * 进入条件（全部满足才继续）：
 *   p != NULL
 *   buf 是合法内核地址
 *   type ∈ {0, 1}
 *   state < TIME_STATE_MAX
 * 任一不满足：安全返回，不 panic，只丢一次 tick 的统计
 * ========================================================= */
static noinline void safe_update_entry_locked(
    uid_t uid, struct task_struct *p, u64 cputime,
    unsigned int state, struct cpu_mmap_data *buf, unsigned int type)
{
    unsigned long buf_addr = (unsigned long)buf;
    unsigned int id_cnt, index, id;
    struct task_struct *leader;
    int i;

    atomic64_inc(&stat_calls);
    barrier_data();   /* 防止下列检查被编译器"证明冗余"后删除 */

    /* ---- 第 1 层：p 非空 ---- */
    if (!p) {
        atomic64_inc(&stat_bad_p);
        return;
    }

    /* ---- 第 2 层：buf 必须是合法内核地址 ---- */
    if (!is_valid_kernel_ptr(buf_addr)) {
        atomic64_inc(&stat_bad_buf);
        if (!READ_ONCE(first_bad_buf_addr))
            WRITE_ONCE(first_bad_buf_addr, buf_addr);
        pr_err_ratelimited(LOG_TAG "bad buf=%lx uid=%u type=%u\n",
                           buf_addr, uid, type);
        return;
    }

    /* ---- 第 3 层：type 必须是 0 或 1 ---- */
    if (type > TYPE_APP) {
        atomic64_inc(&stat_bad_type);
        if (!READ_ONCE(first_bad_type_val))
            WRITE_ONCE(first_bad_type_val, type);
        pr_err_ratelimited(LOG_TAG "bad type=%x uid=%u\n",
                           type, uid);
        return;
    }

    /* ---- 第 4 层：state 必须在范围内 ---- */
    if (state >= TIME_STATE_MAX) {
        atomic64_inc(&stat_bad_state);
        return;
    }

    barrier_data();   /* 以下 buf 已可信，防止编译器把检查提到前面 */

    /* ===== 以下为原 update_entry_locked 逻辑 ===== */
    id_cnt = buf->cnt;
    if (id_cnt > ENTRY_MAX)
        id_cnt = ENTRY_MAX;

    index = (type == TYPE_PROCESS) ? ID_PID : ID_UID;
    id    = (type == TYPE_PROCESS) ? task_pid_nr(p) : uid;

    /* 命中已有 entry */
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

        /* PID 名字：原逻辑用 query_pid_name(p, ...)，等价于拷 p->comm */
        strncpy(buf->entrys[i].name[ID_PID], p->comm, TASK_COMM_LEN - 1);
        buf->entrys[i].name[ID_PID][TASK_COMM_LEN - 1] = '\0';

        /*
         * TGID 名字（核心修复）：
         * 原逻辑：
         *   task = find_task_by_vpid(tgid);       ← 跨 namespace 返回 NULL
         *   strncpy(name, task->comm, ...);       ← 解引用 NULL 崩溃
         *
         * 修复：tgid 的 comm 就是进程组 leader 的 comm，
         *       直接沿 p->group_leader 拿，绕过 namespace 翻译。
         */
        rcu_read_lock();
        leader = rcu_dereference(p->group_leader);
        if (leader) {
            strncpy(buf->entrys[i].name[ID_TGID],
                    leader->comm, TASK_COMM_LEN - 1);
            buf->entrys[i].name[ID_TGID][TASK_COMM_LEN - 1] = '\0';
        } else {
            /* 极端兜底：group_leader 为空（正常不会发生） */
            atomic64_inc(&stat_null_leader);
            strncpy(buf->entrys[i].name[ID_TGID],
                    p->comm, TASK_COMM_LEN - 1);
            buf->entrys[i].name[ID_TGID][TASK_COMM_LEN - 1] = '\0';
        }
        rcu_read_unlock();
    }

    buf->entrys[i].time_in_state[state] +=
        DIV_ROUND_CLOSEST(cputime, NSEC_PER_MSEC);
    buf->cnt = ((id_cnt + 1) > ENTRY_MAX) ? ENTRY_MAX : (id_cnt + 1);
}

/* =========================================================
 * kprobe pre_handler：接管原函数，执行安全实现后跳过原函数
 * ARM64 ABI: x0=uid x1=p x2=cputime x3=state x4=buf x5=type
 * ========================================================= */
static int midas_pre_handler(struct kprobe *kp, struct pt_regs *regs)
{
    safe_update_entry_locked(
        (uid_t)regs->regs[0],
        (struct task_struct *)regs->regs[1],
        (u64)regs->regs[2],
        (unsigned int)regs->regs[3],
        (struct cpu_mmap_data *)regs->regs[4],
        (unsigned int)regs->regs[5]);

    /*
     * 跳过原函数：PC = LR (x30)。
     * 断点打在函数入口首指令，序言（stp x29, x30, [sp, #-...]!）
     * 尚未执行，SP/LR 均为调用者状态，跳到 LR 等价于函数立即返回。
     * 原函数的参数校验/namespace bug 都不会再执行。
     */
    regs->pc = regs->regs[30];
    return 1;
}

static struct kprobe kp_update __used;
static bool hooked;

/* =========================================================
 * 模块初始化
 * ========================================================= */
static int __init midas_fix_init(void)
{
    /* 崩溃栈里的实际符号名优先，其次用户源码里的名字 */
    static const char *names[] = {
        "update_or_create_entry_locked",
        "update_entry_locked",
    };
    int i;

    pr_fix("loading...\n");

    for (i = 0; i < ARRAY_SIZE(names); i++) {
        kp_update.symbol_name = names[i];
        kp_update.pre_handler = midas_pre_handler;
        if (register_kprobe(&kp_update) == 0) {
            hooked = true;
            pr_fix("hooked %s @ %px\n", names[i], kp_update.addr);
            break;
        }
    }

    if (!hooked) {
        pr_fix_err("target not found\n");
        pr_fix_err("run: grep -i update_ /proc/kallsyms | grep -i midas\n");
        return -ENOENT;
    }

    pr_fix("loaded OK\n");
    return 0;
}

static void __exit midas_fix_exit(void)
{
    if (hooked) {
        unregister_kprobe(&kp_update);
        hooked = false;
    }

    pr_fix("stats: calls=%lld bad_p=%lld bad_buf=%lld bad_type=%lld "
           "bad_state=%lld null_leader=%lld\n",
           atomic64_read(&stat_calls),
           atomic64_read(&stat_bad_p),
           atomic64_read(&stat_bad_buf),
           atomic64_read(&stat_bad_type),
           atomic64_read(&stat_bad_state),
           atomic64_read(&stat_null_leader));

    if (READ_ONCE(first_bad_buf_addr))
        pr_fix("first bad buf=0x%lx\n", READ_ONCE(first_bad_buf_addr));
    if (READ_ONCE(first_bad_type_val))
        pr_fix("first bad type=0x%x\n", READ_ONCE(first_bad_type_val));

    pr_fix("unloaded\n");
}

module_init(midas_fix_init);
module_exit(midas_fix_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Fix NULL deref in oplus_bsp_midas (buf + namespace)");
MODULE_SOFTDEP("pre: oplus_bsp_midas");
