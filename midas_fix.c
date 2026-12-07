// SPDX-License-Identifier: GPL-2.0
// midas_fix.c - 完整修复 oplus_bsp_midas 的多个崩溃
//
// 崩溃 1：update_or_create_entry_locked 里 find_task_by_vpid 返回 NULL，
//         strncpy(task->comm) 解引用 NULL 崩溃。
// 崩溃 2：info->mmap_addr 被污染成 1/2，&pool->buf[avail] 传入后
//         读 buf->cnt 访问非法地址崩溃。
//
// 本版本双 hook：
//   - midas_record_task_times 入口：检测 task_tgid_nr(p)==0 时跳过，
//     覆盖 update_entry_locked 被内联到该函数的情况
//   - update_or_create_entry_locked 入口：拦截 buf/type 非法值，
//     覆盖独立调用路径
//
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
#include <linux/compiler.h>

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
static atomic64_t stat_record_calls   = ATOMIC64_INIT(0);
static atomic64_t stat_skip_null_p    = ATOMIC64_INIT(0);
static atomic64_t stat_skip_bad_p     = ATOMIC64_INIT(0);
static atomic64_t stat_skip_ns        = ATOMIC64_INIT(0);  /* 跨 ns，跳过 */
static atomic64_t stat_update_calls   = ATOMIC64_INIT(0);
static atomic64_t stat_bad_buf        = ATOMIC64_INIT(0);
static atomic64_t stat_bad_type       = ATOMIC64_INIT(0);
static atomic64_t stat_bad_state      = ATOMIC64_INIT(0);
static atomic64_t stat_null_leader    = ATOMIC64_INIT(0);
static unsigned long first_bad_buf_addr;
static unsigned int  first_bad_type_val;

/* 内核地址校验：ARM64 内核地址 >= 0xffff000000000000 */
static inline bool is_valid_kernel_ptr(unsigned long addr)
{
    return addr >= 0xffff000000000000UL;
}

/* =========================================================
 * [Hook 1] midas_record_task_times 入口：检测 namespace 危险时跳过
 *
 * 原函数逻辑（关键路径）：
 *   tgid = task_tgid_nr(p);                      // 相对 current ns
 *   task = find_task_by_vpid(tgid);              // tgid==0 时返回 NULL
 *   strncpy(name[TGID], task->comm, 16);         // NULL->comm 崩溃
 *
 * 我们的判断：tgid==0 时跳过整个函数，丢一次 tick 统计，不崩。
 * ========================================================= */
static int record_pre_handler(struct kprobe *kp, struct pt_regs *regs)
{
    struct task_struct *p = (struct task_struct *)regs->regs[2];
    pid_t tgid;

    atomic64_inc(&stat_record_calls);

    /* p 必须非空且是合法内核指针 */
    if (!p) {
        atomic64_inc(&stat_skip_null_p);
        regs->pc = regs->regs[30];   /* 跳过原函数 */
        return 1;
    }
    if (!is_valid_kernel_ptr((unsigned long)p)) {
        atomic64_inc(&stat_skip_bad_p);
        regs->pc = regs->regs[30];
        return 1;
    }

    /*
     * 关键检测：task_tgid_nr(p) 返回 p 的 tgid 相对 current 的
     * active pid namespace 的编号。p 与 current 属于兄弟 namespace
     * 时，pid_nr_ns 找不到匹配的 upid->ns，返回 0。
     * 随后原函数 find_task_by_vpid(0) 必返回 NULL，strncpy 崩溃。
     *
     * 在 hardirq 上下文读 task_struct/pid 结构是安全的（只读、不睡眠）。
     */
    tgid = task_tgid_nr(p);
    if (tgid == 0) {
        atomic64_inc(&stat_skip_ns);
        regs->pc = regs->regs[30];
        return 1;
    }

    /* 安全，让原函数正常执行 */
    return 0;
}

/* =========================================================
 * [Hook 2] update_or_create_entry_locked 入口：拦截 buf/type 非法
 * 覆盖未被内联的独立调用路径
 * ========================================================= */
static noinline void safe_update_entry_locked(
    uid_t uid, struct task_struct *p, u64 cputime,
    unsigned int state, struct cpu_mmap_data *buf, unsigned int type)
{
    unsigned long buf_addr = (unsigned long)buf;
    unsigned int id_cnt, index, id;
    struct task_struct *leader;
    int i;

    atomic64_inc(&stat_update_calls);
    barrier();

    if (!p) return;

    if (!is_valid_kernel_ptr(buf_addr)) {
        atomic64_inc(&stat_bad_buf);
        if (!READ_ONCE(first_bad_buf_addr))
            WRITE_ONCE(first_bad_buf_addr, buf_addr);
        return;
    }

    if (type > TYPE_APP) {
        atomic64_inc(&stat_bad_type);
        if (!READ_ONCE(first_bad_type_val))
            WRITE_ONCE(first_bad_type_val, type);
        return;
    }

    if (state >= TIME_STATE_MAX) {
        atomic64_inc(&stat_bad_state);
        return;
    }

    barrier();

    id_cnt = buf->cnt;
    if (id_cnt > ENTRY_MAX)
        id_cnt = ENTRY_MAX;

    index = (type == TYPE_PROCESS) ? ID_PID : ID_UID;
    id    = (type == TYPE_PROCESS) ? task_pid_nr(p) : uid;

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

    buf->entrys[i].id[ID_UID] = uid;
    buf->entrys[i].type       = type;

    if (type == TYPE_PROCESS) {
        buf->entrys[i].id[ID_PID]  = task_pid_nr(p);
        buf->entrys[i].id[ID_TGID] = task_tgid_nr(p);

        strncpy(buf->entrys[i].name[ID_PID], p->comm, TASK_COMM_LEN - 1);
        buf->entrys[i].name[ID_PID][TASK_COMM_LEN - 1] = '\0';

        /* 用 group_leader 拿进程组名，彻底绕过 find_task_by_vpid */
        rcu_read_lock();
        leader = rcu_dereference(p->group_leader);
        if (leader) {
            strncpy(buf->entrys[i].name[ID_TGID],
                    leader->comm, TASK_COMM_LEN - 1);
            buf->entrys[i].name[ID_TGID][TASK_COMM_LEN - 1] = '\0';
        } else {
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

static int update_pre_handler(struct kprobe *kp, struct pt_regs *regs)
{
    safe_update_entry_locked(
        (uid_t)regs->regs[0],
        (struct task_struct *)regs->regs[1],
        (u64)regs->regs[2],
        (unsigned int)regs->regs[3],
        (struct cpu_mmap_data *)regs->regs[4],
        (unsigned int)regs->regs[5]);

    regs->pc = regs->regs[30];
    return 1;
}

/* ===== kprobe 实例 ===== */
static struct kprobe kp_record __used;
static struct kprobe kp_update __used;
static bool hooked_record, hooked_update;

/* =========================================================
 * 模块初始化
 * ========================================================= */
static int __init midas_fix_init(void)
{
    pr_fix("loading...\n");

    /* 1. hook midas_record_task_times（最上游，必须成功） */
    kp_record.symbol_name = "midas_record_task_times";
    kp_record.pre_handler = record_pre_handler;
    if (register_kprobe(&kp_record) == 0) {
        hooked_record = true;
        pr_fix("hooked midas_record_task_times @ %px\n",
               kp_record.addr);
    } else {
        pr_fix_err("midas_record_task_times hook failed, aborting\n");
        return -ENOENT;
    }

    /* 2. 尝试 hook update_or_create_entry_locked（兜底，可失败） */
    {
        static const char *names[] = {
            "update_or_create_entry_locked",
            "update_entry_locked",
        };
        int i;
        for (i = 0; i < ARRAY_SIZE(names); i++) {
            kp_update.symbol_name = names[i];
            kp_update.pre_handler = update_pre_handler;
            if (register_kprobe(&kp_update) == 0) {
                hooked_update = true;
                pr_fix("hooked %s @ %px\n",
                       names[i], kp_update.addr);
                break;
            }
        }
        if (!hooked_update)
            pr_fix("update_entry_locked hook skipped "
                   "(may be inlined into record)\n");
    }

    pr_fix("loaded OK (record=%d update=%d)\n",
           hooked_record, hooked_update);
    return 0;
}

static void __exit midas_fix_exit(void)
{
    if (hooked_update) {
        unregister_kprobe(&kp_update);
        hooked_update = false;
    }
    if (hooked_record) {
        unregister_kprobe(&kp_record);
        hooked_record = false;
    }

    pr_fix("stats: record_calls=%lld skip_null_p=%lld skip_bad_p=%lld "
           "skip_ns=%lld update_calls=%lld bad_buf=%lld bad_type=%lld "
           "bad_state=%lld null_leader=%lld\n",
           (long long)atomic64_read(&stat_record_calls),
           (long long)atomic64_read(&stat_skip_null_p),
           (long long)atomic64_read(&stat_skip_bad_p),
           (long long)atomic64_read(&stat_skip_ns),
           (long long)atomic64_read(&stat_update_calls),
           (long long)atomic64_read(&stat_bad_buf),
           (long long)atomic64_read(&stat_bad_type),
           (long long)atomic64_read(&stat_bad_state),
           (long long)atomic64_read(&stat_null_leader));

    if (READ_ONCE(first_bad_buf_addr))
        pr_fix("first bad buf=0x%lx\n", READ_ONCE(first_bad_buf_addr));
    if (READ_ONCE(first_bad_type_val))
        pr_fix("first bad type=0x%x\n", READ_ONCE(first_bad_type_val));

    pr_fix("unloaded\n");
}

module_init(midas_fix_init);
module_exit(midas_fix_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Fix NULL deref in oplus_bsp_midas (namespace + buf)");
MODULE_SOFTDEP("pre: oplus_bsp_midas");
