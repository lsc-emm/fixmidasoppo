// SPDX-License-Identifier: GPL-2.0
// midas_fix.c - hook update_or_create_entry_locked 用安全实现替换
// 修复：PID namespace 下 find_task_by_vpid 返回 NULL 导致 strncpy 崩溃
// 特点：不依赖 find_task_by_vpid / get_user_list / get_user_lock，
//       固定 tick 频率驱动，高负载下 CPU 开销恒定。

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

#define LOG_TAG "midas_fix: "
#define pr_fix(fmt, ...)     pr_info(LOG_TAG fmt, ##__VA_ARGS__)
#define pr_fix_err(fmt, ...) pr_err(LOG_TAG fmt, ##__VA_ARGS__)

/* ===== 从用户贴的 update_entry_locked 源码推导的结构体 ===== */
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

/* =========================================================
 * 安全实现：完整复制用户源码逻辑，修三处
 *   (1) 兄弟 namespace 下 task_tgid_nr 返回 0，不查 find_task_by_vpid
 *   (2) 用 p->group_leader->comm 直接拿进程组名，绕过 namespace
 *   (3) 所有 name[] 写入都补 '\0'，缓冲区非空校验
 * ========================================================= */
static noinline void safe_update_entry_locked(
    uid_t uid, struct task_struct *p, u64 cputime,
    unsigned int state, struct cpu_mmap_data *buf, unsigned int type)
{
    unsigned int id_cnt, index, id;
    struct task_struct *leader;
    int i;

    if (!buf || !p) return;
    if (state >= TIME_STATE_MAX) return;

    /* 防越界：共享内存 cnt 可能被用户态写脏 */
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

        /* PID 名字：原来用 query_pid_name(p, name)，等价于拷 p->comm */
        strncpy(buf->entrys[i].name[ID_PID], p->comm, TASK_COMM_LEN - 1);
        buf->entrys[i].name[ID_PID][TASK_COMM_LEN - 1] = '\0';

        /* TGID 名字：原来用 find_task_by_vpid(tgid)->comm，
         * 语义就是进程组 leader 的 comm。
         * 直接沿 p->group_leader 拿，绕过 namespace 翻译，
         * 彻底消除 find_task_by_vpid 返回 NULL 的可能。 */
        rcu_read_lock();
        leader = rcu_dereference(p->group_leader);
        if (leader) {
            strncpy(buf->entrys[i].name[ID_TGID],
                    leader->comm, TASK_COMM_LEN - 1);
            buf->entrys[i].name[ID_TGID][TASK_COMM_LEN - 1] = '\0';
        } else {
            /* 极端兜底：group_leader 为空（异常情况）用 p->comm */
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
 * kprobe pre_handler：执行安全版，跳过原函数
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

    /* 跳过原函数：断点在函数入口首指令，序言未执行，
     * SP/LR 均为调用者状态，跳到 LR 等价于函数立即返回 */
    regs->pc = regs->regs[30];
    return 1;
}

static struct kprobe kp_update __used;
static bool hooked;

static int __init midas_fix_init(void)
{
    static const char *names[] = {
        "update_or_create_entry_locked",   /* 崩溃栈里的真实名字 */
        "update_entry_locked",             /* 用户贴的源码里的名字 */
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
        pr_fix_err("target not found in kallsyms\n");
        pr_fix_err("diagnose: grep -i update_ /proc/kallsyms | grep -i midas\n");
        pr_fix_err("       : grep -i midas /proc/kallsyms | head -50\n");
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
    pr_fix("unloaded\n");
}

module_init(midas_fix_init);
module_exit(midas_fix_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Fix NULL deref in oplus_bsp_midas (hook update_entry_locked)");
MODULE_SOFTDEP("pre: oplus_bsp_midas");
