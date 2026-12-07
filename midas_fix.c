#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/slab.h>
#include <linux/percpu.h>
#include <asm/local.h>

static char *modname = "oplus_bsp_midas";
module_param(modname, charp, 0644);
MODULE_PARM_DESC(modname, "Name of module to force unload");

// 通过 kprobe 获取 kallsyms_lookup_name 的真实地址（绕过 5.7+ 未导出限制）
static unsigned long (*kallsyms_lookup_name_p)(const char *name);

static int get_kln_addr(void)
{
    struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };
    int ret = register_kprobe(&kp);
    if (ret < 0) {
        pr_err("midas_fix: register_kprobe failed: %d\n", ret);
        return ret;
    }
    kallsyms_lookup_name_p = (void *)kp.addr;
    unregister_kprobe(&kp);
    return 0;
}

static int __init midas_fix_init(void)
{
    struct module *mod;
    int cpu, ret;

    // 必须先获取 kallsyms_lookup_name 地址
    ret = get_kln_addr();
    if (ret)
        return ret;

    mutex_lock(&module_mutex);

    // 使用动态地址查找目标模块结构体
    mod = (struct module *)kallsyms_lookup_name_p(modname);
    if (!mod) {
        // 兜底：再用 find_module 试一次
        mod = find_module(modname);
    }
    if (!mod) {
        mutex_unlock(&module_mutex);
        pr_err("midas_fix: Module %s not found\n", modname);
        return -ENOENT;
    }

    pr_info("midas_fix: Target %s, refcnt before: %u\n",
            modname, module_refcount(mod));

    // 5.10 无 BTF 环境：清零每个 CPU 的引用计数
    // mod->ref 是 struct module_ref 的 per-CPU 数组，
    // 需要先取到 struct module_ref *，再清零其 count 成员
    for_each_possible_cpu(cpu) {
        struct module_ref *ref = per_cpu_ptr(mod->ref, cpu);
        local_set(&ref->count, 0);
    }

    pr_info("midas_fix: refcnt after reset: %u\n", module_refcount(mod));

    mutex_unlock(&module_mutex);

    return 0;
}

static void __exit midas_fix_exit(void)
{
    pr_info("midas_fix: unloaded\n");
}

module_init(midas_fix_init);
module_exit(midas_fix_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Kernel Helper");
MODULE_DESCRIPTION("Force reset oplus_bsp_midas refcount for Android 5.10 (no BTF)");
