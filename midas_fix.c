#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/slab.h>

static char *modname = "oplus_bsp_midas";
module_param(modname, charp, 0644);
MODULE_PARM_DESC(modname, "Name of module to force unload");

// 通过 kprobe 获取 kallsyms_lookup_name 的真实地址
static unsigned long (*kallsyms_lookup_name_p)(const char *name);

static int get_kln_addr(void) {
    struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };
    int ret = register_kprobe(&kp);
    if (ret < 0) {
        pr_err("force_rmmod: register_kprobe failed: %d\n", ret);
        return ret;
    }
    kallsyms_lookup_name_p = (void *)kp.addr;
    unregister_kprobe(&kp);
    return 0;
}

static int __init force_rmmod_init(void) {
    struct module *mod;
    int cpu, ret;

    // 必须先获取 kallsyms_lookup_name 地址
    ret = get_kln_addr();
    if (ret) return ret;

    mutex_lock(&module_mutex);
    // 使用动态地址查找目标模块
    mod = (struct module *)kallsyms_lookup_name_p(modname);
    if (!mod) {
        // 如果 kallsyms_lookup_name 查不到模块结构，再尝试 find_module
        mod = find_module(modname);
    }
    if (!mod) {
        mutex_unlock(&module_mutex);
        pr_err("force_rmmod: Module %s not found\n", modname);
        return -ENOENT;
    }

    pr_info("force_rmmod: Target %s, refcnt before: %u\n",
            modname, module_refcount(mod));

    // 5.10 无 BTF 环境下，直接清零每个 CPU 的引用计数
    for_each_possible_cpu(cpu) {
        local_set((local_t *)per_cpu_ptr(mod->ref, cpu), 0);
    }

    pr_info("force_rmmod: refcnt after reset: %u\n", module_refcount(mod));
    mutex_unlock(&module_mutex);

    return 0;
}

static void __exit force_rmmod_exit(void) {
    pr_info("force_rmmod: unloaded\n");
}

module_init(force_rmmod_init);
module_exit(force_rmmod_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Kernel Helper");
MODULE_DESCRIPTION("Force reset module refcount for Android 5.10 (no BTF)");
