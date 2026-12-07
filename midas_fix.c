#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/slab.h>
#include <linux/atomic.h>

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
    int ret;

    ret = get_kln_addr();
    if (ret) return ret;

    mutex_lock(&module_mutex);

    mod = (struct module *)kallsyms_lookup_name_p(modname);
    if (!mod) {
        mod = find_module(modname);
    }
    if (!mod) {
        mutex_unlock(&module_mutex);
        pr_err("midas_fix: Module %s not found\n", modname);
        return -ENOENT;
    }

    pr_info("midas_fix: Target %s, refcnt before: %u\n",
            modname, module_refcount(mod));

    // Android GKI 5.10 使用单一的 atomic_t refcnt，直接清零即可
    atomic_set(&mod->refcnt, 0);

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
MODULE_DESCRIPTION("Force reset oplus_bsp_midas refcount for Android 5.10 GKI");
