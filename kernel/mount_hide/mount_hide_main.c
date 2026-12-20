// SPDX-License-Identifier: GPL-2.0
/*
 * mount_hide.c - standalone LKM that hides protected mounts from non-su
 * mount tables (/proc/mounts, /proc/<pid>/mountinfo, mountstats, fdinfo, statx).
 *
 * Adapted from kernel/susfs/sus_mount.c, without SUSFS supercall, LSM,
 * sus_path, imports_guard or /proc/susfs_* dependencies.  It registers its
 * hooks and marks matching mounts on module init (late-load after kernelsu.ko),
 * and uses the resolved-symbol/kprobe path for unexported kernel functions.
 */
#include <linux/module.h>
#include <linux/init.h>

#include "symbol_resolver.h"

extern int mount_hide_layer_init(void);
extern void mount_hide_layer_exit(void);

static int __init mount_hide_init(void)
{
    ksu_init_symbol_resolver();
    return mount_hide_layer_init();
}

static void __exit mount_hide_exit(void)
{
    mount_hide_layer_exit();
}

module_init(mount_hide_init);
module_exit(mount_hide_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Hide protected mounts from non-su mount tables");
MODULE_AUTHOR("KernelSU Next / SUSFS mount hiding, standalone");
MODULE_VERSION("1.0");
