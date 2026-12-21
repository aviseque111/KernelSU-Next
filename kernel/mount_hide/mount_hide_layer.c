// SPDX-License-Identifier: GPL-2.0
/*
 * sus_mount.c - hide KSU mounts from /proc/mounts and /proc/mountinfo.
 *
 * Upstream SUSFS skips a mount line when r->mnt_id >= DEFAULT_KSU_MNT_ID, and
 * (patch:1561-1585) installs those show functions only for NON-ksu domains
 * (!susfs_is_current_ksu_domain() in mounts_open()/mountinfo_open()/mountstats_open()),
 * so the su/ksu domain keeps seeing its own mounts (zygisk in post-fs-data and ksud
 * break otherwise).  The stock show functions are static but sit behind proc_ops function
 * pointers, so they are NOT LTO-inlined and stay kprobe-able (verified in kallsyms); the
 * LKM hooks all three with a kprobe pre_handler and returns early (regs->pc = x30) for a
 * KSU-range id, under the same domain gate.  struct mount / real_mount() come from the
 * private fs/mount.h (its includes are all public headers, so -I$(srctree)/fs is enough).
 *
 * The LKM hooks all three show functions with a kprobe pre_handler and returns
 * early (regs->pc = x30) when the mount id is in the KSU range - but only for
 * non-su/ksu processes, mirroring upstream's domain gate: the su domain must
 * keep seeing its own mounts or su tooling (zygisk in post-fs-data, ksud)
 * breaks.  struct mount / real_mount() come from the private fs/mount.h (its
 * includes are all public headers, so -I$(srctree)/fs is enough).
 *
 * HOW THE ID RANGE IS PRODUCED (this is the part that used to be missing):
 * upstream gets KSU mounts into that range by ADDING an allocator
 * (susfs_alloc_non_unshare_ksu_vfsmnt(), which calls
 * ida_alloc_min(&mnt_id_ida, DEFAULT_KSU_MNT_ID, GFP_KERNEL), patch:676-693) and
 * SWAPPING THE CALL SITES in vfs_create_mount()/clone_mnt() (patch:764, 800);
 * mnt_alloc_id() itself is never patched.  The LKM does not patch kernel text
 * at all, so its stock allocator (plain ida_alloc, smallest free id) keeps
 * handing out small ids - measured on device: 91..39693, so the old fixed 2e9
 * threshold could never match and the feature was 100% OFF.
 *
 * A mount is one of ours when mnt_devname contains "/data/adb/" (KSU/module bind mounts)
 * or the mount POINT - d_path() of {mnt, mnt_root}, the path show_mountinfo() prints - is
 * under /data/adb (catches meta-overlayfs, whose source is /dev/block/loopNN).  Marked ids
 * are never restored on disable, matching upstream, where an id is assigned once at mount
 * time and stays for the mount's lifetime.
 *
 * The new id is a REAL id taken from the kernel's own mnt_id_ida:
 *   ida_alloc_range(&mnt_id_ida, DEFAULT_KSU_MNT_ID, INT_MAX - 1, GFP_KERNEL)
 * NOT an invented number.  That is not a style choice.  mnt_free_id()
 * (fs/namespace.c:136-139) unconditionally calls ida_free(&mnt_id_ida,
 * mnt->mnt_id) when the mount finally goes away, so a hand-made id makes
 * lib/idr.c:523-525 fire WARN(1, "ida_free called for id=%d which is not
 * allocated.") on umount - and a WARN plus stack dump in dmesg is exactly the
 * kind of trace a root detector greps for, i.e. worse than the feature doing
 * nothing.  Upstream is under the same constraint and short-circuits the free
 * for its fake ids (patch:582-588); mnt_free_id() is static + LTO-inlined on
 * this kernel, so we cannot patch it - owning the id for real is the fix.
 *
 * Degradation: if mnt_id_ida / ida_alloc_range / ida_free cannot ALL be
 * resolved, nothing is marked at all.  min_mnt_id then stays false, the feature
 * does nothing, and every missing symbol is named in a pr_warn.  Falling back to
 * a self-made id is deliberately NOT an option (see the WARN above).
 *
 * A mount is recognised by either of:
 *   - mnt_devname contains "/data/adb/" (KSU/module bind mounts, whose source is
 *     the file under /data/adb/modules/...);
 *   - the mount POINT - d_path() of {mnt, mnt_root}, i.e. the same path
 *     show_mountinfo() prints - is under /data/adb (catches meta-overlayfs, whose
 *     source is a loop device: "/dev/block/loop48
 *     /data/adb/modules/meta-overlayfs/mnt ext4 rw,...").
 * Marked ids are never restored on disable, matching upstream, where an id is
 * assigned once at mount time and stays for the mount's lifetime.
 *
 * ---- the namespace that matters, and why identity is remembered as well
 *
 * KernelSU mounts module content into the ZYGOTE's mount namespace, because that
 * is the namespace every app is forked into.  The same filesystem is therefore a
 * different mount OBJECT there, with an id of its own - measured on this device:
 * /data/adb/modules/meta-overlayfs/mnt is id 2000000000 in the init namespace and
 * id 1111 in the zygote's.  Marking is what creates the big id, so it could only
 * cover the namespaces that existed when it ran; the id test alone then hid the
 * line in one view and left it in the app's own mount table - the one a checker
 * actually reads.
 *
 * The fix is identity, not a wider scan: sweeping every namespace from the task
 * list would mean walking mount tables that other tasks are mounting into and
 * unmounting from, under the protocol fs/mount.h documents for that
 * (namespace_sem for read plus ns_lock).  Below 6.12 only the ns_lock half of it
 * is reachable from a module, because namespace_sem is static in fs/namespace.c -
 * a foreign namespace mounts and unmounts while we walk it, which is exactly the
 * class of thing that takes a device down.  From 6.12 the tree is guarded by
 * namespace_sem instead and its ADDRESS is resolved at load time, so a walk is
 * possible - but only of the one namespace nobody can be in yet, the copy
 * copy_mnt_ns() has just built for the calling task (see the clone section
 * below).  Everything else stays identity based: the mount's IDENTITY is
 * remembered by the scan that already runs safely in the caller's namespace:
 *
 *   - superblock device + root dentry (both belong to the filesystem, so the same
 *     filesystem mounted in the zygote is matched), plus a protected-prefix source
 *     string for equality (never a generic path such as a block device shared by
 *     stock mounts);
 *   - the hide hooks accept identity as well as a KSU-range id, and hiding an
 *     identity-matched mount learns its id into the same id -> shown-id mapping, so
 *     fdinfo/statx keep naming a mount line the caller can still see.
 *
 * Known blind spots of the scan:
 *   - overlayfs mounts that KernelSU places on /system have d_path "/system"
 *     and mnt_devname "overlay", so they are NOT recognised; only intercepting
 *     vfs_create_mount()/clone_mnt() by su domain (upstream's group (1)) would
 *     catch those;
 *   - only the mount namespace of the process that enables the feature is
 *     scanned; a mount namespace cloned later (copy_mnt_ns()/unshare()) gets
 *     fresh small ids from the stock allocator (upstream handles that in
 *     clone_mnt() with CL_COPY_MNT_NS, patch:789-810).  It is not left
 *     uncovered: the copy_mnt_ns() probe walks the namespace it has just built
 *     and learns those ids (sus_mount_learn_ns() below 6.12,
 *     sus_mount_learn_ns_walk() from 6.12 on), while the mount LINES in it are
 *     hidden by identity - which is what the note above this list is about.
 *   - the copy still owns a SMALL id even when its row is hidden, and copy_tree()
 *     clones in DFS order, so suppressing the row leaves a numeric hole exactly
 *     where NativeTest's mount-id predicates look (measured: /data/app/... 9006
 *     -> /data_mirror 9008 with the hidden YouTube bind owning 9007).  The
 *     clone_mnt() return probe below gives such a copy a KSU-range id at creation
 *     and releases its small id before the next clone is allocated, so the next
 *     visible mount in the same walk reuses that id and the sequence stays
 *     consecutive.
 */
#include <linux/module.h>
#include <linux/kernel.h>	/* clamp_t()/DIV_ROUND_UP() for the pass cap */
#include <linux/kprobes.h>
#include <linux/fs.h>
#include <linux/seq_file.h>
#include <linux/stat.h>     /* struct statx (stx_mnt_id) */
#include <linux/uaccess.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/nsproxy.h>
#include <linux/percpu.h>
#include <linux/rcupdate.h>
#include <linux/spinlock.h>
#include <linux/seqlock.h> /* lockless readers of the id map */
#include <linux/bitmap.h>  /* DECLARE_BITMAP / occupancy bitmaps */
#include <linux/bitops.h>
#include <linux/slab.h>
#include <linux/mm.h>		/* kvmalloc()/kvfree() for the keep-list staging buffers */
#include <linux/string.h>
#include <linux/list.h>
#include <linux/idr.h>      /* struct ida + ida_alloc_range()/ida_free() prototypes */
#include <linux/err.h>
#include <linux/errno.h>    /* -ENOSYS/-ENOENT/-ENOMEM used by the scan result */
#include <linux/dcache.h>   /* d_path()/dentry_path_raw() - resolved symbols */
#include <linux/limits.h>   /* PATH_MAX, INT_MAX (via vdso/limits.h) */
#include <linux/security.h>
#include <linux/version.h>  /* LINUX_VERSION_CODE / KERNEL_VERSION */
#include <linux/rbtree.h>   /* >= 6.12: ns->mounts is an rb-tree, not a list */
#include <linux/rwsem.h>    /* >= 6.12: namespace_sem is a struct rw_semaphore */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
#include <linux/workqueue.h> /* >= 6.12: the deferred walk of a cloned namespace */
#endif
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
#include <linux/xarray.h>   /* >= 6.18: struct xarray + XA_LIMIT()/xa_lock() for mnt_id_xa */
#endif
#include "mount.h"      /* fs/mount.h: struct mount + struct mnt_namespace + real_mount() */
#include "symbol_resolver.h"
#include "kprobe_addr.h"

#define MH_LOGI(fmt, ...) pr_info(fmt, ##__VA_ARGS__)

/* Every kernel object lives above the first page; kprobe registers can carry
 * error pointers.  User pointers must NOT pass through this test. */
static inline bool mh_ptr_plausible(const void *p)
{
	return (unsigned long)p >= PAGE_SIZE && !IS_ERR(p);
}

/* ---- the "which mounts are ours" prefix list: state ----
 * Up here, not next to the control surface further down, because mount_stat() between
 * the two reports the list length and the rescan count - and declaring it below its
 * first use would be a compile error, not a style issue.
 *
 * 64 prefixes, the upstream cap: the old 8-entry list is outgrown by a modest
 * container setup.  The live table is an immutable snapshot replaced under
 * mh_keep_update_lock and read locklessly under RCU, so the show/hide kprobes no
 * longer take a spinlock for every path test; lengths are stored with the strings
 * so the hot path does not run strlen() per prefix either. */
#define SUS_MOUNT_KEEP_MAX 64
#define SUS_MOUNT_KEEP_LEN 128
#define SUS_MOUNT_KEEP_CMDLINE (SUS_MOUNT_KEEP_MAX * (SUS_MOUNT_KEEP_LEN + 2) + 32)

struct mh_keep_entry {
    u8 len;
    char path[SUS_MOUNT_KEEP_LEN];
};

/* Immutable snapshot, sized to the number of prefixes it holds (flexible
 * array): the default single-entry list does not pay for 64 slots.  Replaced
 * under mh_keep_update_lock and retired with kfree_rcu(), so hot-path readers
 * only need rcu_read_lock() and a stored length. */
struct mh_keep_table {
    struct rcu_head rcu;
    int n;
    struct mh_keep_entry entries[];
};

static struct mh_keep_table __rcu *mh_keep_active;
static DEFINE_MUTEX(mh_keep_update_lock);
static const char *const mount_keep_default = "/data/adb/";
static atomic_t n_keep_rescans = ATOMIC_INIT(0);
static int sus_mount_keep_count(void);

/* How many of the three mount-table hooks (show_vfsstat / show_mountinfo /
 * show_vfsmnt) are armed; 3 is healthy.  1 or 2 means the feature hides fewer files
 * than it says, which must be visible rather than inferred (see
 * sus_mount_register()).  Declared up here because mount_stat() reports it. */
static int n_show_probes;

#define DEFAULT_KSU_MNT_ID 2000000000ULL

/* min_mnt_id is a raw ulong tunable: 0/1 would make EVERY mount line match the
 * threshold, hiding all of /proc/mounts, /proc/<pid>/mountinfo and mountstats from
 * every process, su included.  Below this it is clamped back to DEFAULT_KSU_MNT_ID. */
#define SUS_MOUNT_MIN_SANE_MNT_ID 1000

/* Hard bound on the mount-namespace walk.  A concurrent umount_tree() does
 * list_del_init() on the entry it removes, which makes that node point at
 * itself, so an unbounded list_for_each() can spin forever if it lands on it. */
#define SUS_MOUNT_MAX_SCAN 65536

/* At/above this is "already a KSU-range id" (upstream's own test, patch:807).  The
 * marking side uses this constant and not the min_mnt_id tunable: a raised tunable
 * would re-mark an already-marked mount and allocate a SECOND id, leaking the first
 * for the mount's lifetime.  With the default tunable the two tests are identical. */
#define SUS_MOUNT_KSU_ID_MIN ((unsigned int)DEFAULT_KSU_MNT_ID)

static unsigned long param_min_mnt_id = DEFAULT_KSU_MNT_ID;
module_param_named(min_mnt_id, param_min_mnt_id, ulong, 0644);

/* SELinux context of the su domain, resolved to a sid at init.  Keep in sync
 * with susfs_avc_spoof.c's avc_su_ctx ("u:r:su:s0", stock KernelSU; override
 * with susfs_guard_lkm.su_ctx=u:r:su:s0). */
static char param_su_ctx[128] = "u:r:su:s0";
module_param_string(su_ctx, param_su_ctx, sizeof(param_su_ctx), 0644);

static u32 su_sid;

/* The kernel's own mount-id allocator, resolved at init.  Below 6.18 that is the
 * ida:
 *   - mnt_id_ida: `static DEFINE_IDA(mnt_id_ida)` in fs/namespace.c:68 (data
 *     symbol; exactly one definition in the tree);
 *   - ida_alloc_range(): the out-of-line allocator (lib/idr.c:380;
 *     ida_alloc_min() is only a header inline over it, which is why ida_alloc_min
 *     has no kallsyms entry - do not try to resolve that one);
 *   - ida_free(): resolved as a corroborating check only.  We never call it: the
 *     paired free is done by the kernel itself in mnt_free_id()
 *     (fs/namespace.c:136-139) when a marked mount is finally freed, which is
 *     exactly what we want (and what keeps the umount path WARN-free).
 * 6.18 replaced the ida with the `mnt_id_xa` xarray and that free with
 * `__xa_erase`, so there the three names are mnt_id_xa / __xa_alloc / __xa_erase.
 * None of them is exported to modules: each is looked up in kallsyms and, when
 * that fails, taken from the loader's own externs below (the same names the
 * build-time System.map gate checks), with the two sources cross-checked at init.
 * Unlike ida_free(), the erase IS called from this file - by
 * sus_mount_ida_release(): an id that was allocated and not used, or the id a
 * mount used to own, has to go back to the allocator it came from.
 * Every name of the allocator in use must be present or we refuse to mark
 * anything (fail closed). */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
static struct xarray *sus_mount_mnt_id_xa;
static int (*pfn_xa_alloc)(struct xarray *xa, u32 *id, void *entry,
                           struct xa_limit limit, gfp_t gfp);
static void *(*pfn_xa_erase)(struct xarray *xa, unsigned long index);
#else
static struct ida *sus_mount_mnt_id_ida;
static int (*pfn_ida_alloc_range)(struct ida *ida, unsigned int min,
                                  unsigned int max, gfp_t gfp);
static void (*pfn_ida_free)(struct ida *ida, unsigned int id);
#endif

static bool sus_mount_ida_ready(void)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
    return sus_mount_mnt_id_xa && pfn_xa_alloc && pfn_xa_erase;
#else
    return sus_mount_mnt_id_ida && pfn_ida_alloc_range && pfn_ida_free;
#endif
}

/* security_cred_getsecid() is EXPORT_SYMBOL in security/security.c, but GKI's symbol
 * list is not guaranteed to carry it for modules, so it is resolved from kallsyms like
 * the other optional symbols this LKM uses. */
static void (*pfn_security_cred_getsecid)(const struct cred *cred, u32 *secid);
static int (*pfn_security_secctx_to_secid)(const char *secdata, u32 seclen, u32 *secid);
static char *(*pfn_d_path)(const struct path *path, char *buf, int buflen);
static char *(*pfn_dentry_path_raw)(struct dentry *dentry, char *buf, int buflen);

/* __nocfi on every function that reaches a resolved kernel symbol through a function
 * pointer: kCFI validates the type hash at such a call site and panics with
 * "CFI failure (target: ...)" otherwise - measured on this device, so these wrappers
 * keep the attribute. */
static __nocfi bool sus_mount_is_su_domain(void)
{
    u32 sid = 0;

    /* Unresolved symbol or an unresolvable su context: we cannot tell su apart,
     * so nothing is exempted (hide from every process) - loud in the init log. */
    if (!pfn_security_cred_getsecid || !su_sid)
        return false;
    /* kprobe pre_handler runs on the probed task with preemption disabled:
     * reading current->cred and the LSM hook list never sleeps. */
    pfn_security_cred_getsecid(current_cred(), &sid);
    return sid == su_sid;
}

/* Allocate a genuine id in the KSU range out of the kernel's own allocator -
 * mnt_id_ida below 6.18, the mnt_id_xa that replaced it from 6.18 on (see the
 * resolution note above).
 * Process context (GFP_KERNEL, may sleep).  Returns the id, or a negative errno
 * (-ENOMEM / -ENOSPC) - never a bogus id. */
static __nocfi int sus_mount_ida_alloc(void)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
    struct xa_limit limit = XA_LIMIT((u32)DEFAULT_KSU_MNT_ID, (u32)(INT_MAX - 1));
    u32 id = 0;
    int ret;

    xa_lock(sus_mount_mnt_id_xa);
    ret = pfn_xa_alloc(sus_mount_mnt_id_xa, &id, NULL, limit, GFP_KERNEL);
    xa_unlock(sus_mount_mnt_id_xa);
    if (ret)
        return ret;
    return (int)id;
#else
    return pfn_ida_alloc_range(sus_mount_mnt_id_ida,
                               (unsigned int)DEFAULT_KSU_MNT_ID,
                               (unsigned int)(INT_MAX - 1), GFP_KERNEL);
#endif
}

/* Hand an unused id back to the same ida it came from.  MUST go through a
 * __nocfi function, like every other call this module makes through a resolved
 * kernel symbol: an indirect call from a normally-instrumented function is
 * type-checked by clang CFI, and an out-of-tree module's type hash for a kernel
 * prototype does not match the kernel's own - measured, and expensive to learn:
 *
 *   Kernel panic - not syncing: CFI failure (target: ida_free+0x0/0x480)
 *   Call trace: sus_mount_mark_ksu_mounts+0x9b0 [susfs_guard_lkm]
 *
 * From 6.18 the same wrapper erases from mnt_id_xa (`__xa_erase`) instead; the
 * reasoning does not change with the symbol. */
static __nocfi void sus_mount_ida_release(int id)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
    xa_lock(sus_mount_mnt_id_xa);
    pfn_xa_erase(sus_mount_mnt_id_xa, (unsigned long)(unsigned int)id);
    xa_unlock(sus_mount_mnt_id_xa);
#else
    pfn_ida_free(sus_mount_mnt_id_ida, (unsigned int)id);
#endif
}

/* Atomic-context variants for the clone_mnt()/attach_recursive_mnt() return
 * probes.  A kretprobe handler runs with preemption disabled, so the GFP_KERNEL
 * allocator used by sus_mount_ida_alloc() is not allowed there: ida_alloc_range()
 * may allocate an xarray node and sleep.  GFP_ATOMIC keeps the id owned by the
 * kernel's own mnt_id_ida (so the mnt_free_id() pairing stays intact) without
 * sleeping.  The release side is the same operation; only the locking flavour
 * differs for the >= 6.18 xarray. */
static __nocfi int sus_mount_ida_alloc_atomic(void)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
    struct xa_limit limit = XA_LIMIT((u32)DEFAULT_KSU_MNT_ID, (u32)(INT_MAX - 1));
    unsigned long flags;
    u32 id = 0;
    int ret;

    xa_lock_irqsave(sus_mount_mnt_id_xa, flags);
    ret = pfn_xa_alloc(sus_mount_mnt_id_xa, &id, NULL, limit, GFP_ATOMIC);
    xa_unlock_irqrestore(sus_mount_mnt_id_xa, flags);
    if (ret)
        return ret;
    return (int)id;
#else
    return pfn_ida_alloc_range(sus_mount_mnt_id_ida,
                               (unsigned int)DEFAULT_KSU_MNT_ID,
                               (unsigned int)(INT_MAX - 1), GFP_ATOMIC);
#endif
}

static __nocfi void sus_mount_ida_release_atomic(int id)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
    unsigned long flags;

    xa_lock_irqsave(sus_mount_mnt_id_xa, flags);
    pfn_xa_erase(sus_mount_mnt_id_xa, (unsigned long)(unsigned int)id);
    xa_unlock_irqrestore(sus_mount_mnt_id_xa, flags);
#else
    pfn_ida_free(sus_mount_mnt_id_ida, (unsigned int)id);
#endif
}

static void sus_mount_idmap_drop(int sus_id);

static atomic_t n_clone_mnt_hidden = ATOMIC_INIT(0);
static atomic_t n_clone_mnt_root = ATOMIC_INIT(0);
static atomic_t n_clone_mnt_rehomed = ATOMIC_INIT(0);
static atomic_t n_clone_mnt_failed = ATOMIC_INIT(0);

/* Move a protected mount from the stock small-id range into the KSU range and
 * report the small id it used to own.  The caller decides when that id can go
 * back to the allocator: copy_tree() clones in DFS order, so while that walk is
 * in progress the old id is handed to the next visible clone (see the handoff
 * notes at kr_copy_tree) instead of being released into general allocation and
 * potentially stolen by an unrelated mount.  Outside such a walk the caller
 * releases it immediately, exactly like the first fix did.
 *
 * Returns the old small id (> 0) on success, 0 when the mount did not need
 * rehoming, or a negative errno on allocation failure.  On failure the mount
 * keeps its small id and the caller must not touch any pending handoff id. */
static int sus_mount_rehome_id(struct mount *r)
{
    int old_id, new_id;

    if (!r || (unsigned int)r->mnt_id >= SUS_MOUNT_KSU_ID_MIN)
        return 0;
    new_id = sus_mount_ida_alloc_atomic();
    if (new_id < (int)DEFAULT_KSU_MNT_ID) {
        if (new_id >= 0)
            sus_mount_ida_release_atomic(new_id);
        if (atomic_inc_return(&n_clone_mnt_failed) == 1)
            pr_warn("mount_hide: could not allocate a KSU-range id in probe context (%d); a hidden mount keeps its small id and can leave a mount-id gap\n",
                    new_id);
        return new_id < 0 ? new_id : -ERANGE;
    }
    old_id = r->mnt_id;
    r->mnt_id = new_id;
    /* Drop any fdinfo/statx mapping keyed by the small id before it goes back
     * to mnt_id_ida: rehoming recycles that id just like an unmount does, and
     * a stale mapping would rewrite the next mount that owns it.  The actual
     * release of old_id is the caller's decision (see above). */
    sus_mount_idmap_drop(old_id);
    atomic_inc(&n_clone_mnt_rehomed);
    return old_id;
}

static __nocfi int mh_security_secctx_to_secid(const char *secdata, u32 seclen, u32 *secid)
{
    if (!pfn_security_secctx_to_secid)
        return -ENOSYS;
    return pfn_security_secctx_to_secid(secdata, seclen, secid);
}

static __nocfi char *sus_mount_d_path(const struct path *path, char *buf, int buflen)
{
    if (!pfn_d_path)
        return ERR_PTR(-ENOSYS);
    return pfn_d_path(path, buf, buflen);
}

static __nocfi char *mh_dentry_path_raw(struct dentry *dentry, char *buf, int buflen)
{
    if (!pfn_dentry_path_raw)
        return ERR_PTR(-ENOSYS);
    return pfn_dentry_path_raw(dentry, buf, buflen);
}

/* Effective threshold: clamped on every read too, because the sysfs knob can be
 * written at any time (init/enable also write the clamped value back). */
static unsigned long sus_mount_min_mnt_id(void)
{
    if (param_min_mnt_id < SUS_MOUNT_MIN_SANE_MNT_ID)
        return DEFAULT_KSU_MNT_ID;
    return param_min_mnt_id;
}

/* Declared up here because the new hooks' stat node reports it (it is otherwise
 * set by sus_mount_register() further down). */
static bool mount_registered;

/* Serialises the enable/disable control surface.  The supercall handler runs from the caller's
 * task_work, i.e. in process context, so two tasks (or a task and a `/proc/susfs_hide_mounts`
 * write) can enter sus_mount_register()/sus_mount_unregister() at the same time.  Both do
 * check-then-act on `mount_registered` and then call register_kprobe()/register_kretprobe(),
 * which sleep - and registering the same probe object twice is not harmless: an
 * address-registered kretprobe goes through warn_kprobe_rereg() (a WARN_ON_ONCE with a stack
 * trace naming this module, exactly the trace the file's header says must not appear), while a
 * name-registered one fails and the caller reports -EINVAL to userspace even though the other
 * task armed it.  sus_path.c and susfs_open_redirect.c already serialise their arm paths this
 * way. */
static DEFINE_MUTEX(sus_mount_ctl_lock);

static int sus_mount_register(void);
static void sus_mount_unregister(void);

/* ---- the same id in the two other places upstream rewrites ----
 *
 * Not enough to skip the mount line: /proc/<pid>/fdinfo/N prints "mnt_id:\t<i>" and statx(2)
 * returns stx_mnt_id, both taken straight from the mount the file lives on, so an app can
 * collect the mnt_ids of the fds it holds and look for ones /proc/self/mountinfo never
 * mentions - a positive indicator that something is hidden, and one that needs no root.
 * Upstream rewrites both to the id of the first mount up the chain that is not a KSU mount
 * (susfs_get_non_sus_mnt_id_from_mnt(), patch:849-858); that value is computed here once per
 * marked mount, at marking time, and kept in a small id table, because at rewrite time all we
 * have is the id (kprobe context: no sleeping, no lookups).
 *
 * The key is the one piece of state the kernel can hand to somebody else: mnt ids go back to
 * mnt_id_ida in mnt_free_id(), and the reuse is immediate, not theoretical - measured on this
 * device: mount tmpfs, note the id, umount, mount again hands out the SAME id.  Each entry
 * therefore carries the s_dev it was learned on and is dropped when (a) its superblock is torn
 * down (kprobe on generic_shutdown_super(), the earliest point where nothing can have taken the
 * id yet), (b) a mount that is NOT ours is seen carrying that id - proof of a recycle, so the
 * hide hook drops the entry right there (sus_mount_idmap_drop()), which is what keeps the table
 * fixed-size by reusing freed slots - or (c) it is refreshed by seeing one of OUR mounts again.
 * A refresh must UPDATE an existing entry, never skip it: a namespace's death returns its ids
 * to the allocator immediately, so the very next cloned namespace can be handed the same id
 * for a mount whose visible ancestor is different.  Left over is an id recycled while nobody
 * reads a mount table at all: no reader then holds a mount list to compare the rewritten number
 * against.  A shown_id needs no expiry of its own: an ancestor of its mount cannot be unmounted
 * while the child is alive. */
/* 1024 slots in 256 hash buckets: the old sorted 1024-entry table did a binary
 * search plus memmove under one spinlock for every add/drop, and show_pre called
 * the drop path for every visible non-ours mount.  Readers are lockless now
 * (global seqcount over the static entry array), and each bucket carries an
 * occupancy bit so an ordinary id that was never learned skips even the
 * sequence-counter read loop.  Writes are serialised by idmap_lock; exact
 * repeats of note_id() return before taking it.  Overflow is counted and
 * warned once; the live count is atomic. */
#define SUS_MOUNT_IDMAP_MAX 1024
#define SUS_MOUNT_IDMAP_BUCKETS 256
#define SUS_MOUNT_IDMAP_BUCKET_MASK (SUS_MOUNT_IDMAP_BUCKETS - 1)

/* sus_id is never 0; next is index+1 so 0 terminates a chain / free list. */
struct sus_mount_idmap_entry {
    int sus_id;
    int shown_id;
    dev_t s_dev;	/* the superblock the mount lived on (see the drop note) */
    int next;
};

static struct sus_mount_idmap_entry mount_idmap[SUS_MOUNT_IDMAP_MAX];
static int idmap_head[SUS_MOUNT_IDMAP_BUCKETS];		/* entry index+1 */
static DECLARE_BITMAP(idmap_occ, SUS_MOUNT_IDMAP_BUCKETS);
static int idmap_free_head;				/* entry index+1 */
static int idmap_next_alloc;
static atomic_t n_idmap_live = ATOMIC_INIT(0);
static DEFINE_SPINLOCK(idmap_lock);
static seqcount_t idmap_seq = SEQCNT_ZERO(idmap_seq);
static atomic_t n_idmap_recycled = ATOMIC_INIT(0);	/* stale entries dropped */
static atomic_t n_idmap_dropped_dev = ATOMIC_INIT(0);	/* dropped at sb teardown */
static atomic_t n_idmap_full = ATOMIC_INIT(0);		/* failed insert attempts, not distinct mounts */

static atomic_t n_fdinfo_hits = ATOMIC_INIT(0);
static atomic_t n_fdinfo_rewrites = ATOMIC_INIT(0);
static atomic_t n_statx_hits = ATOMIC_INIT(0);
static atomic_t n_statx_rewrites = ATOMIC_INIT(0);

static inline u32 mh_hash_id(int id)
{
    u32 x = (u32)id;

    x ^= x >> 16;
    x *= 0x7feb352dU;
    x ^= x >> 15;
    x *= 0x846ca68bU;
    x ^= x >> 16;
    return x & SUS_MOUNT_IDMAP_BUCKET_MASK;
}

/* Lockless lookup: safe because entries are static and contain no pointers.  A
 * writer that mutates the chain holds idmap_lock with preemption disabled and
 * wraps the change in write_seqcount_begin/end; readers retry on a sequence
 * change.  The loop bound also stops a reader that observed an in-flight
 * unlink before retrying from walking the free list forever. */
static bool sus_mount_idmap_lookup(int sus_id, int *shown_out, dev_t *dev_out)
{
    u32 b;
    unsigned int seq;
    int slot1, steps;
    bool found;

    if (sus_id <= 0)
        return false;
    b = mh_hash_id(sus_id);
    if (!test_bit((int)b, idmap_occ))
        return false;
    for (;;) {
        seq = read_seqcount_begin(&idmap_seq);
        found = false;
        slot1 = READ_ONCE(idmap_head[b]);
        for (steps = 0; slot1 && steps < SUS_MOUNT_IDMAP_MAX; steps++) {
            struct sus_mount_idmap_entry *e;
            int idx = slot1 - 1;

            if (idx < 0 || idx >= SUS_MOUNT_IDMAP_MAX)
                break;
            e = &mount_idmap[idx];
            if (READ_ONCE(e->sus_id) == sus_id) {
                if (shown_out)
                    *shown_out = READ_ONCE(e->shown_id);
                if (dev_out)
                    *dev_out = READ_ONCE(e->s_dev);
                found = true;
                break;
            }
            slot1 = READ_ONCE(e->next);
        }
        if (!read_seqcount_retry(&idmap_seq, seq))
            return found;
    }
}

static int sus_mount_idmap_live(void)
{
    return atomic_read(&n_idmap_live);
}

/* Writer-side lookup; idmap_lock held. */
static struct sus_mount_idmap_entry *idmap_find_locked(int sus_id, u32 b,
                                                       int *prev_idx_out)
{
    int prev_idx = -1;
    int slot1 = idmap_head[b];

    while (slot1) {
        int idx = slot1 - 1;
        struct sus_mount_idmap_entry *e;

        if (idx < 0 || idx >= SUS_MOUNT_IDMAP_MAX)
            break;
        e = &mount_idmap[idx];
        if (e->sus_id == sus_id) {
            if (prev_idx_out)
                *prev_idx_out = prev_idx;
            return e;
        }
        prev_idx = idx;
        slot1 = e->next;
    }
    return NULL;
}

static int idmap_alloc_slot_locked(void)
{
    int slot;

    if (idmap_free_head) {
        slot = idmap_free_head - 1;
        idmap_free_head = mount_idmap[slot].next;
        return slot;
    }
    if (idmap_next_alloc < SUS_MOUNT_IDMAP_MAX)
        return idmap_next_alloc++;
    return -1;
}

/* Caller holds idmap_lock inside write_seqcount_begin/end. */
static void idmap_unlink_locked(struct sus_mount_idmap_entry *e, int prev_idx, u32 b)
{
    int idx = (int)(e - mount_idmap);

    if (prev_idx >= 0)
        mount_idmap[prev_idx].next = e->next;
    else
        idmap_head[b] = e->next;
    if (!idmap_head[b])
        clear_bit((int)b, idmap_occ);
    e->next = idmap_free_head;
    idmap_free_head = idx + 1;
    atomic_dec(&n_idmap_live);
}

/* Returns true when the table changed (entry inserted or updated); repeats of
 * an exact pair and overflow failures return false so adoption can avoid
 * counting or logging a no-op. */
static bool sus_mount_idmap_add(int sus_id, int shown_id, dev_t s_dev)
{
    unsigned long flags;
    u32 b;
    int shown;
    dev_t dev;
    bool warn_full = false;

    if (sus_id <= 0 || shown_id <= 0)
        return false;
    /* Repeated show_pre calls on the same hidden mount repeat the same pair;
     * do not touch the writer lock when the entry is already exact. */
    if (sus_mount_idmap_lookup(sus_id, &shown, &dev) &&
        shown == shown_id && dev == s_dev)
        return false;

    b = mh_hash_id(sus_id);
    spin_lock_irqsave(&idmap_lock, flags);
    {
        int prev_idx = -1;
        struct sus_mount_idmap_entry *e = idmap_find_locked(sus_id, b, &prev_idx);

        if (e) {
            if (e->shown_id == shown_id && e->s_dev == s_dev) {
                spin_unlock_irqrestore(&idmap_lock, flags);
                return false;
            }
            write_seqcount_begin(&idmap_seq);
            WRITE_ONCE(e->shown_id, shown_id);
            WRITE_ONCE(e->s_dev, s_dev);
            write_seqcount_end(&idmap_seq);
            spin_unlock_irqrestore(&idmap_lock, flags);
            return true;
        }
    }
    {
        int slot = idmap_alloc_slot_locked();

        if (slot < 0) {
            /* No slot: sus_mount_shown_for() answers 0 and statx/fdinfo keep the
             * KSU-range id.  Count it so the overflow is visible on mount_stat. */
            if (atomic_inc_return(&n_idmap_full) == 1)
                warn_full = true;
            spin_unlock_irqrestore(&idmap_lock, flags);
            if (warn_full)
                pr_warn("sus_mount: id map full at %d entries - further marked mounts keep their KSU-range id in statx(STATX_MNT_ID) and fdinfo; raise SUS_MOUNT_IDMAP_MAX\n",
                        SUS_MOUNT_IDMAP_MAX);
            return false;
        }
        {
            struct sus_mount_idmap_entry *e = &mount_idmap[slot];

            write_seqcount_begin(&idmap_seq);
            WRITE_ONCE(e->sus_id, sus_id);
            WRITE_ONCE(e->shown_id, shown_id);
            WRITE_ONCE(e->s_dev, s_dev);
            e->next = idmap_head[b];
            WRITE_ONCE(idmap_head[b], slot + 1);
            set_bit((int)b, idmap_occ);
            write_seqcount_end(&idmap_seq);
            atomic_inc(&n_idmap_live);
        }
    }
    spin_unlock_irqrestore(&idmap_lock, flags);
    return true;
}

/* Every entry whose mount lived on @s_dev is worthless now: that superblock is
 * being shut down (see the note on sus_mount_ident_drop_dev()). */
static void sus_mount_idmap_drop_dev(dev_t s_dev)
{
    unsigned long flags;
    int b;

    spin_lock_irqsave(&idmap_lock, flags);
    write_seqcount_begin(&idmap_seq);
    for (b = 0; b < SUS_MOUNT_IDMAP_BUCKETS; b++) {
        int prev_idx = -1;
        int slot1 = idmap_head[b];

        while (slot1) {
            int idx = slot1 - 1;
            struct sus_mount_idmap_entry *e;
            int next1;

            if (idx < 0 || idx >= SUS_MOUNT_IDMAP_MAX)
                break;
            e = &mount_idmap[idx];
            next1 = e->next;
            if (e->s_dev == s_dev) {
                idmap_unlink_locked(e, prev_idx, (u32)b);
                atomic_inc(&n_idmap_dropped_dev);
            } else {
                prev_idx = idx;
            }
            slot1 = next1;
        }
    }
    write_seqcount_end(&idmap_seq);
    spin_unlock_irqrestore(&idmap_lock, flags);
}

/* The id in @sus_id now belongs to a mount that is NOT ours, so what was learned for it
 * described a mount that no longer exists - a recycled id, observable in the hide hooks.
 * Rehoming a hidden mount also releases its old small id, so it calls this too. */
static void sus_mount_idmap_drop(int sus_id)
{
    unsigned long flags;
    u32 b;
    int prev_idx = -1;
    struct sus_mount_idmap_entry *e;

    if (sus_id <= 0)
        return;
    /* Most show_pre calls are for visible mounts that were never in the map;
     * that probe is lockless. */
    if (!sus_mount_idmap_lookup(sus_id, NULL, NULL))
        return;
    b = mh_hash_id(sus_id);
    spin_lock_irqsave(&idmap_lock, flags);
    e = idmap_find_locked(sus_id, b, &prev_idx);
    if (e) {
        write_seqcount_begin(&idmap_seq);
        idmap_unlink_locked(e, prev_idx, b);
        write_seqcount_end(&idmap_seq);
        atomic_inc(&n_idmap_recycled);
    }
    spin_unlock_irqrestore(&idmap_lock, flags);
}

/* 0 means "not one of ours" - mnt_id 0 is never handed out. */
static int sus_mount_shown_for(int sus_id)
{
    int shown = 0;

    if (sus_mount_idmap_lookup(sus_id, &shown, NULL))
        return shown;
    return 0;
}

static void sus_mount_idmap_clear(void)
{
    unsigned long flags;

    spin_lock_irqsave(&idmap_lock, flags);
    write_seqcount_begin(&idmap_seq);
    memset(idmap_head, 0, sizeof(idmap_head));
    bitmap_zero(idmap_occ, SUS_MOUNT_IDMAP_BUCKETS);
    idmap_free_head = 0;
    idmap_next_alloc = 0;
    atomic_set(&n_idmap_live, 0);
    write_seqcount_end(&idmap_seq);
    spin_unlock_irqrestore(&idmap_lock, flags);
}

/* Upstream's susfs_get_non_sus_mnt_id_from_mnt(): climb past every marked mount
 * and report the id of the first one that is not ours.  Must be called AFTER
 * r->mnt_id has been replaced - upstream relies on the same thing, i.e. on the
 * starting mount already carrying a KSU-range id, or the loop would stop at the
 * mount itself and report its own (hidden) number. */
static int sus_mount_shown_id(struct mount *mnt)
{
    while (mnt && mnt->mnt_parent && mnt != mnt->mnt_parent &&
           (unsigned int)mnt->mnt_id >= SUS_MOUNT_KSU_ID_MIN)
        mnt = mnt->mnt_parent;
    return mnt ? mnt->mnt_id : 0;
}

/* ---- "is this mount one of ours", by IDENTITY and not only by id ----
 *
 * The id test is a property of ONE mount object in ONE namespace, and the id only
 * exists because the marking scan put it there: a KSU mount inside the app/zygote
 * namespace carries whatever id the stock allocator gave it (measured: the
 * meta-overlayfs mount is 2000000000 in the init namespace and 1111 in the
 * zygote's), so the id test hid the line in one view and left it in the other - the
 * app's own mount table, the one a checker reads.
 *
 * So the scan remembers what survives a namespace boundary (the mount OBJECT does not, its
 * filesystem does): s_dev + root ino, exact and cheap, because the root dentry is shared by
 * every mount of a superblock and a second tmpfs has its own root inode.  The NUMBER is
 * stored, not the dentry pointer: a held pointer would need dget() - pinning dentry and inode
 * past the superblock's shutdown, measured: rmmod of that build dput()'d it and panicked in
 * shmem_evict_inode, "Oops: Fatal exception" - or be used unlocked after the mount is gone.
 * mnt_devname is compared only when the recorded devname itself matches the protected
 * prefix list: a generic path-shaped source such as "/dev/block/dm-52" is shared by /data
 * and every stock bind on that superblock, so keeping it as a fallback key would hide all
 * of those mounts because one APK bind was accepted.
 *
 * Only mounts the scan ACCEPTS are recorded, so this never widens into "hide anything that
 * looks similar".  A record is valid only while its filesystem is mounted, and its keys are
 * reusable: measured, a tmpfs mounted/recorded/unmounted by this test left s_dev 0:304 and
 * root inode 1 behind and the very next tmpfs got both, i.e. a stale record hid an unrelated
 * filesystem - hence the kprobe on generic_shutdown_super() that drops every record whose
 * s_dev is going away. */
#define SUS_MOUNT_DEVNAME_MAX 64
#define SUS_MOUNT_DEVNAME_STORED (SUS_MOUNT_DEVNAME_MAX - 1)
#define SUS_MOUNT_IDENT_MAX 1024
#define SUS_MOUNT_IDENT_BUCKETS 256
#define SUS_MOUNT_IDENT_BUCKET_MASK (SUS_MOUNT_IDENT_BUCKETS - 1)
#define SUS_MOUNT_IDENT_F_DEVNAME_OURS 0x01
#define SUS_MOUNT_IDENT_F_TRUNCATED 0x02
/* Defined with the scan helpers further down; the identity test needs it here. */
static bool sus_mount_path_is_ours(const char *s);

/* Compact, hash-indexed records.  The old inline 64-byte devname made every
 * record ~88 bytes even though most accepted mounts (the YouTube bind, the
 * meta-overlayfs mount) have a generic block-device source that is never a
 * fallback key; the devname is now allocated only when devname_is_ours, and
 * only the copied prefix length.  Key and devname buckets carry occupancy bits,
 * so a visible mount's lookup is one hash plus a bit test when no record
 * shares that bucket; the lock is taken only for a possible hit. */
struct sus_mount_ident {
    char *devname;		/* allocated only when F_DEVNAME_OURS */
    unsigned long root_ino;	/* 0 = free slot */
    dev_t s_dev;
    int next_key;		/* bucket/free chain, index+1, 0 = end */
    int next_name;
    u8 name_len;
    u8 flags;
};

static struct sus_mount_ident mount_ident[SUS_MOUNT_IDENT_MAX];
static int ident_key_head[SUS_MOUNT_IDENT_BUCKETS];
static int ident_name_head[SUS_MOUNT_IDENT_BUCKETS];
static DECLARE_BITMAP(ident_key_occ, SUS_MOUNT_IDENT_BUCKETS);
static DECLARE_BITMAP(ident_name_occ, SUS_MOUNT_IDENT_BUCKETS);
static int ident_free_head;
static int ident_next_alloc;
static atomic_t n_ident_live_count = ATOMIC_INIT(0);
static atomic_t n_ident_name_count = ATOMIC_INIT(0);
static DEFINE_SPINLOCK(ident_lock);
static atomic_t n_ident_hits = ATOMIC_INIT(0);		/* hidden by identity, not by id */
static atomic_t n_ident_learned = ATOMIC_INIT(0);	/* ids learned while hiding */
static atomic_t n_ident_full = ATOMIC_INIT(0);		/* records that found no slot */
static atomic_t n_ident_name_fail = ATOMIC_INIT(0);	/* devname fallback allocation failures */
static atomic_t n_ident_dropped_dev = ATOMIC_INIT(0);	/* records dropped at sb teardown */
static atomic_t n_sb_down = ATOMIC_INIT(0);		/* superblocks seen shut down */

static int mount_dbg;
module_param_named(mount_dbg, mount_dbg, int, 0644);
/* Diagnostic: name the fields the identity test compares, for the first few mounts the
 * hook sees, so "why did identity not match" is answerable from dmesg instead of guessed. */
static atomic_t n_dbg_logged = ATOMIC_INIT(0);

static inline u32 mh_hash_dev_ino(dev_t s_dev, unsigned long ino)
{
    u64 h = ((u64)(u32)s_dev << 32) ^ (u64)ino;

    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    h *= 0xc4ceb9fe1a85ec53ULL;
    h ^= h >> 33;
    return (u32)h & SUS_MOUNT_IDENT_BUCKET_MASK;
}

static inline u32 mh_hash_devname(const char *s, size_t len)
{
    u32 h = 2166136261u;
    size_t i;

    for (i = 0; i < len; i++) {
        h ^= (u8)s[i];
        h *= 16777619u;
    }
    return h & SUS_MOUNT_IDENT_BUCKET_MASK;
}

static int sus_mount_ident_live(void)
{
    return atomic_read(&n_ident_live_count);
}

/* Caller holds ident_lock.  Remove one active record from both chains, free its
 * devname and push the slot on the free list. */
static void ident_unlink_slot_locked(int idx)
{
    struct sus_mount_ident *e = &mount_ident[idx];
    u32 kb = mh_hash_dev_ino(e->s_dev, e->root_ino);
    int *link;

    link = &ident_key_head[kb];
    while (*link) {
        int cur = *link - 1;

        if (cur == idx) {
            *link = e->next_key;
            break;
        }
        if (cur < 0 || cur >= SUS_MOUNT_IDENT_MAX)
            break;
        link = &mount_ident[cur].next_key;
    }
    if (!ident_key_head[kb])
        clear_bit((int)kb, ident_key_occ);
    if (e->devname) {
        u32 nb = mh_hash_devname(e->devname, e->name_len);

        link = &ident_name_head[nb];
        while (*link) {
            int cur = *link - 1;

            if (cur == idx) {
                *link = e->next_name;
                break;
            }
            if (cur < 0 || cur >= SUS_MOUNT_IDENT_MAX)
                break;
            link = &mount_ident[cur].next_name;
        }
        if (!ident_name_head[nb])
            clear_bit((int)nb, ident_name_occ);
        kfree(e->devname);
        e->devname = NULL;
        atomic_dec(&n_ident_name_count);
    }
    atomic_dec(&n_ident_live_count);
    e->root_ino = 0;
    e->flags = 0;
    e->name_len = 0;
    e->next_name = 0;
    e->next_key = ident_free_head;
    ident_free_head = idx + 1;
}

/* Process or probe context.  Takes no reference on anything (see the note
 * above): the record is numbers and a bounded heap string, so a record whose
 * mount is long gone costs nothing and cannot keep a filesystem alive.
 * Returns true only when a new record was inserted; an existing key is a
 * no-op (the repeated adopt/scan path must not allocate or count it). */
static bool sus_mount_ident_add(struct mount *r)
{
    const char *devname = r->mnt_devname;
    struct dentry *root = r->mnt.mnt_root;
    unsigned long ino;
    unsigned long flags;
    dev_t s_dev;
    bool devname_ours;
    bool name_fail = false;
    bool full = false;
    bool added = false;
    char *namecopy = NULL;
    u8 name_len = 0;
    u8 name_flags = 0;
    u32 kb;
    int slot1, i = -1;

    if (!root || !root->d_inode)
        return false;
    ino = root->d_inode->i_ino;
    if (!ino)
        return false;
    s_dev = r->mnt.mnt_sb->s_dev;
    kb = mh_hash_dev_ino(s_dev, ino);

    /* Check the key bucket under the lock before allocating a devname copy:
     * repeated adoption of the same mount must be a no-op.  The lookup is
     * repeated after allocation so concurrent recorders cannot both insert. */
    if (test_bit((int)kb, ident_key_occ)) {
        spin_lock_irqsave(&ident_lock, flags);
        for (slot1 = ident_key_head[kb]; slot1; ) {
            int idx = slot1 - 1;
            struct sus_mount_ident *e;

            if (idx < 0 || idx >= SUS_MOUNT_IDENT_MAX)
                break;
            e = &mount_ident[idx];
            if (e->root_ino == ino && e->s_dev == s_dev) {
                spin_unlock_irqrestore(&ident_lock, flags);
                return false;
            }
            slot1 = e->next_key;
        }
        spin_unlock_irqrestore(&ident_lock, flags);
    }

    /* Only a source that is itself a protected path may be a fallback key.  A plain
     * block-device source (/dev/block/dm-52) is the devname of the superblock root
     * mount and every stock bind on it, so it identifies nothing by itself. */
    devname_ours = devname && devname[0] == '/' && sus_mount_path_is_ours(devname);
    if (devname_ours) {
        size_t full_len = strlen(devname);
        size_t copy_len = full_len;
        bool truncated = false;

        name_flags = SUS_MOUNT_IDENT_F_DEVNAME_OURS;
        if (full_len >= SUS_MOUNT_DEVNAME_MAX) {
            copy_len = SUS_MOUNT_DEVNAME_STORED;
            truncated = true;
            name_flags |= SUS_MOUNT_IDENT_F_TRUNCATED;
        }
        name_len = (u8)copy_len;
        /* GFP_ATOMIC: the scan calls this under ns_lock / rcu_read_lock and the
         * attach return runs in kretprobe context. */
        namecopy = kmalloc(copy_len + 1, GFP_ATOMIC);
        if (namecopy) {
            memcpy(namecopy, devname, copy_len);
            namecopy[copy_len] = '\0';
        } else {
            name_flags = 0;
            name_len = 0;
            name_fail = true;
        }
    }

    spin_lock_irqsave(&ident_lock, flags);
    /* Re-check the key bucket under the lock so two scans cannot both add the
     * same record; a re-enable finds it here. */
    for (slot1 = ident_key_head[kb]; slot1; ) {
        int idx = slot1 - 1;
        struct sus_mount_ident *e;

        if (idx < 0 || idx >= SUS_MOUNT_IDENT_MAX)
            break;
        e = &mount_ident[idx];
        if (e->root_ino == ino && e->s_dev == s_dev)
            goto out;
        slot1 = e->next_key;
    }
    if (ident_free_head) {
        i = ident_free_head - 1;
        ident_free_head = mount_ident[i].next_key;
    } else if (ident_next_alloc < SUS_MOUNT_IDENT_MAX) {
        i = ident_next_alloc++;
    } else {
        full = true;
        goto out;
    }
    {
        struct sus_mount_ident *e = &mount_ident[i];

        e->devname = namecopy;
        e->s_dev = s_dev;
        e->root_ino = ino;
        e->name_len = name_len;
        e->flags = name_flags;
        e->next_key = ident_key_head[kb];
        e->next_name = 0;
        ident_key_head[kb] = i + 1;
        set_bit((int)kb, ident_key_occ);
        if (namecopy) {
            u32 nb = mh_hash_devname(namecopy, name_len);

            e->next_name = ident_name_head[nb];
            ident_name_head[nb] = i + 1;
            set_bit((int)nb, ident_name_occ);
            atomic_inc(&n_ident_name_count);
            namecopy = NULL;
        }
        atomic_inc(&n_ident_live_count);
        added = true;
        if (mount_dbg)
            MH_LOGI("sus_mount: ident[%d] s_dev=%u root_ino=%lu devname=%s\n",
                    i, (unsigned int)e->s_dev, ino,
                    e->devname ? e->devname : "(not a protected path)");
    }
out:
    spin_unlock_irqrestore(&ident_lock, flags);
    kfree(namecopy);
    if (name_fail && i >= 0) {
        if (atomic_inc_return(&n_ident_name_fail) == 1)
            pr_warn("sus_mount: identity devname fallback allocation failed; %s is matched by s_dev+ino only\n",
                    devname ? devname : "(no devname)");
    }
    if (full) {
        if (atomic_inc_return(&n_ident_full) == 1)
            pr_warn("sus_mount: identity table full (%d), %s is NOT recognised in other namespaces\n",
                    SUS_MOUNT_IDENT_MAX,
                    devname ? devname : "(no devname)");
    }
    return added;
}

/* Interrupt-context safe (kprobe pre_handler): lockless occupancy bit test
 * first, hash lookup only when a bucket can match. */
static bool sus_mount_ident_match(struct mount *r)
{
    const char *devname = r->mnt_devname;
    struct dentry *root = r->mnt.mnt_root;
    unsigned long ino = (root && root->d_inode) ? root->d_inode->i_ino : 0;
    unsigned long flags;
    dev_t s_dev;
    u32 kb, nb = 0;
    bool key_possible, name_possible = false;
    bool found = false;
    int slot1;

    if (!ino)
        return false;
    s_dev = r->mnt.mnt_sb->s_dev;
    kb = mh_hash_dev_ino(s_dev, ino);
    key_possible = test_bit((int)kb, ident_key_occ);
    if (atomic_read(&n_ident_name_count) && devname) {
        size_t nlen = strnlen(devname, SUS_MOUNT_DEVNAME_STORED);

        if (nlen) {
            nb = mh_hash_devname(devname, nlen);
            name_possible = test_bit((int)nb, ident_name_occ);
        }
    }
    if (!key_possible && !name_possible)
        return false;
    spin_lock_irqsave(&ident_lock, flags);
    if (key_possible) {
        for (slot1 = ident_key_head[kb]; slot1; ) {
            int idx = slot1 - 1;
            struct sus_mount_ident *e;

            if (idx < 0 || idx >= SUS_MOUNT_IDENT_MAX)
                break;
            e = &mount_ident[idx];
            if (e->root_ino == ino && e->s_dev == s_dev) {
                found = true;
                break;
            }
            slot1 = e->next_key;
        }
    }
    if (!found && name_possible) {
        for (slot1 = ident_name_head[nb]; slot1; ) {
            int idx = slot1 - 1;
            struct sus_mount_ident *e;

            if (idx < 0 || idx >= SUS_MOUNT_IDENT_MAX)
                break;
            e = &mount_ident[idx];
            if (e->devname) {
                if (e->flags & SUS_MOUNT_IDENT_F_TRUNCATED) {
                    if (!strncmp(e->devname, devname, SUS_MOUNT_DEVNAME_STORED)) {
                        found = true;
                        break;
                    }
                } else if (!strcmp(e->devname, devname)) {
                    found = true;
                    break;
                }
            }
            slot1 = e->next_name;
        }
    }
    spin_unlock_irqrestore(&ident_lock, flags);
    return found;
}

/**
 * sus_mount_ident_drop_dev() - forget every record that lived on @s_dev
 *
 * From a kprobe on generic_shutdown_super(): without it a record outlives its filesystem,
 * and the numbers it is keyed by are recyclable (measured above), so a stale record hides
 * an unrelated filesystem.  Process context, takes only our own spinlock, never sleeps.
 */
static void sus_mount_ident_drop_dev(dev_t s_dev)
{
    unsigned long flags;
    int i;

    spin_lock_irqsave(&ident_lock, flags);
    for (i = 0; i < SUS_MOUNT_IDENT_MAX; i++) {
        if (mount_ident[i].root_ino && mount_ident[i].s_dev == s_dev) {
            ident_unlink_slot_locked(i);
            atomic_inc(&n_ident_dropped_dev);
        }
    }
    spin_unlock_irqrestore(&ident_lock, flags);
}

static void sus_mount_ident_clear(void)
{
    unsigned long flags;
    int i;

    spin_lock_irqsave(&ident_lock, flags);
    for (i = 0; i < SUS_MOUNT_IDENT_MAX; i++) {
        if (mount_ident[i].devname) {
            kfree(mount_ident[i].devname);
            mount_ident[i].devname = NULL;
        }
    }
    memset(mount_ident, 0, sizeof(mount_ident));
    memset(ident_key_head, 0, sizeof(ident_key_head));
    memset(ident_name_head, 0, sizeof(ident_name_head));
    bitmap_zero(ident_key_occ, SUS_MOUNT_IDENT_BUCKETS);
    bitmap_zero(ident_name_occ, SUS_MOUNT_IDENT_BUCKETS);
    ident_free_head = 0;
    ident_next_alloc = 0;
    atomic_set(&n_ident_live_count, 0);
    atomic_set(&n_ident_name_count, 0);
    spin_unlock_irqrestore(&ident_lock, flags);
}

/* ---- source-root -> host mountpoint mapping ----
 *
 * A bind mount's mountinfo "root" field is relative to the superblock root,
 * while its mountpoint is where it appears in the namespace.  The YouTube bind
 * has root "/adb/rvhc/youtube-morphe-jhc.apk" and mountpoint
 * "/data/app/.../base.apk"; neither its devname ("/dev/block/dm-52") nor its
 * mountpoint starts with the protected prefix.  Its filesystem root mount is
 * "/" on /data (same s_dev 254:52), so root-relative path combined with that
 * root mountpoint yields "/data/adb/rvhc/youtube-morphe-jhc.apk", which matches
 * the protected "/data/adb/" prefix.  Stock binds on the same superblock
 * (/user, /user_de, /misc_ce, /data, /media, ...) map to /data/user, etc. and
 * remain excluded by the anchored prefix test. */
#define MH_ROOT_MAP_MAX 512
#define MH_ROOT_PATH_MAX 256
#define MH_ROOT_MAP_BUCKETS 256
#define MH_ROOT_MAP_BUCKET_MASK (MH_ROOT_MAP_BUCKETS - 1)
#define MH_DYNAMIC_PATH_MAX 512

/* Compact records indexed by a hash of s_dev: the old 512-entry array kept a
 * 256-byte path inline (~134 KiB of .bss) and scanned all of it on every
 * lookup, including for visible mounts that never match a root map.  The path
 * is now an exact-size allocation, and an occupancy bitmap answers the common
 * miss without taking the spinlock. */
struct mh_root_entry {
    char *path;
    dev_t s_dev;
    int next;			/* bucket/free chain, index+1, 0 = end */
};

static struct mh_root_entry mh_root_maps[MH_ROOT_MAP_MAX];
static int mh_root_head[MH_ROOT_MAP_BUCKETS];
static DECLARE_BITMAP(mh_root_occ, MH_ROOT_MAP_BUCKETS);
static int mh_root_free_head;
static int mh_root_next_alloc;
static DEFINE_SPINLOCK(mh_root_lock);
static atomic_t n_root_live = ATOMIC_INIT(0);
static atomic_t n_root_added = ATOMIC_INIT(0);
static atomic_t n_root_full = ATOMIC_INIT(0);
static atomic_t n_root_nomem = ATOMIC_INIT(0);
static atomic_t n_root_dropped_dev = ATOMIC_INIT(0);
static atomic_t n_root_lookup_hits = ATOMIC_INIT(0);

static inline u32 mh_hash_dev(dev_t s_dev)
{
    u32 x = (u32)s_dev;

    x ^= x >> 16;
    x *= 0x7feb352dU;
    x ^= x >> 15;
    x *= 0x846ca68bU;
    x ^= x >> 16;
    return x & MH_ROOT_MAP_BUCKET_MASK;
}

static int mh_root_find_locked(u32 b, dev_t s_dev)
{
    int slot1;

    for (slot1 = mh_root_head[b]; slot1; ) {
        int idx = slot1 - 1;
        struct mh_root_entry *e;

        if (idx < 0 || idx >= MH_ROOT_MAP_MAX)
            break;
        e = &mh_root_maps[idx];
        if (e->path && e->s_dev == s_dev)
            return idx;
        slot1 = e->next;
    }
    return -1;
}

static void mh_root_map_drop_dev(dev_t s_dev)
{
    unsigned long flags;
    u32 b = mh_hash_dev(s_dev);
    int prev_idx = -1;
    int idx;
    char *free_path = NULL;

    spin_lock_irqsave(&mh_root_lock, flags);
    idx = mh_root_find_locked(b, s_dev);
    if (idx >= 0) {
        struct mh_root_entry *e = &mh_root_maps[idx];
        int cur;

        for (cur = mh_root_head[b]; cur && cur - 1 != idx; ) {
            int ci = cur - 1;

            if (ci < 0 || ci >= MH_ROOT_MAP_MAX)
                break;
            prev_idx = ci;
            cur = mh_root_maps[ci].next;
        }
        if (prev_idx >= 0)
            mh_root_maps[prev_idx].next = e->next;
        else
            mh_root_head[b] = e->next;
        if (!mh_root_head[b])
            clear_bit((int)b, mh_root_occ);
        free_path = e->path;
        e->path = NULL;
        e->s_dev = 0;
        e->next = mh_root_free_head;
        mh_root_free_head = idx + 1;
        atomic_dec(&n_root_live);
        atomic_inc(&n_root_dropped_dev);
    }
    spin_unlock_irqrestore(&mh_root_lock, flags);
    kfree(free_path);
}

static void mh_root_map_add(dev_t s_dev, const char *path, gfp_t gfp)
{
    unsigned long flags;
    char *copy;
    size_t len;
    u32 b;
    int slot = -1;

    if (!path || path[0] != '/')
        return;
    len = strnlen(path, MH_ROOT_PATH_MAX);
    if (!len || len >= MH_ROOT_PATH_MAX)
        return;
    b = mh_hash_dev(s_dev);

    /* The common caller is a scan seeing the same superblock's root again.
     * Answer that from the existing entry before allocating a path copy.  The
     * lookup takes the lock so it never races with a concurrent drop/reuse. */
    if (test_bit((int)b, mh_root_occ)) {
        spin_lock_irqsave(&mh_root_lock, flags);
        slot = mh_root_find_locked(b, s_dev);
        spin_unlock_irqrestore(&mh_root_lock, flags);
        if (slot >= 0)
            return;
    }

    copy = kmemdup(path, len + 1, gfp);
    if (!copy) {
        if (atomic_inc_return(&n_root_nomem) == 1)
            pr_warn("sus_mount: root-map path allocation failed - a later bind on that superblock may not resolve its source-root host path\n");
        return;
    }

    spin_lock_irqsave(&mh_root_lock, flags);
    /* Re-check under the lock: a concurrent recorder may have won the race. */
    if (mh_root_find_locked(b, s_dev) >= 0)
        goto dup;
    if (mh_root_free_head) {
        slot = mh_root_free_head - 1;
        mh_root_free_head = mh_root_maps[slot].next;
    } else if (mh_root_next_alloc < MH_ROOT_MAP_MAX) {
        slot = mh_root_next_alloc++;
    } else {
        atomic_inc(&n_root_full);
        goto dup;
    }
    {
        struct mh_root_entry *e = &mh_root_maps[slot];

        e->path = copy;
        e->s_dev = s_dev;
        e->next = mh_root_head[b];
        mh_root_head[b] = slot + 1;
        set_bit((int)b, mh_root_occ);
        copy = NULL;
        atomic_inc(&n_root_live);
        atomic_inc(&n_root_added);
    }
dup:
    spin_unlock_irqrestore(&mh_root_lock, flags);
    kfree(copy);
}

static bool mh_root_map_lookup(dev_t s_dev, char *out, int outlen)
{
    unsigned long flags;
    u32 b;
    bool found = false;
    int idx;

    if (!out || outlen <= 0)
        return false;
    b = mh_hash_dev(s_dev);
    if (!test_bit((int)b, mh_root_occ))
        return false;
    spin_lock_irqsave(&mh_root_lock, flags);
    idx = mh_root_find_locked(b, s_dev);
    if (idx >= 0) {
        struct mh_root_entry *e = &mh_root_maps[idx];
        size_t len = strnlen(e->path, MH_ROOT_PATH_MAX);

        if (len < (size_t)outlen) {
            memcpy(out, e->path, len + 1);
            found = true;
            atomic_inc(&n_root_lookup_hits);
        }
    }
    spin_unlock_irqrestore(&mh_root_lock, flags);
    return found;
}

static int mh_root_map_count(void)
{
    return atomic_read(&n_root_live);
}

static void mh_root_map_clear(void)
{
    unsigned long flags;
    int i;

    spin_lock_irqsave(&mh_root_lock, flags);
    for (i = 0; i < MH_ROOT_MAP_MAX; i++) {
        kfree(mh_root_maps[i].path);
        mh_root_maps[i].path = NULL;
    }
    memset(mh_root_maps, 0, sizeof(mh_root_maps));
    memset(mh_root_head, 0, sizeof(mh_root_head));
    bitmap_zero(mh_root_occ, MH_ROOT_MAP_BUCKETS);
    mh_root_free_head = 0;
    mh_root_next_alloc = 0;
    atomic_set(&n_root_live, 0);
    spin_unlock_irqrestore(&mh_root_lock, flags);
}

/* Record @r's mountpoint when it is the superblock's root mount.  Process or
 * kprobe context; d_path() is called through its resolved wrapper.  @gfp is
 * GFP_ATOMIC from both callers: the namespace scan runs under ns_lock/RCU and
 * the attach return probe runs in kretprobe context. */
static void mh_maybe_record_root(struct mount *r, char *buf, int buflen, gfp_t gfp)
{
    struct path p;
    char *dp;

    if (!r || !r->mnt.mnt_sb || !r->mnt.mnt_root)
        return;
    if (r->mnt.mnt_root != r->mnt.mnt_sb->s_root)
        return;
    if (!pfn_d_path)
        return;
    p.mnt = &r->mnt;
    p.dentry = r->mnt.mnt_root;
    dp = sus_mount_d_path(&p, buf, buflen);
    if (IS_ERR_OR_NULL(dp))
        return;
    mh_root_map_add(r->mnt.mnt_sb->s_dev, dp, gfp);
}

/* generic_shutdown_super(struct super_block *sb) - fs/super.c, EXPORT_SYMBOL, so
 * it is a real function in kallsyms and not an inlined call site.  Runs before the
 * device number is handed back (free_anon_bdev()/blkdev_put() happen in
 * kill_anon_super()/kill_block_super() after this returns), so a record cannot
 * survive into the window where a new filesystem holds the same s_dev. */
static int sus_mount_sb_down_pre(struct kprobe *kp, struct pt_regs *regs)
{
    struct super_block *sb = (struct super_block *)regs->regs[0];

    atomic_inc(&n_sb_down);
    if (!sb)
        return 0;
    sus_mount_ident_drop_dev(sb->s_dev);
    sus_mount_idmap_drop_dev(sb->s_dev);
    mh_root_map_drop_dev(sb->s_dev);
    return 0;
}

static struct kprobe kp_sb_down = {
    .symbol_name = "generic_shutdown_super",
    .pre_handler = sus_mount_sb_down_pre,
};
static bool kp_sb_down_ok;

/* The source-root rule alone: combine the learned superblock root mountpoint
 * with @r's root dentry relative to that superblock, and test the anchored
 * prefix list.  Shared by show-time protection and the detached clone check
 * (clone_mnt() returns before a destination mountpoint exists). */
static bool mh_mount_rootmap_path_is_ours(struct mount *r,
                                          char *pathbuf, int pathlen,
                                          char *relbuf, int rellen)
{
    char rootmap[MH_ROOT_PATH_MAX];
    char *rootrel;
    size_t rootlen, rellen2;

    if (!r || !pathbuf || pathlen <= 0 || !relbuf || rellen <= 0 ||
        !pfn_dentry_path_raw || !r->mnt.mnt_sb || !r->mnt.mnt_root)
        return false;
    if (!mh_root_map_lookup(r->mnt.mnt_sb->s_dev, rootmap, sizeof(rootmap)))
        return false;
    rootrel = mh_dentry_path_raw(r->mnt.mnt_root, relbuf, rellen);
    if (IS_ERR_OR_NULL(rootrel) || rootrel[0] != '/')
        return false;
    rootlen = strlen(rootmap);
    rellen2 = strlen(rootrel);
    if (!strcmp(rootmap, "/")) {
        if (rellen2 >= (size_t)pathlen)
            return false;
        memcpy(pathbuf, rootrel, rellen2 + 1);
    } else if (!strcmp(rootrel, "/")) {
        if (rootlen >= (size_t)pathlen)
            return false;
        memcpy(pathbuf, rootmap, rootlen + 1);
    } else {
        if (rootlen + rellen2 >= (size_t)pathlen)
            return false;
        memcpy(pathbuf, rootmap, rootlen);
        memcpy(pathbuf + rootlen, rootrel, rellen2 + 1);
    }
    return sus_mount_path_is_ours(pathbuf);
}

static bool mh_mount_dpath_is_protected(struct mount *r,
                                        char *pathbuf, int pathlen,
                                        char **why)
{
    struct path p;
    char *dp;

    if (!r || !r->mnt.mnt_root || !pathbuf || pathlen <= 0)
        return false;
    if (!pfn_d_path)
        return false;
    p.mnt = &r->mnt;
    p.dentry = r->mnt.mnt_root;
    dp = sus_mount_d_path(&p, pathbuf, pathlen);
    if (IS_ERR_OR_NULL(dp) || !sus_mount_path_is_ours(dp))
        return false;
    if (why)
        *why = dp;
    return true;
}

static bool mh_mount_path_is_protected(struct mount *r,
                                       char *pathbuf, int pathlen,
                                       char *relbuf, int rellen,
                                       char **why)
{
    if (!r || !pathbuf || pathlen <= 0)
        return false;
    if (mh_mount_dpath_is_protected(r, pathbuf, pathlen, why))
        return true;
    if (!mh_mount_rootmap_path_is_ours(r, pathbuf, pathlen, relbuf, rellen))
        return false;
    if (why)
        *why = pathbuf;
    return true;
}

/* Protection that follows the mount object instead of only its current
 * mountpoint: a protected source string, or a root-relative source path under
 * a protected prefix through the learned superblock root map.  Only such a
 * mount may seed the identity table.  Its key (s_dev, root ino) matches every
 * mount of that filesystem root, so recording a mount hidden only by its
 * destination path would over-match: binding /data's root onto /data/adb/x
 * would record dm-52's root inode and hide the original /data mount too.
 * Path-only protection is re-evaluated at the mountpoint in namespace copies. */
static bool mh_mount_identity_intrinsic(struct mount *r,
                                        char *pathbuf, int pathlen,
                                        char *relbuf, int rellen)
{
    if (!r)
        return false;
    if (sus_mount_path_is_ours(r->mnt_devname))
        return true;
    return mh_mount_rootmap_path_is_ours(r, pathbuf, pathlen, relbuf, rellen);
}

/* A clone_mnt() result is still detached when the return probe runs, so
 * d_path() cannot name the destination it may later be attached at.  Two
 * source-independent tests can already recognise its root, however: a
 * previously learned identity record (s_dev + root ino) and the source-root
 * map (s_dev root mountpoint + root-relative dentry path).  The devname is
 * copied verbatim from @old, and the caller only reaches this test when
 * sus_mount_is_ours(old) was false, so re-testing it would only repeat work. */
static bool mh_mount_result_root_is_ours(struct mount *r,
                                         char *pathbuf, int pathlen,
                                         char *relbuf, int rellen)
{
    if (!r || !r->mnt.mnt_sb || !r->mnt.mnt_root)
        return false;
    if (sus_mount_ident_match(r))
        return true;
    return mh_mount_rootmap_path_is_ours(r, pathbuf, pathlen, relbuf, rellen);
}

/* Shared by sus_mount_is_ours() and the attach/propagation adoption paths; the
 * caller supplies the scratch buffers so adoption can reuse them across
 * mh_maybe_record_root() and this test. */
static bool mh_mount_is_ours_buf(struct mount *r,
                                 char *pathbuf, int pathlen,
                                 char *relbuf, int rellen)
{
    if ((unsigned int)r->mnt_id >= SUS_MOUNT_KSU_ID_MIN)
        return true;
    if (sus_mount_path_is_ours(r->mnt_devname))
        return true;
    if (sus_mount_ident_match(r))
        return true;
    /* A protected bind mount in a namespace the load-time scan never saw
     * (e.g. a module's bind inside an app/zygote namespace) is still caught
     * dynamically through the source-root host mapping. */
    return mh_mount_path_is_protected(r, pathbuf, pathlen, relbuf, rellen, NULL);
}

/* Is this mount one of KernelSU's?  Two tests, cheapest first:
 *   - the id range, which is upstream's rule and what the marking scan produces;
 *   - the identity recorded by that scan, which is what catches the same mount in
 *     a namespace the scan could not reach (see the note above). */
static bool sus_mount_is_ours(struct mount *r)
{
    char pathbuf[MH_DYNAMIC_PATH_MAX];
    char relbuf[MH_DYNAMIC_PATH_MAX];

    return mh_mount_is_ours_buf(r, pathbuf, sizeof(pathbuf),
                                relbuf, sizeof(relbuf));
}

/* The id the caller is allowed to see for a mount we hide: the first ancestor
 * that is not ours.  Starts at the PARENT when the mount itself is not in the id
 * range, because an identity-recognised mount keeps a normal id and would
 * otherwise report its own (hidden) number. */
static int sus_mount_shown_id_from(struct mount *mnt,
                                   char *pathbuf, int pathlen,
                                   char *relbuf, int rellen)
{
    if (mnt && (unsigned int)mnt->mnt_id < SUS_MOUNT_KSU_ID_MIN)
        mnt = mnt->mnt_parent;
    while (mnt && mnt->mnt_parent && mnt != mnt->mnt_parent &&
           mh_mount_is_ours_buf(mnt, pathbuf, pathlen, relbuf, rellen))
        mnt = mnt->mnt_parent;
    return mnt ? (int)mnt->mnt_id : 0;
}

/* Remember the id -> shown-id pair for a mount we are about to hide, so the
 * fdinfo/statx faces rewrite the very same id the app would otherwise see.  The
 * hide hooks are the only place that has a mount pointer in an app's namespace,
 * so learning here is what keeps "the line is gone" and "the number in fdinfo
 * names a line that exists" consistent for namespaces the scan never saw.
 * Returns true only when the id map gained or changed an entry. */
static bool sus_mount_note_id(struct mount *r,
                              char *pathbuf, int pathlen,
                              char *relbuf, int rellen)
{
    int shown;

    shown = sus_mount_shown_id_from(r, pathbuf, pathlen, relbuf, rellen);
    if (shown > 0 && shown != (int)r->mnt_id &&
        sus_mount_idmap_add((int)r->mnt_id, shown, r->mnt.mnt_sb->s_dev)) {
        atomic_inc(&n_ident_learned);
        return true;
    }
    return false;
}

/* ---- namespaces created AFTER the enable ----
 *
 * Marking is a property of one mount object in one namespace and it does NOT
 * travel: fs/namespace.c:1054 clone_mnt() builds the copy with alloc_vfsmnt()
 * (:196), which calls mnt_alloc_id() (:126) - every mount in a namespace copied by
 * fork/unshare gets a BRAND NEW id, as measured on this device (the copy of the
 * marked mount has no 2e9 id at all).  So after an app unshares, or after zygote
 * restarts, nothing in that namespace carries a marked id.
 *
 * WHEN and WHERE that walk happens follows the tree the kernel keeps, because that is
 * what changed in 6.12 (this trap once panicked the device):
 *   - below 6.12 it is done in the return probe itself, on the namespace copy_mnt_ns()
 *     has just built for THIS task and no nsproxy carries yet (switch_task_namespaces()
 *     runs later), so no other task can mount into or umount from it, namespace_sem was
 *     released inside copy_mnt_ns() (fs/namespace.c:3986) and ns_lock is the whole lock
 *     (sus_mount_learn_ns());
 *   - from 6.12 the mounts hang off an rb-tree under namespace_sem, and taking that lock
 *     may sleep while a kretprobe handler must not - so the probe only records the
 *     namespace and a workqueue walks it in process context with namespace_sem held for
 *     read (sus_mount_defer_learn_ns()/sus_mount_learn_ns_walk()).  A namespace
 *     reference is taken for the deferral, and the walk is refused with -ENOSYS when
 *     namespace_sem could not be resolved at load time rather than iterating a tree the
 *     kernel can rebalance under us.
 * Either way the flags are checked first - without CLONE_NEWNS copy_mnt_ns() returns the
 * CURRENT namespace, the plain fork path, and walking a live namespace there is exactly
 * that bug - and nothing is allocated: the id table is fixed size. */
static atomic_t n_clone_walks = ATOMIC_INIT(0);
static atomic_t n_clone_learned = ATOMIC_INIT(0);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
static atomic_t n_clone_queued = ATOMIC_INIT(0);
static atomic_t n_clone_dropped = ATOMIC_INIT(0);
static atomic_t n_clone_refused_logged = ATOMIC_INIT(0);
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
static struct rw_semaphore *sus_mount_namespace_sem;

static bool sus_mount_ns_walk_begin(void)
{
    if (!sus_mount_namespace_sem)
        return false;
    down_read(sus_mount_namespace_sem);
    return true;
}

static void sus_mount_ns_walk_end(void)
{
    up_read(sus_mount_namespace_sem);
}

#define SUS_MOUNT_ITER_TYPE		struct rb_node *
#define SUS_MOUNT_ITER_FOR(ns, it)	for ((it) = rb_first(&(ns)->mounts); (it); (it) = rb_next(it))
#define SUS_MOUNT_ITER_MOUNT(it)	rb_entry((it), struct mount, mnt_node)
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
#define SUS_MOUNT_MNT_NOT_IN_NS(r, ns)	((r)->mnt_ns != (ns) || !mnt_ns_attached(r))
#else

#define SUS_MOUNT_MNT_NOT_IN_NS(r, ns)	((r)->mnt_ns != (ns) || RB_EMPTY_NODE(&(r)->mnt_node))
#endif
#else
static bool sus_mount_ns_walk_begin(void)
{
    return true;	/* the caller takes ns_lock instead */
}

static void sus_mount_ns_walk_end(void)
{
}

#define SUS_MOUNT_ITER_TYPE		struct list_head *
#define SUS_MOUNT_ITER_FOR(ns, it)	for ((it) = (ns)->list.next; (it) != &(ns)->list; (it) = (it)->next)
#define SUS_MOUNT_ITER_MOUNT(it)	list_entry((it), struct mount, mnt_list)
#define SUS_MOUNT_MNT_NOT_IN_NS(r, ns)	((r)->mnt_ns != (ns) || ((r)->mnt.mnt_flags & MNT_CURSOR))
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)

static void sus_mount_learn_ns(struct mnt_namespace *ns)
{
    char pathbuf[MH_DYNAMIC_PATH_MAX];
    char relbuf[MH_DYNAMIC_PATH_MAX];
    SUS_MOUNT_ITER_TYPE pos;
    struct mount *r;
    int learned = 0;

    spin_lock(&ns->ns_lock);
    SUS_MOUNT_ITER_FOR(ns, pos) {
        int shown;

        r = SUS_MOUNT_ITER_MOUNT(pos);
        if (SUS_MOUNT_MNT_NOT_IN_NS(r, ns))
            continue;
        if (!mh_mount_is_ours_buf(r, pathbuf, sizeof(pathbuf),
                                  relbuf, sizeof(relbuf)))
            continue;
        shown = sus_mount_shown_id_from(r, pathbuf, sizeof(pathbuf),
                                        relbuf, sizeof(relbuf));
        if (shown > 0 && shown != (int)r->mnt_id &&
            sus_mount_idmap_add((int)r->mnt_id, shown,
                                r->mnt.mnt_sb->s_dev))
            learned++;
    }
    spin_unlock(&ns->ns_lock);
    atomic_inc(&n_clone_walks);
    if (learned)
        atomic_add(learned, &n_clone_learned);
}
#else
#define SUS_MOUNT_LEARN_RING 16
static struct mnt_namespace *sus_mount_learn_ring[SUS_MOUNT_LEARN_RING];
static unsigned int sus_mount_learn_head, sus_mount_learn_tail;
static DEFINE_SPINLOCK(sus_mount_learn_lock);
static void (*pfn_put_mnt_ns)(struct mnt_namespace *ns);
static void sus_mount_learn_work(struct work_struct *w);
static DECLARE_WORK(sus_mount_learn_wq, sus_mount_learn_work);

static __nocfi void sus_mount_put_mnt_ns(struct mnt_namespace *ns)
{
    pfn_put_mnt_ns(ns);
}

/* One recorded namespace, or NULL when the ring is empty. */
static struct mnt_namespace *sus_mount_learn_pop(void)
{
    unsigned long flags;
    struct mnt_namespace *ns;

    spin_lock_irqsave(&sus_mount_learn_lock, flags);
    if (sus_mount_learn_head == sus_mount_learn_tail) {
        spin_unlock_irqrestore(&sus_mount_learn_lock, flags);
        return NULL;
    }
    ns = sus_mount_learn_ring[sus_mount_learn_tail];
    sus_mount_learn_ring[sus_mount_learn_tail] = NULL;
    sus_mount_learn_tail = (sus_mount_learn_tail + 1) % SUS_MOUNT_LEARN_RING;
    spin_unlock_irqrestore(&sus_mount_learn_lock, flags);
    return ns;
}

static int sus_mount_learn_ns_walk(struct mnt_namespace *ns)
{
    char pathbuf[MH_DYNAMIC_PATH_MAX];
    char relbuf[MH_DYNAMIC_PATH_MAX];
    SUS_MOUNT_ITER_TYPE pos;
    unsigned int seen = 0;
    int learned = 0;

    if (!sus_mount_ns_walk_begin())
        return -ENOSYS;

    rcu_read_lock();
    SUS_MOUNT_ITER_FOR(ns, pos) {
        struct mount *r;
        int shown;

        if (seen++ >= SUS_MOUNT_MAX_SCAN)
            break;
        r = SUS_MOUNT_ITER_MOUNT(pos);
        if (SUS_MOUNT_MNT_NOT_IN_NS(r, ns))
            continue;
        if (!mh_mount_is_ours_buf(r, pathbuf, sizeof(pathbuf),
                                  relbuf, sizeof(relbuf)))
            continue;
        shown = sus_mount_shown_id_from(r, pathbuf, sizeof(pathbuf),
                                        relbuf, sizeof(relbuf));
        if (shown > 0 && shown != (int)r->mnt_id &&
            sus_mount_idmap_add((int)r->mnt_id, shown,
                                r->mnt.mnt_sb->s_dev))
            learned++;
    }
    rcu_read_unlock();
    sus_mount_ns_walk_end();
    return learned;
}

static void sus_mount_learn_work(struct work_struct *w)
{
    struct mnt_namespace *ns;

    while ((ns = sus_mount_learn_pop()) != NULL) {
        int learned = sus_mount_learn_ns_walk(ns);

        if (learned == -ENOSYS && !atomic_xchg(&n_clone_refused_logged, 1))
            pr_warn("sus_mount: namespace_sem could not be resolved at load time - refusing to walk a cloned namespace without the lock the kernel's own mount-table iterator holds (that namespace's ids stay unlearned)\n");
        atomic_inc(&n_clone_walks);
        if (learned > 0)
            atomic_add(learned, &n_clone_learned);
        /* After sus_mount_ns_walk_end(): see the note above about 6.18. */
        sus_mount_put_mnt_ns(ns);
    }
}

/* Called from the copy_mnt_ns return probe: no allocation, no sleeping. */
static void sus_mount_defer_learn_ns(struct mnt_namespace *ns)
{
    unsigned int next;
    unsigned long flags;

    if (!pfn_put_mnt_ns) {
        atomic_inc(&n_clone_dropped);
        return;
    }
    get_mnt_ns(ns);

    spin_lock_irqsave(&sus_mount_learn_lock, flags);
    next = (sus_mount_learn_head + 1) % SUS_MOUNT_LEARN_RING;
    if (next == sus_mount_learn_tail) {
        spin_unlock_irqrestore(&sus_mount_learn_lock, flags);
        sus_mount_put_mnt_ns(ns);
        atomic_inc(&n_clone_dropped);
        return;
    }
    sus_mount_learn_ring[sus_mount_learn_head] = ns;
    sus_mount_learn_head = next;
    spin_unlock_irqrestore(&sus_mount_learn_lock, flags);

    atomic_inc(&n_clone_queued);
    schedule_work(&sus_mount_learn_wq);
}

static void sus_mount_learn_stop(void)
{
    struct mnt_namespace *ns;

    cancel_work_sync(&sus_mount_learn_wq);
    while ((ns = sus_mount_learn_pop()) != NULL)
        sus_mount_put_mnt_ns(ns);
}
#endif

struct sus_mount_clone_state {
    unsigned long flags;
};

static int sus_mount_clone_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sus_mount_clone_state *st = (struct sus_mount_clone_state *)ri->data;

    st->flags = regs->regs[0];
    return 0;
}

static int sus_mount_clone_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sus_mount_clone_state *st = (struct sus_mount_clone_state *)ri->data;
    struct mnt_namespace *ns = (struct mnt_namespace *)regs_return_value(regs);

    if (!(st->flags & CLONE_NEWNS))
        return 0;			/* plain fork: the current namespace, not a copy */
    if (IS_ERR_OR_NULL(ns))
        return 0;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)
    sus_mount_learn_ns(ns);
#else
    sus_mount_defer_learn_ns(ns);
#endif
    return 0;
}

/* copy_mnt_ns() is not static (fs/namespace.c:3424) and is on every namespace
 * creation path (fork with CLONE_NEWNS, unshare, clone3). */
static struct kretprobe kr_clone_ns = {
    .kp.symbol_name = "copy_mnt_ns",
    .entry_handler = sus_mount_clone_entry,
    .handler = sus_mount_clone_ret,
    .data_size = sizeof(struct sus_mount_clone_state),
    .maxactive = 16,
};
static bool kr_clone_ns_ok;

/* ---- copy_tree() small-id handoff ----
 *
 * A hidden clone must give back the small id alloc_vfsmnt() just handed it, or
 * skipping its row leaves that id missing from the visible sequence.  Releasing
 * it immediately works until another task's mount allocation steals the freed
 * number before the next clone in THIS tree asks for one; then this tree's
 * visible mounts are no longer consecutive.  While copy_tree() is on the
 * current task's stack we therefore keep one pending small id per task:
 *   - a hidden clone rehomes, keeps the smaller of its old id and the pending
 *     one, and releases the larger (or simply holds its old id when none was
 *     pending);
 *   - a visible clone swaps its own freshly allocated id with a pending id when
 *     the pending one is smaller, so the visible mount gets the lower number
 *     and the larger one stays pending for the next sibling;
 *   - the outer copy_tree() return releases whatever is still pending.
 * The state is keyed by current, not per-CPU: copy_tree() can sleep and resume
 * on another CPU.  clone_mnt() calls outside copy_tree() (clone_private_mount,
 * mnt_clone_internal, __do_loopback's single clone) find no slot and release
 * their old id immediately.  If the probe or a slot is unavailable the same
 * immediate release is the fallback; hiding itself never depends on this. */
#define MH_CLONE_TASK_SLOTS 64

struct mh_clone_task_state {
    struct task_struct *task;
    int depth;
    int pending;		/* small id held for this tree, 0 = none */
};

static struct mh_clone_task_state mh_clone_tasks[MH_CLONE_TASK_SLOTS];
static DEFINE_SPINLOCK(mh_clone_task_lock);
static atomic_t mh_clone_slots_used = ATOMIC_INIT(0);
static atomic_t n_handoff_trees = ATOMIC_INIT(0);
static atomic_t n_handoff_full = ATOMIC_INIT(0);
static atomic_t n_handoff_holds = ATOMIC_INIT(0);
static atomic_t n_handoff_swaps = ATOMIC_INIT(0);
static atomic_t n_handoff_released = ATOMIC_INIT(0);
static atomic_t n_handoff_flushed = ATOMIC_INIT(0);
static atomic_t n_clone_mnt_released = ATOMIC_INIT(0);

static struct mh_clone_task_state *mh_clone_task_find_locked(void)
{
    int i;

    for (i = 0; i < MH_CLONE_TASK_SLOTS; i++)
        if (mh_clone_tasks[i].task == current)
            return &mh_clone_tasks[i];
    return NULL;
}

/* Safe after probes are unregistered / at module exit: releases every id still
 * parked in a task slot (normally slots are empty once copy_tree() returns). */
static void mh_clone_handoff_flush_all(void)
{
    int pending[MH_CLONE_TASK_SLOTS];
    unsigned long flags;
    int n = 0, i;

    spin_lock_irqsave(&mh_clone_task_lock, flags);
    for (i = 0; i < MH_CLONE_TASK_SLOTS; i++) {
        if (mh_clone_tasks[i].pending > 0)
            pending[n++] = mh_clone_tasks[i].pending;
        memset(&mh_clone_tasks[i], 0, sizeof(mh_clone_tasks[i]));
    }
    atomic_set(&mh_clone_slots_used, 0);
    spin_unlock_irqrestore(&mh_clone_task_lock, flags);
    for (i = 0; i < n; i++) {
        atomic_inc(&n_handoff_flushed);
        sus_mount_ida_release_atomic(pending[i]);
    }
}

struct sus_mount_copy_tree_state {
    struct mh_clone_task_state *slot;
};

static int sus_mount_copy_tree_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sus_mount_copy_tree_state *st = (struct sus_mount_copy_tree_state *)ri->data;
    unsigned long flags;
    struct mh_clone_task_state *slot;
    int i;

    st->slot = NULL;
    spin_lock_irqsave(&mh_clone_task_lock, flags);
    slot = mh_clone_task_find_locked();
    if (slot) {
        slot->depth++;
    } else {
        for (i = 0; i < MH_CLONE_TASK_SLOTS; i++) {
            if (!mh_clone_tasks[i].task) {
                slot = &mh_clone_tasks[i];
                slot->task = current;
                slot->depth = 1;
                slot->pending = 0;
                atomic_inc(&mh_clone_slots_used);
                atomic_inc(&n_handoff_trees);
                break;
            }
        }
    }
    spin_unlock_irqrestore(&mh_clone_task_lock, flags);
    if (!slot) {
        /* Return 1: no return handler for this instance; clone_mnt() sees no
         * slot and releases the old small id immediately. */
        atomic_inc(&n_handoff_full);
        return 1;
    }
    st->slot = slot;
    return 0;
}

static int sus_mount_copy_tree_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sus_mount_copy_tree_state *st = (struct sus_mount_copy_tree_state *)ri->data;
    struct mh_clone_task_state *slot = st->slot;
    unsigned long flags;
    int pending = 0;

    if (!slot)
        return 0;
    spin_lock_irqsave(&mh_clone_task_lock, flags);
    if (slot->task == current && slot->depth > 0) {
        slot->depth--;
        if (!slot->depth) {
            pending = slot->pending;
            memset(slot, 0, sizeof(*slot));
            atomic_dec(&mh_clone_slots_used);
        }
    }
    spin_unlock_irqrestore(&mh_clone_task_lock, flags);
    if (pending > 0) {
        atomic_inc(&n_handoff_flushed);
        sus_mount_ida_release_atomic(pending);
    }
    return 0;
}

static struct kretprobe kr_copy_tree = {
    .kp.symbol_name = "copy_tree",
    .entry_handler = sus_mount_copy_tree_entry,
    .handler = sus_mount_copy_tree_ret,
    .data_size = sizeof(struct sus_mount_copy_tree_state),
    .maxactive = MH_CLONE_TASK_SLOTS,
};
static bool kr_copy_tree_ok;

/* clone_mnt(struct mount *old, struct dentry *root, int flag) builds every
 * copied mount, including every mount in copy_tree()'s DFS walk.  alloc_vfsmnt()
 * inside it has already taken a fresh small id when this return probe runs.
 * Looking at the SOURCE mount at entry covers copies of hidden mounts whose
 * clone root is a subdirectory (the source-root map or identity may not
 * resolve the subdirectory on its own).  A clone of an unprotected source can
 * still land on a protected root dentry - a simple bind or open_tree() from
 * /data at a path under /data/adb, for example - so when the root dentry
 * CHANGED the return handler also tests the RESULT root through the identity
 * table and the source-root map.  A copy that keeps the source root dentry
 * has exactly the identity/root-map keys sus_mount_is_ours(old) just failed;
 * its destination protection is handled when attach_recursive_mnt() returns.
 * Without both checks, a hidden copy keeps a small id and skipping its row
 * leaves that id missing from the visible sequence. */
struct sus_mount_clone_mnt_state {
    bool hide;
    bool root_changed;
    struct mh_clone_task_state *slot;
};

static int sus_mount_clone_mnt_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sus_mount_clone_mnt_state *st = (struct sus_mount_clone_mnt_state *)ri->data;
    struct mount *old = (struct mount *)regs->regs[0];
    struct dentry *root = (struct dentry *)regs->regs[1];

    st->root_changed = mh_ptr_plausible(old) &&
                       (void *)root != (void *)old->mnt.mnt_root;
    st->hide = mh_ptr_plausible(old) && sus_mount_is_ours(old);
    if (st->hide)
        atomic_inc(&n_clone_mnt_hidden);
    st->slot = NULL;
    if (atomic_read(&mh_clone_slots_used)) {
        unsigned long flags;

        spin_lock_irqsave(&mh_clone_task_lock, flags);
        st->slot = mh_clone_task_find_locked();
        spin_unlock_irqrestore(&mh_clone_task_lock, flags);
    }
    return 0;
}

static int sus_mount_clone_mnt_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sus_mount_clone_mnt_state *st = (struct sus_mount_clone_mnt_state *)ri->data;
    struct mount *r = (struct mount *)regs_return_value(regs);
    struct mh_clone_task_state *slot = st->slot;
    unsigned long flags;
    int old_id, release_id = 0;
    bool hide = st->hide;

    if (!mh_ptr_plausible(r))
        return 0;

    if (!hide && st->root_changed) {
        char pathbuf[MH_DYNAMIC_PATH_MAX];
        char relbuf[MH_DYNAMIC_PATH_MAX];

        if (mh_mount_result_root_is_ours(r, pathbuf, sizeof(pathbuf),
                                         relbuf, sizeof(relbuf))) {
            hide = true;
            atomic_inc(&n_clone_mnt_root);
            atomic_inc(&n_clone_mnt_hidden);
        }
    }

    if (hide) {
        old_id = sus_mount_rehome_id(r);
        if (old_id <= 0)
            return 0;	/* already in range, or allocation failed: untouched */

        if (slot) {
            spin_lock_irqsave(&mh_clone_task_lock, flags);
            if (slot->task == current && slot->depth > 0) {
                int pending = slot->pending;

                if (!pending) {
                    /* First hidden clone in this walk: hold its id so the next
                     * visible clone can be given it instead of a higher number. */
                    slot->pending = old_id;
                    old_id = 0;
                    atomic_inc(&n_handoff_holds);
                } else if (old_id < pending) {
                    /* This clone's id is smaller: keep it for the next visible
                     * clone and release the larger pending id. */
                    slot->pending = old_id;
                    release_id = pending;
                    old_id = 0;
                    atomic_inc(&n_handoff_holds);
                    atomic_inc(&n_handoff_released);
                } else if (pending < old_id) {
                    /* Pending stays the smaller one; this fresh id is surplus. */
                    release_id = old_id;
                    old_id = 0;
                    atomic_inc(&n_handoff_released);
                } else {
                    /* Cannot happen for two live ids; do not double-free. */
                    slot->pending = 0;
                    release_id = old_id;
                    old_id = 0;
                    atomic_inc(&n_handoff_released);
                }
            }
            spin_unlock_irqrestore(&mh_clone_task_lock, flags);
        }
        if (old_id > 0) {
            /* Outside copy_tree(), or the slot disappeared: ordinary release. */
            release_id = old_id;
            atomic_inc(&n_clone_mnt_released);
        }
        if (release_id > 0)
            sus_mount_ida_release_atomic(release_id);
        return 0;
    }

    /* Visible clone: take a smaller pending id if this copy_tree() has one,
     * and keep the larger of the two as the new pending id. */
    if (!slot)
        return 0;
    spin_lock_irqsave(&mh_clone_task_lock, flags);
    if (slot->task == current && slot->depth > 0 && slot->pending > 0 &&
        (int)r->mnt_id > 0 && (unsigned int)r->mnt_id < SUS_MOUNT_KSU_ID_MIN) {
        int pending = slot->pending;
        int own_id = (int)r->mnt_id;

        if (pending < own_id) {
            r->mnt_id = pending;
            slot->pending = own_id;
            atomic_inc(&n_handoff_swaps);
        } else if (own_id < pending) {
            /* Visible mount already owns the smaller id; leave both as is. */
            r->mnt_id = own_id;
        }
    }
    spin_unlock_irqrestore(&mh_clone_task_lock, flags);
    return 0;
}

static struct kretprobe kr_clone_mnt = {
    .kp.symbol_name = "clone_mnt",
    .entry_handler = sus_mount_clone_mnt_entry,
    .handler = sus_mount_clone_mnt_ret,
    .data_size = sizeof(struct sus_mount_clone_mnt_state),
    /* copy_tree() calls this once per mount in every namespace copy, and
     * several copies can be in progress at once; a missed instance would
     * leave that clone with its small id and reopen the gap. */
    .maxactive = 64,
};
static bool kr_clone_mnt_ok;

/* ---- mounts that appear AFTER the enable ----
 *
 * The scan runs once, on the current namespace: a filesystem mounted later - the ordinary
 * case for a module image installed while the phone is up - carried no marked id and no
 * recorded identity, so nothing hid it in ANY namespace (measured before this hook existed:
 * visible to a non-su reader in the init namespace and in a fresh clone).
 *
 * attach_recursive_mnt() is the one function every mount path goes through - exactly two
 * callers, graft_tree() (mount(2)/fsmount and do_loopback binds) and do_move_mount() (a
 * move) - so one kretprobe covers all of them.  Identity is recorded and not an id: it is
 * what the hide hooks compare, needs no allocation and is namespace independent, whereas a
 * KSU-range id needs ida_alloc_range(GFP_KERNEL) and a kprobe handler must not sleep.  The
 * shown id is learned at the RETURN (mnt_parent/mnt_mountpoint exist then), and the
 * acceptance rule is the scan's, so this cannot widen what is hidden - a bind of an already
 * recorded filesystem needs no record at all. */
/* Counters distinguish "ours" from "changed state": a mount attached after
 * the enable is seen once; recorded/subtree/adopted/subtree count only first
 * adoption or a real update (rehome, new identity key, id-map change), while
 * pathfail counts a top mount that is not ours.  Re-adopting a mount that is
 * already known therefore counts nothing and logs nothing. */
static atomic_t n_newmnt_seen = ATOMIC_INIT(0);
static atomic_t n_newmnt_recorded = ATOMIC_INIT(0);
static atomic_t n_newmnt_pathfail = ATOMIC_INIT(0);
static atomic_t n_newmnt_subtree = ATOMIC_INIT(0);
static atomic_t n_prop_trees = ATOMIC_INIT(0);
static atomic_t n_prop_adopted = ATOMIC_INIT(0);
static atomic_t n_prop_subtree = ATOMIC_INIT(0);

/* Record and rehome one mount that attach_recursive_mnt(), or a propagated
 * copy of its source tree, has just made reachable.  The full "is ours" test,
 * not only the mountpoint path: a clone_mnt() result can already carry a
 * KSU-range id (from the source or the result-root test) while its attach
 * destination is an unprotected path, and its shown-id mapping (plus identity
 * when protection is intrinsic) still has to be learned here.
 *
 * Returns true when the mount is ours.  @changed, when non-NULL, is set to
 * true only if this call changed runtime state (rehomed an id, inserted an
 * identity key or added/updated an id-map pair); re-adopting an already known
 * mount is a no-op so callers do not inflate their "recorded" counters or log
 * the same mount again. */
static bool sus_mount_adopt_attached(struct mount *r, bool *changed)
{
    char buf[MH_DYNAMIC_PATH_MAX];
    char relbuf[MH_DYNAMIC_PATH_MAX];
    bool identity_ok, learned = false;
    int old_id;

    if (changed)
        *changed = false;
    if (!r || !r->mnt.mnt_sb || !r->mnt.mnt_root)
        return false;
    mh_maybe_record_root(r, buf, sizeof(buf), GFP_ATOMIC);
    if (!mh_mount_is_ours_buf(r, buf, sizeof(buf),
                              relbuf, sizeof(relbuf)))
        return false;
    identity_ok = mh_mount_identity_intrinsic(r, buf, sizeof(buf),
                                              relbuf, sizeof(relbuf));

    /* A mount created after the enable also came from alloc_vfsmnt() with a
     * small id.  Rehome it before note_id() computes the shown ancestor id, so
     * the fdinfo/statx map is keyed by the id the mount actually carries.
     * This handler is outside copy_tree(), so the old id is released here. */
    old_id = sus_mount_rehome_id(r);
    if (old_id > 0) {
        atomic_inc(&n_clone_mnt_released);
        sus_mount_ida_release_atomic(old_id);
        learned = true;
    }
    if (identity_ok && sus_mount_ident_add(r))
        learned = true;
    if (sus_mount_note_id(r, buf, sizeof(buf), relbuf, sizeof(relbuf)))
        learned = true;
    /* Re-adopting an already known mount (for example a moved tree whose
     * children were learned before) changes nothing and must not spam the log. */
    if (learned)
        MH_LOGI("sus_mount: learned mount (mnt_id %d, devname %s)\n",
                r->mnt_id, r->mnt_devname ? r->mnt_devname : "none");
    if (changed)
        *changed = learned;
    return true;
}

/* Next mount after @p's whole subtree within @root: next_mnt() with @p's
 * children ignored.  Used to leave a pre-existing destination subtree out of
 * the just-attached walk instead of descending into it. */
static struct mount *mh_next_mnt_after_subtree(struct mount *p, struct mount *root)
{
    while (p != root) {
        struct list_head *next = p->mnt_child.next;

        if (next != &p->mnt_parent->mnt_mounts)
            return list_entry(next, struct mount, mnt_child);
        p = p->mnt_parent;
    }
    return NULL;
}

/* kernel fs/namespace.c next_mnt() with @skip and its whole subtree omitted.
 * The sibling climb inside mh_next_mnt_after_subtree() can also land on @skip,
 * so skip it there too rather than only when it is the immediate next child.
 * Callers hold namespace_sem across the attach and this return probe, so the
 * child lists cannot change underneath the walk. */
static struct mount *mh_next_mnt(struct mount *p, struct mount *root,
                                 struct mount *skip)
{
    struct mount *next;

    if (skip && p == skip) {
        next = mh_next_mnt_after_subtree(p, root);
    } else {
        struct list_head *child = p->mnt_mounts.next;

        if (child != &p->mnt_mounts)
            next = list_entry(child, struct mount, mnt_child);
        else
            next = mh_next_mnt_after_subtree(p, root);
    }
    while (next && next == skip)
        next = mh_next_mnt_after_subtree(next, root);
    return next;
}

struct sus_mount_newmnt_state {
    struct mount *m;
    struct mount *skip;		/* pre-existing destination mount to leave out */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 17, 0)
    struct mount *anchor;	/* topmost_overmount(source_mnt) at entry */
    struct list_head *tail;	/* anchor->mnt_mounts.prev at entry */
#endif
};

static int sus_mount_newmnt_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sus_mount_newmnt_state *st = (struct sus_mount_newmnt_state *)ri->data;
    struct mount *m = (struct mount *)regs->regs[0];	/* source_mnt */

    st->m = m;
    st->skip = NULL;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 17, 0)
    st->anchor = NULL;
    st->tail = NULL;
    /* 6.17/6.18 attach_recursive_mnt() has no top_mnt argument, and 6.18's
     * destination is an opaque stack object that is never dereferenced here.
     * Remember the source tree's topmost overmount and where its child list
     * ended before the attach; if the destination already carried a mount,
     * the commit loop later moves that mount under this anchor and appends it
     * to anchor->mnt_mounts, which identifies it without the destination. */
    if (mh_ptr_plausible(m)) {
        struct mount *top = m;

        while (top->overmount) {
            if (!mh_ptr_plausible(top->overmount)) {
                top = NULL;
                break;
            }
            top = top->overmount;
        }
        if (top) {
            st->anchor = top;
            st->tail = top->mnt_mounts.prev;
        }
    }
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
    /* 6.6..6.16 attach_recursive_mnt(source_mnt, top_mnt, dest_mp, flags):
     * under MNT_TREE_BENEATH (BIT(1), enum mnt_tree_flags_t) the pre-existing
     * top_mnt is moved under source_mnt and appended to its child list. */
    if (((unsigned long)regs->regs[3] & 2UL) &&
        mh_ptr_plausible((void *)regs->regs[1]))
        st->skip = (struct mount *)regs->regs[1];
#endif
    return 0;
}

static int sus_mount_newmnt_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sus_mount_newmnt_state *st = (struct sus_mount_newmnt_state *)ri->data;
    struct mount *r = st->m;
    struct mount *skip = st->skip;

    if (!mh_ptr_plausible(r) || (long)regs_return_value(regs) != 0)
        return 0;			/* the attach failed: nothing was mounted */
    atomic_inc(&n_newmnt_seen);
    /* A successful attach leaves the mount with a parent; without one there is no
     * mountpoint path to test and no parent chain for the shown id. */
    if (!r->mnt_parent || r->mnt_parent == r)
        return 0;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 17, 0)
    if (st->anchor && st->tail &&
        st->anchor->mnt_mounts.prev != st->tail &&
        st->anchor->mnt_mounts.prev != &st->anchor->mnt_mounts) {
        struct mount *q = list_entry(st->anchor->mnt_mounts.prev,
                                     struct mount, mnt_child);

        if (mh_ptr_plausible(q) && q != r && q->mnt_parent == st->anchor)
            skip = q;
    }
#endif
    {
        bool ours = false, top_changed = false;

        ours = sus_mount_adopt_attached(r, &top_changed);
        if (!ours) {
            atomic_inc(&n_newmnt_pathfail);
        } else if (top_changed) {
            atomic_inc(&n_newmnt_recorded);
        }
    }
    /* A recursive bind/move can hide a whole copied subtree under the new
     * mountpoint even though its source mounts were unprotected (for example
     * rbind /data onto /data/adb/x).  Each child was cloned with a small id
     * and clone_mnt() could only see its detached root, not this destination;
     * once the top is ours every descendant that is ours (by path under it, or
     * intrinsically) needs the same adoption.  Descendants also matter when
     * the top itself is not ours (an unprotected source tree can contain a
     * mount under a protected path or one clone_mnt() already rehomed), so the
     * walk is not conditional on the top's own verdict.  Clones already
     * rehomed by clone_mnt() still need their identity and shown-id mapping
     * learned here, which is why the walk is also not limited to path-hidden
     * destinations.
     *
     * attach_recursive_mnt() can also move a pre-existing destination mount
     * under the new source tree (6.6..6.16 with MNT_TREE_BENEATH; 6.17/6.18
     * whenever the destination already had a mount).  That subtree is not part
     * of the source tree and must not be adopted or walked again here; @skip
     * omits it and its descendants. */
    if (!list_empty(&r->mnt_mounts)) {
        struct mount *p;

        for (p = mh_next_mnt(r, r, skip); p;
             p = mh_next_mnt(p, r, skip)) {
            bool child_changed = false;

            if (sus_mount_adopt_attached(p, &child_changed) && child_changed)
                atomic_inc(&n_newmnt_subtree);
        }
    }
    return 0;
}

static struct kretprobe kr_newmnt = {
    .kp.symbol_name = "attach_recursive_mnt",
    .entry_handler = sus_mount_newmnt_entry,
    .handler = sus_mount_newmnt_ret,
    .data_size = sizeof(struct sus_mount_newmnt_state),
    .maxactive = 16,
};
static bool kr_newmnt_ok;

/* When the destination is shared, attach_recursive_mnt() clones the source
 * tree under every peer and slave destination through propagate_mnt().  Those
 * copies are not children of source_mnt, so the attach return probe cannot see
 * them; they are still detached at clone_mnt() time, so the clone probe could
 * not test their destination path either.  propagate_mnt() returns zero only
 * when attach_recursive_mnt() will commit every tree_list entry (there is no
 * failing operation between its return and commit_tree()), and its callers
 * hold namespace_sem.  At its return each tree_list child already has its
 * destination parent/mountpoint set, so the path test sees the mount's path in
 * that namespace, and the same adoption walk can run before commit. */
struct sus_mount_propagate_state {
    struct hlist_head *tree_list;
};

static int sus_mount_propagate_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sus_mount_propagate_state *st =
        (struct sus_mount_propagate_state *)ri->data;

    st->tree_list = (struct hlist_head *)regs->regs[3];
    return 0;
}

static int sus_mount_propagate_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sus_mount_propagate_state *st =
        (struct sus_mount_propagate_state *)ri->data;
    struct hlist_head *head = st->tree_list;
    struct mount *child;

    if ((long)regs_return_value(regs) != 0)
        return 0;
    if (!mh_ptr_plausible(head))
        return 0;
    hlist_for_each_entry(child, head, mnt_hash) {
        struct mount *p;
        bool changed = false;

        if (!mh_ptr_plausible(child) || !child->mnt_parent ||
            child->mnt_parent == child)
            continue;
        atomic_inc(&n_prop_trees);
        if (sus_mount_adopt_attached(child, &changed) && changed)
            atomic_inc(&n_prop_adopted);
        if (!list_empty(&child->mnt_mounts)) {
            for (p = mh_next_mnt(child, child, NULL); p;
                 p = mh_next_mnt(p, child, NULL)) {
                bool sub_changed = false;

                if (sus_mount_adopt_attached(p, &sub_changed) &&
                    sub_changed)
                    atomic_inc(&n_prop_subtree);
            }
        }
    }
    return 0;
}

static struct kretprobe kr_propagate = {
    .kp.symbol_name = "propagate_mnt",
    .entry_handler = sus_mount_propagate_entry,
    .handler = sus_mount_propagate_ret,
    .data_size = sizeof(struct sus_mount_propagate_state),
    .maxactive = 16,
};
static bool kr_propagate_ok;

/* ---- /proc/<pid>/fdinfo/N ----
 *
 * fs/proc/fd.c:seq_show() formats pos/flags/mnt_id/ino into the seq_file buffer and
 * returns; a kprobe cannot see the mnt_id (a local), but it can read the text already in
 * m->buf at return time: find the label, parse the decimal after it, replace it with the id
 * the app is supposed to see.  The replacement is never longer (a shown id is a normal,
 * small one), so the buffer is only shortened.  Works whether the kernel formats the line
 * with one seq_printf (AOSP 5.15) or with seq_put_decimal_ull() - both leave
 * "mnt_id:\t<digits>" in the buffer at return. */
#define SUS_MOUNT_MNTID_LABEL		"mnt_id:\t"
#define SUS_MOUNT_MNTID_LABEL_LEN	8

/* Per-instance state for the kretprobes below (fdinfo + the two statx landing points), in
 * ri->data and NOT in per-CPU storage: seq_show() formats through seq_printf(), whose
 * seq_buf_alloc() is GFP_KERNEL and can sleep, so with CONFIG_PREEMPT=y the task can resume
 * on another CPU where a per-CPU slot would hold NULL or a seq_file of an unrelated /proc
 * read that the return handler would then memmove into.  A kretprobe instance is per-task
 * (the getdents64 filter in sus_path.c does the same), and one struct serves all of them
 * because the fields are disjoint. */
struct sus_mount_kretprobe_state {
    struct seq_file *m;		/* fdinfo: the seq_file being filled */
    unsigned long ubuf;		/* statx: the caller's struct statx __user * */
    char where;			/* statx: 's' = __arm64_sys_statx, 'd' = do_statx */
};

static atomic_t n_fdinfo_entry = ATOMIC_INIT(0);
static atomic_t n_fdinfo_nolabel = ATOMIC_INIT(0);

static int sus_mount_fdinfo_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sus_mount_kretprobe_state *st = (struct sus_mount_kretprobe_state *)ri->data;

    atomic_inc(&n_fdinfo_entry);
    /* Not dereferenced here - the return handler checks it - but an implausible
     * value means this kretprobe sits on a function that does not take a seq_file,
     * and the rewrite below would then read an unrelated object. */
    st->m = mh_ptr_plausible((void *)regs->regs[0])
               ? (struct seq_file *)regs->regs[0] : NULL;
    return 0;
}

/* Replaces the decimal after the mnt_id label in the seq_file's already formatted buffer
 * when the id has a disguise in sus_mount's table (KSU-range id -> host id).  The
 * replacement never grows, so m->count stays consistent.  The other half of the fdinfo line
 * (the ino) belongs to open_redirect's own kretprobe, which must fire whether or not this
 * feature's hide switch is on. */
static bool sus_mount_fdinfo_replace_mntid(struct seq_file *m)
{
    char *buf = m->buf, digits[12];
    size_t count = m->count, i, pos = 0, len = 0, n = 0;
    unsigned long old = 0;
    int shown;
    unsigned int v;

    for (i = 0; i + SUS_MOUNT_MNTID_LABEL_LEN < count; i++) {
        if (!memcmp(buf + i, SUS_MOUNT_MNTID_LABEL, SUS_MOUNT_MNTID_LABEL_LEN)) {
            pos = i + SUS_MOUNT_MNTID_LABEL_LEN;
            break;
        }
    }
    if (!pos)
        return false;

    while (pos + len < count && len < 10 &&
           buf[pos + len] >= '0' && buf[pos + len] <= '9') {
        old = old * 10 + (unsigned long)(buf[pos + len] - '0');
        len++;
    }
    if (!len)
        return false;

    shown = sus_mount_shown_for((int)old);
    if (shown <= 0)
        return false;

    v = (unsigned int)shown;
    while (v) {
        digits[n++] = (char)('0' + v % 10);
        v /= 10;
    }
    if (!n)
        return false;
    /* In practice a KSU-range id is replaced by a small host id, so this shrinks -
     * but the room check is here so a rule with an unexpectedly long host id
     * cannot overwrite past the seq_file buffer. */
    if (n > len && count + (n - len) >= m->size)
        return false;
    for (i = 0; i < n / 2; i++) {
        char t = digits[i];

        digits[i] = digits[n - 1 - i];
        digits[n - 1 - i] = t;
    }
    if (n != len)
        memmove(buf + pos + n, buf + pos + len, count - (pos + len));
    memcpy(buf + pos, digits, n);
    m->count = count - len + n;
    return true;
}

static int sus_mount_fdinfo_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sus_mount_kretprobe_state *st = (struct sus_mount_kretprobe_state *)ri->data;
    struct seq_file *m = st->m;

    if (!m || (long)regs_return_value(regs) != 0)
        return 0;
    if (!m->buf || !m->count)
        return 0;
    /* Only fdinfo's own file is rewritten, and above 5.15 this probe sits on ALL FOUR
     * functions named seq_show (see the note at kr_fdinfo[]): the file being read is
     * m->file, and /proc/<pid>/fdinfo/<fd> (and .../task/<tid>/fdinfo/<fd>) has a dentry
     * whose parent is named "fdinfo".  The mnt_id label test below already makes the scan a
     * no-op for another file, so this only keeps it off other files' buffers. */
    if (!m->file || !m->file->f_path.dentry || !m->file->f_path.dentry->d_parent ||
        strcmp(m->file->f_path.dentry->d_parent->d_name.name, "fdinfo") != 0) {
        atomic_inc(&n_fdinfo_nolabel);
        return 0;
    }
    /* The su/ksu domain keeps seeing its own mounts' real ids, exactly like the
     * mount-line skip above. */
    if (sus_mount_is_su_domain())
        return 0;

    atomic_inc(&n_fdinfo_hits);

    if (sus_mount_fdinfo_replace_mntid(m))
        atomic_inc(&n_fdinfo_rewrites);
    else
        atomic_inc(&n_fdinfo_nolabel);
    return 0;
}

/* fs/proc/fd.c's fdinfo callback is registered through single_open(file, seq_show, inode), so
 * no table holds its address - and the name is NOT unique above 5.15: the DDK trees have four
 * symbols called exactly `seq_show` on android14-6.1 and android15-6.6, and one on 5.10/5.15.
 * register_kprobe(.symbol_name=...) attaches to whichever kallsyms lists first, which is how the
 * fdinfo rewrite silently stopped working on those kernels (mountinfo showed the disguised id
 * while /proc/<pid>/fdinfo/N printed the real one - a one-file oracle).  So: enumerate every
 * match and hook all of them; the return handler decides by the file it sees, which makes an
 * unrelated seq_show cost one comparison and change nothing. */
#define SUS_MOUNT_FDINFO_MAX 8

static struct kretprobe kr_fdinfo[SUS_MOUNT_FDINFO_MAX];
static int n_fdinfo_probes;
static bool kr_fdinfo_ok;

static int sus_mount_fdinfo_arm(void)
{
    unsigned long addrs[SUS_MOUNT_FDINFO_MAX];
    int i, n;

    n = ksu_find_symbol_all("seq_show", addrs, SUS_MOUNT_FDINFO_MAX);
    if (n <= 0) {
        pr_warn("sus_mount: seq_show not resolved - fdinfo keeps printing the real mnt_id\n");
        return -ENOENT;
    }
    for (i = 0; i < n; i++) {
        struct kretprobe *kr = &kr_fdinfo[i];
        int rc;

        kr->kp.addr = (void *)addrs[i];
        kr->entry_handler = sus_mount_fdinfo_entry;
        kr->handler = sus_mount_fdinfo_ret;
        kr->data_size = sizeof(struct sus_mount_kretprobe_state);
        kr->maxactive = 16;
        rc = register_kretprobe(kr);
        if (rc) {
            pr_warn("sus_mount: register_kretprobe(seq_show @%px) failed %d\n", (void *)addrs[i], rc);
            mh_krp_forget_addr(kr);
            continue;
        }
        n_fdinfo_probes++;
    }
    if (!n_fdinfo_probes)
        return -EINVAL;
    MH_LOGI("sus_mount: fdinfo hooked on %d/%d seq_show symbol(s)\n", n_fdinfo_probes, n);
    kr_fdinfo_ok = true;
    return 0;
}

static void sus_mount_fdinfo_disarm(void)
{
    int i;

    for (i = 0; i < SUS_MOUNT_FDINFO_MAX; i++) {
        if (!kr_fdinfo[i].kp.addr)
            continue;
        unregister_kretprobe(&kr_fdinfo[i]);
        mh_krp_forget_addr(&kr_fdinfo[i]);
    }
    n_fdinfo_probes = 0;
    kr_fdinfo_ok = false;
}

/* ---- statx(2): stx_mnt_id ----
 *
 * vfs_statx() fills stat->mnt_id right after the getattr callback, so the only place a
 * kprobe can change it is the uapi struct the syscall is about to copy out: entry (take the
 * user pointer) plus return (rewrite if the call succeeded).
 *
 * The landing points:
 *   - do_statx(dfd, filename, flags, mask, buffer) is the ordinary named-path function on
 *     every target kernel; its buffer is argument 5, i.e. regs[4].
 *   - from 6.12 statx(2) short-circuits an empty/NULL path into
 *     do_statx_fd(fd, flags, mask, buffer), whose buffer is argument 4, i.e. regs[3].
 *     Both entry points are armed so a call reaches exactly one of them.
 *   - __arm64_sys_statx is `asmlinkage long __arm64_sys_statx(const struct pt_regs *)`
 *     (arch/arm64/include/asm/syscall_wrapper.h), so its buffer is
 *     ((struct pt_regs *)regs->regs[0])->regs[4].  It is only a FALLBACK when the primary
 *     do_statx probe cannot register; arming it alongside a working primary would fire
 *     twice per call (the syscall wrapper itself, then its callee).
 * The rewrite is idempotent (a rewritten id is not in the table), and which landing point
 * fired is reported separately. */
static atomic_t n_statx_entry = ATOMIC_INIT(0);
static atomic_t n_statx_ret = ATOMIC_INIT(0);
static atomic_t n_statx_nobuf = ATOMIC_INIT(0);
static atomic_t n_statx_err = ATOMIC_INIT(0);
static atomic_t n_statx_copyfail = ATOMIC_INIT(0);
static atomic_t n_statx_nomap = ATOMIC_INIT(0);

static int sus_mount_statx_entry_sys(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sus_mount_kretprobe_state *st = (struct sus_mount_kretprobe_state *)ri->data;
    const struct pt_regs *uregs = (const struct pt_regs *)regs->regs[0];

    atomic_inc(&n_statx_entry);
    st->where = 's';
    st->ubuf = mh_ptr_plausible(uregs) ? (unsigned long)uregs->regs[4] : 0;
    return 0;
}

static int sus_mount_statx_entry_do(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sus_mount_kretprobe_state *st = (struct sus_mount_kretprobe_state *)ri->data;

    atomic_inc(&n_statx_entry);
    st->where = 'd';
    st->ubuf = regs->regs[4];
    return 0;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
static int sus_mount_statx_entry_fd(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sus_mount_kretprobe_state *st = (struct sus_mount_kretprobe_state *)ri->data;

    atomic_inc(&n_statx_entry);
    st->where = 'f';
    st->ubuf = regs->regs[3];
    return 0;
}
#endif

static int sus_mount_statx_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sus_mount_kretprobe_state *st = (struct sus_mount_kretprobe_state *)ri->data;
    unsigned long ubuf = st->ubuf;
    u64 id = 0, shown;
    int new_id;

    atomic_inc(&n_statx_ret);
    if ((long)regs_return_value(regs) != 0) {
        atomic_inc(&n_statx_err);
        return 0;
    }
    if (!ubuf) {
        /* Named, because "which landing point had no pointer" is the difference
         * between a wrong register and a wrong understanding of the call. */
        atomic_inc(&n_statx_nobuf);
        pr_info_ratelimited("sus_mount: statx landing point %c had no buffer\n",
                            st->where);
        return 0;
    }
    if (sus_mount_is_su_domain())
        return 0;

    atomic_inc(&n_statx_hits);
    if (copy_from_user(&id, (void __user *)(ubuf + offsetof(struct statx, stx_mnt_id)),
                       sizeof(id))) {
        atomic_inc(&n_statx_copyfail);
        return 0;
    }
    new_id = sus_mount_shown_for((int)id);
    if (new_id <= 0) {
        atomic_inc(&n_statx_nomap);
        return 0;
    }
    shown = (u64)new_id;
    if (copy_to_user((void __user *)(ubuf + offsetof(struct statx, stx_mnt_id)),
                     &shown, sizeof(shown))) {
        atomic_inc(&n_statx_copyfail);
        return 0;
    }
    atomic_inc(&n_statx_rewrites);
    return 0;
}

/* Fallback only: see the note above about not arming it with a working primary. */
static struct kretprobe kr_statx = {
    .kp.symbol_name = "__arm64_sys_statx",
    .entry_handler = sus_mount_statx_entry_sys,
    .handler = sus_mount_statx_ret,
    .data_size = sizeof(struct sus_mount_kretprobe_state),
    .maxactive = 16,
};
static bool kr_statx_ok;

static struct kretprobe kr_statx_do = {
    .kp.symbol_name = "do_statx",
    .entry_handler = sus_mount_statx_entry_do,
    .handler = sus_mount_statx_ret,
    .data_size = sizeof(struct sus_mount_kretprobe_state),
    .maxactive = 16,
};
static bool kr_statx_do_ok;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
static struct kretprobe kr_statx_fd = {
    .kp.symbol_name = "do_statx_fd",
    .entry_handler = sus_mount_statx_entry_fd,
    .handler = sus_mount_statx_ret,
    .data_size = sizeof(struct sus_mount_kretprobe_state),
    .maxactive = 16,
};
static bool kr_statx_fd_ok;
#endif

/* Reachability/effect counters, one line per hook: "installed" says nothing about
 * whether the rewrite ever happened. */
static int sus_mount_stat_show(char *buf, const struct kernel_param *kp)
{
    return scnprintf(buf, PAGE_SIZE,
                     "idmap=%d/%d  ident=%d/%d  root=%d/%d  hide=%d su_domain=%d\n"
                     "show_probes=%d/3 (show_vfsstat/show_mountinfo/show_vfsmnt)\n"
                     "ident: hits=%d learned_ids=%d full=%d name_fail=%d names_live=%d dropped_dev=%d\n"
                     "idmap: recycled_dropped=%d dropped_dev=%d full=%d\n"
                     "root: added=%d full=%d nomem=%d dropped_dev=%d lookup_hits=%d\n"
                     "sb: down=%d (probe=%d)\n"
                     "clone: walks=%d learned=%d (probe=%d)\n"
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
                     "clone_defer: queued=%d dropped=%d\n"
#endif
                     "clone_mnt: hidden=%d rehomed=%d failed=%d released=%d root_hit=%d (probe=%d)\n"
                     "clone_handoff: trees=%d full=%d holds=%d swaps=%d released=%d flushed=%d (probe=%d)\n"
                     "newmount: seen=%d recorded=%d pathfail=%d subtree=%d (probe=%d)\n"
                     "propagate: trees=%d adopted=%d subtree=%d (probe=%d)\n"
                     "keep: prefixes=%d/%d rescans=%d\n"
                     "fdinfo: probes=%d entry=%d hits=%d rewrites=%d nolabel=%d\n"
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
                     "statx: entry=%d ret=%d hits=%d rewrites=%d nobuf=%d err=%d copyfail=%d nomap=%d "
                     "(do=%d fd=%d sys=%d)\n",
#else
                     "statx: entry=%d ret=%d hits=%d rewrites=%d nobuf=%d err=%d copyfail=%d nomap=%d "
                     "(do=%d sys=%d)\n",
#endif
                     sus_mount_idmap_live(), SUS_MOUNT_IDMAP_MAX,
                     sus_mount_ident_live(), SUS_MOUNT_IDENT_MAX,
                     mh_root_map_count(), MH_ROOT_MAP_MAX,
                     mount_registered, (int)sus_mount_is_su_domain(),
                     n_show_probes,
                     atomic_read(&n_ident_hits), atomic_read(&n_ident_learned),
                     atomic_read(&n_ident_full), atomic_read(&n_ident_name_fail),
                     atomic_read(&n_ident_name_count),
                     atomic_read(&n_ident_dropped_dev),
                     atomic_read(&n_idmap_recycled),
                     atomic_read(&n_idmap_dropped_dev),
                     atomic_read(&n_idmap_full),
                     atomic_read(&n_root_added), atomic_read(&n_root_full),
                     atomic_read(&n_root_nomem), atomic_read(&n_root_dropped_dev),
                     atomic_read(&n_root_lookup_hits),
                     atomic_read(&n_sb_down), (int)kp_sb_down_ok,
                     atomic_read(&n_clone_walks), atomic_read(&n_clone_learned),
                     (int)kr_clone_ns_ok,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
                     atomic_read(&n_clone_queued), atomic_read(&n_clone_dropped),
#endif
                     atomic_read(&n_clone_mnt_hidden), atomic_read(&n_clone_mnt_rehomed),
                     atomic_read(&n_clone_mnt_failed), atomic_read(&n_clone_mnt_released),
                     atomic_read(&n_clone_mnt_root), (int)kr_clone_mnt_ok,
                     atomic_read(&n_handoff_trees), atomic_read(&n_handoff_full),
                     atomic_read(&n_handoff_holds), atomic_read(&n_handoff_swaps),
                     atomic_read(&n_handoff_released), atomic_read(&n_handoff_flushed),
                     (int)kr_copy_tree_ok,
                     atomic_read(&n_newmnt_seen), atomic_read(&n_newmnt_recorded),
                     atomic_read(&n_newmnt_pathfail), atomic_read(&n_newmnt_subtree),
                     (int)kr_newmnt_ok,
                     atomic_read(&n_prop_trees), atomic_read(&n_prop_adopted),
                     atomic_read(&n_prop_subtree), (int)kr_propagate_ok,
                     sus_mount_keep_count(), SUS_MOUNT_KEEP_MAX,
                     atomic_read(&n_keep_rescans),
                     n_fdinfo_probes,
                     atomic_read(&n_fdinfo_entry), atomic_read(&n_fdinfo_hits),
                     atomic_read(&n_fdinfo_rewrites),
                     atomic_read(&n_fdinfo_nolabel),
                     atomic_read(&n_statx_entry), atomic_read(&n_statx_ret),
                     atomic_read(&n_statx_hits), atomic_read(&n_statx_rewrites),
                     atomic_read(&n_statx_nobuf), atomic_read(&n_statx_err),
                     atomic_read(&n_statx_copyfail), atomic_read(&n_statx_nomap),
                     (int)kr_statx_do_ok,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
                     (int)kr_statx_fd_ok,
#endif
                     (int)kr_statx_ok);
}
static const struct kernel_param_ops sus_mount_stat_ops = {
    .get = sus_mount_stat_show,
};
module_param_cb(mount_stat, &sus_mount_stat_ops, NULL, 0400);

static int sus_mount_show_pre(struct kprobe *kp, struct pt_regs *regs)
{
    char pathbuf[MH_DYNAMIC_PATH_MAX];
    char relbuf[MH_DYNAMIC_PATH_MAX];
    struct vfsmount *mnt = (struct vfsmount *)regs->regs[1];
    struct mount *r;

    if (!mh_ptr_plausible(mnt))
        return 0;
    r = real_mount(mnt);
    /* Cheap path first, and NOT only the id: a KSU mount in a namespace the
     * marking scan never reached (the zygote's, hence every app's) keeps a normal
     * id - see the identity note above sus_mount_is_ours(). */
    if (!mh_mount_is_ours_buf(r, pathbuf, sizeof(pathbuf),
                              relbuf, sizeof(relbuf))) {
        /* This mount is not ours but carries this id right now, which is proof the
         * id was recycled if we ever learned it (see the idmap note above). */
        sus_mount_idmap_drop((int)r->mnt_id);
        /* mount_dbg: say why - the id, s_dev, root dentry and source are exactly
         * what sus_mount_is_ours() compared. */
        if (mount_dbg && atomic_inc_return(&n_dbg_logged) <= 40)
            MH_LOGI("sus_mount: hook: NOT ours id=%d s_dev=%u root=%px devname=%s\n",
                    r->mnt_id, (unsigned int)r->mnt.mnt_sb->s_dev,
                    r->mnt.mnt_root, r->mnt_devname ? r->mnt_devname : "none");
        return 0;
    }
    /* domain gate, upstream patch:1561-1585: the su/ksu domain is not
     * touched at all, it must be able to see its own mounts. */
    if (sus_mount_is_su_domain())
        return 0;
    sus_mount_note_id(r, pathbuf, sizeof(pathbuf), relbuf, sizeof(relbuf));
    atomic_inc(&n_ident_hits);
    regs->pc = regs->regs[30];   /* skip this mount line */
    /* These show_* callbacks return int and x0 still holds seq_file*.
     * seq_read() treats a negative return as a hard error, so a stray high
     * bit here would break the whole read; upstream's equivalent site
     * explicitly returns 0. */
    regs->regs[0] = 0;
    return 1;
}

static struct kprobe kp_vfsstat = {
    .symbol_name = "show_vfsstat",
    .pre_handler = sus_mount_show_pre,
};

static struct kprobe kp_mountinfo = {
    .symbol_name = "show_mountinfo",
    .pre_handler = sus_mount_show_pre,
};

/* /proc/mounts and /proc/<pid>/mounts go through show_vfsmnt - a DIFFERENT
 * function from show_vfsstat (which serves mountstats).  Missing this hook left
 * /proc/mounts completely unhidden while mountinfo was filtered.  Upstream hooks
 * all three (patch:1402 susfs_show_vfsmnt, :1439 susfs_show_mountinfo, :1504
 * susfs_show_vfsstat). */
static struct kprobe kp_vfsmnt = {
    .symbol_name = "show_vfsmnt",
    .pre_handler = sus_mount_show_pre,
};

/* The three of them as one list, plus what is armed.  Registration and teardown both
 * go through this: with independent registration (see sus_mount_register()) an
 * unregister of a probe that never armed is not a no-op, so teardown must ask. */
#define SUS_MOUNT_SHOW_N 3
static struct kprobe *const sus_mount_show_probes[SUS_MOUNT_SHOW_N] = {
    &kp_vfsstat, &kp_mountinfo, &kp_vfsmnt,
};
static const char *const sus_mount_show_names[SUS_MOUNT_SHOW_N] = {
    "show_vfsstat", "show_mountinfo", "show_vfsmnt",
};
static bool sus_mount_show_armed[SUS_MOUNT_SHOW_N];

/* ---- which mounts count as "ours" ----
 *
 * One test, used by both the enable-time scan and the mount-time hook so the two cannot
 * drift: ours when the source string (mnt_devname) or the mountpoint path starts with one of
 * the PREFIXES below.  Runtime configurable - it used to be a hardcoded "/data/adb/"
 * (KernelSU's module store), which never matched a container (proot/chroot) mounting
 * tmpfs/proc/sysfs/devpts at, say, /data/local/tmp/ubuntu2/dev (see the command surface
 * below).  Anchored (strncmp), never a substring search: a devname such as
 * "/mnt/media_rw/x/data/adb/y" is not a KernelSU mount, and matching those hid unrelated
 * mounts (measured: a mount whose source was "x/data/adb/y" disappeared for non-su readers).
 * Changing the list rescans the current namespace, so an already-mounted path is picked up
 * without re-enabling (later ones come from the attach_recursive_mnt hook); entries recorded
 * before a change stay recorded - the list decides what is accepted from now on, not what is
 * already known. */

/* Interrupt/kprobe safe: read-only, no allocation, no spinlock.  The active
 * snapshot is immutable and every entry carries its length, so this is one
 * RCU read section and a strncmp per prefix. */
static bool sus_mount_path_is_ours(const char *s)
{
    struct mh_keep_table *t;
    bool hit = false;
    int i;

    if (!s)
        return false;
    rcu_read_lock();
    t = rcu_dereference(mh_keep_active);
    if (t) {
        for (i = 0; i < t->n; i++) {
            const struct mh_keep_entry *e = &t->entries[i];

            if (e->len && !strncmp(s, e->path, e->len)) {
                hit = true;
                break;
            }
        }
    }
    rcu_read_unlock();
    return hit;
}

/* Retro-fit upstream's "KSU mounts carry an id >= DEFAULT_KSU_MNT_ID" onto the
 * mounts that already exist.  Process context only (kmalloc + d_path +
 * ida_alloc_range with GFP_KERNEL); called from module load and from the
 * supercall enable path.
 *
 * Upstream never needs this: it allocates the big id while the mount is being
 * created (susfs_alloc_non_unshare_ksu_vfsmnt(), patch:676-693, whose
 * ida_alloc_min(&mnt_id_ida, DEFAULT_KSU_MNT_ID, GFP_KERNEL) is the same
 * allocation we do here, just at a different moment).  Two properties matter:
 *   - the id is genuinely allocated from mnt_id_ida, so the ida_free() the
 *     kernel runs in mnt_free_id() (fs/namespace.c:136-139) when the mount is
 *     finally freed is paired and does not WARN (lib/idr.c:523-525).  This is
 *     the whole reason we do not invent the number;
 *   - nothing else rewrites the field, so the assignment sticks until the mount
 *     is gone (which is what upstream assumes as well), and because the id now
 *     belongs to the ida it is reused after the mount is freed - normal
 *     allocator behaviour, not a leak.
 */

/* One namespace's mount list.  Split out of the driver below because the same work
 * now has to happen in every reachable namespace, and the traversal protocol is
 * per namespace.
 *
 * fs/mount.h documents that protocol as "namespace_sem for read AND ns_lock"
 * (fs/namespace.c:704-713, :4484-4540), and WHICH half a module can take is what
 * changed in 6.12 - the two are behind SUS_MOUNT_ITER_* and
 * sus_mount_ns_walk_begin()/end(), so this loop is written once:
 *   - below 6.12 the mounts hang off ns->list, down_read() is an inline over rwsem
 *     internals and namespace_sem is static in fs/namespace.c, so only its ns_lock
 *     half is reachable: it keeps us out of the kernel's own list readers and of
 *     every list mutation that takes it (list_add/list_del under ns_lock), and the
 *     iteration bound covers the only mutation that does not (umount_tree()'s
 *     list_del_init under namespace_sem);
 *   - from 6.12 they hang off an rb-tree (ns->mounts) that the kernel iterates under
 *     namespace_sem, and ns_lock no longer guards it - so the ADDRESS of the static
 *     namespace_sem is resolved at load time and taken for read around the walk.  If
 *     that symbol cannot be resolved, sus_mount_ns_walk_begin() says so and we refuse
 *     to walk (-ENOSYS) instead of iterating a tree the kernel may rebalance under us;
 *   - either way rcu_read_lock keeps a mount that is being torn down alive: mounts
 *     that were ever here are freed through call_rcu() in cleanup_mnt()
 *     (fs/namespace.c:1144-1145), so a stale pointer picked up here cannot be
 *     reused under us.
 *
 * ID ALLOCATION happens BEFORE the lock, in a small batch: sus_mount_ida_alloc() with
 * GFP_KERNEL may allocate a radix node and therefore sleep, and this loop runs with a
 * lock held.  A batch that is not fully used is handed back to the same allocator
 * afterwards (allocated and freed there, so the pairing the kernel expects stays
 * intact). */
#define SUS_MOUNT_ID_BATCH 64
/* Initial cap 16; the walk sets the effective cap and SUS_MOUNT_MAX_SCAN bounds its cost. */
#define SUS_MOUNT_SCAN_PASSES 16
#define SUS_MOUNT_SCAN_PASSES_MAX 256

/* ---- control surface: which mounts are ours ---- */

static int sus_mount_mark_ksu_mounts(void);	/* changing the list rescans */

static int sus_mount_keep_parse(const char *val, char dst[][SUS_MOUNT_KEEP_LEN], int max)
{
    const char *p = val;
    int n = 0;

    if (!val)
        return -EINVAL;
    while (*p) {
        const char *tok;
        int len;

        while (*p == ' ' || *p == ',' || *p == '\t' || *p == '\n' || *p == '\r')
            p++;
        if (!*p)
            break;
        tok = p;
        while (*p && *p != ' ' && *p != ',' && *p != '\t' && *p != '\n' && *p != '\r')
            p++;
        len = (int)(p - tok);
        if (len <= 0)
            continue;
        if (len >= SUS_MOUNT_KEEP_LEN)
            return -ENAMETOOLONG;
        if (n >= max)
            return -ENOSPC;
        memcpy(dst[n], tok, len);
        dst[n][len] = '\0';
        n++;
    }
    return n;
}

/* Caller holds mh_keep_update_lock.  Publishes @t (NULL clears the list) and
 * retires the previous immutable snapshot through RCU. */
static void mh_keep_swap_locked(struct mh_keep_table *t)
{
    struct mh_keep_table *old =
        rcu_dereference_protected(mh_keep_active, 1);

    rcu_assign_pointer(mh_keep_active, t);
    if (old)
        kfree_rcu(old, rcu);
}

static int mh_keep_publish_locked(char dst[][SUS_MOUNT_KEEP_LEN], int n)
{
    struct mh_keep_table *t;
    size_t bytes;
    int i, out_n = 0;

    if (n < 0)
        n = 0;
    if (n > SUS_MOUNT_KEEP_MAX)
        n = SUS_MOUNT_KEEP_MAX;
    if (!n) {
        mh_keep_swap_locked(NULL);
        return 0;
    }
    bytes = sizeof(*t) + (size_t)n * sizeof(struct mh_keep_entry);
    t = kzalloc(bytes, GFP_KERNEL);
    if (!t) {
        pr_warn("sus_mount: could not allocate prefix table for %d entr(ies) - list unchanged\n",
                n);
        return -ENOMEM;
    }
    for (i = 0; i < n; i++) {
        size_t len = strnlen(dst[i], SUS_MOUNT_KEEP_LEN);

        if (!len)
            continue;
        if (len >= SUS_MOUNT_KEEP_LEN)
            len = SUS_MOUNT_KEEP_LEN - 1;
        memcpy(t->entries[out_n].path, dst[i], len);
        t->entries[out_n].path[len] = '\0';
        t->entries[out_n].len = (u8)len;
        out_n++;
    }
    if (!out_n) {
        kfree(t);
        mh_keep_swap_locked(NULL);
        return 0;
    }
    t->n = out_n;
    mh_keep_swap_locked(t);
    return 0;
}

static int mh_keep_publish_default_locked(void)
{
    struct mh_keep_table *t;
    size_t len = strlen(mount_keep_default);

    t = kzalloc(sizeof(*t) + sizeof(struct mh_keep_entry), GFP_KERNEL);
    if (!t) {
        pr_warn("sus_mount: could not allocate the default prefix table\n");
        return -ENOMEM;
    }
    if (len >= SUS_MOUNT_KEEP_LEN)
        len = SUS_MOUNT_KEEP_LEN - 1;
    memcpy(t->entries[0].path, mount_keep_default, len);
    t->entries[0].path[len] = '\0';
    t->entries[0].len = (u8)len;
    t->n = 1;
    mh_keep_swap_locked(t);
    return 0;
}

static int sus_mount_keep_count(void)
{
    struct mh_keep_table *t;
    int n;

    rcu_read_lock();
    t = rcu_dereference(mh_keep_active);
    n = t ? t->n : 0;
    rcu_read_unlock();
    return n;
}

static void sus_mount_keep_rescan(void)
{
	int rc;

	if (!mount_registered)
		return;		/* nothing is armed yet; the scan at enable will do it */
	rc = sus_mount_mark_ksu_mounts();
	atomic_inc(&n_keep_rescans);
	MH_LOGI("sus_mount: rescanned after a list change: %d mount(s) marked (rc=%d)\n",
			rc, rc < 0 ? rc : 0);
}

/* Commands, same shape as the hide_modules node: add <prefix> | del <prefix> |
 * set <prefix>... | reset | clear.  `reset` restores the built-in default (/data/adb/);
 * `clear` leaves no prefix at all, which stops NEW mounts from being accepted while the KSU
 * mounts stay hidden by their ids; @bare_list is for the insmod form of the parameter only.
 *
 * The two staging buffers used to be locals, which made this frame 2192 bytes and 6.6
 * rejects that outright - "error: stack frame size (2192) exceeds limit (2048) in
 * 'sus_mount_keep_command' [-Werror,-Wframe-larger-than]", and -Wframe-larger-than is an
 * error in the 6.6 GKI build.  They are kvmalloc'd instead: every caller here is a proc/sysfs
 * write handler or module_param setter, i.e. process context that may sleep, so GFP_KERNEL is
 * safe.  The list itself is an RCU-swapped snapshot, so the hot path never takes this lock. */
static int sus_mount_keep_command(const char *val, bool bare_list)
{
	char *cmd;
	char (*staged)[SUS_MOUNT_KEEP_LEN];
	const char *arg;
	struct mh_keep_table *t;
	int i, n;
	int rc = 0;
	bool rescan = false;

	cmd = kvmalloc(SUS_MOUNT_KEEP_CMDLINE, GFP_KERNEL);
	staged = kvmalloc_array(SUS_MOUNT_KEEP_MAX, SUS_MOUNT_KEEP_LEN, GFP_KERNEL);
	if (!cmd || !staged) {
		kvfree(cmd);
		kvfree(staged);
		return -ENOMEM;
	}

	strscpy(cmd, val, SUS_MOUNT_KEEP_CMDLINE);
	for (i = (int)strlen(cmd) - 1; i >= 0 && (cmd[i] == '\n' || cmd[i] == '\r' || cmd[i] == ' '); i--)
		cmd[i] = '\0';

	if (!strcmp(cmd, "reset")) {
		mutex_lock(&mh_keep_update_lock);
		rc = mh_keep_publish_default_locked();
		mutex_unlock(&mh_keep_update_lock);
		if (rc)
			goto out;
		rescan = true;
		MH_LOGI("sus_mount: prefix list reset to the default\n");
		goto out;
	}
	if (!strcmp(cmd, "clear")) {
		mutex_lock(&mh_keep_update_lock);
		mh_keep_swap_locked(NULL);
		mutex_unlock(&mh_keep_update_lock);
		MH_LOGI("sus_mount: prefix list cleared (no new mount is accepted by path)\n");
		goto out;
	}
	if (!strncmp(cmd, "set ", 4)) {
		n = sus_mount_keep_parse(cmd + 4, staged, SUS_MOUNT_KEEP_MAX);
		if (n < 0) {
			rc = n;
			goto out;
		}
		mutex_lock(&mh_keep_update_lock);
		rc = mh_keep_publish_locked(staged, n);
		mutex_unlock(&mh_keep_update_lock);
		if (rc)
			goto out;
		rescan = true;
		MH_LOGI("sus_mount: prefix list set to %d entr(ies)\n", n);
		goto out;
	}
	if (!strncmp(cmd, "add ", 4) || !strncmp(cmd, "del ", 4)) {
		bool adding = (cmd[0] == 'a');
		bool found = false;

		arg = cmd + 4;
		while (*arg == ' ')
			arg++;
		if (!*arg || strlen(arg) >= SUS_MOUNT_KEEP_LEN) {
			rc = -EINVAL;
			goto out;
		}

		mutex_lock(&mh_keep_update_lock);
		t = rcu_dereference_protected(mh_keep_active, 1);
		n = t ? t->n : 0;
		if (n > SUS_MOUNT_KEEP_MAX)
			n = SUS_MOUNT_KEEP_MAX;
		for (i = 0; i < n; i++) {
			size_t len = t->entries[i].len;

			if (len >= SUS_MOUNT_KEEP_LEN)
				len = SUS_MOUNT_KEEP_LEN - 1;
			memcpy(staged[i], t->entries[i].path, len);
			staged[i][len] = '\0';
		}
		for (i = 0; i < n; i++) {
			if (strcmp(staged[i], arg))
				continue;
			found = true;
			if (adding)
				break;
			memmove(&staged[i], &staged[i + 1],
				(size_t)(n - i - 1) * SUS_MOUNT_KEEP_LEN);
			n--;
			break;
		}
		if (adding) {
			if (found) {
				mutex_unlock(&mh_keep_update_lock);
				goto out;
			}
			if (n >= SUS_MOUNT_KEEP_MAX) {
				rc = -ENOSPC;
				mutex_unlock(&mh_keep_update_lock);
				goto out;
			}
			strscpy(staged[n], arg, SUS_MOUNT_KEEP_LEN);
			n++;
		} else if (!found) {
			rc = -ENOENT;
			mutex_unlock(&mh_keep_update_lock);
			goto out;
		}
		rc = mh_keep_publish_locked(staged, n);
		mutex_unlock(&mh_keep_update_lock);
		if (rc)
			goto out;
		rescan = true;
		MH_LOGI("sus_mount: %s %s -> %d prefix(es)\n", adding ? "add" : "del", arg, n);
		goto out;
	}

	if (!bare_list) {
		rc = -EINVAL;
		goto out;
	}
	n = sus_mount_keep_parse(cmd, staged, SUS_MOUNT_KEEP_MAX);
	if (n < 0) {
		rc = n;
		goto out;
	}
	mutex_lock(&mh_keep_update_lock);
	rc = mh_keep_publish_locked(staged, n);
	mutex_unlock(&mh_keep_update_lock);
	if (rc)
		goto out;
	rescan = true;
	MH_LOGI("sus_mount: prefix list set to %d entr(ies)\n", n);

out:
	kvfree(staged);
	kvfree(cmd);
	if (!rc && rescan)
		sus_mount_keep_rescan();
	return rc;
}

static int sus_mount_keep_format(char *buf, size_t size)
{
	struct mh_keep_table *t;
	int n = 0;
	int i, count;

	rcu_read_lock();
	t = rcu_dereference(mh_keep_active);
	count = t ? t->n : 0;
	n += scnprintf(buf + n, size - n,
		"mount prefixes: %d/%d, rescans=%d, recorded=%d, hidden_by_identity=%d, learned_ids=%d\n",
		count, SUS_MOUNT_KEEP_MAX, atomic_read(&n_keep_rescans),
		atomic_read(&n_newmnt_recorded), atomic_read(&n_ident_hits),
		atomic_read(&n_ident_learned));
	n += scnprintf(buf + n, size - n, "prefixes:");
	if (t) {
		for (i = 0; i < t->n && n < (int)size - 64; i++)
			n += scnprintf(buf + n, size - n, " %s", t->entries[i].path);
	}
	if (!count)
		n += scnprintf(buf + n, size - n, " (none - only KSU-range ids are hidden)");
	n += scnprintf(buf + n, size - n, "\n");
	rcu_read_unlock();
	return n;
}

/* ---- insmod parameters must not touch the guard-protected side --------------------------------
 * module_param_cb()'s setter runs during load_module()'s parse_args(), i.e. BEFORE susfs_init() has
 * reached susfs_imports_guard() and before this layer is up.  Applying a prefix-list change and its
 * rescan is not import-free: it takes mutexes, allocates and walks the mount namespace, so the
 * setter validates the shape and caches the raw value, and mount_hide_layer_init() applies it
 * through the same entry point once the hooks are armed.  mount_keep_ready marks the point after
 * which the setter applies live, and sus_mount_keep_param_lock keeps the two orders from
 * interleaving (the change replaces the list, so a write landing between "ready = true" and the
 * cached apply must not be clobbered by the older value).  The cached value is a heap copy rather
 * than an 8 KiB static buffer, and is consumed/freed once applied. */
static char *mount_keep_pending;
static bool mount_keep_pending_given;
static bool mount_keep_ready;
static DEFINE_MUTEX(sus_mount_keep_param_lock);

/* Validation only, through the same parser the command uses (limits and error codes cannot drift).
 * No lock, no commit, no rescan - safe to call from parse_args(). */
static int sus_mount_keep_list_check(const char *list)
{
	char (*dst)[SUS_MOUNT_KEEP_LEN];
	int rc;

	dst = kvmalloc_array(SUS_MOUNT_KEEP_MAX, SUS_MOUNT_KEEP_LEN, GFP_KERNEL);
	if (!dst)
		return -ENOMEM;
	rc = sus_mount_keep_parse(list, dst, SUS_MOUNT_KEEP_MAX);
	kvfree(dst);
	return rc < 0 ? rc : 0;
}

/* The grammar sus_mount_keep_command() accepts, checked without running it: `reset`, `clear`,
 * `set <list>`, `add <prefix>`, `del <prefix>`, or - the insmod form - a bare list.  @val is modified
 * in place (trailing whitespace trimmed), which is why the caller hands over its own copy. */
static int sus_mount_keep_check(char *val)
{
	const char *arg;
	size_t i;

	for (i = strlen(val); i > 0 && (val[i - 1] == '\n' || val[i - 1] == '\r' || val[i - 1] == ' '); i--)
		val[i - 1] = '\0';

	/* An empty value is not "set the list to nothing": that is what `clear` says, and silently emptying
	 * the prefix list (which the built-in default otherwise seeds) is not something a typo should do. */
	if (!val[0])
		return -EINVAL;
	if (!strcmp(val, "reset") || !strcmp(val, "clear"))
		return 0;
	if (!strncmp(val, "set ", 4))
		return sus_mount_keep_list_check(val + 4);
	if (!strncmp(val, "add ", 4) || !strncmp(val, "del ", 4)) {
		arg = val + 4;
		while (*arg == ' ')
			arg++;
		if (!*arg || strlen(arg) >= SUS_MOUNT_KEEP_LEN)
			return -EINVAL;
		/* parse_args runs before the list has any entry, so `del` could only fail later (-ENOENT). */
		if (val[0] == 'd')
			return -EINVAL;
		return 0;
	}
	return sus_mount_keep_list_check(val);
}

/* The same trailing-whitespace rule the command applies ("echo" leaves a "\n" behind), used to tell an
 * empty value from a real one on the live path as well. */
static bool sus_mount_keep_value_empty(const char *val)
{
	size_t i;

	for (i = strlen(val); i > 0; i--)
		if (val[i - 1] != '\n' && val[i - 1] != '\r' && val[i - 1] != ' ')
			return false;
	return true;
}

static int sus_mount_keep_param_set(const char *val, const struct kernel_param *kp)
{
	char *copy;
	size_t len;
	int rc;

	mutex_lock(&sus_mount_keep_param_lock);
	if (mount_keep_ready) {
		bool empty = sus_mount_keep_value_empty(val);
		bool too_long = strlen(val) >= SUS_MOUNT_KEEP_CMDLINE;

		mutex_unlock(&sus_mount_keep_param_lock);
		/* An empty value is not "set the list to nothing" - that is what `clear` says, and the
		 * pre-init path refuses it for the same reason (see sus_mount_keep_check()).  A value that
		 * does not fit the command buffer is refused too: its tail is cut off, and the cut can leave
		 * an empty command behind, i.e. the same silent clear. */
		return (empty || too_long) ? -EINVAL : sus_mount_keep_command(val, true);
	}

	/* parse_args(): copy, validate and cache only - see mount_keep_pending. */
	len = strlen(val);
	if (len >= SUS_MOUNT_KEEP_CMDLINE) {
		mutex_unlock(&sus_mount_keep_param_lock);
		return -EINVAL;
	}
	copy = kmalloc(len + 1, GFP_KERNEL);
	if (!copy) {
		mutex_unlock(&sus_mount_keep_param_lock);
		return -ENOMEM;
	}
	memcpy(copy, val, len + 1);
	rc = sus_mount_keep_check(copy);
	if (!rc) {
		char *old = mount_keep_pending;

		mount_keep_pending = copy;
		mount_keep_pending_given = true;
		copy = old;
	}
	mutex_unlock(&sus_mount_keep_param_lock);
	kfree(copy);
	return rc;
}

static int sus_mount_keep_param_get(char *buf, const struct kernel_param *kp)
{
	return sus_mount_keep_format(buf, PAGE_SIZE);
}

/* Module teardown / failed init: retire the active RCU snapshot and free any
 * still-cached insmod value.  No probes read it after this returns. */
static void sus_mount_keep_free_all(void)
{
	struct mh_keep_table *old;
	char *pending;

	mutex_lock(&mh_keep_update_lock);
	old = rcu_dereference_protected(mh_keep_active, 1);
	rcu_assign_pointer(mh_keep_active, NULL);
	mutex_unlock(&mh_keep_update_lock);
	if (old) {
		synchronize_rcu();
		kfree(old);
	}
	mutex_lock(&sus_mount_keep_param_lock);
	pending = mount_keep_pending;
	mount_keep_pending = NULL;
	mount_keep_pending_given = false;
	mutex_unlock(&sus_mount_keep_param_lock);
	kfree(pending);
}

static const struct kernel_param_ops sus_mount_keep_ops = {
	.get = sus_mount_keep_param_get,
	.set = sus_mount_keep_param_set,
};
/* 0600: root only.  Runtime prefix control is through the hide_mounts module
 * parameter; this standalone LKM exposes no /proc/susfs_* node. */
module_param_cb(hide_mounts, &sus_mount_keep_ops, NULL, 0600);

/* Per-call scratch for sus_mount_mark_ksu_mounts(): allocated once and reused
 * across passes instead of living on the stack.  With 64 ids per pass the old
 * 8-entry locals were small, but the path buffers and batch arrays have no
 * reason to sit in a process-context stack frame at all. */
struct sus_mount_scan_ctx {
    char *buf;		/* PATH_MAX */
    char *relbuf;	/* MH_DYNAMIC_PATH_MAX */
    int *batch;		/* SUS_MOUNT_ID_BATCH newly allocated KSU ids */
    int *replaced;	/* SUS_MOUNT_ID_BATCH old small ids to release */
};

static int sus_mount_scan_ns(struct mnt_namespace *ns,
                             struct sus_mount_scan_ctx *ctx,
                             bool *more, unsigned int *seen_out)
{
    char *buf = ctx->buf;
    char *relbuf = ctx->relbuf;
    int *batch = ctx->batch;
    int *replaced = ctx->replaced;
    int n_batch = 0, used = 0, n_replaced = 0;
    int alloc_err = 0;
    SUS_MOUNT_ITER_TYPE pos;
    unsigned int seen = 0;
    int marked = 0;
    unsigned int n_devname = 0, n_dpath_ok = 0, n_dpath_err = 0;
    unsigned int n_skipped_ns = 0, n_skipped_marked = 0;
    bool hit_cap = false;
    int i;

    *more = false;
    *seen_out = 0;
    if (!sus_mount_ns_walk_begin()) {
        pr_warn("sus_mount: namespace_sem could not be resolved at load time - refusing to walk ns %p without the lock the kernel's own mount-table iterator holds (mounts stay unmarked)\n",
                ns);
        return -ENOSYS;
    }

    for (i = 0; i < SUS_MOUNT_ID_BATCH; i++) {
        int id = sus_mount_ida_alloc();

        if (id < 0) {
            alloc_err = id;
            break;
        }
        if (id < (int)DEFAULT_KSU_MNT_ID) {
            /* Below our floor: the resolved mnt_id_ida is not what we think it is.
             * Hand this id back and stop allocating. */
            pr_warn("sus_mount: allocator returned id %d below %llu - refusing to mark ns %p\n",
                    id, DEFAULT_KSU_MNT_ID, ns);
            sus_mount_ida_release(id);
            alloc_err = -ERANGE;
            break;
        }
        batch[n_batch++] = id;
    }
    if (!n_batch) {
        if (!alloc_err)
            alloc_err = -ENOMEM;
        pr_warn("sus_mount: could not allocate KSU-range ids (%d) for ns %p - that namespace is left unmarked\n",
                alloc_err, ns);
        sus_mount_ns_walk_end();
        return alloc_err;
    }

    rcu_read_lock();
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)
    spin_lock(&ns->ns_lock);
#endif
    SUS_MOUNT_ITER_FOR(ns, pos) {
        struct mount *r;
        const char *shown;
        int new_id;

        if (seen++ >= SUS_MOUNT_MAX_SCAN) {
            hit_cap = true;
            break;
        }
        r = SUS_MOUNT_ITER_MOUNT(pos);
        /* proc_mounts cursors are fake mounts anchored in this same list
         * (fs/namespace.c:678-681 mnt_is_cursor(), include/linux/mount.h:70): below
         * 6.12 MNT_CURSOR is what keeps them out of the walk, from 6.12 on they are
         * simply not in ns->mounts - both are what SUS_MOUNT_MNT_NOT_IN_NS() tests. */
        if (SUS_MOUNT_MNT_NOT_IN_NS(r, ns)) {
            n_skipped_ns++;
            continue;
        }
        /* Learn the superblock's root mountpoint before judging the mount: later
         * bind mounts on that superblock resolve their superblock-relative root
         * through this mapping (e.g. s_dev 254:52 root / -> /data). */
        mh_maybe_record_root(r, buf, PATH_MAX, GFP_ATOMIC);
        /* Anything already carrying a KSU-range id: the idempotency guard for a re-enable (a
         * second id for the same mount would leak the first for its lifetime) AND the cover
         * for KernelSU's own mounts, which this kernel already hands such an id to - measured
         * on this device: exactly one, the meta-overlayfs loop mount at 2000000000.  Their
         * line is skipped by the id alone, so they need the same "id the app may see" mapping
         * or fdinfo/statx print a number mountinfo no longer lists.  Compares against the
         * constant, not the tunable (SUS_MOUNT_KSU_ID_MIN), and records the identity as well
         * when protection is intrinsic: this namespace's mount is a different OBJECT from
         * the same filesystem's mount in the next namespace (measured: 2000000000 here, 1111
         * in the zygote's). */
        if ((unsigned int)r->mnt_id >= SUS_MOUNT_KSU_ID_MIN) {
            n_skipped_marked++;
            sus_mount_idmap_add((int)r->mnt_id, sus_mount_shown_id(r), r->mnt.mnt_sb->s_dev);
            if (mh_mount_identity_intrinsic(r, buf, PATH_MAX, relbuf,
                                            MH_DYNAMIC_PATH_MAX))
                sus_mount_ident_add(r);
            continue;
        }

        {
            char *why = NULL;

            if (sus_mount_path_is_ours(r->mnt_devname)) {
                n_devname++;
                why = "devname";
            } else if (!mh_mount_path_is_protected(r, buf, PATH_MAX, relbuf,
                                                   MH_DYNAMIC_PATH_MAX, &why)) {
                n_dpath_err++;
                continue;
            }
            n_dpath_ok++;
            shown = why;
        }

        if (used >= n_batch) {
            /* Not an error: the batch is allocated before the lock (ida_alloc_range()
             * may sleep) and so bounds one pass, not the scan.  The caller runs another pass. */
            *more = true;
            break;
        }
        new_id = batch[used++];
        MH_LOGI("sus_mount: marked mnt_id %d -> %d (%s, devname %s)\n",
                r->mnt_id, new_id, shown,
                r->mnt_devname ? r->mnt_devname : "none");
        if (n_replaced < SUS_MOUNT_ID_BATCH)
            replaced[n_replaced++] = r->mnt_id;
        r->mnt_id = new_id;
        /* After the id is replaced, exactly like upstream: the climb starts at a
         * mount that now carries a KSU-range id and stops at the first ancestor
         * that does not - i.e. the id mountinfo still prints for the host. */
        sus_mount_idmap_add(new_id, sus_mount_shown_id(r), r->mnt.mnt_sb->s_dev);
        /* Record the identity only when protection follows the mount object,
         * so the same filesystem mounted in another namespace (where this scan
         * cannot reach) is recognised without over-matching a path-only bind of
         * a shared filesystem root. */
        if (mh_mount_identity_intrinsic(r, buf, PATH_MAX, relbuf,
                                        MH_DYNAMIC_PATH_MAX))
            sus_mount_ident_add(r);
        marked++;
    }
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)
    spin_unlock(&ns->ns_lock);
#endif
    rcu_read_unlock();
    sus_mount_ns_walk_end();

    /* Hand back whatever the batch did not use. */
    for (i = used; i < n_batch; i++)
        sus_mount_ida_release(batch[i]);

    /* ... and the ids the marked mounts used to own: the kernel frees r->mnt_id at teardown,
     * which is now the new id, so without this the original id is lost for good.  Drop any
     * idmap entry learned for the old id too: releasing it lets another mount take the same
     * number, and a stale shown-id mapping would rewrite that mount's statx/fdinfo. */
    for (i = 0; i < n_replaced; i++) {
        sus_mount_idmap_drop(replaced[i]);
        sus_mount_ida_release(replaced[i]);
    }

    if (hit_cap)
        pr_warn("sus_mount: walk of ns %p stopped after %u entries (cap %d), result may be incomplete\n",
                ns, seen, SUS_MOUNT_MAX_SCAN);
    MH_LOGI("sus_mount: ns %p: seen=%u devname_hits=%u dpath_ok=%u dpath_err=%u skipped(other ns/cursor)=%u skipped(already marked)=%u marked=%d ids_alloc=%d\n",
            ns, seen, n_devname, n_dpath_ok, n_dpath_err, n_skipped_ns,
            n_skipped_marked, marked, n_batch);
    *seen_out = seen;
    return marked;
}

static int sus_mount_mark_ksu_mounts(void)
{
    struct sus_mount_scan_ctx ctx;
    unsigned long min;
    int marked = 0;
    unsigned int pass, max_passes = SUS_MOUNT_SCAN_PASSES;
    unsigned int want, afford;
    bool more = false;

    /* Fail closed: without all three symbols we cannot own a real id, and a
     * self-made id would leave an ida_free WARN behind on umount. */
    if (!sus_mount_ida_ready()) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
        pr_warn("mount_hide: NOT marking: mnt_id_xa=%d __xa_alloc=%d __xa_erase=%d must all resolve; feature does nothing\n",
                !!sus_mount_mnt_id_xa, !!pfn_xa_alloc, !!pfn_xa_erase);
#else
        pr_warn("mount_hide: NOT marking: mnt_id_ida=%d ida_alloc_range=%d ida_free=%d must all resolve; feature does nothing\n",
                !!sus_mount_mnt_id_ida, !!pfn_ida_alloc_range, !!pfn_ida_free);
#endif
        return -ENOSYS;
    }

    if (!current->nsproxy || !current->nsproxy->mnt_ns) {
        pr_warn("sus_mount: current has no mnt_ns, cannot scan for KSU mounts\n");
        return -ENOENT;
    }

    /* clamp the tunable (a value of 0/1 would match every mount line). */
    if (param_min_mnt_id < SUS_MOUNT_MIN_SANE_MNT_ID) {
        pr_warn("sus_mount: min_mnt_id=%lu is below %d, clamping to %llu\n",
                param_min_mnt_id, SUS_MOUNT_MIN_SANE_MNT_ID, DEFAULT_KSU_MNT_ID);
        param_min_mnt_id = DEFAULT_KSU_MNT_ID;
    }
    min = sus_mount_min_mnt_id();

    memset(&ctx, 0, sizeof(ctx));
    ctx.buf = kvmalloc(PATH_MAX, GFP_KERNEL);
    ctx.relbuf = kvmalloc(MH_DYNAMIC_PATH_MAX, GFP_KERNEL);
    ctx.batch = kvmalloc_array(SUS_MOUNT_ID_BATCH, sizeof(int), GFP_KERNEL);
    ctx.replaced = kvmalloc_array(SUS_MOUNT_ID_BATCH, sizeof(int), GFP_KERNEL);
    if (!ctx.buf || !ctx.relbuf || !ctx.batch || !ctx.replaced) {
        pr_warn("sus_mount: could not allocate namespace scan buffers, no KSU mount marked\n");
        kvfree(ctx.buf);
        kvfree(ctx.relbuf);
        kvfree(ctx.batch);
        kvfree(ctx.replaced);
        return -ENOMEM;
    }

    /* ONE namespace: the caller's.  A sweep over every namespace reachable from the
     * task list is NOT done here: it would walk mount tables that other tasks are
     * mounting into and umounting from, and from 6.12 that means holding namespace_sem
     * for read across an unbounded number of foreign namespaces (below 6.12 only the
     * ns_lock half is reachable at all - see the protocol note above sus_mount_scan_ns).
     * The one foreign namespace that IS walked is the copy copy_mnt_ns() has just built
     * for the caller, from its own probe - see the clone note above.
     *
     * The zygote's copy of a KSU mount (the one every app inherits) is reached
     * through the identity table instead: same superblock, same root dentry, and
     * the hide hooks accept that as well as a KSU-range id, with no cross-namespace
     * walk at all.  That is what closes the leak this file's header describes. */
    /* One pass is bounded by SUS_MOUNT_ID_BATCH, because the ids have to be allocated
     * before ns_lock is taken (ida_alloc_range() may sleep).  A module store with more
     * protected mounts than that would leave the rest unmarked and visible in
     * /proc/mounts, so run passes until the scan reports nothing more to mark - capped,
     * so a namespace that grows under us cannot spin here. */
    for (pass = 0; pass < max_passes; pass++) {
        unsigned int seen = 0;
        int n = sus_mount_scan_ns(current->nsproxy->mnt_ns, &ctx, &more, &seen);

        if (n < 0) {
            if (!marked)
                marked = n;
            more = false;
            break;
        }
        if (n > 0)
            marked += n;
        if (!more)
            break;
        /* The walk's count sets the passes; SUS_MOUNT_MAX_SCAN bounds passes*seen. */
        want = DIV_ROUND_UP(seen, SUS_MOUNT_ID_BATCH) + 1;
        afford = max(SUS_MOUNT_MAX_SCAN / max(seen, 1u), 1u);
        max_passes = clamp_t(unsigned int, min(want, afford), 1u, SUS_MOUNT_SCAN_PASSES_MAX);
    }
    if (more)
        pr_warn("sus_mount: still more mounts to mark after %u passes of %d (%d marked); raise SUS_MOUNT_MAX_SCAN or SUS_MOUNT_ID_BATCH\n",
                max_passes, SUS_MOUNT_ID_BATCH, marked);

    kvfree(ctx.buf);
    kvfree(ctx.relbuf);
    kvfree(ctx.batch);
    kvfree(ctx.replaced);

    if (marked > 0)
        MH_LOGI("sus_mount: %d KSU mount(s) marked with real ids from the kernel's own mount-id allocator (>= %llu), %d identity record(s) cached\n",
                marked, DEFAULT_KSU_MNT_ID, sus_mount_ident_live());
    else if (marked < 0)
        MH_LOGI("sus_mount: scan refused (%d), nothing marked - the reason is the pr_warn above\n",
                marked);
    else
        MH_LOGI("sus_mount: 0 KSU mounts marked (nothing under /data/adb matched in this mnt ns, hide threshold %lu)\n",
                min);
    return marked;
}

/* Exit / failed-init cleanup for every runtime table that owns heap memory or
 * holds mount-id allocations.  Probes must already be unregistered. */
static void mh_clear_runtime_tables(void)
{
    sus_mount_idmap_clear();
    sus_mount_ident_clear();
    mh_root_map_clear();
}

int mount_hide_layer_init(void)
{
    int err;

    pfn_security_cred_getsecid =
        (void *)find_kernel_symbol_exact("security_cred_getsecid");
    pfn_security_secctx_to_secid =
        (void *)find_kernel_symbol_exact("security_secctx_to_secid");
    pfn_d_path = (void *)find_kernel_symbol_exact("d_path");
    pfn_dentry_path_raw = (void *)find_kernel_symbol_exact("dentry_path_raw");
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
    sus_mount_mnt_id_xa = (struct xarray *)find_kernel_symbol_exact("mnt_id_xa");
    pfn_xa_alloc = (void *)find_kernel_symbol_exact("__xa_alloc");
    pfn_xa_erase = (void *)find_kernel_symbol_exact("__xa_erase");
#else
    sus_mount_mnt_id_ida = (struct ida *)find_kernel_symbol_exact("mnt_id_ida");
    pfn_ida_alloc_range = (void *)find_kernel_symbol_exact("ida_alloc_range");
    pfn_ida_free = (void *)find_kernel_symbol_exact("ida_free");
#endif
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
    sus_mount_namespace_sem = (struct rw_semaphore *)find_kernel_symbol_exact("namespace_sem");
    pfn_put_mnt_ns = (void *)find_kernel_symbol_exact("put_mnt_ns");
#endif

    if (pfn_security_secctx_to_secid) {
        err = mh_security_secctx_to_secid(param_su_ctx, strlen(param_su_ctx), &su_sid);
        if (err) {
            pr_warn("mount_hide: secctx_to_secid(%s) failed %d\n", param_su_ctx, err);
            su_sid = 0;
        }
    } else {
        pr_warn("mount_hide: security_secctx_to_secid not found - cannot resolve su context sid\n");
        su_sid = 0;
    }

    if (param_min_mnt_id < SUS_MOUNT_MIN_SANE_MNT_ID) {
        pr_warn("mount_hide: min_mnt_id=%lu is below %d, clamping to %llu\n",
                param_min_mnt_id, SUS_MOUNT_MIN_SANE_MNT_ID, DEFAULT_KSU_MNT_ID);
        param_min_mnt_id = DEFAULT_KSU_MNT_ID;
    }

    MH_LOGI("mount_hide: su ctx \"%s\" -> sid %u\n", param_su_ctx, su_sid);
    if (!pfn_security_cred_getsecid)
        pr_warn("mount_hide: security_cred_getsecid not found - no su-domain gating, mounts will be hidden from EVERY process including su\n");
    if (!pfn_d_path)
        pr_warn("mount_hide: d_path not found - mountpoint path checks are disabled\n");
    if (!pfn_dentry_path_raw)
        pr_warn("mount_hide: dentry_path_raw not found - source-root host mapping is disabled\n");
    /* The id side must own real ids; each missing symbol is named explicitly and
     * only disables the marking (the hook itself can still be installed). */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
    if (!sus_mount_mnt_id_xa)
        pr_warn("mount_hide: mnt_id_xa not found - mounts will NOT be marked, feature does nothing\n");
    if (!pfn_xa_alloc)
        pr_warn("mount_hide: __xa_alloc not found - mounts will NOT be marked, feature does nothing\n");
    if (!pfn_xa_erase)
        pr_warn("mount_hide: __xa_erase not found - mounts will NOT be marked, feature does nothing\n");
#else
    if (!sus_mount_mnt_id_ida)
        pr_warn("mount_hide: mnt_id_ida not found - mounts will NOT be marked, feature does nothing\n");
    if (!pfn_ida_alloc_range)
        pr_warn("mount_hide: ida_alloc_range not found - mounts will NOT be marked, feature does nothing\n");
    if (!pfn_ida_free)
        pr_warn("mount_hide: ida_free not found - mounts will NOT be marked, feature does nothing\n");
#endif
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
    if (!sus_mount_namespace_sem)
        pr_warn("mount_hide: namespace_sem not found - the namespace scan will refuse to walk, so mounts will NOT be marked\n");
    if (!pfn_put_mnt_ns)
        pr_warn("mount_hide: put_mnt_ns not found - a namespace cloned after load is not recorded\n");
#endif

    /* Which mounts count as ours, before anything looks at them: the built-in default
     * is KernelSU's module store.  The list is runtime configurable through the
     * hide_mounts module parameter. */
    mutex_lock(&mh_keep_update_lock);
    err = mh_keep_publish_default_locked();
    mutex_unlock(&mh_keep_update_lock);
    if (err) {
        pr_err("mount_hide: failed to allocate the default prefix table: %d\n", err);
        return err;
    }

    /* Auto-arm on load: no supercall/control node is needed for this standalone LKM. */
    err = sus_mount_register();
    if (err) {
        pr_err("mount_hide: failed to arm mount-table hooks: %d\n", err);
        sus_mount_keep_free_all();
        return err;
    }

    err = sus_mount_mark_ksu_mounts();
    if (err < 0) {
        pr_err("mount_hide: initial mount scan failed: %d\n", err);
        sus_mount_unregister();
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
        sus_mount_learn_stop();
#endif
        mh_clear_runtime_tables();
        sus_mount_keep_free_all();
        return err;
    }

    /* Apply what the insmod parameter cached (see mount_keep_pending).  Applied AFTER the default
     * seed above on purpose - an explicit hide_mounts=<list> is what the operator asked for,
     * instead of being silently replaced by the built-in default.  From here on the setter
     * applies live. */
    mutex_lock(&sus_mount_keep_param_lock);
    mount_keep_ready = true;
    if (mount_keep_pending_given) {
        int rc = sus_mount_keep_command(mount_keep_pending, true);

        if (rc)
            pr_warn("mount_hide: applying hide_mounts=\"%s\" from insmod failed %d - that prefix list is not in effect\n",
                    mount_keep_pending, rc);
        kfree(mount_keep_pending);
        mount_keep_pending = NULL;
        mount_keep_pending_given = false;
    }
    mutex_unlock(&sus_mount_keep_param_lock);
    return 0;
}

/* One unregister path for both callers (module exit and the disable supercall):
 * two copies drifted apart once already in this project, leaving a hook armed
 * after "disabled". */
static void sus_mount_unregister(void)
{
    int i;

    /* Hold the control mutex across the check and the unregistering: see its definition for
     * why two concurrent arm/disarm paths cannot be allowed to interleave here. */
    mutex_lock(&sus_mount_ctl_lock);
    if (!mount_registered) {
        mutex_unlock(&sus_mount_ctl_lock);
        return;
    }
    /* Per probe: with independent registration the list can be partial, and
     * unregister_kprobe() on a probe that never armed walks lists it is not on. */
    for (i = 0; i < SUS_MOUNT_SHOW_N; i++) {
        if (!sus_mount_show_armed[i])
            continue;
        unregister_kprobe(sus_mount_show_probes[i]);
        /* Hand the struct back before the flag says it is disarmed: it was registered by
         * .symbol_name, and the address the kernel resolved survives a successful
         * unregister, so the next enable would be refused with -EINVAL - see
         * susfs_kprobe.h.  This is the one path that made "hide, unhide, hide again" a
         * one-way switch: the second hide armed nothing and reported -EINVAL. */
        mh_kp_forget_addr(sus_mount_show_probes[i]);
        sus_mount_show_armed[i] = false;
    }
    n_show_probes = 0;
    if (kr_fdinfo_ok)
        sus_mount_fdinfo_disarm();
    if (kr_statx_ok) {
        unregister_kretprobe(&kr_statx);
        mh_krp_forget_addr(&kr_statx);
        kr_statx_ok = false;
    }
    if (kr_statx_do_ok) {
        unregister_kretprobe(&kr_statx_do);
        mh_krp_forget_addr(&kr_statx_do);
        kr_statx_do_ok = false;
    }
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
    if (kr_statx_fd_ok) {
        unregister_kretprobe(&kr_statx_fd);
        mh_krp_forget_addr(&kr_statx_fd);
        kr_statx_fd_ok = false;
    }
#endif
    if (kp_sb_down_ok) {
        unregister_kprobe(&kp_sb_down);
        mh_kp_forget_addr(&kp_sb_down);
        kp_sb_down_ok = false;
    }
    if (kr_clone_ns_ok) {
        unregister_kretprobe(&kr_clone_ns);
        mh_krp_forget_addr(&kr_clone_ns);
        kr_clone_ns_ok = false;
    }
    if (kr_clone_mnt_ok) {
        unregister_kretprobe(&kr_clone_mnt);
        mh_krp_forget_addr(&kr_clone_mnt);
        kr_clone_mnt_ok = false;
    }
    if (kr_copy_tree_ok) {
        unregister_kretprobe(&kr_copy_tree);
        mh_krp_forget_addr(&kr_copy_tree);
        kr_copy_tree_ok = false;
    }
    if (kr_newmnt_ok) {
        unregister_kretprobe(&kr_newmnt);
        mh_krp_forget_addr(&kr_newmnt);
        kr_newmnt_ok = false;
    }
    if (kr_propagate_ok) {
        unregister_kretprobe(&kr_propagate);
        mh_krp_forget_addr(&kr_propagate);
        kr_propagate_ok = false;
    }
    mount_registered = false;
    /* Probes are gone; give back any small id still parked for a tree walk
     * that was interrupted by the unregister.  Flush before releasing the
     * control mutex so a concurrent re-register cannot arm a new tree walk
     * into slots that are still being cleared. */
    mh_clone_handoff_flush_all();
    mutex_unlock(&sus_mount_ctl_lock);
}

void mount_hide_layer_exit(void)
{
    sus_mount_unregister();
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
    sus_mount_learn_stop();
#endif
    /* Marked mnt_ids are deliberately NOT restored: upstream assigns an id once
     * per mount and never rewrites it, so a marked id stays for the mount's
     * lifetime (and a later enable only has to scan for new mounts).  The id
     * itself goes back to mnt_id_ida through the kernel's own mnt_free_id()
     * when the mount is finally freed - we never free it ourselves. */

    /* Runtime tables own heap copies (devnames, root paths, scan prefixes), so
     * tear them down instead of leaving them loaded; after exit nothing compares
     * against them (the hide hooks are unregistered above). */
    mh_clear_runtime_tables();
    sus_mount_keep_free_all();
}

static int sus_mount_register(void)
{
    int rc, i;

    mutex_lock(&sus_mount_ctl_lock);
    if (mount_registered) {
        mutex_unlock(&sus_mount_ctl_lock);
        return 0;
    }

    /* The three mount-table hooks, registered INDEPENDENTLY.  They used to be fatal on the
     * first failure and silent about which one it was: -EINVAL from register_kprobe() (its
     * answer when the address is not probeable) came back to userspace as a bare -EINVAL with
     * nothing in the log - measured on a vendor 5.15 kernel, where enabling failed that way
     * while every mount table stayed unhidden, and only the source said which probe it was.
     *
     * Each hook covers a different file - show_vfsstat serves /proc/<pid>/mountstats,
     * show_mountinfo mountinfo, show_vfsmnt /proc/mounts and /proc/<pid>/mounts - so one that
     * cannot be armed must not take the other two down.  Every failure is named and the number
     * armed is on mount_stat as `show_probes=<n>/3`, which makes a partial hide visible instead
     * of silently smaller.  Only "none of the three" is fatal. */
    for (i = 0; i < SUS_MOUNT_SHOW_N; i++) {
        rc = register_kprobe(sus_mount_show_probes[i]);
        if (rc) {
            pr_warn("sus_mount: register_kprobe(%s) failed %d - that file keeps showing our mounts\n",
                    sus_mount_show_names[i], rc);
            /* A failure after address resolution leaves .addr set, so the retry a later enable
             * performs has to find the struct clear or it is refused with -EINVAL without
             * ever reaching the symbol again - see susfs_kprobe.h. */
            mh_kp_forget_addr(sus_mount_show_probes[i]);
            continue;
        }
        sus_mount_show_armed[i] = true;
        n_show_probes++;
    }
    if (!n_show_probes) {
        pr_err("sus_mount: none of show_vfsstat/show_mountinfo/show_vfsmnt could be hooked - not reporting the feature as enabled\n");
        mutex_unlock(&sus_mount_ctl_lock);
        return -EINVAL;
    }
    /* The two id rewrites are optional on their own: without them the mount
     * lines are still hidden, so a missing symbol must not take the rest down -
     * but each failure is named, because it leaves the ids visible in exactly
     * the place upstream rewrites them. */
    rc = sus_mount_fdinfo_arm();
    if (rc)
        pr_warn("sus_mount: the fdinfo probe could not be armed %d - /proc/<pid>/fdinfo keeps printing the real mnt_id\n", rc);
    /* Primary statx landing point: do_statx covers named paths.  __arm64_sys_statx
     * is armed only as a fallback when that fails, so a call never traverses two
     * armed landing points; on 6.12+ do_statx_fd covers the empty-path shortcut. */
    rc = register_kretprobe(&kr_statx_do);
    if (rc) {
        mh_krp_forget_addr(&kr_statx_do);
        pr_warn("sus_mount: register_kretprobe(do_statx) failed %d - trying __arm64_sys_statx as fallback\n", rc);
        rc = register_kretprobe(&kr_statx);
        if (rc) {
            mh_krp_forget_addr(&kr_statx);
            pr_warn("sus_mount: register_kretprobe(__arm64_sys_statx) fallback failed %d - statx keeps returning the real stx_mnt_id\n", rc);
        } else {
            kr_statx_ok = true;
        }
    } else {
        kr_statx_do_ok = true;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
        rc = register_kretprobe(&kr_statx_fd);
        if (rc) {
            mh_krp_forget_addr(&kr_statx_fd);
            pr_warn("sus_mount: register_kretprobe(do_statx_fd) failed %d - empty-path statx keeps returning the real stx_mnt_id\n", rc);
        } else {
            kr_statx_fd_ok = true;
        }
#endif
    }
    /* Optional too, but it is the ONLY thing that invalidates a record when its
     * filesystem is unmounted, and the numbers the records are keyed by do get
     * reused (measured).  A missing symbol means records can outlive their fs and
     * falsely match another one, so say so instead of quietly degrading. */
    rc = register_kprobe(&kp_sb_down);
    if (rc) {
        mh_kp_forget_addr(&kp_sb_down);
        pr_warn("sus_mount: register_kprobe(generic_shutdown_super) failed %d - records are NOT dropped when their filesystem is unmounted, a reused s_dev can match an unrelated mount\n",
                rc);
    } else {
        kp_sb_down_ok = true;
    }
    /* Optional as well: without it a namespace copied after the enable keeps
     * working for the mount TABLE (identity hides the lines) but fdinfo/statx stay
     * inconsistent until somebody reads a mount table in that namespace. */
    rc = register_kretprobe(&kr_clone_ns);
    if (rc) {
        mh_krp_forget_addr(&kr_clone_ns);
        pr_warn("sus_mount: register_kretprobe(copy_mnt_ns) failed %d - ids of mounts in a namespace copied later are only learned when its mount table is read\n",
                rc);
    } else {
        kr_clone_ns_ok = true;
    }
    /* One pending small id per task, held for the duration of copy_tree() so a
     * hidden clone's number can be given to the next visible clone instead of
     * being returned to general allocation.  Optional: without it each clone
     * releases its old id immediately (still correct, just racier). */
    rc = register_kretprobe(&kr_copy_tree);
    if (rc) {
        mh_krp_forget_addr(&kr_copy_tree);
        pr_warn("sus_mount: register_kretprobe(copy_tree) failed %d - a hidden clone's small id is released immediately instead of being handed to the next visible clone, so a concurrent allocation can still leave a mount-id gap\n",
                rc);
    } else {
        kr_copy_tree_ok = true;
    }
    /* And the clone-time registration: a protected mount copied into a new
     * namespace (copy_tree()/clone_mnt()) keeps a stock small id otherwise,
     * and hiding its row leaves that id missing from the visible sequence.
     * Like clone_ns this is optional for hiding itself (identity still hides
     * the copied mount), but without it NativeTest's mount-id gap predicates
     * can still fire, so name the consequence. */
    rc = register_kretprobe(&kr_clone_mnt);
    if (rc) {
        mh_krp_forget_addr(&kr_clone_mnt);
        pr_warn("sus_mount: register_kretprobe(clone_mnt) failed %d - a hidden mount cloned into a namespace keeps a stock small id, so skipping its mountinfo row can leave a mount-id gap\n",
                rc);
    } else {
        kr_clone_mnt_ok = true;
    }
    /* And the mount-time registration, which is what covers a filesystem mounted while
     * the module is already up (see the note above kr_newmnt).  Also optional in the
     * sense that hiding keeps working for everything the scan saw - but without it a
     * mount that appears later is not hidden anywhere, so a failure is reported. */
    rc = register_kretprobe(&kr_newmnt);
    if (rc) {
        mh_krp_forget_addr(&kr_newmnt);
        pr_warn("sus_mount: register_kretprobe(attach_recursive_mnt) failed %d - a mount created after the enable is NOT hidden (not marked, no identity recorded)\n",
                rc);
    } else {
        kr_newmnt_ok = true;
    }
    /* Propagated copies are created while the source tree is still detached and
     * attached under peer/slave destinations outside source_mnt's subtree, so
     * neither clone_mnt() nor the attach return walk can adopt them if their
     * destination path alone hides them.  Optional for the same reason as the
     * clone probe: hiding still happens through the show-time path test, but
     * their stock small ids can leave gaps in those namespaces. */
    rc = register_kretprobe(&kr_propagate);
    if (rc) {
        mh_krp_forget_addr(&kr_propagate);
        pr_warn("sus_mount: register_kretprobe(propagate_mnt) failed %d - propagated copies hidden only by their destination path keep a stock small id and can leave a mount-id gap in peer/slave namespaces\n",
                rc);
    } else {
        kr_propagate_ok = true;
    }
    mount_registered = true;
    mutex_unlock(&sus_mount_ctl_lock);
    return 0;
}
