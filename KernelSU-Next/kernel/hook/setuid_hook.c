#include <linux/compiler.h>
#include <linux/version.h>
#include <linux/slab.h>
#include <linux/task_work.h>
#include <linux/thread_info.h>
#include <linux/seccomp.h>
#include <linux/printk.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>

#include "policy/allowlist.h"
#include "policy/app_profile.h"
#include "hook/setuid_hook.h"
#include "hook/syscall_hook.h"
#include "klog.h" // IWYU pragma: keep
#include "manager/manager_identity.h"
#include "infra/seccomp_cache.h"
#include "supercall/supercall.h"
#include "hook/tp_marker.h"
#include "feature/kernel_umount.h"

int ksu_handle_setresuid(uid_t old_uid, uid_t new_uid)
{
    // we rely on the fact that zygote always call setresuid(3) with same uids

    if (unlikely(is_uid_manager(new_uid))) {
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0)
        /* 4.14 has no seccomp action cache; drop the filter so child ksud
         * processes can use the reboot magic to install the driver fd. */
        ksu_disable_seccomp();
#else
        spin_lock_irq(&current->sighand->siglock);
        ksu_seccomp_allow_cache(current->seccomp.filter, __NR_reboot);
        spin_unlock_irq(&current->sighand->siglock);
#endif
        ksu_set_task_tracepoint_flag(current);

        int ksu_fd = ksu_install_fd();
        pr_err("setuid: manager uid=%u fd=%d\n", new_uid, ksu_fd);
        return 0;
    }

    if (ksu_is_allow_uid_for_current(new_uid)) {
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0)
        if (current->seccomp.mode == SECCOMP_MODE_FILTER &&
            current->seccomp.filter)
            ksu_disable_seccomp();
#else
        if (current->seccomp.mode == SECCOMP_MODE_FILTER &&
            current->seccomp.filter) {
            spin_lock_irq(&current->sighand->siglock);
            ksu_seccomp_allow_cache(current->seccomp.filter, __NR_reboot);
            spin_unlock_irq(&current->sighand->siglock);
        }
#endif
        ksu_set_task_tracepoint_flag(current);
    } else {
        ksu_clear_task_tracepoint_flag_if_needed(current);
    }

    // Handle kernel umount
    ksu_handle_umount(old_uid, new_uid);

    return 0;
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0)
typedef long (*ksu_414_setresuid_fn)(uid_t, uid_t, uid_t);
static ksu_414_setresuid_fn orig_setresuid_414;

static long ksu_sys_setresuid_414(uid_t ruid, uid_t euid, uid_t suid)
{
    uid_t old_uid = current_uid().val;
    long ret = orig_setresuid_414(ruid, euid, suid);

    if (ret >= 0)
        ksu_handle_setresuid(old_uid, current_uid().val);
    return ret;
}
#endif

void __init ksu_setuid_hook_init(void)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0)
    ksu_syscall_table_hook(__NR_setresuid, (syscall_fn_t)ksu_sys_setresuid_414,
                           (syscall_fn_t *)&orig_setresuid_414);
    pr_notice("setuid: 4.14 plain-arg setresuid hook installed\n");
#endif
    ksu_kernel_umount_init();
}

void __exit ksu_setuid_hook_exit(void)
{
    pr_info("ksu_core_exit\n");
    ksu_kernel_umount_exit();
}
