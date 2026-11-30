#include <linux/anon_inodes.h>
#include <linux/err.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kprobes.h>
#include <linux/pid.h>
#include <linux/slab.h>
#include <linux/signal.h>
#include <linux/syscalls.h>
#include <linux/task_work.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <linux/utsname.h> // utsname() and uts_sem

#include "uapi/supercall.h"
#include "supercall/internal.h"
#include "arch.h"
#include "util.h"
#include "klog.h" // IWYU pragma: keep
#include "manager/manager_identity.h"
#include "hook/syscall_hook.h"

#include "sulog/event.h"

uint32_t ksuver_override = 0;

#define KSU_DRIVER_PERMISSION_SU_SESSION (1UL << 0)

struct ksu_driver_context {
    unsigned long permissions;
};

struct ksu_install_fd_tw {
    struct callback_head cb;
    int __user *outp;
};

static int anon_ksu_release(struct inode *inode, struct file *filp)
{
    kfree(filp->private_data);
    pr_notice("ksu fd released\n");
    return 0;
}

static long anon_ksu_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
    return ksu_supercall_handle_ioctl(filp, cmd, (void __user *)arg);
}

static const struct file_operations anon_ksu_fops = {
    .owner = THIS_MODULE,
    .unlocked_ioctl = anon_ksu_ioctl,
    .compat_ioctl = anon_ksu_ioctl,
    .release = anon_ksu_release,
};

static int ksu_install_fd_with_permissions(unsigned int fd_flags, unsigned long permissions)
{
    struct ksu_driver_context *context;
    struct file *filp;
    const char *name;
    int fd;

    context = kzalloc(sizeof(*context), GFP_KERNEL);
    if (!context)
        return -ENOMEM;

    context->permissions = permissions;
    name = permissions & KSU_DRIVER_PERMISSION_SU_SESSION ? "[ksu_driver_su]" : "[ksu_driver]";

    fd = get_unused_fd_flags(fd_flags);
    if (fd < 0) {
        pr_err("ksu_install_fd: failed to get unused fd\n");
        kfree(context);
        return fd;
    }

    filp = anon_inode_getfile(name, &anon_ksu_fops, context, O_RDWR);
    if (IS_ERR(filp)) {
        pr_err("ksu_install_fd: failed to create anon inode file\n");
        put_unused_fd(fd);
        kfree(context);
        return PTR_ERR(filp);
    }

    fd_install(fd, filp);
    pr_err("ksu fd installed: %d for pid %d\n", fd, current->pid);
    return fd;
}

int ksu_install_fd(void)
{
    return ksu_install_fd_with_permissions(O_CLOEXEC, 0);
}

/* Survives exec so ksud children of the manager inherit the driver fd;
 * on 4.14 their seccomp filter still blocks the reboot magic. */
int ksu_install_fd_inherit(void)
{
    return ksu_install_fd_with_permissions(0, 0);
}

int ksu_install_su_fd(void)
{
    // This descriptor must be installed after the exec into ksud.
    return ksu_install_fd_with_permissions(O_CLOEXEC, KSU_DRIVER_PERMISSION_SU_SESSION);
}

bool ksu_is_su_session_fd(const struct file *filp)
{
    const struct ksu_driver_context *context = filp->private_data;

    return context && (context->permissions & KSU_DRIVER_PERMISSION_SU_SESSION);
}

static void ksu_install_fd_tw_func(struct callback_head *cb)
{
    struct ksu_install_fd_tw *tw = container_of(cb, struct ksu_install_fd_tw, cb);
    int fd = ksu_install_fd();

    pr_notice("[%d] install ksu fd: %d\n", current->pid, fd);
    if (copy_to_user(tw->outp, &fd, sizeof(fd))) {
        pr_err("install ksu fd reply err\n");
        ksu_close_fd(fd);
    }

    kfree(tw);
}

static int reboot_handler_pre(struct kprobe *p, struct pt_regs *regs)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0)
    /* 4.14 probes sys_reboot(int, int, ...) directly: x0 is magic1, not a
     * pt_regs pointer. PT_REAL_REGS() would dereference 0xfee1dead. */
    struct pt_regs *real_regs = regs;
#else
    struct pt_regs *real_regs = PT_REAL_REGS(regs);
#endif
    int magic1 = (int)PT_REGS_SYSCALL_PARM1(real_regs);
    int magic2 = (int)PT_REGS_PARM2(real_regs);
    unsigned int cmd = (unsigned int)PT_REGS_PARM3(real_regs);
    unsigned long arg4 = (unsigned long)PT_REGS_SYSCALL_PARM4(real_regs);
    unsigned long reply = (unsigned long)arg4;

    /* Xiaomi's bundled libadbroot asks init to call
     * sys_reboot(0xfee1dead, 0x28121969, 0xa1b2c3d4, ...), which triggers
     * sysrq "Kill All Tasks" and panics init when the manager opens.
     * Neutralise only this exact triplet; normal reboots are untouched. */
    if (cmd == 0xa1b2c3d4u) {
        pr_err("sys_reboot: libadbroot m1=0x%x m2=0x%x cmd=0x%x uid=%d\n",
               (unsigned int)magic1, (unsigned int)magic2, cmd, current_uid().val);
        PT_REGS_SYSCALL_PARM1(real_regs) = 0;
        PT_REGS_PARM3(real_regs) = 0;
        return 0;
    }

    /* Check if this is a request to install KSU fd */
    if (magic1 == KSU_INSTALL_MAGIC1 && magic2 == KSU_INSTALL_MAGIC2) {
        struct ksu_install_fd_tw *tw;

        tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
        if (!tw)
            return 0;

        tw->outp = (int __user *)arg4;
        tw->cb.func = ksu_install_fd_tw_func;

        if (task_work_add(current, &tw->cb, TWA_RESUME)) {
            kfree(tw);
            pr_warn("install fd add task_work failed\n");
        }
    }

    if (magic2 == CHANGE_MANAGER_UID) {
        /* only root is allowed for this command */
        if (current_uid().val != 0)
            return 0;

        pr_notice("sys_reboot: ksu_set_manager_appid to: %d\n", cmd);
        ksu_set_manager_appid(cmd);

        if (cmd == ksu_get_manager_appid()) {
            if (copy_to_user((void __user *)arg4, &reply, sizeof(reply)))
                pr_notice("sys_reboot: reply fail\n");
        }

        return 0;
    }

    if (magic2 == GET_SULOG_DUMP_V2) {
        if (current_uid().val != 0)
            return 0;

        int ret = ksu_sulog_handle_compat_dump((void __user *)arg4);
        if (ret)
            return 0;

        if (copy_to_user((void __user *)arg4, &reply, sizeof(reply) ))
            return 0;
    }

    if (magic2 == CHANGE_KSUVER) {
        if (current_uid().val != 0)
            return 0;

        pr_notice("sys_reboot: ksu_change_ksuver to: %d\n", cmd);
        ksuver_override = cmd;

        if (copy_to_user((void __user *)arg4, &reply, sizeof(reply) ))
            return 0;
    }

    // WARNING!!! triple ptr zone! ***
    // https://wiki.c2.com/?ThreeStarProgrammer
    if (magic2 == CHANGE_SPOOF_UNAME) {
        // only root is allowed for this command
        if (current_uid().val != 0)
            return 0;

        char release_buf[65];
        char version_buf[65];
        static char original_release_buf[65] = {0};
        static char original_version_buf[65] = {0};

        // basically void * void __user * void __user *arg
        void __user **ppptr = (void __user **)arg4;

        // user pointer storage
        // init this as zero so this works on 32-on-64 compat (LE)
        uint64_t u_pptr = 0;
        uint64_t u_ptr = 0;

        pr_notice("sys_reboot: ppptr: 0x%lx \n", (uintptr_t)ppptr);

        // arg here is ***, pull out user-space ** via copy_from_user
        if (copy_from_user(&u_pptr, ppptr, sizeof(u_pptr)))
            return 0;

        pr_notice("sys_reboot: u_pptr: 0x%lx \n", (uintptr_t)u_pptr);

        // now we got the __user **
        // we cannot dereference this as this is __user
        // we just do another copy_from_user to get it
        if (copy_from_user(&u_ptr, (void __user *)u_pptr, sizeof(u_ptr)))
            return 0;

        pr_notice("sys_reboot: u_ptr: 0x%lx \n", (uintptr_t)u_ptr);

        // for release
        if (strncpy_from_user(release_buf, (char __user *)u_ptr, sizeof(release_buf)) < 0)
            return 0;
        release_buf[sizeof(release_buf) - 1] = '\0';

        // for version
        if (strncpy_from_user(version_buf, (char __user *)(u_ptr + strlen(release_buf) + 1), sizeof(version_buf)) < 0)
            return 0;
        version_buf[sizeof(version_buf) - 1] = '\0';

        if (original_release_buf[0] == '\0') {
            struct new_utsname *u_curr = utsname();
            // we save current version as the original before modifying
            strscpy(original_release_buf, u_curr->release, sizeof(original_release_buf));
            strscpy(original_version_buf, u_curr->version, sizeof(original_version_buf));
            pr_notice("sys_reboot: original uname saved: %s %s\n", original_release_buf, original_version_buf);
        }

        // so user can reset
        if (!strcmp(release_buf, "default") || !strcmp(version_buf, "default") ) {
            memcpy(release_buf, original_release_buf, sizeof(release_buf));
            memcpy(version_buf, original_version_buf, sizeof(version_buf));
        }

        pr_notice("sys_reboot: spoofing kernel to: %s - %s\n", release_buf, version_buf);

        struct new_utsname *u = utsname();

        down_write(&uts_sem);
        strscpy(u->release, release_buf, sizeof(u->release));
        strscpy(u->version, version_buf, sizeof(u->version));
        up_write(&uts_sem);

        // we write our confirmation on **
        if (copy_to_user((void __user *)arg4, &reply, sizeof(reply)))
            return 0;
    }

    return 0;
}

static struct kprobe reboot_kp = {
    .symbol_name = REBOOT_SYMBOL,
    .pre_handler = reboot_handler_pre,
};

/* No kill()/sysrq write reached init, so the fatal signal is generated inside
 * the kernel. Trace those signals and drop fatal ones aimed at global init. */
static int send_sig_handler_pre(struct kprobe *kp, struct pt_regs *regs)
{
    int sig = (int)PT_REGS_PARM1(regs);
    struct task_struct *target = (struct task_struct *)PT_REGS_PARM3(regs);

    if (!target || target->pid != 1)
        return 0;

    pr_err("send_sig: sig=%d pid=1 from uid=%d comm=%s\n",
           sig, current_uid().val, current->comm);
    if (sig == 1 || sig == 2 || sig == 3 || sig == 9 || sig == 15 || sig > 64)
        PT_REGS_PARM1(regs) = 0;
    return 0;
}

static struct kprobe send_sig_kp = {
    .symbol_name = "do_send_sig_info",
    .pre_handler = send_sig_handler_pre,
};

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0)
/* Replace the plain-arg 4.14 syscall entry so vendor kprobes on sys_reboot
 * never observe the libadbroot magic. The kprobe above still handles all
 * other calls (KSU supercalls and normal reboots). */
typedef long (*ksu_414_reboot_fn)(int, int, unsigned int, unsigned long);
static ksu_414_reboot_fn orig_reboot_414;

static long ksu_sys_reboot_414(int magic1, int magic2, unsigned int cmd, unsigned long arg)
{
    if (cmd == 0xa1b2c3d4u) {
        /* Pretend success: returning an error makes libadbroot fall back to
         * signalling init, which is what actually panics this 4.14 tree. */
        pr_err("sys_reboot: swallowed libadbroot cmd=0x%x uid=%d comm=%s\n",
               cmd, current_uid().val, current->comm);
        return 0;
    }
    return orig_reboot_414(magic1, magic2, cmd, arg);
}

/* libadbroot gives up on sys_reboot() and writes 'i' to /proc/sysrq-trigger.
 * A kprobe on __handle_sysrq() corrupts its single-step slot on this vendor
 * 4.14 tree, so drop all sysrq-trigger writes at the syscall entry instead. */
typedef long (*ksu_414_write_fn)(unsigned int, const char __user *, size_t);
static ksu_414_write_fn orig_write_414;

static long ksu_sys_write_414(unsigned int fd, const char __user *buf, size_t count)
{
    struct fd f = fdget(fd);
    char c = '?';

    if (f.file && f.file->f_path.dentry &&
        !strcmp(f.file->f_path.dentry->d_name.name, "sysrq-trigger")) {
        if (count && get_user(c, buf))
            c = '?';
        pr_err("sysrq: blocked trigger '%c' from uid=%d comm=%s\n",
               c, current_uid().val, current->comm);
        fdput(f);
        return count;
    }
    fdput(f);
    return orig_write_414(fd, buf, count);
}

/* Last fallback: libadbroot signals global init when both reboot paths are
 * refused. Track and drop those signals before init exits. */
typedef long (*ksu_414_kill_fn)(int, int);
typedef long (*ksu_414_tgkill_fn)(int, int, int);
static ksu_414_kill_fn orig_kill_414;
static ksu_414_kill_fn orig_tkill_414;
static ksu_414_tgkill_fn orig_tgkill_414;

static bool ksu_414_block_init_signal(int pid, int sig)
{
    if (pid != 1 || current->pid == 1)
        return false;
    pr_err("signal: pid=1 sig=%d from uid=%d comm=%s\n",
           sig, current_uid().val, current->comm);
    return sig == 127 || sig == 15 || sig == 9 || sig == 3 || sig == 2 || sig == 1;
}

static long ksu_sys_kill_414(int pid, int sig)
{
    if (ksu_414_block_init_signal(pid, sig))
        return 0;
    return orig_kill_414(pid, sig);
}

static long ksu_sys_tkill_414(int pid, int sig)
{
    if (ksu_414_block_init_signal(pid, sig))
        return 0;
    return orig_tkill_414(pid, sig);
}

static long ksu_sys_tgkill_414(int tgid, int pid, int sig)
{
    if (ksu_414_block_init_signal(pid, sig) || ksu_414_block_init_signal(tgid, sig))
        return 0;
    return orig_tgkill_414(tgid, pid, sig);
}
#endif

void __init ksu_supercalls_init(void)
{
    int rc;

    ksu_supercall_dump_commands();

    print_fatal_signals = 1;

    rc = register_kprobe(&send_sig_kp);
    if (rc)
        pr_err("do_send_sig_info kprobe failed: %d\n", rc);

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0)
    ksu_syscall_table_hook(__NR_reboot, (syscall_fn_t)ksu_sys_reboot_414,
                           (syscall_fn_t *)&orig_reboot_414);
    ksu_syscall_table_hook(__NR_write, (syscall_fn_t)ksu_sys_write_414,
                           (syscall_fn_t *)&orig_write_414);
    ksu_syscall_table_hook(__NR_kill, (syscall_fn_t)ksu_sys_kill_414,
                           (syscall_fn_t *)&orig_kill_414);
    ksu_syscall_table_hook(__NR_tkill, (syscall_fn_t)ksu_sys_tkill_414,
                           (syscall_fn_t *)&orig_tkill_414);
    ksu_syscall_table_hook(__NR_tgkill, (syscall_fn_t)ksu_sys_tgkill_414,
                           (syscall_fn_t *)&orig_tgkill_414);
#endif

    rc = register_kprobe(&reboot_kp);
    if (rc) {
        pr_err("reboot kprobe failed: %d\n", rc);
    } else {
        pr_notice("reboot kprobe registered successfully\n");
    }
}

void __exit ksu_supercalls_exit(void)
{
    unregister_kprobe(&reboot_kp);
    ksu_supercall_cleanup_state();
}
