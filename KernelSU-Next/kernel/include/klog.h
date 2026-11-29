#ifndef __KSU_H_KLOG
#define __KSU_H_KLOG

#include <linux/printk.h>

#ifdef pr_fmt
#undef pr_fmt
#define pr_fmt(fmt) "KernelSU: " fmt
#endif

#ifdef CONFIG_KSU_DEBUG
#define ksu_dbg(fmt, ...) pr_info(fmt, ##__VA_ARGS__)
#else
#define ksu_dbg(fmt, ...) no_printk(KERN_INFO pr_fmt(fmt), ##__VA_ARGS__)
#endif

/* KernelSU-Next dev uses strncpy_from_user_nofault(), added in Linux 5.x.
 * Kernel 4.14 only has strncpy_from_user(), which has the same signature. */
#include <linux/version.h>
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0)
#include <linux/uaccess.h>
static inline long strncpy_from_user_nofault(char *dst,
					     const char __user *src, long count)
{
	return strncpy_from_user(dst, src, count);
}
#endif

#endif
