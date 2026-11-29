/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __KSU_COMPAT_4_14_H
#define __KSU_COMPAT_4_14_H

#include <linux/version.h>

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0)
/* Helpers that arrived after 4.14 and are used directly by KernelSU-Next. */
#include <linux/sched/task.h>
#include <linux/uaccess.h>
#ifndef TWA_RESUME
#define TWA_RESUME true
#endif
#ifndef fallthrough
#define fallthrough do { } while (0) /* fallthrough */
#endif
/* 4.14 only has probe_kernel_{read,write}() for non-faulting copies. */
#ifndef copy_from_user_nofault
static inline unsigned long copy_from_user_nofault(void *dst,
                                                   const void __user *src,
                                                   size_t size)
{
	return (unsigned long)probe_kernel_read(dst, src, size);
}
#endif
#ifndef copy_to_user_nofault
static inline unsigned long copy_to_user_nofault(void __user *dst,
                                                 const void *src, size_t size)
{
	return (unsigned long)probe_kernel_write(dst, src, size);
}
#endif
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0)
/* SECCOMP_ARCH_NATIVE_NR was added with the seccomp action cache. On 4.14
 * the native syscall limit is exposed by asm/unistd.h as NR_syscalls. */
#include <asm/unistd.h>
#ifndef SECCOMP_ARCH_NATIVE_NR
#define SECCOMP_ARCH_NATIVE_NR NR_syscalls
#endif
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 16, 0)
/* __poll_t arrived in 4.16; older kernels use plain unsigned int. */
typedef unsigned int __poll_t;
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0)
/* 4.14's linux/poll.h does not pull in these EPOLL* masks. Do not include
 * uapi/linux/eventpoll.h here: it references capable() before
 * linux/capability.h is included by the including translation unit. */
#ifndef EPOLLIN
#define EPOLLIN 0x00000001
#endif
#ifndef EPOLLHUP
#define EPOLLHUP 0x00000010
#endif
#ifndef EPOLLRDNORM
#define EPOLLRDNORM 0x00000040
#endif
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 13, 0)
/* LSM blob helpers were introduced with the 5.13 blob unification. */
#ifndef selinux_cred
#define selinux_cred(cred) ((struct task_security_struct *)(cred)->security)
#endif
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 6, 0)
/* ktime_get_boottime_ts64() replaced get_monotonic_boottime64() in 5.6. */
#include <linux/timekeeping.h>
#ifndef ktime_get_boottime_ts64
#define ktime_get_boottime_ts64(ts) get_monotonic_boottime64(ts)
#endif
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 1, 0)
/* kvcalloc() is the vmalloc-backed kcalloc(); 4.14 only has kzalloc(). */
#ifndef kvcalloc
#define kvcalloc(n, size, flags) kzalloc((n) * (size), (flags))
#endif
#endif

#endif /* __KSU_COMPAT_4_14_H */
