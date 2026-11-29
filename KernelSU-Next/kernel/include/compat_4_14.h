/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __KSU_COMPAT_4_14_H
#define __KSU_COMPAT_4_14_H

#include <linux/version.h>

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

#endif /* __KSU_COMPAT_4_14_H */
