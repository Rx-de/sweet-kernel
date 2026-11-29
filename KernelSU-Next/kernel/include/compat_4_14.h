/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __KSU_COMPAT_4_14_H
#define __KSU_COMPAT_4_14_H

#include <linux/version.h>

#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 16, 0)
/* __poll_t arrived in 4.16; older kernels use plain unsigned int. */
typedef unsigned int __poll_t;
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0)
/* linux/poll.h on 4.14 does not pull in the EPOLL* constants. */
#include <uapi/linux/eventpoll.h>
#endif

#endif /* __KSU_COMPAT_4_14_H */
