/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __MOUNT_HIDE_KPROBE_ADDR_H
#define __MOUNT_HIDE_KPROBE_ADDR_H

#include <linux/kprobes.h>

/* Call ONLY after unregister_kprobe()/unregister_kretprobe() returns:
 * unregister_kprobes() runs each probe's bottom half only if kps[i]->addr is
 * set, so clearing the field beforehand would leave the instruction slot
 * behind.  Also call on a registration failure that resolved .addr, because
 * register_kprobe() stores .addr before checks that may still fail and
 * refuses a second registration when both .symbol_name and .addr are set. */
static inline void mh_kp_forget_addr(struct kprobe *kp)
{
	kp->addr = NULL;
}

static inline void mh_krp_forget_addr(struct kretprobe *krp)
{
	krp->kp.addr = NULL;
}

#endif /* __MOUNT_HIDE_KPROBE_ADDR_H */
