/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_BIDDING_H
#define _LINUX_BIDDING_H

struct task_struct;

struct bid_info {
    size_t bid_amount;
    size_t time_fraction;
};

int bpf_create_new_bid(struct task_struct *task);
int bpf_update_bid(struct task_struct *task);

#endif /* _LINUX_BIDDING_H */