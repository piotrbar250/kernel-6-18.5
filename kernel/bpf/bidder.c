#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/filter.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/bidding.h>

BPF_CALL_3(bpf_create_bid_helper, struct task_struct *, task, u64, bid_amount, u64, time_fraction) {
    unsigned long flags;
    struct bid_info *new_bid;

    trace_printk("create_bid_helper called for pid %d\n", task->pid);


    new_bid = kzalloc(sizeof(struct bid_info), GFP_KERNEL);
    if (!new_bid)
        return -ENOMEM;

    new_bid->bid_amount = bid_amount;
    new_bid->time_fraction = time_fraction;

    spin_lock_irqsave(&task->bidding_lock, flags);
    if (task->current_bid) {
        kfree(task->current_bid);
    }
    task->current_bid = new_bid;
    spin_unlock_irqrestore(&task->bidding_lock, flags);
        
    return 0;
}

BPF_CALL_3(bpf_update_bid_helper, struct task_struct *, task, u64, bid_amount, u64, time_fraction) {
    unsigned long flags;

    spin_lock_irqsave(&task->bidding_lock, flags);
    if (!task->current_bid) {
        spin_unlock_irqrestore(&task->bidding_lock, flags);
        return -EINVAL;
    }
    task->current_bid->bid_amount = bid_amount;
    task->current_bid->time_fraction = time_fraction;
    spin_unlock_irqrestore(&task->bidding_lock, flags);

    return 0;
}

BPF_CALL_3(bpf_sched_bid_for, struct task_struct *, task, u64, bid_amount, u64, time_fraction) {    
    unsigned long flags;
    spin_lock_irqsave(&task->bidding_lock, flags);

    if (!task->current_bid) {
        spin_unlock_irqrestore(&task->bidding_lock, flags);
        return false;
    }

    if (task->current_bid->bid_amount != bid_amount || 
        task->current_bid->time_fraction != time_fraction || 
        bid_amount > task->currency
    ) {
        spin_unlock_irqrestore(&task->bidding_lock, flags);
        return false;
    }

    task->currency -= bid_amount;
    if (task->currency) {
        task->current_bid->bid_amount = 0;
        task->current_bid->time_fraction = 0;
    } else {
        kfree(task->current_bid);
        task->current_bid = NULL;
    }

    spin_unlock_irqrestore(&task->bidding_lock, flags);

    return true;
}

const struct bpf_func_proto bpf_create_bid_helper_proto = {
    .func = bpf_create_bid_helper,
    .gpl_only = false,
    .ret_type = RET_INTEGER,
    .arg1_type = ARG_PTR_TO_CTX,
    .arg2_type = ARG_ANYTHING,
    .arg3_type = ARG_ANYTHING,
};
    
const struct bpf_func_proto bpf_update_bid_helper_proto = {
    .func = bpf_update_bid_helper,
    .gpl_only = false,
    .ret_type = RET_INTEGER,
    .arg1_type = ARG_PTR_TO_CTX,
    .arg2_type = ARG_ANYTHING,
    .arg3_type = ARG_ANYTHING,
};

const struct bpf_func_proto bpf_sched_bid_for_proto = {
    .func = bpf_sched_bid_for,
    .gpl_only = false,
    .ret_type = RET_INTEGER,
    .arg1_type = ARG_PTR_TO_BTF_ID,
    .arg1_btf_id = &btf_tracing_ids[BTF_TRACING_TYPE_TASK],
    .arg2_type = ARG_ANYTHING,
    .arg3_type = ARG_ANYTHING,
};

static const struct bpf_func_proto *bidder_func_proto(enum bpf_func_id func_id, const struct bpf_prog *prog) {
    switch (func_id) {
    case BPF_FUNC_create_bid_helper:
        if (prog->expected_attach_type == BPF_CREATE_BID)
            return &bpf_create_bid_helper_proto;
        return NULL;
    case BPF_FUNC_update_bid_helper:
        if (prog->expected_attach_type == BPF_UPDATE_BID)
            return &bpf_update_bid_helper_proto;
        return NULL;
    default:
        return bpf_base_func_proto(func_id, prog);
    }
}

const struct bpf_prog_ops bidder_prog_ops = {};

const struct bpf_verifier_ops bidder_verifier_ops = {
    .get_func_proto = bidder_func_proto,
};
