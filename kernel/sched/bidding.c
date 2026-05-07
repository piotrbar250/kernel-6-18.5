#include <linux/syscalls.h>
#include <linux/bidding.h>
#include <crypto/utils.h>


noinline int bpf_create_new_bid(struct task_struct *task) {
    asm volatile("");
    return 0;
}

noinline int bpf_update_bid(struct task_struct *task) {
    asm volatile("");
    return 0;
}


#define BID_SIGNATURE_SHA256 32
struct signed_message {
    int caller_pid;
    size_t sequence_number;
    int payee;
    size_t amount;
    char key[];
} __attribute__((packed));

static DEFINE_MUTEX(hmac_key_lock);
static char *hmac_key;
static int hmac_key_len;

static void update(struct task_struct *tsk, size_t amount) {

    unsigned long flags;
    spin_lock_irqsave(&tsk->bidding_lock, flags);
    tsk->currency += amount;
    spin_unlock_irqrestore(&tsk->bidding_lock, flags);
}


SYSCALL_DEFINE4(pay_signed, size_t, sequence_number, int, payee, size_t, amount, char __user *, signature) {
    unsigned long flags;
    char user_signature[BID_SIGNATURE_SHA256];
    char true_signature[BID_SIGNATURE_SHA256];
    struct task_struct *tsk;

    struct signed_message *message;
    size_t message_len;

    char *key;
    int len;

    spin_lock_irqsave(&current->bidding_lock, flags);
    if (current->last_sequence_number >= sequence_number) {
        spin_unlock_irqrestore(&current->bidding_lock, flags);
        return -EPERM;
    }
    current->last_sequence_number = sequence_number;
    spin_unlock_irqrestore(&current->bidding_lock, flags);


    mutex_lock(&hmac_key_lock);
    len = hmac_key_len;
    if (len == 0) {
        mutex_unlock(&hmac_key_lock);
        return -EINVAL;
    }
    key = kmemdup(hmac_key, len, GFP_KERNEL);
    mutex_unlock(&hmac_key_lock);

    if (!key)
        return -ENOMEM;

    if (copy_from_user(user_signature, signature, BID_SIGNATURE_SHA256)) {
        kfree(key);
        return -EFAULT;
    }

    message_len = sizeof(struct signed_message) + len;
    message = kzalloc(message_len, GFP_KERNEL);
    if (!message) {
        kfree(key);
        return -ENOMEM;
    }

    message->caller_pid = current->pid;
    message->sequence_number = sequence_number;
    message->payee = payee;
    message->amount = amount;

    memcpy(message->key, key, len);
    kfree(key);
    sha256((const u8 *)message, message_len, true_signature);
    
    if (crypto_memneq(user_signature, true_signature, BID_SIGNATURE_SHA256)) {
        kfree(message);
        return -EPERM;
    }

    if (payee) {
        tsk = find_get_task_by_vpid(payee);
        if (!tsk) {
            kfree(message);
            return -ESRCH;
        }
        update(tsk, amount);
        bpf_create_new_bid(tsk);
        put_task_struct(tsk);
    } else {
        update(current, amount);
        bpf_create_new_bid(current);
    }

    kfree(message);
    return 0;
}

SYSCALL_DEFINE2(set_payments_hmac_key, char __user *, key, unsigned char, len) {
    char *ptr;

    if (!capable((CAP_SYS_ADMIN)))
        return -EPERM;

    if (len == 0) {
        return -EINVAL;
    }

    ptr = kzalloc(len, GFP_KERNEL);
    
	if (!ptr) {
        return -ENOMEM;
    }
    
    if (copy_from_user(ptr, key, len)) {
        kfree(ptr);
        return -EFAULT;
    }
    
    mutex_lock(&hmac_key_lock);
    if (hmac_key)
        kfree(hmac_key);

    hmac_key = ptr;
    hmac_key_len = len;
    mutex_unlock(&hmac_key_lock);

    return 0;
}