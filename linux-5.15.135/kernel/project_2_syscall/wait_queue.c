
#include <linux/kernel.h>
#include <linux/syscalls.h>
#include <linux/wait.h>
#include <linux/atomic.h>
#include <linux/sched.h>
#include <linux/sched/task_stack.h>
#include <linux/mm.h>
#include <linux/uaccess.h>
#include <linux/init.h>
#include <linux/string.h>

#include "my_queue_stats.h"

#define MY_QUEUE_COUNT 3

struct custom_wait_queue {
	wait_queue_head_t wq;
	atomic64_t event_seq;
	atomic_t active_waiters;
	atomic_t woken_broadcast;
};

static struct custom_wait_queue custom_queues[MY_QUEUE_COUNT];

/* 全域統計 */

static atomic64_t global_wait_attempts = ATOMIC64_INIT(0);

static atomic64_t global_waiter_returns = ATOMIC64_INIT(0);

static atomic64_t global_wake_calls = ATOMIC64_INIT(0);

static int __init my_wait_queue_init(void)
{
	int i;

	for (i = 0; i < MY_QUEUE_COUNT; i++) {
		init_waitqueue_head(&custom_queues[i].wq);

		atomic64_set(&custom_queues[i].event_seq, 0);

		atomic_set(&custom_queues[i].active_waiters, 0);

		atomic_set(&custom_queues[i].woken_broadcast, 0);
	}

	pr_info("Project 2: wait queues initialized\n");

	return 0;
}

core_initcall(my_wait_queue_init);

/* enter_wait_queue */

SYSCALL_DEFINE1(enter_wait_queue, int, queue_id)
{
	struct custom_wait_queue *q;
	s64 snapshot;
	int ret;

	if (queue_id < 1 || queue_id > MY_QUEUE_COUNT)
		return -EINVAL;

	q = &custom_queues[queue_id - 1];

	snapshot = atomic64_read(&q->event_seq);

	atomic64_inc(&global_wait_attempts);
	atomic_inc(&q->active_waiters);

	ret = wait_event_interruptible(q->wq, atomic64_read(&q->event_seq) !=
						      snapshot);

	atomic_dec(&q->active_waiters);
	atomic64_inc(&global_waiter_returns);

	return ret;
}

/* clean_wait_queue */

SYSCALL_DEFINE1(clean_wait_queue, int, queue_id)
{
	struct custom_wait_queue *q;

	if (queue_id < 1 || queue_id > MY_QUEUE_COUNT)
		return -EINVAL;

	q = &custom_queues[queue_id - 1];

	atomic64_inc(&q->event_seq);

	atomic64_inc(&global_wake_calls);
	atomic_inc(&q->woken_broadcast);

	wake_up_all(&q->wq);

	return 0;
}

/* get_wait_queue_stats */

SYSCALL_DEFINE1(get_wait_queue_stats, struct my_queue_stats __user *, u_stats)
{
	struct my_queue_stats k;
	__u64 total_active = 0;
	int i;

	if (!u_stats)
		return -EINVAL;

	memset(&k, 0, sizeof(k));

	k.waiter_returns = (__u64)atomic64_read(&global_waiter_returns);

	smp_rmb();

	k.wait_attempts = (__u64)atomic64_read(&global_wait_attempts);

	k.wake_calls = (__u64)atomic64_read(&global_wake_calls);

	for (i = 0; i < MY_QUEUE_COUNT; i++) {
		int active = atomic_read(&custom_queues[i].active_waiters);

		if (unlikely(active < 0)) {
			pr_warn_once("my_queue: negative active_waiters q%d\n",
				     i + 1);
			active = 0;
		}

		total_active += (__u64)active;

		k.q_active[i] = (__u32)active;

		k.q_woken_broadcast[i] =
			(__u32)atomic_read(&custom_queues[i].woken_broadcast);

		k.q_event_seq[i] =
			(__u64)atomic64_read(&custom_queues[i].event_seq);
	}

	k.version = MY_QUEUE_STATS_VERSION;
	k.size = (__u32)sizeof(k);
	k.tid = (__u32)task_pid_vnr(current);
	k.tgid = (__u32)task_tgid_vnr(current);
	k.active_waiters = total_active;

	if (copy_to_user(u_stats, &k, sizeof(k)))
		return -EFAULT;

	return 0;
}

/* my_get_thread_kernel_info */

SYSCALL_DEFINE1(my_get_thread_kernel_info, void __user *, user_buf)
{
	struct my_thread_info_record info;

	if (!user_buf)
		return -EINVAL;

	memset(&info, 0, sizeof(info));

	info.pid = task_pid_vnr(current);
	info.tgid = task_tgid_vnr(current);

	info.process_descriptor_address = (void *)current;

	info.kernel_mode_stack_address = task_stack_page(current);

	info.pgd_table_address = current->mm ? (void *)current->mm->pgd : NULL;

	if (copy_to_user(user_buf, &info, sizeof(info)))
		return -EFAULT;

	return 1;
}
