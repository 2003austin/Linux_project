/* wq_verify_student.c
 *
 * gcc -std=gnu11 -Wall -Wextra -Werror -O2 wq_verify_student.c -o wq_verify_student -pthread
 * ./wq_verify_student
 * WQ_CPU_APPENDIX=1 ./wq_verify_student
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "my_queue_stats.h"

#ifndef NR_GET_STATS
#define NR_GET_STATS 450
#endif
#ifndef NR_ENTER
#define NR_ENTER 451
#endif
#ifndef NR_CLEAN
#define NR_CLEAN 452
#endif
#ifndef NR_KINFO
#define NR_KINFO 453
#endif

#define N_BCAST 4
#define POLL_US 300
#define TIMEOUT_SEC 5.0
#define STATE_WAIT 0.5
#define CPU_APPENDIX_SEC 2
#define CPU_APPENDIX_QUEUE 1

static double g_scale = 1.0;
static int g_use_sysproc;
static int g_lockfd = -1;
static struct my_thread_info_record g_self;

static double T(double s) { return s * g_scale; }
static long sys_enter(int q) { return syscall(NR_ENTER, (long)q); }
static long sys_clean(int q) { return syscall(NR_CLEAN, (long)q); }

static int is_valid_kptr(const void *p)
{
    uintptr_t addr = (uintptr_t)p;

    if (!addr)
        return 0;
#if defined(__x86_64__) || defined(__aarch64__)
    /* 48-bit and wider kernel VAs (x86 4/5-level, ARM64 48/52-bit). */
    if (addr < 0xff00000000000000ULL)
        return 0;
#endif
    return 1;
}

static int check_kinfo_pointers(const struct my_thread_info_record *r)
{
    if (!is_valid_kptr(r->process_descriptor_address) ||
        !is_valid_kptr(r->pgd_table_address) ||
        !is_valid_kptr(r->kernel_mode_stack_address))
        return 0;
    if (r->process_descriptor_address == r->pgd_table_address ||
        r->process_descriptor_address == r->kernel_mode_stack_address ||
        r->pgd_table_address == r->kernel_mode_stack_address)
        return 0;
    return 1;
}

static void close_quiet(int *pfd)
{
    if (pfd && *pfd >= 0)
    {
        (void)close(*pfd);
        *pfd = -1;
    }
}

static int get_stats(struct my_queue_stats *s)
{
    memset(s, 0, sizeof(*s));
    return syscall(NR_GET_STATS, s) == 0 ? 0 : -1;
}

static void must_stats(struct my_queue_stats *s)
{
    if (get_stats(s) != 0)
    {
        fprintf(stderr, "FATAL: get_wait_queue_stats: %s\n", strerror(errno));
        _exit(2);
    }
}

static int get_kinfo(struct my_thread_info_record *r)
{
    long ret;

    memset(r, 0, sizeof(*r));
    ret = syscall(NR_KINFO, r);
    return ret > 0 ? 1 : 0;
}

static pid_t my_gettid(void) { return (pid_t)syscall(SYS_gettid); }

static double now_sec(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static char read_state(pid_t pid, pid_t tid)
{
    char path[96], line[256], st = '?';
    FILE *fp;

    snprintf(path, sizeof(path), "/proc/%d/task/%d/status", (int)pid, (int)tid);
    fp = fopen(path, "r");
    if (!fp)
        return '?';
    while (fgets(line, sizeof(line), fp))
    {
        if (strncmp(line, "State:", 6) == 0)
        {
            char *p = line + 6;

            while (*p == ' ' || *p == '\t')
                p++;
            st = *p;
            break;
        }
    }
    fclose(fp);
    return st;
}

static long read_sysnr(pid_t pid, pid_t tid)
{
    char path[96], line[256], *end;
    FILE *fp;
    long nr;

    snprintf(path, sizeof(path), "/proc/%d/task/%d/syscall", (int)pid, (int)tid);
    fp = fopen(path, "r");
    if (!fp)
        return -2;
    if (!fgets(line, sizeof(line), fp))
    {
        fclose(fp);
        return -2;
    }
    fclose(fp);
    if (strncmp(line, "running", 7) == 0)
        return -1;
    nr = strtol(line, &end, 10);
    return end == line ? -2 : nr;
}

static int read_wchan(pid_t pid, pid_t tid, char *buf, size_t len)
{
    char path[96];
    FILE *fp;
    size_t n;

    if (!buf || len == 0)
        return -1;
    buf[0] = '\0';
    snprintf(path, sizeof(path), "/proc/%d/task/%d/wchan", (int)pid, (int)tid);
    fp = fopen(path, "r");
    if (!fp)
        return -1;
    if (!fgets(buf, (int)len, fp))
    {
        fclose(fp);
        return -1;
    }
    fclose(fp);
    n = strlen(buf);
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == ' ' || buf[n - 1] == '\t'))
        buf[--n] = '\0';
    return 0;
}

static int blocked_in_enter(pid_t pid, pid_t tid)
{
    long nr;

    if (read_state(pid, tid) != 'S')
        return 0;
    if (!g_use_sysproc)
        return 1;
    nr = read_sysnr(pid, tid);
    if (nr == -2)
        return 1;
    return nr == NR_ENTER;
}

static int wait_active(unsigned a, unsigned b, unsigned c, double to)
{
    double dl = now_sec() + to;
    struct my_queue_stats st;

    do
    {
        if (get_stats(&st) == 0 &&
            st.q_active[0] == a && st.q_active[1] == b &&
            st.q_active[2] == c)
            return 1;
        usleep(POLL_US);
    } while (now_sec() < dl);
    return 0;
}

static void drain_all(void)
{
    struct my_queue_stats s;
    double dl = now_sec() + 3.0;
    int q;

    do
    {
        for (q = 1; q <= 3; q++)
            (void)sys_clean(q);
        usleep(2000);
    } while (now_sec() < dl && (get_stats(&s) != 0 || s.active_waiters != 0));
}

static int ensure_idle(const char *where)
{
    struct my_queue_stats st;

    drain_all();
    if (!wait_active(0, 0, 0, T(TIMEOUT_SEC)))
    {
        printf("  [FAIL] %s: queues not idle\n", where);
        return 0;
    }
    must_stats(&st);
    if (st.active_waiters != 0)
    {
        printf("  [FAIL] %s: active_waiters=%llu\n",
               where, (unsigned long long)st.active_waiters);
        return 0;
    }
    return 1;
}

static int acquire_lock(void)
{
    const char *path = "/tmp/wq_verify_global.lock";

    g_lockfd = open(path, O_RDWR | O_NOFOLLOW);
    if (g_lockfd < 0 && errno == ENOENT)
    {
        g_lockfd = open(path, O_CREAT | O_RDWR | O_NOFOLLOW, 0666);
        if (g_lockfd >= 0)
            (void)fchmod(g_lockfd, 0666);
    }
    if (g_lockfd < 0)
    {
        perror(path);
        return 0;
    }
    if (flock(g_lockfd, LOCK_EX | LOCK_NB) != 0)
    {
        fprintf(stderr, "FATAL: another verifier holds %s\n", path);
        close(g_lockfd);
        g_lockfd = -1;
        return 0;
    }
    return 1;
}

static void release_lock(void)
{
    if (g_lockfd >= 0)
    {
        flock(g_lockfd, LOCK_UN);
        close(g_lockfd);
        g_lockfd = -1;
    }
}

struct grp;

struct tw
{
    int id, q;
    pid_t tid;
    struct grp *owner;
    struct my_thread_info_record kinfo;
    int kinfo_ok;
    atomic_long ret;
    atomic_int ready, done;
};

struct grp
{
    pthread_t *th;
    struct tw *t;
    int n, created;
    atomic_int release;
};

static void *worker(void *arg)
{
    struct tw *t = arg;
    long r;

    t->tid = my_gettid();
    t->kinfo_ok = get_kinfo(&t->kinfo);
    atomic_store_explicit(&t->ready, 1, memory_order_release);
    r = sys_enter(t->q);
    atomic_store_explicit(&t->ret, r, memory_order_relaxed);
    atomic_store_explicit(&t->done, 1, memory_order_release);
    while (!atomic_load_explicit(&t->owner->release, memory_order_acquire))
        sched_yield();
    return NULL;
}

static void wait_states_brief(pid_t me, const struct grp *g)
{
    double dl = now_sec() + T(STATE_WAIT);
    int i;

    while (now_sec() < dl)
    {
        int all = 1;

        for (i = 0; i < g->n; i++)
        {
            if (!blocked_in_enter(me, g->t[i].tid))
            {
                all = 0;
                break;
            }
        }
        if (all)
            break;
        usleep(POLL_US);
    }
    for (i = 0; i < g->n; i++)
    {
        char wchan[64];

        if (!blocked_in_enter(me, g->t[i].tid))
        {
            printf("  [WARN] thread %d (tid=%d) not in State S "
                   "(possible busy-wait; State is observational only)\n",
                   g->t[i].id, (int)g->t[i].tid);
            continue;
        }
        if (read_wchan(me, g->t[i].tid, wchan, sizeof(wchan)) == 0)
        {
            if (strcmp(wchan, "hrtimer_nanosleep") == 0 ||
                strcmp(wchan, "do_nanosleep") == 0 ||
                strcmp(wchan, "schedule_hrtimeout_range") == 0)
            {
                printf("  [WARN] thread %d (tid=%d) wchan=%s "
                       "(suspected timer sleep instead of wait queue)\n",
                       g->t[i].id, (int)g->t[i].tid, wchan);
            }
        }
    }
}

static int grp_start(struct grp *g, int n, int spread, int fixed_q)
{
    int i;

    memset(g, 0, sizeof(*g));
    g->th = calloc((size_t)n, sizeof(*g->th));
    g->t = calloc((size_t)n, sizeof(*g->t));
    if (!g->th || !g->t)
        return 0;
    g->n = n;
    atomic_init(&g->release, 0);
    for (i = 0; i < n; i++)
    {
        g->t[i].id = i + 1;
        g->t[i].q = spread ? (i % 3) + 1 : fixed_q;
        g->t[i].owner = g;
        atomic_init(&g->t[i].ret, -999);
        atomic_init(&g->t[i].ready, 0);
        atomic_init(&g->t[i].done, 0);
        if (pthread_create(&g->th[i], NULL, worker, &g->t[i]) != 0)
            break;
        g->created++;
    }
    return g->created == n;
}

static void grp_stop(struct grp *g, int need_drain)
{
    int i;

    if (need_drain)
        drain_all();
    atomic_store_explicit(&g->release, 1, memory_order_release);
    for (i = 0; i < g->created; i++)
        pthread_join(g->th[i], NULL);
    free(g->th);
    free(g->t);
    memset(g, 0, sizeof(*g));
}

static int wait_flag(atomic_int *f, double to)
{
    double dl = now_sec() + to;

    do
    {
        if (atomic_load_explicit(f, memory_order_acquire))
            return 1;
        usleep(POLL_US);
    } while (now_sec() < dl);
    return 0;
}

static int all_ready(struct grp *g)
{
    int i;

    for (i = 0; i < g->n; i++)
        if (!wait_flag(&g->t[i].ready, T(TIMEOUT_SEC)))
            return 0;
    return 1;
}

static int n_done(const struct grp *g)
{
    int i, c = 0;

    for (i = 0; i < g->n; i++)
        c += atomic_load_explicit(&g->t[i].done, memory_order_acquire);
    return c;
}

static int wait_n_done(const struct grp *g, int need, double to)
{
    double dl = now_sec() + to;

    do
    {
        if (n_done(g) >= need)
            return 1;
        usleep(POLL_US);
    } while (now_sec() < dl);
    return 0;
}

static void print_group(const struct grp *g, const char *title, int after)
{
    int i;
    pid_t me = getpid();

    printf("  %s\n", title);
    printf("  ID  TID     TGID    Q  St  ret  Task               PGD                KStack\n");
    for (i = 0; i < g->n; i++)
    {
        const struct tw *t = &g->t[i];
        char st = read_state(me, t->tid);
        unsigned long tgid = t->kinfo_ok ? t->kinfo.tgid : 0;
        void *task = t->kinfo_ok ? t->kinfo.process_descriptor_address : NULL;
        void *pgd = t->kinfo_ok ? t->kinfo.pgd_table_address : NULL;
        void *kstack = t->kinfo_ok ? t->kinfo.kernel_mode_stack_address : NULL;

        if (!after)
        {
            printf("  %-3d %-7d %-7lu %-2d %c   n/a  %-18p %-18p %-18p\n",
                   t->id, (int)t->tid, tgid, t->q, st, task, pgd, kstack);
        }
        else
        {
            long ret = atomic_load_explicit(&t->ret, memory_order_acquire);

            printf("  %-3d %-7d %-7lu %-2d %c   %-3ld  %-18p %-18p %-18p\n",
                   t->id, (int)t->tid, tgid, t->q, st, ret, task, pgd, kstack);
        }
    }
}

static int check_identity(const struct grp *g)
{
    int i, j, ok = 1;
    pid_t me = getpid();

    for (i = 0; i < g->n; i++)
    {
        const struct tw *t = &g->t[i];

        if (!t->kinfo_ok || !check_kinfo_pointers(&t->kinfo))
        {
            printf("  [FAIL] thread %d: invalid or colliding kinfo pointers\n",
                   t->id);
            ok = 0;
            continue;
        }
        if ((pid_t)t->kinfo.tgid != me || (pid_t)t->kinfo.pid != t->tid)
        {
            printf("  [FAIL] thread %d: pid/tgid mismatch\n", t->id);
            ok = 0;
        }
        if (t->kinfo.pgd_table_address != g_self.pgd_table_address)
        {
            printf("  [FAIL] thread %d: PGD not shared\n", t->id);
            ok = 0;
        }
        if (t->kinfo.kernel_mode_stack_address ==
            g_self.kernel_mode_stack_address)
        {
            printf("  [FAIL] thread %d: KStack same as main\n", t->id);
            ok = 0;
        }
        if (t->kinfo.process_descriptor_address ==
            g_self.process_descriptor_address)
        {
            printf("  [FAIL] thread %d: Task same as main\n", t->id);
            ok = 0;
        }
    }
    for (i = 0; i < g->n; i++)
    {
        for (j = i + 1; j < g->n; j++)
        {
            if (g->t[i].tid == g->t[j].tid)
            {
                printf("  [FAIL] threads %d/%d share TID\n", i + 1, j + 1);
                ok = 0;
            }
            if (!g->t[i].kinfo_ok || !g->t[j].kinfo_ok)
                continue;
            if (g->t[i].kinfo.tgid != g->t[j].kinfo.tgid)
            {
                printf("  [FAIL] threads %d/%d different TGID\n",
                       i + 1, j + 1);
                ok = 0;
            }
            if (g->t[i].kinfo.pgd_table_address !=
                g->t[j].kinfo.pgd_table_address)
            {
                printf("  [FAIL] threads %d/%d different PGD\n",
                       i + 1, j + 1);
                ok = 0;
            }
            if (g->t[i].kinfo.kernel_mode_stack_address ==
                g->t[j].kinfo.kernel_mode_stack_address)
            {
                printf("  [FAIL] threads %d/%d share KStack\n",
                       i + 1, j + 1);
                ok = 0;
            }
            if (g->t[i].kinfo.process_descriptor_address ==
                g->t[j].kinfo.process_descriptor_address)
            {
                printf("  [FAIL] threads %d/%d share Task\n",
                       i + 1, j + 1);
                ok = 0;
            }
        }
    }
    return ok;
}

static void dump_grp(const char *tag, const struct grp *g)
{
    struct my_queue_stats st;
    int i;
    pid_t me = getpid();

    printf("  --- DIAG %s ---\n", tag);
    if (get_stats(&st) == 0)
        printf("  q_active=(%u,%u,%u) active=%llu\n",
               st.q_active[0], st.q_active[1], st.q_active[2],
               (unsigned long long)st.active_waiters);
    for (i = 0; i < g->n; i++)
    {
        const struct tw *t = &g->t[i];
        int done = atomic_load_explicit(&t->done, memory_order_acquire);
        long ret = atomic_load_explicit(&t->ret, memory_order_acquire);

        printf("  id=%d tid=%d q=%d done=%d ret=%ld st=%c task=%p\n",
               t->id, (int)t->tid, t->q,
               done, ret, read_state(me, t->tid),
               t->kinfo_ok ? t->kinfo.process_descriptor_address : NULL);
    }
}

static int phase_invalid(void)
{
    static const int bad[] = {0, 4, -1, 100};
    struct my_queue_stats before, after;
    long rnull, rkinfo;
    int i, ok = 1;

    printf("\n[Phase 0] Invalid queue_id / NULL pointer\n");
    if (!ensure_idle("phase0"))
        return 0;
    must_stats(&before);

    for (i = 0; i < (int)(sizeof(bad) / sizeof(bad[0])); i++)
    {
        long re = sys_enter(bad[i]);
        long rc = sys_clean(bad[i]);

        printf("  q=%-4d  enter=%ld  clean=%ld  (expect both < 0)\n",
               bad[i], re, rc);
        if (re >= 0 || rc >= 0)
            ok = 0;
    }

    rnull = syscall(NR_GET_STATS, NULL);
    printf("  stats(NULL)=%ld  (expect < 0)\n", rnull);
    if (rnull >= 0)
    {
        printf("  [FAIL] get_stats(NULL) should fail\n");
        ok = 0;
    }

    rkinfo = syscall(NR_KINFO, NULL);
    printf("  kinfo(NULL)=%ld  (expect <= 0)\n", rkinfo);
    if (rkinfo > 0)
    {
        printf("  [FAIL] my_get_thread_kernel_info(NULL) should fail\n");
        ok = 0;
    }

    if (get_stats(&after) != 0)
    {
        ok = 0;
    }
    else
    {
        for (i = 0; i < 3; i++)
        {
            if (after.q_event_seq[i] != before.q_event_seq[i] ||
                after.q_active[i] != before.q_active[i])
            {
                printf("  [FAIL] illegal id changed queue %d state\n",
                       i + 1);
                ok = 0;
            }
        }
    }

    printf("RESULT: %s\n", ok ? "PASS" : "FAIL");
    return ok;
}

static int phase_isolation(void)
{
    struct my_queue_stats s0, s1;
    struct grp g;
    pid_t me = getpid();
    int ok = 1, i, j;

    printf("\n[Phase 1] Isolation + same-process identity (Q1/Q2/Q3)\n");
    if (!ensure_idle("phase1"))
        return 0;
    must_stats(&s0);

    if (!grp_start(&g, 3, 1, 0))
    {
        grp_stop(&g, 1);
        printf("RESULT: FAIL\n");
        return 0;
    }
    if (!all_ready(&g) || !wait_active(1, 1, 1, T(TIMEOUT_SEC)))
    {
        printf("  [FAIL] not ready or q_active != (1,1,1)\n");
        dump_grp("phase1", &g);
        ok = 0;
        goto out;
    }
    if (n_done(&g) != 0)
    {
        printf("  [FAIL] early return before clean\n");
        ok = 0;
        goto out;
    }

    wait_states_brief(me, &g);
    print_group(&g, "before wake (same TGID+PGD, distinct TID/Task/KStack)", 0);
    if (!check_identity(&g))
        ok = 0;

    for (i = 1; i <= 3 && ok; i++)
    {
        long ret;

        if (sys_clean(i) != 0)
        {
            printf("  [FAIL] clean(%d)\n", i);
            ok = 0;
            break;
        }
        if (!wait_flag(&g.t[i - 1].done, T(TIMEOUT_SEC)))
        {
            printf("  [FAIL] clean(%d) did not finish waiter\n", i);
            ok = 0;
            break;
        }
        ret = atomic_load_explicit(&g.t[i - 1].ret, memory_order_acquire);
        if (ret != 0)
        {
            printf("  [FAIL] queue %d ret=%ld\n", i, ret);
            ok = 0;
            break;
        }
        usleep(15000);
        if (get_stats(&s1) == 0)
        {
            for (j = i; j < 3; j++)
            {
                if (s1.q_active[j] != 1)
                {
                    printf("  [FAIL] clean(%d) altered queue %d q_active=%u (expect 1)\n",
                           i, j + 1, s1.q_active[j]);
                    ok = 0;
                }
            }
        }
        for (j = i; j < 3; j++)
        {
            if (atomic_load(&g.t[j].done))
            {
                printf("  [FAIL] clean(%d) woke queue %d\n", i, j + 1);
                ok = 0;
            }
            else if (!blocked_in_enter(me, g.t[j].tid))
            {
                printf("  [WARN] queue %d thread (tid=%d) transiently not in State S (state=%c)\n",
                       j + 1, (int)g.t[j].tid, read_state(me, g.t[j].tid));
            }
        }
    }
    if (ok)
        printf("  isolation of clean(1)/clean(2)/clean(3) OK\n");

    print_group(&g, "after wake", 1);
    must_stats(&s1);
    if (ok)
    {
        unsigned long long da = s1.wait_attempts - s0.wait_attempts;
        unsigned long long dr = s1.waiter_returns - s0.waiter_returns;

        if (da != 3 || dr != 3 || s1.active_waiters != 0)
        {
            printf("  [FAIL] counters Δatt=%llu Δret=%llu active=%llu\n",
                   da, dr, (unsigned long long)s1.active_waiters);
            ok = 0;
        }
    }

out:
    if (!ok)
        dump_grp("phase1-fail", &g);
    grp_stop(&g, !ok);
    printf("RESULT: %s\n", ok ? "PASS" : "FAIL");
    return ok;
}

static int phase_broadcast(void)
{
    struct my_queue_stats s0, s1;
    struct grp g;
    pid_t me = getpid();
    int ok = 1, i;

    printf("\n[Phase 2] Broadcast (N waiters on Q1) + identity\n");
    if (!ensure_idle("phase2"))
        return 0;
    must_stats(&s0);

    if (!grp_start(&g, N_BCAST, 0, 1))
    {
        grp_stop(&g, 1);
        printf("RESULT: FAIL\n");
        return 0;
    }
    if (!all_ready(&g) || !wait_active(N_BCAST, 0, 0, T(TIMEOUT_SEC)))
    {
        printf("  [FAIL] active != (N,0,0)\n");
        ok = 0;
        goto out;
    }
    if (n_done(&g) != 0)
    {
        printf("  [FAIL] early return before clean\n");
        ok = 0;
        goto out;
    }

    wait_states_brief(me, &g);
    print_group(&g, "before clean", 0);

    if (sys_clean(1) != 0)
    {
        printf("  [FAIL] clean(1)\n");
        ok = 0;
    }
    if (!wait_n_done(&g, N_BCAST, T(TIMEOUT_SEC)))
    {
        printf("  [FAIL] only %d/%d done\n", n_done(&g), N_BCAST);
        ok = 0;
    }
    for (i = 0; i < N_BCAST; i++)
    {
        long ret = atomic_load_explicit(&g.t[i].ret, memory_order_acquire);

        if (ret != 0)
        {
            printf("  [FAIL] thread %d ret=%ld\n", i + 1, ret);
            ok = 0;
        }
    }

    print_group(&g, "after clean", 1);
    if (!check_identity(&g))
        ok = 0;

    must_stats(&s1);
    if (ok)
    {
        unsigned long long da = s1.wait_attempts - s0.wait_attempts;
        unsigned long long dr = s1.waiter_returns - s0.waiter_returns;

        if (da != N_BCAST || dr != N_BCAST ||
            s1.active_waiters != 0 || s1.q_active[0] != 0)
        {
            printf("  [FAIL] counters Δatt=%llu Δret=%llu active=%llu\n",
                   da, dr, (unsigned long long)s1.active_waiters);
            ok = 0;
        }
    }

out:
    if (!ok)
        dump_grp("phase2-fail", &g);
    grp_stop(&g, !ok);
    printf("RESULT: %s\n", ok ? "PASS" : "FAIL");
    return ok;
}

static int phase_sticky(void)
{
    struct my_queue_stats s0, s1;
    struct grp g;
    int ok = 1;
    double dl;
    unsigned long long da, dr, ds, db;

    printf("\n[Phase 3] Non-sticky event_seq\n");
    if (!ensure_idle("phase3"))
        return 0;
    must_stats(&s0);

    if (sys_clean(1) != 0)
    {
        printf("RESULT: FAIL\n");
        return 0;
    }
    if (!grp_start(&g, 1, 0, 1))
    {
        grp_stop(&g, 1);
        printf("RESULT: FAIL\n");
        return 0;
    }
    if (!all_ready(&g))
    {
        ok = 0;
        goto out;
    }

    dl = now_sec() + T(TIMEOUT_SEC);
    while (now_sec() < dl)
    {
        struct my_queue_stats st;

        if (atomic_load(&g.t[0].done))
            break;
        if (get_stats(&st) == 0 && st.q_active[0] >= 1)
            break;
        usleep(POLL_US);
    }
    if (atomic_load(&g.t[0].done))
    {
        printf("  [FAIL] enter returned before 2nd clean (sticky)\n");
        ok = 0;
        goto out;
    }

    dl = now_sec() + 0.25;
    while (now_sec() < dl)
    {
        if (atomic_load(&g.t[0].done))
        {
            printf("  [FAIL] early return during settle\n");
            ok = 0;
            goto out;
        }
        usleep(POLL_US);
    }
    printf("  waiting: done=%d state=%c\n",
           atomic_load(&g.t[0].done), read_state(getpid(), g.t[0].tid));

    if (sys_clean(1) != 0)
    {
        printf("  [FAIL] second clean(1)\n");
        ok = 0;
        goto out;
    }
    if (!wait_flag(&g.t[0].done, T(TIMEOUT_SEC)) ||
        atomic_load_explicit(&g.t[0].ret, memory_order_acquire) != 0)
    {
        printf("  [FAIL] 2nd clean did not complete enter (ret=%ld)\n",
               atomic_load_explicit(&g.t[0].ret, memory_order_acquire));
        ok = 0;
        goto out;
    }

    must_stats(&s1);
    da = s1.wait_attempts - s0.wait_attempts;
    dr = s1.waiter_returns - s0.waiter_returns;
    ds = s1.q_event_seq[0] - s0.q_event_seq[0];
    db = (unsigned long long)s1.q_woken_broadcast[0] - (unsigned long long)s0.q_woken_broadcast[0];
    printf("  Δ attempts=%llu  returns=%llu  seq=%llu  woken_broadcast=%llu\n",
           da, dr, ds, db);
    if (da != 1 || dr != 1 || ds != 2)
    {
        printf("  [FAIL] expected attemptsΔ=1 returnsΔ=1 seqΔ=2\n");
        ok = 0;
    }
    else if (db != 2)
    {
        printf("  [WARN] woken_broadcastΔ=%llu (expect 2; not scored alone)\n",
               db);
    }

out:
    if (!ok)
        dump_grp("phase3-fail", &g);
    grp_stop(&g, !ok);
    printf("RESULT: %s\n", ok ? "PASS" : "FAIL");
    return ok;
}

static int wait_multiproc_active(pid_t pids[3], double to)
{
    double dl = now_sec() + to;
    struct my_queue_stats st;
    int i, status;

    memset(&st, 0, sizeof(st));
    do
    {
        if (get_stats(&st) == 0 &&
            st.q_active[0] == 1 && st.q_active[1] == 1 &&
            st.q_active[2] == 1)
            return 1;

        for (i = 0; i < 3; i++)
        {
            pid_t r;

            if (pids[i] <= 0)
                continue;
            r = waitpid(pids[i], &status, WNOHANG);
            if (r == pids[i])
            {
                printf("  [FAIL] child pid=%d exited before blocking "
                       "(q_active=%u,%u,%u)\n",
                       (int)pids[i],
                       st.q_active[0], st.q_active[1], st.q_active[2]);
                if (WIFEXITED(status))
                    printf("  [INFO] child exit status=%d "
                           "(3 often means get_kinfo failed in child)\n",
                           WEXITSTATUS(status));
                printf("  [INFO] enter_wait_queue should sleep until clean; "
                       "immediate return leaves q_active short\n");
                pids[i] = -1;
                return -1;
            }
        }
        usleep(POLL_US);
    } while (now_sec() < dl);

    return 0;
}

static void multiproc_cleanup_children(pid_t pids[3], int pipes[3][2], int n)
{
    int i;

    drain_all();
    for (i = 0; i < 3; i++)
    {
        close_quiet(&pipes[i][0]);
        close_quiet(&pipes[i][1]);
    }
    for (i = 0; i < n; i++)
    {
        if (pids[i] > 0)
        {
            kill(pids[i], SIGKILL);
            waitpid(pids[i], NULL, 0);
            pids[i] = -1;
        }
    }
}

static int phase_multiproc(void)
{
    struct my_queue_stats s0, s1;
    pid_t pids[3];
    int pipes[3][2] = {{-1, -1}, {-1, -1}, {-1, -1}};
    void *pgd[3], *tasks[3], *kstacks[3];
    unsigned long tgids[3];
    long rets[3];
    int i, j, ok = 1, forked = 0, wa;

    printf("\n[Appendix] Multi-process (distinct PGDs)\n");
    printf("  (task/kstack VAs may be reused after earlier threads exit)\n");

    if (!ensure_idle("multiproc"))
        return 0;
    must_stats(&s0);

    for (i = 0; i < 3; i++)
        pids[i] = -1;

    for (i = 0; i < 3; i++)
    {
        if (pipe(pipes[i]) < 0)
        {
            perror("pipe");
            for (j = 0; j < 3; j++)
            {
                close_quiet(&pipes[j][0]);
                close_quiet(&pipes[j][1]);
            }
            printf("RESULT: FAIL\n");
            return 0;
        }
    }

    fflush(stdout);
    for (i = 0; i < 3; i++)
    {
        pids[i] = fork();
        if (pids[i] < 0)
        {
            perror("fork");
            ok = 0;
            break;
        }
        if (pids[i] == 0)
        {
            struct my_thread_info_record info;
            char msg[320];
            int k, len;
            long ret;
            ssize_t wn;

            for (k = 0; k < 3; k++)
            {
                close(pipes[k][0]);
                if (k != i)
                    close(pipes[k][1]);
            }
            if (!get_kinfo(&info) ||
                info.pid != (unsigned long)getpid() ||
                info.tgid != (unsigned long)getpid() ||
                !check_kinfo_pointers(&info))
                _exit(3);

            ret = sys_enter(i + 1);
            len = snprintf(msg, sizeof(msg),
                           "  q=%d pid=%d tgid=%lu ret=%ld task=%p pgd=%p kstack=%p\n",
                           i + 1, (int)getpid(),
                           (unsigned long)info.tgid, ret,
                           info.process_descriptor_address,
                           info.pgd_table_address,
                           info.kernel_mode_stack_address);
            if (len > 0)
            {
                wn = write(pipes[i][1], msg, (size_t)len);
                (void)wn;
            }
            close(pipes[i][1]);
            _exit(ret == 0 ? 0 : 1);
        }
        close_quiet(&pipes[i][1]);
        forked++;
    }

    if (forked != 3)
    {
        multiproc_cleanup_children(pids, pipes, forked);
        printf("RESULT: FAIL\n");
        return 0;
    }

    wa = wait_multiproc_active(pids, T(TIMEOUT_SEC));
    if (wa != 1)
    {
        if (wa == 0)
        {
            struct my_queue_stats st = {0};

            printf("  [FAIL] multiproc q_active != (1,1,1) within timeout\n");
            if (get_stats(&st) == 0)
                printf("  [INFO] last q_active=(%u,%u,%u) active_waiters=%llu\n",
                       st.q_active[0], st.q_active[1], st.q_active[2],
                       (unsigned long long)st.active_waiters);
            printf("  [INFO] children should block in enter until clean; "
                   "check event_seq wait and active_waiters\n");
        }
        multiproc_cleanup_children(pids, pipes, 3);
        printf("RESULT: FAIL\n");
        return 0;
    }

    for (i = 1; i <= 3; i++)
    {
        if (sys_clean(i) != 0)
        {
            printf("  [FAIL] clean(%d)\n", i);
            ok = 0;
        }
    }

    if (!wait_active(0, 0, 0, T(TIMEOUT_SEC)))
    {
        printf("  [FAIL] multiproc children did not wake within timeout\n");
        multiproc_cleanup_children(pids, pipes, 3);
        printf("RESULT: FAIL\n");
        return 0;
    }

    for (i = 0; i < 3; i++)
    {
        char buf[320];
        const char *pp;
        ssize_t n;
        int status = 0;

        memset(buf, 0, sizeof(buf));
        pgd[i] = NULL;
        tasks[i] = NULL;
        kstacks[i] = NULL;
        tgids[i] = 0;
        rets[i] = -1;
        n = read(pipes[i][0], buf, sizeof(buf) - 1);
        close_quiet(&pipes[i][0]);
        if (pids[i] > 0)
        {
            if (waitpid(pids[i], &status, 0) < 0)
                ok = 0;
            pids[i] = -1;
        }
        if (n > 0)
        {
            fputs(buf, stdout);
            pp = strstr(buf, "task=");
            if (!pp || sscanf(pp, "task=%p", &tasks[i]) != 1)
                ok = 0;
            pp = strstr(buf, "pgd=");
            if (!pp || sscanf(pp, "pgd=%p", &pgd[i]) != 1)
                ok = 0;
            pp = strstr(buf, "kstack=");
            if (!pp || sscanf(pp, "kstack=%p", &kstacks[i]) != 1)
                ok = 0;
            pp = strstr(buf, "tgid=");
            if (pp)
                tgids[i] = strtoul(pp + 5, NULL, 10);
            pp = strstr(buf, "ret=");
            if (pp)
                rets[i] = strtol(pp + 4, NULL, 10);
        }
        else
        {
            ok = 0;
        }
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0 || rets[i] != 0)
            ok = 0;
    }

    printf("  summary pgd : %p | %p | %p\n", pgd[0], pgd[1], pgd[2]);
    printf("  summary tgid: %lu | %lu | %lu\n", tgids[0], tgids[1], tgids[2]);

    for (i = 0; i < 3; i++)
    {
        if (!is_valid_kptr(pgd[i]) || pgd[i] == g_self.pgd_table_address)
        {
            printf("  [FAIL] child %d pgd invalid or same as parent\n", i + 1);
            ok = 0;
        }
        if (!is_valid_kptr(tasks[i]) || !is_valid_kptr(kstacks[i]) ||
            tasks[i] == pgd[i] || tasks[i] == kstacks[i] || pgd[i] == kstacks[i])
        {
            printf("  [FAIL] child %d task/kstack invalid or colliding\n", i + 1);
            ok = 0;
        }
        for (j = i + 1; j < 3; j++)
        {
            if (pgd[i] == pgd[j])
            {
                printf("  [FAIL] child %d/%d share PGD\n", i + 1, j + 1);
                ok = 0;
            }
        }
    }

    must_stats(&s1);
    if (ok &&
        (s1.wait_attempts - s0.wait_attempts != 3 ||
         s1.waiter_returns - s0.waiter_returns != 3 ||
         s1.active_waiters != 0))
    {
        printf("  [FAIL] multiproc counters\n");
        ok = 0;
    }

    printf("RESULT: %s\n", ok ? "PASS" : "FAIL");
    return ok;
}

struct cpu_demo_arg
{
    pid_t tid;
    atomic_int ready;
    atomic_int stop_busy;
    long ret;
};

static int read_tid_jiffies(pid_t tid, unsigned long long *out_jif)
{
    char path[96], buf[512];
    FILE *fp;
    unsigned long ut = 0, st = 0;
    char *rparen, *tok;
    int field, n;

    snprintf(path, sizeof(path), "/proc/self/task/%d/stat", (int)tid);
    fp = fopen(path, "r");
    if (!fp)
        return -1;
    if (!fgets(buf, sizeof(buf), fp))
    {
        fclose(fp);
        return -1;
    }
    fclose(fp);
    rparen = strrchr(buf, ')');
    if (!rparen)
        return -1;
    tok = rparen + 2;
    field = 3;
    while (tok && *tok && field < 14)
    {
        tok = strchr(tok, ' ');
        if (!tok)
            return -1;
        tok++;
        field++;
    }
    n = sscanf(tok, "%lu %lu", &ut, &st);
    if (n != 2)
        return -1;
    *out_jif = (unsigned long long)ut + (unsigned long long)st;
    return 0;
}

static void *cpu_busy_thread(void *arg)
{
    struct cpu_demo_arg *a = arg;

    a->tid = my_gettid();
    atomic_store_explicit(&a->ready, 1, memory_order_release);
    while (atomic_load_explicit(&a->stop_busy, memory_order_acquire) == 0)
    {
    }
    return NULL;
}

static void *cpu_wq_thread(void *arg)
{
    struct cpu_demo_arg *a = arg;

    a->tid = my_gettid();
    atomic_store_explicit(&a->ready, 1, memory_order_release);
    a->ret = sys_enter(CPU_APPENDIX_QUEUE);
    return NULL;
}

static void run_cpu_appendix_info_only(void)
{
    pthread_t th_busy, th_wq;
    struct cpu_demo_arg busy, wq;
    unsigned long long b0 = 0, b1 = 0, w0 = 0, w1 = 0;
    double t0, t1, elapsed, busy_pct, wq_pct;
    long hz;

    /* Bound hang if enter never returns (main already alarm(0)'d). */
    alarm(15);

    memset(&busy, 0, sizeof(busy));
    memset(&wq, 0, sizeof(wq));
    atomic_store(&busy.ready, 0);
    atomic_store(&busy.stop_busy, 0);
    atomic_store(&wq.ready, 0);

    printf("\n[Appendix][INFO] Busy-wait vs wait-queue CPU (~%ds)\n",
           CPU_APPENDIX_SEC);
    (void)sys_clean(CPU_APPENDIX_QUEUE);
    if (pthread_create(&th_busy, NULL, cpu_busy_thread, &busy) != 0 ||
        pthread_create(&th_wq, NULL, cpu_wq_thread, &wq) != 0)
    {
        atomic_store(&busy.stop_busy, 1);
        printf("  skip: pthread failed\n");
        alarm(0);
        return;
    }
    while (!atomic_load(&busy.ready) || !atomic_load(&wq.ready))
        usleep(1000);
    usleep(200 * 1000);

    (void)read_tid_jiffies(busy.tid, &b0);
    (void)read_tid_jiffies(wq.tid, &w0);
    t0 = now_sec();
    printf("  busy_tid=%d st=%c | wq_tid=%d st=%c\n",
           (int)busy.tid, read_state(getpid(), busy.tid),
           (int)wq.tid, read_state(getpid(), wq.tid));
    sleep(CPU_APPENDIX_SEC);
    t1 = now_sec();
    (void)read_tid_jiffies(busy.tid, &b1);
    (void)read_tid_jiffies(wq.tid, &w1);

    elapsed = t1 - t0;
    if (elapsed < 0.001)
        elapsed = 0.001;
    hz = sysconf(_SC_CLK_TCK);
    if (hz <= 0)
        hz = 100;
    busy_pct = 100.0 * ((double)(b1 - b0) / (double)hz) / elapsed;
    wq_pct = 100.0 * ((double)(w1 - w0) / (double)hz) / elapsed;
    printf("  ~%.1fs CPU: busy≈%.1f%%  wait-queue≈%.1f%%\n",
           elapsed, busy_pct, wq_pct);

    (void)sys_clean(CPU_APPENDIX_QUEUE);
    atomic_store(&busy.stop_busy, 1);
    pthread_join(th_busy, NULL);
    pthread_join(th_wq, NULL);
    alarm(0);
}

static void on_alarm(int sig)
{
    static const char msg[] = "\nFATAL: watchdog\n";
    ssize_t w;

    (void)sig;
    w = write(STDERR_FILENO, msg, sizeof(msg) - 1);
    (void)w;
    _exit(1);
}

static int preflight(void)
{
    struct my_queue_stats st;
    struct grp g;
    double dl;
    long nr = -2;

    printf("NR: stats=%d enter=%d clean=%d kinfo=%d\n",
           NR_GET_STATS, NR_ENTER, NR_CLEAN, NR_KINFO);
    printf("Legend: TID TGID Q St ret | Task=task_struct* | PGD | KStack\n");
    printf("Same process -> same TGID+PGD; different TID+Task+KStack\n");
    printf("RESULT / FINAL are scored; State S/R is observational only\n");

    if (get_stats(&st) != 0)
    {
        fprintf(stderr, "FATAL: stats failed: %s\n", strerror(errno));
        return 0;
    }
    if (st.version != MY_QUEUE_STATS_VERSION || st.size != sizeof(st))
    {
        fprintf(stderr, "FATAL: ABI mismatch\n");
        return 0;
    }
    if (st.tid != (unsigned)my_gettid() || st.tgid != (unsigned)getpid())
    {
        fprintf(stderr, "FATAL: tid/tgid mismatch\n");
        return 0;
    }
    if (!ensure_idle("preflight"))
        return 0;
    if (!get_kinfo(&g_self) ||
        (pid_t)g_self.pid != my_gettid() ||
        !check_kinfo_pointers(&g_self))
    {
        fprintf(stderr, "FATAL: kinfo incomplete or invalid kernel pointers\n");
        return 0;
    }
    printf("[Main] TID=%lu TGID=%lu Task=%p PGD=%p KStack=%p\n",
           g_self.pid, g_self.tgid,
           g_self.process_descriptor_address,
           g_self.pgd_table_address,
           g_self.kernel_mode_stack_address);

    if (!grp_start(&g, 1, 0, 3) || !all_ready(&g))
    {
        grp_stop(&g, 1);
        fprintf(stderr, "FATAL: probe failed\n");
        return 0;
    }

    if (!wait_active(0, 0, 1, T(TIMEOUT_SEC)))
    {
        grp_stop(&g, 1);
        fprintf(stderr, "FATAL: probe not active on queue 3\n");
        return 0;
    }

    nr = -2;
    dl = now_sec() + T(TIMEOUT_SEC);
    while (now_sec() < dl)
    {
        if (read_state(getpid(), g.t[0].tid) == 'S')
        {
            nr = read_sysnr(getpid(), g.t[0].tid);
            if (nr == NR_ENTER)
                break;
        }
        usleep(POLL_US);
    }
    g_use_sysproc = (nr == NR_ENTER);

    (void)sys_clean(3);
    if (!wait_flag(&g.t[0].done, T(TIMEOUT_SEC)))
    {
        grp_stop(&g, 1);
        fprintf(stderr, "FATAL: probe did not wake\n");
        return 0;
    }
    grp_stop(&g, 0);
    return 1;
}

static int run_suite(void)
{
    int pass = 1;

    pass &= phase_invalid();
    pass &= phase_isolation();
    pass &= phase_broadcast();
    pass &= phase_sticky();
    pass &= phase_multiproc();
    return pass;
}

int main(int argc, char **argv)
{
    int repeat = 1, it, failed = 0;
    const char *e;
    struct sigaction sa;

    setvbuf(stdout, NULL, _IOLBF, 0);
    if ((e = getenv("WQ_TIMEOUT_SCALE")) && atof(e) > 0)
        g_scale = atof(e);
    if (argc > 1 && atoi(argv[1]) > 0)
        repeat = atoi(argv[1]);

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_alarm;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGALRM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    printf("================================================================\n");
    printf(" 2026 Linux Project 2 Verifier\n");
    printf("================================================================\n");

    if (!acquire_lock())
        return 2;
    if (!preflight())
    {
        release_lock();
        return 2;
    }

    for (it = 1; it <= repeat; it++)
    {
        int pass;

        if (repeat > 1)
            printf("\n---- iteration %d/%d ----\n", it, repeat);
        alarm((unsigned)(T(180) < 60 ? 60 : T(180)));
        pass = run_suite();
        alarm(0);
        if (!pass)
            failed++;
    }

    printf("\n================================================================\n");
    if (repeat > 1)
        printf(" FINAL: %s  (%d/%d)\n",
               failed ? "FAIL" : "PASS", repeat - failed, repeat);
    else
        printf(" FINAL: %s\n", failed ? "FAIL" : "PASS");
    printf("================================================================\n");

    if (getenv("WQ_CPU_APPENDIX") && atoi(getenv("WQ_CPU_APPENDIX")) > 0)
        run_cpu_appendix_info_only();

    release_lock();
    return failed ? 1 : 0;
}
