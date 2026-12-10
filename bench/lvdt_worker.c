/*
 * lvdt_worker - out-of-process driver for liblvdt.so.
 *
 * The shipped library exports exactly one symbol (lvdt_tick), has no query
 * and no reset entry point, and keeps its state in a MAP_SHARED page that is
 * part of its own writable segment.  This worker is the only code that ever
 * loads the library; the web desk never links it.  Each worker invocation is
 * a full load/unload cycle from the library's point of view, which is what
 * makes "unload, reopen, state still there" observable.
 *
 * Modes
 *   probe    load, read the state mapping, print state + changed byte count
 *   trace    load, snapshot entry, run ticks, snapshot end, dlclose/dlopen,
 *            snapshot reload; prints per-tick results and the 0-based first
 *            fault tick.  Read-only w.r.t. the caller's state file.
 *   commit   load, run ticks, require every tick to pass, print end state
 *   reload   load, snapshot, dlclose, dlopen, snapshot
 *   reset    zero the state page in place (initial p=0,v=0,latch clear)
 *
 * The state page is located in /proc/self/maps: the rw mapping whose path is
 * the state file.  changed_bytes counts bytes of that page differing from
 * the pristine all-zero image.
 *
 * All output is a single JSON line on stdout.  Nothing else is written there.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <limits.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#define PAGE 4096UL

typedef struct {
    int64_t p;
    int64_t v;
    int32_t latched;
} tick_pair;

typedef int (*tick_fn)(int64_t, tick_pair *);

struct snap {
    int found;
    unsigned long addr;
    unsigned long len;
    int64_t p;
    int64_t v;
    int64_t latched;
    long changed;
    int in_rw;
    unsigned long rw_lo;
    unsigned long rw_hi;
};

static char g_lib_real[PATH_MAX];
static char g_state_real[PATH_MAX];
static unsigned long g_rw_lo, g_rw_hi;
static int g_rw_seen;

static int realpath_ok(const char *in, char *out)
{
    return realpath(in, out) != NULL;
}

static int phdr_cb(struct dl_phdr_info *info, size_t size, void *data)
{
    char p[PATH_MAX];
    (void)size;
    (void)data;
    if (info->dlpi_name == NULL || info->dlpi_name[0] == '\0')
        return 0;
    if (!realpath_ok(info->dlpi_name, p) || strcmp(p, g_lib_real) != 0)
        return 0;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        unsigned long lo, hi;
        if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_W))
            continue;
        lo = (unsigned long)(info->dlpi_addr + ph->p_vaddr);
        hi = lo + (unsigned long)ph->p_memsz;
        if (!g_rw_seen || lo < g_rw_lo)
            g_rw_lo = lo;
        if (!g_rw_seen || hi > g_rw_hi)
            g_rw_hi = hi;
        g_rw_seen = 1;
    }
    return 0;
}

static int find_state_map(unsigned long *start, unsigned long *len)
{
    FILE *f = fopen("/proc/self/maps", "r");
    char line[4096];
    int found = 0;

    if (!f)
        return 0;
    while (fgets(line, sizeof line, f)) {
        unsigned long a, b, off, ino;
        char perms[8], dev[16], path[PATH_MAX];
        int n = sscanf(line, "%lx-%lx %7s %lx %15s %lu %4095[^\n]",
                       &a, &b, perms, &off, dev, &ino, path);
        if (n < 7)
            continue;
        while (path[0] == ' ')
            memmove(path, path + 1, strlen(path));
        if (perms[0] != 'r' || perms[1] != 'w')
            continue;
        if (strcmp(path, g_state_real) != 0)
            continue;
        *start = a;
        *len = b - a;
        found = 1;
        break;
    }
    fclose(f);
    return found;
}

static void snap(struct snap *s)
{
    unsigned long start = 0, len = 0;
    unsigned char buf[PAGE];
    size_t n;

    memset(s, 0, sizeof *s);
    if (!find_state_map(&start, &len))
        return;
    s->found = 1;
    s->addr = start;
    s->len = len;
    n = len < PAGE ? len : PAGE;
    memcpy(buf, (const void *)start, n);
    memcpy(&s->p, buf + 0, 8);
    memcpy(&s->v, buf + 8, 8);
    memcpy(&s->latched, buf + 16, 8);
    for (size_t i = 0; i < n; i++)
        if (buf[i] != 0)
            s->changed++;
    g_rw_seen = 0;
    g_rw_lo = g_rw_hi = 0;
    dl_iterate_phdr(phdr_cb, NULL);
    s->rw_lo = g_rw_lo;
    s->rw_hi = g_rw_hi;
    s->in_rw = g_rw_seen && start >= g_rw_lo && start + n <= g_rw_hi;
}

static void print_snap(const struct snap *s)
{
    printf("{\"p\":%lld,\"v\":%lld,\"latched\":%lld,\"changed_bytes\":%ld,"
           "\"state_area_bytes\":%lu,\"writable_bytes\":%lu,"
           "\"page\":%lu,\"in_rw_segment\":%s,"
           "\"rw_lo\":%lu,\"rw_hi\":%lu}",
           (long long)s->p, (long long)s->v, (long long)s->latched,
           s->changed, s->len, s->rw_hi - s->rw_lo,
           s->addr, s->in_rw ? "true" : "false", s->rw_lo, s->rw_hi);
}

static int ensure_state_file(void)
{
    struct stat st;
    int fd = open(g_state_real, O_RDWR | O_CREAT, 0600);
    if (fd < 0)
        return -1;
    if (fstat(fd, &st) != 0) {
        close(fd);
        return -1;
    }
    if (st.st_size < (off_t)PAGE) {
        if (ftruncate(fd, (off_t)PAGE) != 0) {
            close(fd);
            return -1;
        }
    }
    close(fd);
    return 0;
}

static void *open_lib(void)
{
    void *h = dlopen(g_lib_real, RTLD_NOW | RTLD_LOCAL);
    if (!h) {
        fprintf(stderr, "dlopen: %s\n", dlerror());
        printf("{\"error\":\"dlopen\"}\n");
        exit(3);
    }
    return h;
}

static tick_fn get_tick(void *h)
{
    tick_fn fn = (tick_fn)dlsym(h, "lvdt_tick");
    if (!fn) {
        fprintf(stderr, "dlsym: %s\n", dlerror());
        printf("{\"error\":\"dlsym\"}\n");
        exit(3);
    }
    return fn;
}

static int parse_ticks(const char *s, int64_t *out, int max)
{
    int n = 0;
    const char *p = s;

    if (s == NULL || *s == '\0')
        return 0;
    while (*p) {
        char *end;
        long long val;
        if (n == max)
            return -1;
        val = strtoll(p, &end, 10);
        if (end == p)
            return -1;
        out[n++] = val;
        p = end;
        if (*p == ',')
            p++;
        else if (*p != '\0')
            return -1;
    }
    return n;
}

static int mode_probe(void)
{
    void *h = open_lib();
    struct snap s;
    (void)get_tick(h);
    snap(&s);
    print_snap(&s);
    printf("\n");
    return 0;
}

static int mode_reset(void)
{
    int fd = open(g_state_real, O_RDWR | O_CREAT, 0600);
    unsigned char *m;

    if (fd < 0 || ftruncate(fd, (off_t)PAGE) != 0) {
        printf("{\"error\":\"reset\"}\n");
        return 3;
    }
    m = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (m == MAP_FAILED) {
        printf("{\"error\":\"reset-mmap\"}\n");
        return 3;
    }
    memset(m, 0, PAGE);
    msync(m, PAGE, MS_SYNC);
    munmap(m, PAGE);
    printf("{\"p\":0,\"v\":0,\"latched\":0,\"changed_bytes\":0}\n");
    return 0;
}

static int mode_reload(void)
{
    void *h = open_lib();
    struct snap before, after;
    int64_t bp, bv, bl;

    (void)get_tick(h);
    snap(&before);
    bp = before.p;
    bv = before.v;
    bl = before.latched;
    dlclose(h);
    h = open_lib();
    (void)get_tick(h);
    snap(&after);
    printf("{\"before\":");
    print_snap(&before);
    printf(",\"after\":");
    print_snap(&after);
    printf(",\"equal\":%s}\n",
           (before.found && after.found && bp == after.p &&
            bv == after.v && bl == after.latched) ? "true" : "false");
    return 0;
}

/* trace/commit share the ticking loop; commit requires all ticks to pass. */
static int mode_ticks(int64_t *ticks, int n, int commit)
{
    void *h = open_lib();
    tick_fn tick = get_tick(h);
    struct snap entry, end, reloaded;
    tick_pair pr;
    int64_t cur_p, cur_v, end_p, end_v, rl_p, rl_v;
    int cur_l, end_l, rl_l, first = -1;

    snap(&entry);
    cur_p = entry.p;
    cur_v = entry.v;
    cur_l = (int)entry.latched;

    if (commit)
        printf("{\"ok\":true,");
    else
        printf("{");
    printf("\"entry\":");
    print_snap(&entry);

    if (!commit)
        printf(",\"results\":[");
    for (int i = 0; i < n; i++) {
        int rc;
        long long e = -1;
        int have_e = 0;

        if (!cur_l) {
            long long d = ticks[i] - cur_p - cur_v;
            if (d < 0)
                d = -d;
            e = d;
            have_e = 1;
        }
        rc = tick(ticks[i], &pr);
        if (commit && rc != 0) {
            printf("],\"failed_at\":%d}\n", i);
            return 2;
        }
        if (rc != 0 && first < 0)
            first = i;
        cur_p = pr.p;
        cur_v = pr.v;
        cur_l = (int)pr.latched;
        if (!commit) {
            printf("%s{\"i\":%d,\"x\":%lld,\"e\":", i ? "," : "", i,
                   (long long)ticks[i]);
            if (have_e)
                printf("%lld", e);
            else
                printf("null");
            printf(",\"rc\":%d,\"p\":%lld,\"v\":%lld,\"latched\":%d}",
                   rc, (long long)pr.p, (long long)pr.v,
                   (int)pr.latched);
        }
    }
    snap(&end);

    if (commit) {
        printf(",\"end\":");
        print_snap(&end);
        printf(",\"all_passed\":%s}\n", first < 0 ? "true" : "false");
        return first < 0 ? 0 : 2;
    }

    end_p = end.p;
    end_v = end.v;
    end_l = (int)end.latched;
    dlclose(h);
    h = open_lib();
    (void)get_tick(h);
    snap(&reloaded);
    rl_p = reloaded.p;
    rl_v = reloaded.v;
    rl_l = (int)reloaded.latched;

    printf("],\"first_fault\":");
    if (first < 0)
        printf("null");
    else
        printf("%d", first);
    printf(",\"end\":");
    print_snap(&end);
    printf(",\"reload\":");
    print_snap(&reloaded);
    printf(",\"reload_equal\":%s}\n",
           (end_p == rl_p && end_v == rl_v && end_l == rl_l)
               ? "true" : "false");
    return 0;
}

static void limit_resources(void)
{
    struct rlimit rl;
    rl.rlim_cur = rl.rlim_max = 64UL * 1024 * 1024;
    setrlimit(RLIMIT_AS, &rl);
    rl.rlim_cur = 1;
    rl.rlim_max = 2;
    setrlimit(RLIMIT_CPU, &rl);
}

int main(int argc, char **argv)
{
    const char *lib = NULL, *state = NULL, *mode = NULL, *ticks_s = NULL;
    int64_t ticks[1024];
    int nticks = 0;

    limit_resources();
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--lib") == 0 && i + 1 < argc)
            lib = argv[++i];
        else if (strcmp(argv[i], "--state") == 0 && i + 1 < argc)
            state = argv[++i];
        else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc)
            mode = argv[++i];
        else if (strcmp(argv[i], "--ticks") == 0 && i + 1 < argc)
            ticks_s = argv[++i];
        else {
            fprintf(stderr, "unknown argument %s\n", argv[i]);
            return 2;
        }
    }
    if (!lib || !state || !mode) {
        fprintf(stderr, "usage: %s --lib L --state S --mode M [--ticks T]\n",
                argv[0]);
        return 2;
    }
    if (!realpath_ok(lib, g_lib_real)) {
        perror("lib realpath");
        return 2;
    }
    if (!realpath_ok(state, g_state_real)) {
        perror("state realpath");
        return 2;
    }
    if (ensure_state_file() != 0) {
        printf("{\"error\":\"state-file\"}\n");
        return 3;
    }
    if (setenv("LVDT_STATE", g_state_real, 1) != 0) {
        perror("setenv");
        return 2;
    }

    if (strcmp(mode, "probe") == 0)
        return mode_probe();
    if (strcmp(mode, "reset") == 0)
        return mode_reset();
    if (strcmp(mode, "reload") == 0)
        return mode_reload();
    if (strcmp(mode, "trace") == 0 || strcmp(mode, "commit") == 0) {
        nticks = parse_ticks(ticks_s, ticks, 1024);
        if (nticks < 0) {
            printf("{\"error\":\"bad-ticks\"}\n");
            return 2;
        }
        return mode_ticks(ticks, nticks, strcmp(mode, "commit") == 0);
    }
    fprintf(stderr, "unknown mode %s\n", mode);
    return 2;
}
