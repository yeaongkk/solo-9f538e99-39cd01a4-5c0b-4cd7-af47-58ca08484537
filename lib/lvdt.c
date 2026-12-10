/*
 * lvdt.c - single-shot tracking core (grid-library).
 *
 * The library exports exactly one entry point, lvdt_tick().  There is no
 * query and no reset entry point.  The live pair (p,v), the fault latch and
 * everything else that changes live in a page that is part of the library's
 * own writable segment: the page is placed in .bss and, at load time, that
 * one page is remapped MAP_SHARED over the backing store named by the
 * LVDT_STATE environment variable.  Consequences:
 *
 *   - the state really is "the library's writable area"; an external tool
 *     can count how many bytes of that page differ from the pristine
 *     (all-zero) initial image;
 *   - dlclose()/dlopen() and a full process restart keep the state, because
 *     the backing store is the source of truth;
 *   - loading never writes to the page, so a reload cannot perturb it.
 *
 * Page layout, little-endian, initial image all zero:
 *     offset 0   int64  p
 *     offset 8   int64  v
 *     offset 16  int64  latched
 *     offset 24  int64  reserved (kept zero)
 *
 * tick(x): e = |x - p - v|;
 *          e <= 10 -> v = x - p; p = x; return (p,v)
 *          e >  10 -> latched = 1; return fault
 *
 * Inputs are the raw int64 tick value; range validation is the caller's
 * job (the tracking core only defines the 1e5-scale working range).
 */
#include "lvdt.h"

#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

#define STATE_ENV  "LVDT_STATE"
#define STATE_SIZE 4096UL
#define STATE_SEC  ".bss.lvdt_state"

/* One whole page of the library's writable segment.  aligned(4096) makes
 * the loader give the page its own mapping, so MAP_FIXED at &page cannot
 * clobber anything else. */
__attribute__((aligned(STATE_SIZE), section(STATE_SEC), used))
static unsigned char g_state_page[STATE_SIZE];

static volatile int64_t *state_latch(void)
{
    return (volatile int64_t *)(g_state_page + 16);
}

static void state_open(void)
{
    const char *path = getenv(STATE_ENV);
    void *m;
    int fd;

    if (path == NULL || path[0] == '\0')
        return;                 /* .bss is already zero: initial state */
    if (state_latch() != 0) {   /* a previous load mapped the page */
        /* The mapping belongs to this load; constructor runs once. */
    }

    fd = open(path, O_RDWR | O_CREAT, 0600);
    if (fd < 0)
        return;
    if (ftruncate(fd, (off_t)STATE_SIZE) != 0) {
        close(fd);
        return;
    }
    m = mmap((void *)g_state_page, STATE_SIZE, PROT_READ | PROT_WRITE,
             MAP_SHARED | MAP_FIXED, fd, 0);
    close(fd);                  /* mapping keeps the store alive */
    (void)m;
}

__attribute__((constructor))
static void lvdt_init(void)
{
    state_open();
}

int lvdt_tick(int64_t x, lvdt_pair *out)
{
    volatile int64_t *st = (volatile int64_t *)g_state_page;
    int64_t p, v, e, nv;

    if (out == NULL)
        return LVDT_ERR_INPUT;

    p = st[0];
    v = st[1];

    if (st[2]) {                /* latched: report the frozen pair */
        out->p = p;
        out->v = v;
        out->latched = 1;
        return LVDT_ERR_FAULT;
    }

    e = x - p - v;
    if (e < 0)
        e = -e;
    if (e > LVDT_LIMIT) {
        st[2] = 1;
        out->p = p;
        out->v = v;
        out->latched = 1;
        return LVDT_ERR_FAULT;
    }

    nv = x - p;
    st[1] = nv;
    st[0] = x;
    out->p = x;
    out->v = nv;
    out->latched = 0;
    return LVDT_ERR_OK;
}
