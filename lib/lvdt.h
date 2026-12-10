/*
 * lvdt.h - single-shot tracking core (harness "grid library").
 *
 * State invariant: p,v live in the writable area of the loaded library.
 * tick(): e = |x - p - v|; if e <= 10 -> v = x - p; p = x; return (p,v);
 *         otherwise the core latches a fault and returns an error.
 */
#ifndef LVDT_H
#define LVDT_H

#include <stdint.h>

#define LVDT_LIMIT 10
#define LVDT_ERR_OK 0
#define LVDT_ERR_FAULT 1
#define LVDT_ERR_INPUT 2

typedef struct {
    int64_t p;
    int64_t v;
    int     latched;
} lvdt_pair;

/* Single tick. Returns LVDT_ERR_OK on success, LVDT_ERR_FAULT if |e|>10. */
#if defined(__GNUC__)
__attribute__((visibility("default")))
#endif
int lvdt_tick(int64_t x, lvdt_pair *out);

#endif
