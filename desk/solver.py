#!/usr/bin/env python3
"""Signing solver: choose ticks to drop so the retained sequence runs without
ever tripping the tracker's |e|<=10 rule.

Model.  With entry pair (p0, v0) define virtual values y[-1] = p0 - v0 and
y[0] = p0.  Accepting tick values y[1], y[2], ... in order is fault-free iff
for every accepted y[k]

    e[k] = |y[k] - 2*y[k-1] + y[k-2]| <= 10

(the library's e = |x - p - v| with p=y[k-1], v=y[k-1]-y[k-2]).  The order of
preference for a signing solution is:

    1. fewest removed ticks,
    2. smallest retained e-sum,
    3. lexicographically smallest ascending removal-index list.

and at least one tick must be retained.

Why the DP is small.  With a deletion budget of at most K <= 12 out of at
most 128 ticks, the last accepted tick is at most K positions behind the
current scan point, and the one before that at most K further back.  So at
any position only O(K^2) (previous, last) value pairs are reachable, and each
is pruned once its removal count exceeds the budget.
"""

from functools import lru_cache

MAX_DELETIONS = 12
INF = 10 ** 9


class NoSolution(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _better(x, y):
    """True if (count, e_sum) x is better than y (either may be None)."""
    if x is None:
        return False
    if y is None:
        return True
    return x < y


def solve(entry_p, entry_v, ticks, k):
    """Return dict with removed indices, kept indices, e-sum, end pair.

    Raises NoSolution when no fault-free deletion set of size <= k exists
    that leaves at least one tick.
    """
    n = len(ticks)
    if n == 0:
        raise NoSolution("empty")
    if k < 0:
        raise NoSolution("bad-k")
    limit = min(k, n - 1)
    if limit < 0:
        raise NoSolution("no-tick-left")

    arr = tuple(ticks)
    start = (entry_p - entry_v, entry_p)

    @lru_cache(maxsize=None)
    def suffix(pos, a, b):
        """Best (removed_count, e_sum) for arr[pos:] given previous two
        accepted values a, b; None when unreachable within the budget."""
        if pos == n:
            return (0, 0)
        best = None
        # Drop arr[pos].
        rest = suffix(pos + 1, a, b)
        if rest is not None and rest[0] + 1 <= limit:
            cand = (rest[0] + 1, rest[1])
            if _better(cand, best):
                best = cand
        # Keep arr[pos], if it does not fault.
        e = abs(arr[pos] - 2 * b + a)
        if e <= 10:
            rest = suffix(pos + 1, b, arr[pos])
            if rest is not None:
                cand = (rest[0], rest[1] + e)
                if _better(cand, best):
                    best = cand
        return best

    optimum = suffix(0, start[0], start[1])
    if optimum is None:
        raise NoSolution("no-solution")
    r_count, r_esum = optimum
    if r_count >= n:
        raise NoSolution("no-tick-left")
    if r_count > limit:
        raise NoSolution("no-solution")

    # Greedy reconstruction: scan left to right, delete the current tick
    # whenever that still allows reaching the exact optimum (deletions left,
    # e-sum left); otherwise the tick is forced to be kept.
    removed = []
    pos = 0
    a, b = start
    cnt, esum = r_count, r_esum
    while pos < n:
        if cnt > 0 and suffix(pos + 1, a, b) == (cnt - 1, esum):
            removed.append(pos)
            cnt -= 1
            pos += 1
            continue
        e = abs(arr[pos] - 2 * b + a)
        if e <= 10 and suffix(pos + 1, b, arr[pos]) == (cnt, esum - e):
            a, b = b, arr[pos]
            esum -= e
            pos += 1
            continue
        raise NoSolution("reconstruct")

    removed_set = set(removed)
    kept = [i for i in range(n) if i not in removed_set]

    # Verify the retained sequence, and compute the e-sum the same way the
    # library does (so the ledger cannot disagree with the device).
    p, v = entry_p, entry_v
    e_sum = 0
    for i in kept:
        e = abs(arr[i] - p - v)
        if e > 10:
            raise NoSolution("inconsistent")
        e_sum += e
        v = arr[i] - p
        p = arr[i]
    if e_sum != r_esum:
        raise NoSolution("inconsistent-esum")
    if not kept:
        raise NoSolution("no-tick-left")

    return {
        "removed": removed,
        "removed_count": len(removed),
        "kept": kept,
        "e_sum": e_sum,
        "end_p": p,
        "end_v": v,
    }


def simulate(entry_p, entry_v, ticks):
    """Plain simulation used to cross-check forensics: per-tick e, rc, pair.

    The library latches on the first fault, so later ticks report rc=1 with
    the frozen pair and e=None (e was not evaluated again).
    """
    p, v = entry_p, entry_v
    latched = False
    results = []
    first = None
    for i, x in enumerate(ticks):
        if latched:
            results.append({"i": i, "x": x, "e": None, "rc": 1,
                            "p": p, "v": v, "latched": 1})
            continue
        e = abs(x - p - v)
        if e > 10:
            latched = True
            results.append({"i": i, "x": x, "e": e, "rc": 1,
                            "p": p, "v": v, "latched": 1})
            if first is None:
                first = i
            continue
        v = x - p
        p = x
        results.append({"i": i, "x": x, "e": e, "rc": 0,
                        "p": p, "v": v, "latched": 0})
    return {"results": results, "first_fault": first,
            "end": {"p": p, "v": v, "latched": 1 if latched else 0}}
