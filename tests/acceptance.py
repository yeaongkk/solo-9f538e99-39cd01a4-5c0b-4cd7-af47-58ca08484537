#!/usr/bin/env python3
"""Acceptance checks for the tracker desk.

Builds the library and worker out-of-tree into a private temp dir, starts the
desk against a private data dir, and drives the documented scenario plus
solver brute-force cross-checks and input rejection.

Usage:  python3 tests/acceptance.py [--root DIR] [--keep]
        (default root: mktemp -d /tmp/solo-check.XXXXXXXX)
"""
import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT = os.path.dirname(HERE)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def http(method, url, body=None, timeout=3.0):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())


class Fail(Exception):
    pass


def check(cond, msg, extra=None):
    if not cond:
        raise Fail(msg + ("" if extra is None else " :: %r" % (extra,)))


def build(root):
    b = os.path.join(root, "build")
    os.makedirs(b, exist_ok=True)
    subprocess.run(["gcc", "-O2", "-g", "-fPIC", "-fvisibility=hidden",
                    "-shared", "-Wl,--version-script=" +
                    os.path.join(PROJECT, "lib", "lvdt.map"),
                    "-Wl,-z,relro", "-Wl,-z,now",
                    "-o", os.path.join(b, "liblvdt.so"),
                    os.path.join(PROJECT, "lib", "lvdt.c")], check=True)
    subprocess.run(["gcc", "-O1", "-g", "-o", os.path.join(b, "lvdt_worker"),
                    os.path.join(PROJECT, "bench", "lvdt_worker.c"), "-ldl"],
                   check=True)
    return b


def copy_desk(root):
    shutil.copytree(os.path.join(PROJECT, "desk"),
                    os.path.join(root, "desk"),
                    ignore=shutil.ignore_patterns("__pycache__"))
    os.makedirs(os.path.join(root, "data"), exist_ok=True)


def readelf_checks(root):
    lib = os.path.join(root, "build", "liblvdt.so")
    out = subprocess.run(["readelf", "-dW", lib], capture_output=True,
                         text=True).stdout
    check("BIND_NOW" in out, "library must be linked BIND_NOW (full RELRO)")
    dyn = subprocess.run(["nm", "-D", "--defined-only", lib],
                         capture_output=True, text=True).stdout.split()
    exported = [t for t in dyn if t not in ("T", "W", "i", "D", "B", "R")]
    symbols = [l.split()[-1] for l in
               subprocess.run(["nm", "-D", "--defined-only", lib],
                              capture_output=True, text=True).stdout.splitlines()]
    check(symbols == ["lvdt_tick"], "library must export only lvdt_tick",
          symbols)


def run_worker(root, mode, ticks=None, state=None):
    cmd = [os.path.join(root, "build", "lvdt_worker"),
           "--lib", os.path.join(root, "build", "liblvdt.so"),
           "--state", state or os.path.join(root, "data", "state.bin"),
           "--mode", mode]
    if ticks is not None:
        cmd += ["--ticks", ",".join(map(str, ticks))]
    p = subprocess.run(cmd, capture_output=True, timeout=5)
    return json.loads(p.stdout.decode())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=None)
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args()
    root = args.root or tempfile.mkdtemp(prefix="solo-check.", dir="/tmp")
    if args.root:
        os.makedirs(root, exist_ok=True)
    port = free_port()
    srv = None
    ok = True
    try:
        build(root)
        copy_desk(root)
        readelf_checks(root)

        # ---- documented K=1 scenario --------------------------------------
        base = "http://127.0.0.1:%d" % port
        env = dict(os.environ, DESK_PORT=str(port), DESK_HOST="127.0.0.1",
                   PYTHONPATH=os.path.join(root, "desk"))
        log = open(os.path.join(root, "desk.log"), "wb")
        srv = subprocess.Popen([sys.executable, "-I",
                                os.path.join(root, "desk", "server.py")],
                               cwd=root, env=env, stdout=log, stderr=log)
        for _ in range(100):
            try:
                if http("GET", base + "/api/health")[0] == 200:
                    break
            except OSError:
                time.sleep(0.05)
        else:
            raise Fail("desk did not come up")

        st, body = http("GET", base + "/api/status")
        check(st == 200 and body["state"] == {"p": 0, "v": 0, "latched": 0},
              "initial state", body)
        check(body["changed_bytes"] == 0, "initial changed bytes", body)

        st, f = http("POST", base + "/api/forensics",
                     {"ticks": [8, 25, 16, 24, 32], "k": 1})
        check(st == 200, "forensics status", f)
        check(f["first_fault"] == 2, "K=1 forensics first fault", f)
        check(f["reload_equal"] is True, "reload keeps state", f)
        check(f["restored"] == {"p": 0, "v": 0, "latched": 0},
              "forensics restores entry state", f)
        check(f["end"] == {"p": 25, "v": 17, "latched": 1}, "end pair", f)
        check(f["changed_bytes"] == 3, "changed bytes after fault", f)

        st, s = http("POST", base + "/api/sign", {"ticks": [8, 25, 16, 24, 32],
                                                  "k": 1})
        check(st == 200 and s["removed"] == [1], "K=1 sign removal", s)
        check(s["e_sum"] == 8, "K=1 e-sum", s)
        check(s["end"] == {"p": 32, "v": 8, "latched": 0}, "K=1 end", s)
        check(s["changed_bytes"] == 2, "K=1 changed bytes", s)

        st, s2 = http("POST", base + "/api/sign",
                      {"ticks": [49, 36, 42, 48], "k": 1})
        check(st == 200 and s2["removed"] == [0], "continuation removal", s2)
        check(s2["e_sum"] == 6, "continuation e-sum", s2)
        check(s2["end"] == {"p": 48, "v": 6, "latched": 0}, "continuation end",
              s2)

        # restart: ledger and live state survive
        srv.terminate()
        srv.wait(timeout=5)
        srv = subprocess.Popen([sys.executable, "-I",
                                os.path.join(root, "desk", "server.py")],
                               cwd=root, env=env, stdout=log, stderr=log)
        for _ in range(100):
            try:
                if http("GET", base + "/api/health")[0] == 200:
                    break
            except OSError:
                time.sleep(0.05)
        st, body = http("GET", base + "/api/status")
        check(body["state"] == {"p": 48, "v": 6, "latched": 0},
              "state after restart", body)
        check(len(body["ledger"]) == 2, "ledger after restart", body)

        st, r = http("POST", base + "/api/reset", {})
        check(st == 200 and r["state"] == {"p": 0, "v": 0, "latched": 0},
              "reset", r)
        st, rej = http("POST", base + "/api/sign",
                       {"ticks": [49, 36, 42, 48], "k": 1})
        check(st == 409 and rej["accepted"] is False, "reset-then-sign rejected",
              rej)
        st, body = http("GET", base + "/api/status")
        check(body["state"] == {"p": 0, "v": 0, "latched": 0},
              "rejection keeps state", body)

        # ---- input validation --------------------------------------------
        for bad in ({"ticks": [], "k": 1},
                    {"ticks": [1] * 129, "k": 1},
                    {"ticks": [100001], "k": 1},
                    {"ticks": [1.5], "k": 1},
                    {"ticks": "1,2", "k": 1},
                    {"ticks": [1], "k": 13},
                    {"ticks": [1], "k": -1}):
            st, r = http("POST", base + "/api/sign", bad)
            check(st == 400, "invalid input rejected", (bad, st, r))

        st, body = http("GET", base + "/api/status")
        check(body["state"] == {"p": 0, "v": 0, "latched": 0},
              "state still initial after rejected sign", body)

        # ---- solver cross-check against brute force ----------------------
        sys.path.insert(0, os.path.join(root, "desk"))
        import itertools
        from solver import solve, NoSolution

        def brute(p0, v0, ticks, k):
            n = len(ticks)
            for r in range(0, min(k, n - 1) + 1):
                cands = []
                for comb in itertools.combinations(range(n), r):
                    cs = set(comb)
                    p, v, es = p0, v0, 0
                    good = True
                    for i in range(n):
                        if i in cs:
                            continue
                        e = abs(ticks[i] - p - v)
                        if e > 10:
                            good = False
                            break
                        es += e
                        v = ticks[i] - p
                        p = ticks[i]
                    if good:
                        cands.append((es, list(comb), p, v))
                if cands:
                    cands.sort(key=lambda t: (t[0], t[1]))
                    es, rem, p, v = cands[0]
                    return rem, es, p, v
            return None

        import random
        random.seed(0)
        for _ in range(1500):
            n = random.randint(1, 7)
            k = random.randint(0, 5)
            ticks = [random.randint(-15, 15) for _ in range(n)]
            p0, v0 = random.randint(-3, 3), random.randint(-3, 3)
            b = brute(p0, v0, ticks, k)
            try:
                s = solve(p0, v0, ticks, k)
                mine = (s["removed"], s["e_sum"], s["end_p"], s["end_v"])
            except NoSolution:
                mine = None
            check(b == mine, "solver matches brute force",
                  (p0, v0, ticks, k, b, mine))

        # ---- replay samples/scenario.json against a fresh desk ------------
        with open(os.path.join(PROJECT, "samples", "scenario.json")) as f:
            scenario = json.load(f)
        for step in scenario["steps"]:
            kind = step["kind"]
            if kind == "forensics":
                st, out = http("POST", base + "/api/forensics",
                               {"ticks": step["ticks"], "k": step["k"]})
                check(st == 200, "scenario forensics", out)
            elif kind == "sign":
                st, out = http("POST", base + "/api/sign",
                               {"ticks": step["ticks"], "k": step["k"]})
                check(st == 200, "scenario sign", out)
            elif kind == "reset":
                st, out = http("POST", base + "/api/reset", {})
                check(st == 200, "scenario reset", out)
            elif kind == "sign_reject":
                st, out = http("POST", base + "/api/sign",
                               {"ticks": step["ticks"], "k": step["k"]})
                check(st == 409, "scenario reject", out)
                st, body = http("GET", base + "/api/status")
                check(body["state"] == step["expect"]["state_after"],
                      "scenario reject keeps state", body)
                continue
            for key, want in step["expect"].items():
                if key == "state_after":
                    continue
                got = out.get(key)
                check(got == want, "scenario %s %s" % (kind, key),
                      {"want": want, "got": got, "out": out})

        print("ACCEPTANCE OK")
    except Fail as exc:
        ok = False
        print("FAIL:", exc)
    finally:
        if srv is not None:
            srv.terminate()
            try:
                srv.wait(timeout=5)
            except subprocess.TimeoutExpired:
                srv.kill()
        if args.keep:
            print("kept:", root)
        else:
            shutil.rmtree(root, ignore_errors=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
