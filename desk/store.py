"""State store and signing engine for the tracker desk.

All interaction with the shipped library goes through the compiled worker
(bench/lvdt_worker.c).  The worker is a fresh process per call, so every
observation - forensics, commit, reload probe - is also an unload/reopen
cycle.  The web process itself never links the library.
"""

import fcntl
import json
import os
import shutil
import subprocess
import tempfile
import time

from solver import NoSolution, solve

MAX_TICKS = 128
MAX_X = 100_000
MAX_K = 12
WORKER_TIMEOUT = 0.3          # per worker call; sign makes <=3 -> <1s total
MAX_OUTPUT = 1 << 20


class BadInput(Exception):
    pass


class Rejected(Exception):
    def __init__(self, reason, detail=None):
        super().__init__(reason)
        self.reason = reason
        self.detail = detail or {}


def parse_ticks(raw):
    if not isinstance(raw, list):
        raise BadInput("ticks must be a list of integers")
    if not 1 <= len(raw) <= MAX_TICKS:
        raise BadInput("need 1..128 ticks")
    out = []
    for v in raw:
        if isinstance(v, bool) or not isinstance(v, int):
            raise BadInput("tick values must be integers")
        if abs(v) > MAX_X:
            raise BadInput("|x| must be <= 100000")
        out.append(v)
    return out


def parse_k(raw):
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise BadInput("K must be an integer")
    if not 0 <= raw <= MAX_K:
        raise BadInput("K must be in [0,12]")
    return raw


class Desk:
    def __init__(self, root):
        self.root = os.path.abspath(root)
        self.lib = os.environ.get(
            "LVDT_LIB", os.path.join(self.root, "build", "liblvdt.so"))
        self.worker = os.environ.get(
            "LVDT_WORKER", os.path.join(self.root, "build", "lvdt_worker"))
        self.data = os.path.join(self.root, "data")
        self.state = os.path.join(self.data, "state.bin")
        self.ledger_path = os.path.join(self.data, "ledger.json")
        self.lock_path = os.path.join(self.data, "desk.lock")
        os.makedirs(self.data, exist_ok=True)
        for p in (self.state,):
            if not os.path.exists(p):
                with open(p, "wb") as f:
                    f.truncate(4096)
        if not os.path.exists(self.ledger_path):
            self._write_ledger({"version": 1, "entries": []})

    # ---------- worker plumbing ----------

    def _run(self, mode, state_path, ticks=None):
        cmd = [self.worker, "--lib", self.lib, "--state", state_path,
               "--mode", mode]
        if ticks is not None:
            cmd += ["--ticks", ",".join(str(t) for t in ticks)]
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=WORKER_TIMEOUT,
                                  env={"PATH": "/usr/bin:/bin"})
        except subprocess.TimeoutExpired:
            raise Rejected("timeout")
        out = proc.stdout[:MAX_OUTPUT].decode("utf-8", "replace").strip()
        if proc.returncode not in (0, 2):
            raise Rejected("worker-error",
                           {"rc": proc.returncode,
                            "stderr": proc.stderr.decode("utf-8", "replace")[-500:]})
        try:
            return json.loads(out), proc.returncode
        except json.JSONDecodeError:
            raise Rejected("worker-output", {"raw": out[:500]})

    # ---------- ledger ----------

    def _read_ledger(self):
        try:
            with open(self.ledger_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            return {"version": 1, "entries": []}

    def _write_ledger(self, obj):
        tmp = self.ledger_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=1, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.ledger_path)

    # ---------- locking ----------

    class _Lock:
        def __init__(self, path):
            self.path = path
            self.fd = -1

        def __enter__(self):
            self.fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
            fcntl.flock(self.fd, fcntl.LOCK_EX)
            return self

        def __exit__(self, *exc):
            fcntl.flock(self.fd, fcntl.LOCK_UN)
            os.close(self.fd)
            return False

    # ---------- observations ----------

    def probe(self, state_path=None):
        data, _ = self._run("probe", state_path or self.state)
        return data

    def status(self):
        with self._Lock(self.lock_path):
            st = self.probe()
            ledger = self._read_ledger()
        return {
            "state": {k: st[k] for k in ("p", "v", "latched")},
            "changed_bytes": st["changed_bytes"],
            "writable_bytes": st["writable_bytes"],
            "state_area_bytes": st["state_area_bytes"],
            "ledger": ledger["entries"],
        }

    def forensics(self, raw_ticks, raw_k):
        ticks = parse_ticks(raw_ticks)
        k = parse_k(raw_k)
        with self._Lock(self.lock_path):
            # Private copy: the run must not disturb the desk's entry state.
            fd, copy = tempfile.mkstemp(prefix="forensic.", dir=self.data)
            os.close(fd)
            try:
                shutil.copyfile(self.state, copy)
                trace, _ = self._run("trace", copy, ticks)
            finally:
                os.unlink(copy)
            entry = {"p": trace["entry"]["p"], "v": trace["entry"]["v"],
                     "latched": trace["entry"]["latched"]}
            restored = self.probe()
        return {
            "entry": entry,
            "ticks": ticks,
            "k": k,
            "results": trace["results"],
            "first_fault": trace["first_fault"],
            "end": {k2: trace["end"][k2] for k2 in ("p", "v", "latched")},
            "changed_bytes": trace["end"]["changed_bytes"],
            "reload": {k2: trace["reload"][k2]
                       for k2 in ("p", "v", "latched", "changed_bytes")},
            "reload_equal": trace["reload_equal"],
            "restored": {"p": restored["p"], "v": restored["v"],
                         "latched": restored["latched"]},
            "restored_ok": (restored["p"] == entry["p"] and
                            restored["v"] == entry["v"] and
                            restored["latched"] == entry["latched"]),
        }

    # ---------- signing ----------

    def sign(self, raw_ticks, raw_k):
        ticks = parse_ticks(raw_ticks)
        k = parse_k(raw_k)
        with self._Lock(self.lock_path):
            entry = self.probe()
            if entry["latched"]:
                raise Rejected("latched", {"state": entry})
            try:
                sol = solve(entry["p"], entry["v"], ticks, k)
            except NoSolution as exc:
                raise Rejected(exc.reason, {"state": entry})

            kept = [ticks[i] for i in sol["kept"]]
            # Safety net: back up the entry state, commit, roll back on error.
            backup = self.state + ".bak"
            shutil.copyfile(self.state, backup)
            try:
                res, rc = self._run("commit", self.state, kept)
                if rc != 0 or not res.get("all_passed", False):
                    raise Rejected("commit-failed", {"state": entry})
                end = {key: res["end"][key] for key in ("p", "v", "latched")}
                changed = res["end"]["changed_bytes"]
                reload_st, _ = self._run("reload", self.state)
                if not reload_st.get("equal", False):
                    raise Rejected("reload-mismatch", {"state": entry})
            except BaseException:
                shutil.copyfile(backup, self.state)
                os.unlink(backup)
                raise
            os.unlink(backup)

            ledger = self._read_ledger()
            seq = len(ledger["entries"]) + 1
            record = {
                "seq": seq,
                "kind": "sign",
                "ts": time.time(),
                "ticks": ticks,
                "k": k,
                "removed": sol["removed"],
                "removed_count": sol["removed_count"],
                "kept": sol["kept"],
                "e_sum": sol["e_sum"],
                "entry": {"p": entry["p"], "v": entry["v"],
                          "latched": entry["latched"]},
                "end": end,
                "changed_bytes": changed,
            }
            ledger["entries"].append(record)
            self._write_ledger(ledger)
            return {
                "accepted": True,
                "removed": sol["removed"],
                "removed_count": sol["removed_count"],
                "kept": sol["kept"],
                "e_sum": sol["e_sum"],
                "entry": record["entry"],
                "end": end,
                "changed_bytes": changed,
                "ledger_seq": seq,
            }

    def reset(self):
        with self._Lock(self.lock_path):
            st, _ = self._run("reset", self.state)
            ledger = self._read_ledger()
            seq = len(ledger["entries"]) + 1
            record = {"seq": seq, "kind": "reset", "ts": time.time(),
                      "end": {"p": 0, "v": 0, "latched": 0},
                      "changed_bytes": st["changed_bytes"]}
            ledger["entries"].append(record)
            self._write_ledger(ledger)
            return {"reset": True, "state": record["end"],
                    "changed_bytes": st["changed_bytes"], "ledger_seq": seq}
