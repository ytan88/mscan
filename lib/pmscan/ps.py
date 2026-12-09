# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Yiping Tan
"""`pmscan ps`: every process at a glance, from the kernel's task walk, with
the other walks and the /proc listing compared to spot hidden processes.
"""
import os
import re
import sys
import time
import traceback

from .kernel import Gone, KernelError, Stale, exe_path
from .libs import Dpkg, location, preload_entries, start_wall, upgraded
from .process import INTERPRETERS, Root, read_passwd
from .report import EXIT_FINDINGS, EXIT_INCOMPLETE, EXIT_OK, allow_rules, dump_json, envelope, safe, size, table, wrap

HINTS = {
    "hidden": "found by a kernel walk but not in the /proc listing (rechecked after the walk)",
    "deleted": "the executable was deleted or replaced since the process started",
    "upgraded": "the executable was replaced by a newer packaged version (R3)",
    "memfd": "runs from a memfd or tmpfs: the program exists only in memory",
    "odd-path": "the executable is in a temporary directory or a location other users can write",
    "preload": "LD_PRELOAD or LD_AUDIT in its environment ('preload?': the environment is swapped out)",
    "jit": "executable anonymous memory",
    "wx": "a mapping that is writable and executable",
    "code-written": "a code page of a file mapping has a private copy (patch, breakpoint, uprobe)",
    "uprobes": "the kernel has placed uprobes in it (now or earlier)",
    "traced": "a tracer is attached",
    "renamed": "comm is neither the executable's name nor argv[0]'s ('renamed?': argv[0] is swapped out)",
    "kthread-name": "a user process named like a kernel thread",
    "busy": "its memory-map lock was held by someone else; counters skipped",
}
ALWAYS_COUNTED = ("preload", "hidden")         # the footer shows these even at 0
# multi-call programs and loaders: their comm is the name they were called by
MULTI_CALL = re.compile(r"^(busybox|toybox|coreutils|box64|qemu-\S+|ld-linux\S*|ld\.so|ld64\.so\S*)$")
KTHREAD_NAME = re.compile(
    r"^\[?(kworker|ksoftirqd|kthreadd|kswapd\d*|khugepaged|kcompactd\d*|kblockd|kauditd|ksmd|"
    r"kdevtmpfs|kintegrityd|kthrotld|migration|watchdogd?|cpuhp|idle_inject|irq|rcu_\w+|jbd2|"
    r"writeback|oom_reaper|scsi_\w+|card\d+(-\S+)?|loop\d+|nvme\S*|kstrp|netns|mm_percpu_wq|"
    r"ipv6_addrconf|edac-poller|devfreq_wq|zswap\S*|ext4\S*|xfs\S*|btrfs\S*)([/:\]]|$)")
SORT = {"pid": lambda r: r.pid, "rss": lambda r: -r.kib("rss"),
        "swap": lambda r: -r.kib("swap"), "vmas": lambda r: -(r.vmas or 0)}
EXE_WIDTH = 48


def proc_listing():
    """PIDs in the /proc listing (getdents): what ps and top see, and what a rootkit filters."""
    return {int(p) for p in os.listdir("/proc") if p.isdigit()}


def _comm15(s):
    """What the kernel keeps of a name in `comm`: its first 15 bytes."""
    return s.encode("utf-8", "surrogateescape")[:15]


# ---------------------------------------------------------------- one process
class Row:
    """One process of the task walk, and what ps says about it."""

    def __init__(self, t, users):
        self.t = t
        self.pid = t.num("tgid") or t.num("pid")
        self.ppid = t.num("ppid")
        self.uid = t.num("uid", -1)
        self.user = users.get(self.uid, (str(self.uid),))[0]
        self.comm = t.get("comm", "?")
        self.exe = t.get("exe", "-")
        self.exe_flags = set(t.get("exe_flags", "-").split(",")) - {"-"}
        self.path = exe_path(self.exe, self.exe_flags)
        # as libs and map name it: a memfd without the " (deleted)" d_path() gives it, a deleted file with it
        self.exe_shown = self.path if "memfd" in self.exe_flags else self.exe
        self.busy = t.num("busy") == 1
        self.start = t.num("start")
        self.hints = []
        self.res, self.verdict = None, None     # --deep
        self.depth = 0                          # --tree

    def kib(self, key):
        return self.t.num(key)

    @property
    def vmas(self):
        return None if self.busy else self.t.num("vmas")

    @property
    def flags(self):
        """L S K H D of `-l` (the walk's flag string is LSKHUODX)."""
        f = self.t.get("flags", "--------").ljust(8, "-")
        return f[0] + f[1] + f[2] + f[3] + f[6]

    def cgroup(self):
        try:
            with open(f"/proc/{self.pid}/cgroup") as f:
                lines = f.read().splitlines()
        except OSError:
            return "?"
        v2 = [l[3:] for l in lines if l.startswith("0::")]
        return (v2 or [l.split(":", 2)[-1] for l in lines] or ["?"])[0]

    def as_json(self):
        t = self.t
        d = {"pid": self.pid, "ppid": self.ppid, "uid": self.uid, "user": self.user, "comm": self.comm,
             "exe": self.exe, "exe_flags": sorted(self.exe_flags), "threads": t.num("thr"),
             "start": self.start, "vmas": self.vmas, "flags": t.get("flags"), "mm": t.get("mm"),
             "argv0": t.get("argv0"), "ld_env": t.get("ld_env"), "hints": self.hints}
        d.update({k + "_kib": t.num(k) for k in ("rss", "swap", "vsz", "anon", "file", "shmem")})
        if self.verdict is not None:
            d["verdict"] = self.verdict
            if self.res is not None:
                d["findings"] = [i.as_json() for i in self.res.findings]
                d["not_checked"] = [i.as_json() for i in self.res.unchecked]
        return d


class Hinter:
    """The hints of a row, with per-root caches for the few file lookups.

    Cheap on purpose: walk fields, VMA counters and a few stat() calls, no ELF
    parsing. Never reads /proc/PID/cmdline or environ, which could swap pages in.
    """

    def __init__(self):
        self._loc = {}

    def __call__(self, r):
        t, h = r.t, []
        mem = bool({"memfd", "memfs"} & r.exe_flags)
        if mem:
            h.append("memfd")
        if "deleted" in r.exe_flags and "memfd" not in r.exe_flags:    # a memfd is never flagged deleted; kept as a guard
            h.append("upgraded" if self._upgraded(r) else "deleted")
        if r.path.startswith("/") and not r.path.startswith("/memfd:") and self._odd_path(r):
            h.append("odd-path")
        ld = t.get("ld_env", "?")
        if "P" in ld or "A" in ld:
            h.append("preload")
        elif "?" in ld and not r.busy:
            h.append("preload?")
        for key, hint in (("x_anon", "jit"), ("wx", "wx"), ("code_priv", "code-written"),
                          ("uprobes", "uprobes"), ("tracer", "traced")):
            if t.num(key):
                h.append(hint)
        rn = self._renamed(r)
        if rn:
            h.append(rn)
        if KTHREAD_NAME.match(r.comm):
            h.append("kthread-name")
        if r.busy:
            h.append("busy")
        return h

    @staticmethod
    def _renamed(r):
        if not r.path.startswith("/"):
            return None
        base = os.path.basename(r.path)
        if INTERPRETERS.match(base) or MULTI_CALL.match(base):
            return None
        comm = _comm15(r.comm)
        if comm == _comm15(base):
            return None
        argv0 = r.t.get("argv0", "?")
        if argv0 == "?":
            return None if r.busy else "renamed?"
        return None if comm == _comm15(argv0) else "renamed"

    def _root_key(self, root, pid):
        return "/" if root.is_host else pid

    def _odd_path(self, r):
        root = Root(r.pid)
        key = (self._root_key(root, r.pid), r.uid, r.path)
        if key not in self._loc:
            self._loc[key] = location(root, r.uid, r.path)[0] == "finding"
        return self._loc[key]

    def _upgraded(self, r):
        root = Root(r.pid)
        return upgraded(root, Dpkg.of(root), r.path, r.start)     # one database per root directory


# ---------------------------------------------------------------- the system
class Snapshot:
    """One `ps` run: the walks, the rows with their hints, and the cross-view.

    @listing returns the PIDs of the /proc listing (a parameter for the tests).
    """

    def __init__(self, k, listing=proc_listing):
        self.k = k
        before = listing()
        tasks, self.summary = k.tasks()
        self.xcheck = k.xcheck()
        after = listing()
        self.anchors = k.anchors()
        users = read_passwd()
        self.rows = [Row(t, users) for t in tasks]
        self.truncated = bool(self.summary.get("truncated"))     # the task walk hit max_entries
        self.unlisted = self._unlisted(before | after, listing)
        self.orphan_mms = self._orphan_mms()
        hint = Hinter()
        for r in self.rows:
            r.hints = (["hidden"] if r.pid in self.unlisted else []) + hint(r)

    def _unlisted(self, seen, listing):
        """{pid: how} for walked processes missing from the /proc listing, rechecked: still
        alive, the same process (start time), and still not listed."""
        cand = [r for r in self.rows if r.pid not in seen]
        if not cand:
            return {}
        again, out = listing(), {}
        for r in cand:
            if r.pid in again:
                continue
            try:
                if self.k.proc(r.pid).ident.start != r.start:
                    continue                    # exited, and the PID was reused
            except KernelError:
                continue                        # exited
            out[r.pid] = ("missing from the /proc listing, but /proc/PID opens"
                          if os.path.exists(f"/proc/{r.pid}") else "/proc/PID does not open either")
        return out

    def _orphan_mms(self):
        """mms on an MGLRU or swap list without a task, seen in two `xcheck` runs."""
        def find(x):
            return {(a, d.get("mm")): dict(d, walk=a) for a, b, lst, _ in x["diffs"]
                    if b == "tasks" and a in ("lru", "swap") for d in lst}
        first = find(self.xcheck)
        if not first:
            return []
        second = find(self.k.xcheck())
        return [d for key, d in first.items() if key in second]

    # ---- summaries
    def walk(self, name):
        return self.xcheck["walks"].get(name) or {"unavailable": True}

    @property
    def hidden(self):
        return bool(self.unlisted or self.orphan_mms)

    def unique_rows(self):
        """One row per mm (vfork children share their parent's)."""
        seen, out = set(), []
        for r in self.rows:
            mm = r.t.get("mm")
            if mm not in seen:
                seen.add(mm)
                out.append(r)
        return out

    def hint_counts(self):
        counts = {h: 0 for h in ALWAYS_COUNTED}
        for r in self.rows:
            for h in r.hints:
                key = h.rstrip("?")
                counts[key] = counts.get(key, 0) + 1
        return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))


# ---------------------------------------------------------------- --deep
def run_deep(k, rows, verbose):
    """The libs checks on each row; returns S0's warnings.

    One process at a time: a row keeps only its Result (a few strings), and everything read for
    a process (its pages, the parsed ELF files of its libraries: hundreds of MiB for a large
    program) is let go before the next one starts, so the peak is that of the largest process,
    not of two."""
    import gc
    from .libs import analyse, self_check
    from .process import Process
    warnings = self_check(k)
    rules = allow_rules()
    tty = sys.stderr.isatty()
    for n, r in enumerate(rows, 1):
        if tty:
            print(f"\rchecking {n}/{len(rows)}  pid {r.pid:<8}", end="", file=sys.stderr, flush=True)
        if r.pid == os.getpid():
            r.verdict = "- pmscan itself"    # its address space changes while it reads it
            continue
        proc = lb = None
        try:
            proc = Process(k, r.pid, passive=True)  # a sweep must not page memory back into every process
            if proc.ident.start != r.start:
                r.verdict = "gone"
                continue
            lb = analyse(proc, rules=rules)
            proc.still_same()
            r.res = lb.res
            f = len(lb.res.findings)
            r.verdict = (f"! {f} finding{'s' if f != 1 else ''}" if f else
                         "? incomplete" if not lb.res.complete else "ok")
        except (Gone, Stale):               # it exited or exec'd during the run
            r.verdict = "gone"
        except KernelError as e:
            r.verdict = f"error: {e}"
        except Exception as e:              # one odd process must not stop the sweep
            r.verdict = f"error: {type(e).__name__}: {e}"
            if verbose:
                traceback.print_exc()
        finally:
            if proc is not None:
                proc.close()
            proc = lb = None            # not alive while the next process is read
            gc.collect()                # the objects hold cycles: free them now, not some time later
    if tty:
        print("\r" + " " * 40 + "\r", end="", file=sys.stderr, flush=True)
    return warnings


# ---------------------------------------------------------------- output
def _human(kib_total, parts=()):
    """'3.7 GiB (anon 2.7, file 0.9)': the parts in the unit of the total."""
    unit, div = ("GiB", 1 << 20) if kib_total >= 1 << 20 else ("MiB", 1 << 10)
    s = f"{kib_total / div:.1f} {unit}"
    if parts:
        s += " (" + ", ".join(f"{name} {v / div:.1f}" for name, v in parts) + ")"
    return s


def _uptime():
    try:
        with open("/proc/uptime") as f:
            s = int(float(f.read().split()[0]))
    except (OSError, ValueError, IndexError):
        return "?"
    d, h, m = s // 86400, s % 86400 // 3600, s % 3600 // 60
    return f"{d} d {h} h" if d else f"{h} h {m} min" if h else f"{m} min"


def _started(start_ns):
    t = start_wall(start_ns)
    if t is None:
        return "?"
    lt, now = time.localtime(t), time.localtime()
    if lt[:3] == now[:3]:
        return time.strftime("%H:%M", lt)
    return time.strftime("%b%d" if lt.tm_year == now.tm_year else "%Y", lt)


def _ld_so_preload():
    try:
        with open("/etc/ld.so.preload", errors="surrogateescape") as f:
            entries = preload_entries(f.read())     # as glibc reads it: comments dropped
    except FileNotFoundError:
        return "none"
    except OSError as e:
        return f"unreadable ({e.strerror})"
    return safe(" ".join(entries)) if entries else "none (no entries)"


def header(s, k):
    v = k.version()
    paging = s.anchors.get("paging", {})
    levels = paging.get("levels", "?")
    pti = {"1": "PTI on", "0": "PTI off"}.get(paging.get("pti"), "PTI ?")
    out = [f"pmscan ps  {time.strftime('%Y-%m-%d %H:%M')}   kernel {v.get('kernel') or os.uname().release}   "
           f"{levels}-level paging, {pti}   uptime {_uptime()}"]
    thr = sum(r.t.num("thr") for r in s.rows)
    out.append(f"processes  {len(s.rows)} ({thr:,} threads); "
               f"{s.summary.get('kthreads_skipped', 0)} kernel threads not listed")
    if s.truncated:
        out.append("  ! TRUNCATED: the task walk stopped at the module's max_entries, so processes are missing "
                   "(reload it with more: sudo scripts/load.sh max_entries=16384)")
    u = s.unique_rows()
    rss = sum(r.kib("rss") for r in u)
    swap = sum(r.kib("swap") for r in u)
    parts = [(n, sum(r.kib(n) for r in u)) for n in ("anon", "file", "shmem")]
    out.append(f"memory     RSS {_human(rss, parts)}   swap {_human(swap)} in "
               f"{sum(1 for r in u if r.kib('swap'))} processes")

    def walk(name, label):
        w = s.walk(name)
        if w.get("unavailable"):
            return f"{label} unavailable"
        n = w.get("lists", 0)
        extra = f" in {n} memcg{'s' if n != 1 else ''}" if name == "lru" else ""
        return f"{label} {w.get('unique_mm', 0)}{extra}" + (" (truncated)" if w.get("truncated") else "")
    im = s.anchors.get("init_mm", {})
    init = "init_mm unresolved" if "unresolved" in im.get("_text", "unresolved") else \
        f"init_mm ok (via {im.get('via', '?')})"
    out.append(f"found by   {walk('tasks', 'task list')} · {walk('lru', 'MGLRU lists')} · "
               f"{walk('swap', 'swap list')}        {init}")
    out.append(f"cross-view {cross_view_line(s)}       /etc/ld.so.preload: {_ld_so_preload()}")
    for pid, how in s.unlisted.items():
        r = next(r for r in s.rows if r.pid == pid)
        out.append(f"  ! hidden process {pid} ({safe(r.comm)}, {safe(r.exe_shown)}): {how}")
    for d in s.orphan_mms:
        what = "an MGLRU list" if d["walk"] == "lru" else "the swap list"
        out.append(f"  ! mm {d.get('mm')} is on {what} but no task owns it "
                   f"(last owner pid {d.get('pid', '?')} {safe(d.get('comm', '?'))}, users {d.get('users', '?')})")
    return out


def cross_view_line(s):
    views = ["task list", "/proc listing"] + ([] if s.walk("lru").get("unavailable") else ["MGLRU lists"])
    if not s.hidden:
        return " = ".join(views) + ": nothing hidden"
    parts = []
    if s.unlisted:
        parts.append(f"{len(s.unlisted)} process(es) missing from the /proc listing")
    if s.orphan_mms:
        parts.append(f"{len(s.orphan_mms)} mm(s) on a kernel list without a task")
    return "HIDDEN: " + "; ".join(parts)


def anchors_block(s):
    out = ["anchors", f"  {'ANCHOR':28s} VALUE"]
    for name, d in s.anchors.items():
        out.append(f"  {name:28s} {safe(d['_text'])}")
    return out


def ordered(rows, key, tree):
    """Rows in display order; with @tree, each process under its parent (depth set).

    Every row appears once: rows that no root reaches (their parents form a cycle, which a
    snapshot read over time can show) follow, each starting a tree of its own."""
    if not tree:
        return sorted(rows, key=key)
    by_pid = {r.pid: r for r in rows}
    kids = {}
    for r in rows:
        kids.setdefault(r.ppid if r.ppid in by_pid and r.ppid != r.pid else None, []).append(r)
    out, seen = [], set()

    def visit(top):                     # iterative: a chain of thousands of processes is fine
        stack = [(top, 0)]
        while stack:
            r, depth = stack.pop()
            if id(r) in seen:
                continue
            seen.add(id(r))
            r.depth = depth
            out.append(r)
            stack += [(c, depth + 1) for c in reversed(sorted(kids.get(r.pid, []), key=key))]
    for r in sorted(kids.get(None, []), key=key):
        visit(r)
    for r in sorted(rows, key=key):
        if id(r) not in seen:
            visit(r)
    return out


def shown(rows, args, tree_rows):
    """--hints keeps processes with hints or findings (and, with --tree, their ancestors)."""
    if not args.hints:
        return tree_rows
    keep = {r.pid for r in rows if r.hints or (r.res is not None and r.res.findings)}
    if args.tree:
        by_pid = {r.pid: r for r in rows}
        for pid in list(keep):
            p = by_pid[pid].ppid
            while p in by_pid and p not in keep:
                keep.add(p)
                p = by_pid[p].ppid
    return [r for r in tree_rows if r.pid in keep]


def _exe_cell(exe, verbose):
    exe = safe(exe)
    if verbose or len(exe) <= EXE_WIDTH:
        return exe
    return "..." + exe[-(EXE_WIDTH - 3):]


def process_table(rows, args):
    head = ["PID", "PPID", "USER", "THR", "RSS", "SWAP", "VMAS"]
    right = {0, 1, 3, 4, 5, 6}
    if args.long:
        head += ["VSZ", "ANON", "FILE", "SHMEM", "START", "FLAGS"]
        right |= {7, 8, 9, 10}
    if args.kernel:
        head += ["MM", "PGD", "PGD_PA"]
    head += ["COMM", "EXE"] + (["VERDICT"] if args.deep else []) + ["HINTS"] + (["CGROUP"] if args.long else [])

    def mem(r, key):
        v = r.kib(key)
        return size(v * 1024) if v else "-"
    body = []
    for r in rows:
        row = [r.pid, r.ppid, safe(r.user), r.t.num("thr"), mem(r, "rss"), mem(r, "swap"),
               "-" if r.vmas is None else r.vmas]
        if args.long:
            row += [mem(r, "vsz"), mem(r, "anon"), mem(r, "file"), mem(r, "shmem"), _started(r.start), r.flags]
        if args.kernel:
            row += [r.t.get("mm", "?"), r.t.get("pgd", "?"), r.t.get("pgd_pa", "?")]
        row += ["  " * r.depth + safe(r.comm), _exe_cell(r.exe_shown, args.verbose)]
        if args.deep:
            row.append(safe(r.verdict or ""))
        row.append(" ".join(r.hints))
        if args.long:
            row.append(safe(r.cgroup()))
        body.append(row)
    return table(body, head, right=right, gap=1)


def print_deep(rows, verbose):
    hit = [r for r in rows if r.res is not None and (r.res.findings or verbose and r.res.notes)]
    if not hit:
        return
    print("\nfindings (pmscan libs PID explains each one)")
    for r in hit:
        print(f"  {r.pid} {safe(r.comm)} ({safe(r.exe_shown)})")
        items = r.res.findings + (r.res.notes if verbose else [])
        for it in items:
            mark = "!" if it.severity == "finding" else "-"
            text = safe(it.text)
            text = text if verbose or len(text) <= 113 else text[:110] + "..."
            print(wrap(f"    {mark} {it.id:3s} {text}", indent="          "))


def main(k, args, listing=proc_listing):
    s = Snapshot(k, listing)
    warnings = run_deep(k, s.rows, args.verbose) if args.deep else []
    rows = shown(s.rows, args, ordered(s.rows, SORT[args.sort], args.tree))
    deep_findings = any(r.res is not None and r.res.findings for r in s.rows)
    rc = EXIT_FINDINGS if s.hidden or deep_findings else EXIT_INCOMPLETE if s.truncated else EXIT_OK
    if args.json:
        dump_json(envelope("ps", k.version(), warnings=warnings,
                           walks=s.xcheck["walks"], summary=s.summary,
                           cross_view={"unlisted": s.unlisted, "orphan_mms": s.orphan_mms,
                                       "ld_so_preload": _ld_so_preload()},
                           anchors={n: d["_text"] for n, d in s.anchors.items()},
                           hints=s.hint_counts(), processes=[r.as_json() for r in rows]))
        return rc
    for w in warnings:
        print(f"results may be filtered: {safe(w)}")
    print("\n".join(header(s, k)))
    if args.kernel:
        print("\n".join(anchors_block(s)))
    print()
    if rows:
        print("\n".join(process_table(rows, args)))
    else:
        print("no process has hints" if args.hints else "no processes")
    counts = s.hint_counts()
    print("hints: " + " · ".join(f"{h} {n}" for h, n in counts.items()))
    if args.deep:
        verdicts = [r.verdict or "" for r in s.rows]
        print(f"deep: {sum(v.startswith('!') for v in verdicts)} with findings · "
              f"{sum(v.startswith('?') for v in verdicts)} incomplete · {verdicts.count('ok')} ok · "
              f"{sum(v == 'gone' or v.startswith('error') for v in verdicts)} gone or failed")
        print_deep(s.rows, args.verbose)
    if args.verbose:
        print()
        if any(counts.values()):
            print(f"  {'HINT':13s} MEANING")
            for h in counts:
                if counts[h]:
                    print(f"  {h:13s} {HINTS.get(h, '')}")
            print()
        for a, b, lst, n in s.xcheck["diffs"]:
            print(f"  walk {a} \\ {b}: {n}" + (" (" + ", ".join(f"{d.get('pid')} {safe(d.get('comm'))}" for d in lst[:5])
                                                + ")" if lst else ""))
    return rc
