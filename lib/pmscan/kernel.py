# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Yiping Tan
"""The only code that talks to /proc/pmscan: one method per kernel file, each
sending the request and parsing the response into plain records.

Bytes go through a transport: ProcTransport opens the real files, and the
test emulator (tests/emu.py) answers from /proc.
"""
import errno
import os
import re
import struct
from collections import namedtuple

PROC_DIR = "/proc/pmscan"
VERSION, PROTOCOL = 2, 3
PAGE = 4096
REC_HDR = 64
REC_SIZE = REC_HDR + PAGE
MEM_BATCH = 256                 # records per read() of `mem`

# enum ms_pg (module/pmscan.h), plus `gap`, which only user space produces
KINDS = ("file", "anon", "zero", "cache", "nopte", "swap", "other", "busy", "noread", "novma", "gap")
MS_PG_NR = KINDS.index("gap")                       # kinds the module can send: KINDS[:MS_PG_NR]
DATA_KINDS = ("file", "anon", "cache", "zero")      # bytes that came from RAM
MAX_OFFSET = 1 << 63                                # pread offsets are signed 64-bit
_REC = struct.Struct("<QQQQIBB26x")


class KernelError(Exception):
    """The module refused or is unusable; str() is a one-line reason for the user."""


class Gone(KernelError):
    """The process does not exist (any more), or has no memory."""


class Stale(KernelError):
    """The PID now names another program: it exec'd, or the PID was reused."""


class Ident(namedtuple("Ident", "pid start exec")):
    """A process identity: every per-process request carries it."""

    def request(self):
        return f"pid={self.pid} start={self.start} exec={self.exec}"


# mem record flags (MS_FR_* in module/pmscan.h)
FR_WRITE, FR_DIRTY, FR_HUGE, FR_EXE = 1, 2, 4, 8


class Page(namedtuple("Page", "vaddr pfn pgoff ino dev kind data flags", defaults=(0,))):
    """One `mem` record: where the page came from, and its 4,096 bytes. flags: FR_* bits (write and
    dirty of a present PTE or PMD, HUGE for a PMD leaf, EXE when the VMA maps the program file).
    The flags are informational: parsed and kept, but no check reads them (the program's pages are
    told by device and inode, which the module also gives)."""

    @property
    def has_data(self):
        return self.kind in DATA_KINDS

    @property
    def pa(self):
        return self.pfn * PAGE if self.pfn else None


class Vma:
    """One VMA from `pmap`: the `vma` line, its `@` attribute line and its extents."""
    __slots__ = ("start", "end", "perms", "offset", "dev", "ino", "name", "flags", "has_attrs",
                 "present", "private", "swap", "extents", "hugetlb")

    def __init__(self, start, end, perms, offset, dev, ino, name):
        self.start, self.end, self.perms, self.offset = start, end, perms, offset
        self.dev, self.ino, self.name = dev, ino, name
        self.flags = set()
        self.has_attrs = False          # an `@` line set flags (pmap; vtop VMAs have none)
        self.present = self.private = self.swap = None     # pages; None: not reported
        self.extents = []
        self.hugetlb = False

    size = property(lambda self: self.end - self.start)
    r = property(lambda self: self.perms[0] == "r")
    w = property(lambda self: self.perms[1] == "w")
    x = property(lambda self: self.perms[2] == "x")
    shared = property(lambda self: self.perms[3] == "s")

    @property
    def kernel_anon(self):
        """Anonymous memory to the kernel (vma_is_anonymous(): pmap's `anon` flag), even when a file
        is named: a private mapping of /dev/zero shows the device's name and inode, but its pages are
        anonymous (code mapped this way is anonymous code). Without an `@` line (vtop), guessed from
        the name."""
        if self.has_attrs:
            return "anon" in self.flags
        return self.name == "/dev/zero" and not self.shared

    @property
    def is_file(self):
        """Backed by a file the user can name (not shared anonymous memory, not /dev/zero)."""
        return (bool(self.ino) and "anon_shared" not in self.flags and not self.name.startswith("[")
                and not self.kernel_anon)

    @property
    def anonymous(self):
        """Plain anonymous memory (an untouched page reads as zeros); not [vdso] and the like."""
        return not self.is_file and (not self.name or self.name in ("[heap]", "[stack]") or
                                     self.name.startswith(("[anon:", "[stack:")) or "anon_shared" in self.flags
                                     or self.kernel_anon)

    @property
    def private_anon(self):
        """Private anonymous memory: a page with no PTE was never touched and reads as zeros.
        Shared anonymous memory is shmem: its pages live in a page cache and swap from there."""
        return self.anonymous and not self.shared and "anon_shared" not in self.flags

    @property
    def shmem(self):
        """The file is shmem (pmap's `shmem` flag: tmpfs, /dev/shm, a memfd, SysV shm, shared
        anonymous memory): its pages swap through its page cache, so reading the file can bring one
        back into RAM. Without an `@` line (vtop), True: it cannot be ruled out."""
        return bool(self.flags & {"shmem", "anon_shared", "memfd"}) or not self.has_attrs

    @property
    def deleted(self):
        """The module's `deleted` flag; without an `@` line (vtop) the ' (deleted)' suffix. A memfd is
        never deleted: d_path() adds the suffix to every pseudo file (it has no parent)."""
        if self.has_attrs:
            return "deleted" in self.flags
        return self.is_file and not self.memfd and self.name.endswith(" (deleted)")

    @property
    def path(self):
        """The file path without the ' (deleted)' suffix d_path() adds to a deleted file or a memfd,
        or None. A file that is really named 'x (deleted)' keeps its name."""
        if not self.is_file:
            return None
        return strip_deleted(self.name, self.deleted or self.memfd)

    @property
    def memfd(self):
        if self.has_attrs:
            return "memfd" in self.flags
        return self.name.startswith("/memfd:")

    def contains(self, va):
        return self.start <= va < self.end

    def file_off(self, va):
        return self.offset + (va - self.start)

    def __repr__(self):
        return f"Vma({self.start:x}-{self.end:x} {self.perms} {self.offset:x} {self.name})"


class ProcInfo:
    """The `proc` file: one process's identity, mm, executable, auxv and ranges."""

    def __init__(self):
        self.ident = None
        self.task, self.mm, self.exe, self.ranges, self.vmas = {}, {}, {}, {}, {}
        self.auxv = {}
        self.ldenv = "?"
        self.argv0 = "?"

        self.truncated = False          # the response ended with "# truncated"

    comm = property(lambda self: self.task.get("comm", "?"))
    exe_path = property(lambda self: self.exe.get("path", "?"))     # as d_path() gave it

    @property
    def exe_flags(self):
        f = self.exe.get("flags", "-")
        return set() if f == "-" else set(f.split(","))


def strip_deleted(path, deleted):
    """@path without the ' (deleted)' suffix d_path() appends, when the module says it is deleted
    (or a memfd: d_path() gives every memfd the suffix, but the module never flags it deleted)."""
    return path[:-10] if deleted and path.endswith(" (deleted)") else path


def exe_path(path, flags):
    """The program's path from an `exe` path and its flags (a set): without the ' (deleted)' suffix
    when the module flags it `deleted` or `memfd`."""
    return strip_deleted(path, bool({"deleted", "memfd"} & set(flags)))


class Task(dict):
    """One line of `tasks`/`lru`/`swap`: key=value fields; `exe` is the last one."""

    NUMERIC = re.compile(r"-?\d+$")

    def num(self, key, default=0):
        v = self.get(key)
        return int(v) if v is not None and self.NUMERIC.match(v) else default


# ---------------------------------------------------------------- transport
class ProcTransport:
    """The real files in /proc/pmscan."""

    def __init__(self, root=PROC_DIR):
        self.root = root

    def present(self):
        return os.path.isdir(self.root)

    def _open(self, name, request):
        fd = os.open(os.path.join(self.root, name), os.O_RDWR if request else os.O_RDONLY)
        try:
            if request:
                os.write(fd, (request + "\n").encode())
        except BaseException:
            os.close(fd)
            raise
        return fd

    def text(self, name, request=None):
        fd = self._open(name, request)
        try:
            chunks = []
            while True:
                b = os.read(fd, 1 << 20)
                if not b:
                    break
                chunks.append(b)
        finally:
            os.close(fd)
        # surrogateescape: a path that is not UTF-8 encodes back to its own bytes (os.* calls)
        return b"".join(chunks).decode("utf-8", "surrogateescape")

    def mem(self, request):
        """An open `mem` file: an object with pread(size, offset) and close()."""
        return _FdReader(self._open("mem", request))


class _FdReader:
    def __init__(self, fd):
        self.fd = fd

    def pread(self, size, offset):
        return os.pread(self.fd, size, offset)

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


# ---------------------------------------------------------------- errors
def explain_missing(pid):
    """Why process @pid cannot be examined, from /proc/PID/status (one line)."""
    try:
        with open(f"/proc/{pid}/status") as f:
            st = dict(line.rstrip("\n").split(":\t", 1) for line in f if ":\t" in line)
    except FileNotFoundError:
        return f"no process {pid}"
    except OSError as e:
        return f"process {pid}: {e.strerror}"
    tgid = st.get("Tgid", "").strip()
    if tgid and tgid != str(pid):
        return f"{pid} is a thread of process {tgid}: give the process ID"
    if st.get("Kthread", "0").strip() == "1":
        return f"{pid} is a kernel thread: it has no user memory"
    if st.get("State", "").startswith("Z"):
        return f"process {pid} is a zombie: its memory is gone"
    if st.get("State", "").startswith("X"):
        return f"process {pid} is exiting"
    return f"process {pid} has no memory (exiting or exited)"


def _error(e, what, pid=None):
    """Turn an OSError from the module into a KernelError with a clear reason."""
    if e.errno == errno.ENOENT:
        return KernelError(f"{PROC_DIR}/{what} not found: load the module (sudo scripts/load.sh)")
    if e.errno == errno.EACCES:
        return KernelError(f"{PROC_DIR}/{what}: permission denied: run as root")
    if e.errno == errno.EPERM:
        return KernelError(f"{PROC_DIR}/{what}: needs CAP_SYS_ADMIN in the initial PID namespace")
    if e.errno == errno.ESRCH:
        return Gone(explain_missing(pid) if pid is not None else "no such process")
    if e.errno == errno.ESTALE:
        return Stale(f"process {pid} exec'd or exited during the run" if pid is not None else
                     "the process exec'd or exited during the run")
    if e.errno == errno.ENXIO:
        return KernelError(f"{what}: no file is mapped at that address")
    return KernelError(f"{PROC_DIR}/{what}: {e.strerror}")


# ---------------------------------------------------------------- the kernel
class Kernel:
    def __init__(self, transport=None):
        self.t = transport or ProcTransport()
        self._version = None

    def _text(self, name, request=None, pid=None):
        try:
            return self.t.text(name, request)
        except OSError as e:
            raise _error(e, name, pid) from None

    # ---- system files
    def version(self):
        """{'version', 'protocol', 'kernel', 'srcversion'}; raises if missing or incompatible."""
        if self._version is None:
            if not self.t.present():
                raise KernelError(f"{PROC_DIR} not found: load the module (sudo scripts/load.sh)")
            v = parse_version(self._text("version"))
            if v.get("protocol") != PROTOCOL:
                raise KernelError(f"module protocol {v.get('protocol')} (pmscan {v.get('version')}), "
                                  f"this tool needs protocol {PROTOCOL}: rebuild and reload the module")
            self._version = v
        return self._version

    def anchors(self):
        return parse_anchors(self._text("anchors"))

    def tasks(self, src="tasks"):
        return parse_tasks(self._text(src), src)

    def xcheck(self):
        return parse_xcheck(self._text("xcheck"))

    # ---- per-process files
    @staticmethod
    def _req(target):
        return target.request() if isinstance(target, Ident) else f"pid={int(target)}"

    @staticmethod
    def _pid(target):
        return target.pid if isinstance(target, Ident) else int(target)

    def proc(self, target):
        """ProcInfo of @target (a PID, or an Ident to make sure it is the same program)."""
        return parse_proc(self._text("proc", self._req(target), self._pid(target)))

    def pmap(self, target, summary=True):
        """(Ident, [Vma], totals dict)."""
        req = self._req(target) + (" summary=1" if summary else "")
        return parse_pmap(self._text("pmap", req, self._pid(target)))

    def vtop(self, target, addr):
        return parse_vtop(self._text("vtop", f"{self._req(target)} addr={addr:#x}", self._pid(target)))

    def mem(self, target, file_at=None, pagecache=True):
        """A MemFile for @target: by virtual address, or (file_at=VA) by offset in that file.
        @pagecache False (nothing filled from the page cache) is for reads by address: a read by
        file offset is a read of the page cache."""
        if file_at is not None and not pagecache:
            raise ValueError("mem: pagecache=0 applies to reads by address, not with file_at")
        req = self._req(target)
        if file_at is not None:
            req += f" file_at={file_at:#x}"
        if not pagecache:
            req += " pagecache=0"
        try:
            return MemFile(self.t.mem(req), self._pid(target))
        except OSError as e:
            if file_at is not None and e.errno == errno.EACCES:
                raise KernelError(f"mem: the file mapped at {file_at:#x} is not memory the module reads") from None
            raise _error(e, "mem", self._pid(target)) from None


class MemFile:
    """An open `mem` request. pages(pos, n) -> [Page]; pos is a page-aligned address or offset."""

    def __init__(self, reader, pid=None):
        self.r, self.pid = reader, pid

    def pages(self, pos, n):
        """Records from @pos on; none for a position below 0 or at 2**63 and above (no such
        address or file offset: pread() would refuse it)."""
        out = []
        while n > 0:
            if pos < 0 or pos >= MAX_OFFSET:
                break
            k = min(n, MEM_BATCH, (MAX_OFFSET - pos) // PAGE)
            if k <= 0:
                break
            try:
                buf = self.r.pread(k * REC_SIZE, pos)
            except OSError as e:
                raise _error(e, "mem", self.pid) from None
            got = len(buf) // REC_SIZE
            for i in range(got):
                o = i * REC_SIZE
                va, pfn, pgoff, ino, dev, kind, flags = _REC.unpack_from(buf, o)
                out.append(Page(va, pfn, pgoff, ino, dev,
                                KINDS[kind] if kind < MS_PG_NR else "other",   # a kind newer than us
                                buf[o + REC_HDR:o + REC_SIZE], flags))
            if got < k:
                break                       # end of the address space or of the file
            pos += k * PAGE
            n -= k
        return out

    def close(self):
        self.r.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


# ---------------------------------------------------------------- parsers
_KV = re.compile(r"(\w+)=(\S*)")


def kv(text):
    return dict(_KV.findall(text))


def unescape(s):
    """Undo the module's escaping: \\ooo (octal) is one byte. comm and argv0 have every byte
    <= ' ', >= 0x7f and '\\' escaped; paths every byte < ' ', 0x7f and '\\' (protocol 2 on).
    Bytes that are not UTF-8 stay as surrogates (surrogateescape), so os.* calls get them back."""
    if "\\" not in s:
        return s
    b = re.sub(rb"\\([0-3][0-7]{2})", lambda m: bytes([int(m[1], 8)]), s.encode("utf-8", "surrogateescape"))
    return b.decode("utf-8", "surrogateescape")


def lines(text):
    """The lines of a response. Only '\\n' ends a line: str.splitlines() also breaks at \\r, \\f,
    \\x1c-\\x1e, U+0085, U+2028 ..., which a name chosen by the process could carry."""
    return text.split("\n")


def _int(v, default=None):
    try:
        return int(v, 0)
    except (TypeError, ValueError):
        return default


def parse_version(text):
    m = re.match(r"pmscan (\d+) protocol (\d+)(.*)", text.strip())
    if not m:
        return {}
    d = kv(m.group(3))
    d.update(version=int(m.group(1)), protocol=int(m.group(2)))
    return d


def parse_ident(line):
    d = kv(line)
    return Ident(int(d["pid"]), int(d["start"]), int(d["exec"]))


def parse_anchors(text):
    """{name: {key: value}} from 'anchor NAME: k=v ...' lines."""
    out = {}
    for line in lines(text):
        m = re.match(r"anchor ([\w()/]+): (.*)", line)
        if m:
            d = kv(m.group(2))
            d["_text"] = m.group(2)
            out[m.group(1)] = d
    return out


TRUNC_LINE = "# truncated"               # the module cut a response at its size limit (MS_TEXT_MAX)
TRUNC_TEXT = "the module's response was cut at its size limit"


def parse_tasks(text, src="tasks"):
    """[Task] from `tasks`, `lru` or `swap`, and the walk summary {entries, unique_mm, ...}.

    summary["truncated"]: None, or why the list is incomplete (the walk stopped at the module's
    max_entries, or the response was cut at its size limit)."""
    tasks, summary = [], {}
    cut = False
    for line in lines(text):
        if line.startswith(src + " pid=") and " exe=" in line:
            head, exe = line.split(" exe=", 1)      # comm/argv0 are escaped: the first " exe=" is it
            t = Task(kv(head))
            t["exe"] = unescape(exe)
            for k in ("comm", "argv0"):
                if k in t:
                    t[k] = unescape(t[k])
            tasks.append(t)
        elif line.startswith(f"== {src}:") and not summary:
            summary = {k: int(v) for k, v in kv(line).items() if v.isdigit()}
            summary["truncated"] = ("the walk stopped at max_entries (raise the module's max_entries)"
                                    if "TRUNCATED" in line else None)
            summary["unavailable"] = "unavailable" in line
        elif line == TRUNC_LINE:
            cut = True
    if cut:
        summary["truncated"] = TRUNC_TEXT
    summary.setdefault("truncated", None)
    return tasks, summary


def parse_xcheck(text):
    """{'walks': {src: summary}, 'diffs': [(a, b, [ {mm,pid,comm} ], count)], 'swap_cover': (n, of),
    'truncated': None or why}. Each walk's summary has its own 'truncated' (None or why)."""
    out = {"walks": {}, "diffs": [], "swap_cover": None, "truncated": None}
    cur = None
    for line in lines(text):
        m = re.match(r"== (\w+): (.*) ==", line)
        if m and m.group(1) != "xcheck":
            if m.group(1) in out["walks"]:
                continue
            d = {k: int(v) for k, v in kv(m.group(2)).items() if v.isdigit()}
            d["unavailable"] = "unavailable" in line
            d["truncated"] = ("the walk stopped at max_entries (raise the module's max_entries)"
                              if "TRUNCATED" in line else None)
            out["walks"][m.group(1)] = d
            continue
        m = re.match(r"-- (\w+) \\ (\w+)", line)
        if m:
            cur = [m.group(1), m.group(2), [], 0]
            out["diffs"].append(cur)
            continue
        m = re.match(r"-- swap mmlist covers (\d+) of (\d+)", line)
        if m:
            out["swap_cover"] = (int(m.group(1)), int(m.group(2)))
            continue
        if line == TRUNC_LINE:
            out["truncated"] = TRUNC_TEXT
        elif cur and line.startswith("   mm="):
            d = kv(line)
            d["comm"] = unescape(d.get("comm", "?"))
            cur[2].append(d)
        elif cur and line.startswith("   count="):
            cur[3] = int(kv(line)["count"])
    if out["truncated"] is None:
        out["truncated"] = next((f"{n}: {d['truncated']}" for n, d in out["walks"].items() if d["truncated"]), None)
    return out


def parse_vma_line(rest):
    """'START-END PERMS OFFSET MM:mm INO [NAME]' (the part after 'vma '). Fields are separated by
    one space (a name may start with spaces, or with characters str.split() takes for spaces)."""
    f = rest.split(" ", 5)
    lo, hi = (int(x, 16) for x in f[0].split("-"))
    return Vma(lo, hi, f[1], int(f[2], 16), f[3], int(f[4]), unescape(f[5]) if len(f) > 5 else "")


def parse_proc(text):
    """ProcInfo. Each key counts once, the first time: a later copy cannot replace it."""
    p = ProcInfo()
    seen = set()
    for line in lines(text):
        key, _, rest = line.partition(" ")
        if line == TRUNC_LINE:
            p.truncated = True
            continue
        if key in seen:
            continue                    # one of each, the first
        seen.add(key)
        if key == "id":
            p.ident = parse_ident(line)
        elif key == "task":
            p.task = kv(rest)
            p.task["comm"] = unescape(p.task.get("comm", "?"))
        elif key == "mm":
            p.mm = kv(rest)
        elif key == "exe":
            head, _, path = rest.partition(" path=")
            p.exe = kv(head)
            p.exe["path"] = unescape(path)
        elif key == "auxv":
            p.auxv = {k: int(v, 16) for k, v in kv(rest).items()}
        elif key == "ranges":
            p.ranges = {}
            for k, v in kv(rest).items():
                a, _, b = v.partition("-")
                p.ranges[k] = (int(a, 16), int(b, 16)) if b else int(a, 16)
        elif key == "ldenv":
            p.ldenv = rest
        elif key == "argv0":
            p.argv0 = unescape(rest)
        elif key == "vmas":
            p.vmas = {k: int(v) for k, v in kv(rest).items()}
    if p.ident is None:
        raise KernelError("proc: no identity line in the module's response")
    return p


def parse_pmap(text):
    """(Ident, [Vma], totals). Extent lines are kept as text in Vma.extents.

    totals["truncated"] is 1 when the response ends with "# truncated"; totals has no "vmas"
    when the "# total" line is missing (the response is incomplete)."""
    ident, vmas, totals, cur = None, [], {}, None
    for line in lines(text):
        if line.startswith("vma "):
            cur = parse_vma_line(line[4:])
            vmas.append(cur)
        elif line.startswith("  @ ") and cur is not None:
            d = kv(line)
            cur.flags = set() if d.get("flags", "-") == "-" else set(d["flags"].split(","))
            cur.has_attrs = True
            cur.present, cur.private, cur.swap = (_int(d.get(k)) for k in ("present", "private", "swap"))
        elif line.startswith("  hugetlb VMA") and cur is not None:
            cur.hugetlb = True
        elif line.startswith("  ") and cur is not None and "->" in line:
            cur.extents.append(line.strip())
        elif line.startswith("id ") and ident is None:
            ident = parse_ident(line)
        elif line.startswith("# total") and "vmas" not in totals:
            totals.update((k, int(v)) for k, v in kv(line).items() if v.isdigit())
        elif line == TRUNC_LINE:
            totals["truncated"] = 1
    return ident, vmas, totals


def pmap_incomplete(vmas, totals):
    """Why a parsed pmap does not list every VMA, or None."""
    if totals.get("truncated"):
        return f"{TRUNC_TEXT}: only {len(vmas)} VMAs are listed"
    if "vmas" not in totals:
        return "the module's pmap response has no total line"
    if totals["vmas"] != len(vmas) or totals.get("map_count", totals["vmas"]) != totals["vmas"]:
        return (f"pmap listed {len(vmas)} VMAs, walked {totals['vmas']}, "
                f"of {totals.get('map_count', '?')} in the process")
    return None


def parse_extent(text):
    """'VA-VA -> PA-PA|swap:T:O|- COUNT x SIZE KIND FLAGS [zero-page]' -> dict ('-': no frame,
    such as a guard marker of MADV_GUARD_INSTALL)."""
    f = text.split()
    lo, hi = (int(x, 16) for x in f[0].split("-"))
    d = {"start": lo, "end": hi, "target": f[2], "count": int(f[3]), "size": f[5],
         "kind": f[6], "bits": f[7] if len(f) > 7 else "", "zero": "zero-page" in f}
    if f[2] != "-" and "-" in f[2] and not f[2].startswith("swap"):
        d["pa"] = int(f[2].split("-")[0], 16)
    return d


def parse_vtop(text):
    """{'ident', 'paging', 'vma', 'gap', 'refused', 'levels': [(NAME, dict)], 'pti', 'leaf', 'frame'}"""
    out = {"ident": None, "paging": {}, "vma": None, "gap": None, "refused": None,
           "levels": [], "pti": None, "leaf": None, "frame": None}
    seen = set()
    for line in lines(text):
        key, _, rest = line.partition(" ")
        if key in seen:
            continue                    # one of each, the first (only the levels repeat)
        if key in ("id", "paging", "vma", "gap", "refused", "pti", "leaf", "frame"):
            seen.add(key)
        if key == "id":
            out["ident"] = parse_ident(line)
        elif key == "paging":
            out["paging"] = kv(rest)
        elif key == "vma":
            out["vma"] = parse_vma_line(rest)
        elif key == "gap":
            out["gap"] = {k: int(v, 16) for k, v in kv(rest).items()}
        elif key == "refused":
            out["refused"] = rest
        elif key in ("PGD", "P4D", "PUD", "PMD", "PTE"):
            out["levels"].append((key, kv(rest)))
        elif key == "pti":
            out["pti"] = kv(rest)
        elif key == "leaf":
            out["leaf"] = kv(rest)
        elif key == "frame":
            out["frame"] = kv(rest)
    return out
