# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Yiping Tan
"""A stand-in for /proc/pmscan built from /proc, for the tests without root.

It serves our own processes only (this one and its children), in protocol 3:
names escaped as the module escapes them, requests checked as the module checks
them (keys, values, identity). Known gaps: PFNs are 0 (no physical
addresses) without CAP_SYS_ADMIN, `exec` is derived from AT_ENTRY, the
page-cache fill reads the file (never for shared anonymous memory, which it
cannot open; a memfd or deleted file only through map_files, which needs privilege,
or a descriptor the process still holds: `file_at=` on one it closed gives EACCES,
where the module reads it), the zero page is guessed (all zeros, not exclusively mapped), and
the system walks list only the processes we can read.
"""
import errno
import os
import re
import stat
import struct

PAGE = 4096
REC = struct.Struct("<QQQQIBB26x")
KINDS = ("file", "anon", "zero", "cache", "nopte", "swap", "other", "busy", "noread", "novma")
AUXV = {3: "AT_PHDR", 4: "AT_PHENT", 5: "AT_PHNUM", 6: "AT_PAGESZ", 7: "AT_BASE", 8: "AT_FLAGS",
        9: "AT_ENTRY", 11: "AT_UID", 12: "AT_EUID", 13: "AT_GID", 14: "AT_EGID", 15: "AT_PLATFORM", 16: "AT_HWCAP",
        17: "AT_CLKTCK", 23: "AT_SECURE", 25: "AT_RANDOM", 26: "AT_HWCAP2", 31: "AT_EXECFN",
        33: "AT_SYSINFO_EHDR", 51: "AT_MINSIGSTKSZ"}


def _err(code):
    return OSError(code, os.strerror(code))


def _read(path, mode="r"):
    if "b" in mode:
        with open(path, mode) as f:
            return f.read()
    # names in /proc files may be any bytes: no decoding errors, no newline translation (\r)
    with open(path, mode, encoding="utf-8", errors="surrogateescape", newline="") as f:
        return f.read()


def _bytes(s):
    return s if isinstance(s, bytes) else s.encode("utf-8", "surrogateescape")


def _escape(s):
    """The module's ms_escape() (comm, argv0): bytes <= ' ', >= 0x7f and '\\' as \\ooo."""
    return "".join(chr(c) if 0x20 < c < 0x7f and c != 0x5c else f"\\{c:03o}" for c in _bytes(s))


def _escape_path(s):
    """The module's path escaping (protocol 2 on): bytes < ' ', 0x7f and '\\' as \\ooo, the rest raw."""
    out = bytearray()
    for c in _bytes(s):
        out += b"\\%03o" % c if c < 0x20 or c == 0x7f or c == 0x5c else bytes([c])
    return out.decode("utf-8", "surrogateescape")


def _comm(pid):
    """task->comm, raw (/proc/PID/status escapes it; /proc/PID/comm adds one newline)."""
    return _read(f"/proc/{pid}/comm", "rb")[:-1]


def _argv0(pid):
    """Base name of argv[0] as ms_read_argv0() gives it: escaped, '-' when empty, '?' unreadable."""
    try:
        cmd = _read(f"/proc/{pid}/cmdline", "rb")
    except OSError:
        return "?"
    if not cmd:
        return "?"
    arg = cmd.split(b"\0")[0]
    base = arg.rfind(b"/") + 1
    if base == len(arg):
        base = 0
    return _escape(arg[base:]) or "-"


_MEMFS = None


def _memfs_dev(dev):
    """The module's `memfs` flag: the file is on tmpfs or ramfs (mounts as /proc/self/mountinfo lists them)."""
    global _MEMFS
    if _MEMFS is None:
        _MEMFS = set()
        with open("/proc/self/mountinfo") as f:
            for line in f:
                left, _, right = line.partition(" - ")
                if right.split()[:1] in (["tmpfs"], ["ramfs"]):
                    _MEMFS.add(left.split()[2])
    return f"{os.major(dev)}:{os.minor(dev)}" in _MEMFS


def _pseudo(name):
    """A pseudo file (no parent: alloc_file_pseudo()): a memfd, shared anonymous memory, SysV shm,
    hugetlb anonymous memory, an aio ring.
    d_path() gives it the ' (deleted)' suffix, but it is not unlinked: the module never flags it
    `deleted` (d_unlinked() is false)."""
    return name.startswith(("/memfd:", "/dev/zero (deleted)", "/SYSV", "/anon_hugepage (deleted)",
                            "/[aio] (deleted)"))


def _deleted(name):
    return name.endswith(" (deleted)") and not _pseudo(name)


def _exe_flags(exe, st_dev):
    """ms_file_flags(): deleted, memfd, memfs ('-' for none). A memfd is a shmem pseudo file."""
    memfd = exe.startswith("/memfd:")
    fl = [n for n, on in (("deleted", _deleted(exe)), ("memfd", memfd),
                          ("memfs", memfd or _memfs_dev(st_dev))) if on]
    return ",".join(fl) or "-"


def _anon_shared(v):
    """Shared anonymous memory (a private shmem inode): MAP_SHARED|MAP_ANONYMOUS, SysV shm. Not
    SHM_HUGETLB: that file is on hugetlbfs, not shmem (ms_vma_anon_shared())."""
    return (bool(v["ino"]) and v["name"].startswith(("/dev/zero (deleted)", "/SYSV", "[anon_shmem:"))
            and "ht" not in v["vmflags"].split())


def _dev_zero(v):
    """A private mapping of /dev/zero: anonymous memory (vma_is_anonymous), read like any."""
    return v["name"] == "/dev/zero" and "s" not in v["perms"]


def _exe_dev(es, maps, exe=None):
    """The program's device as the module prints it (the superblock's s_dev, as in maps): stat()
    gives a btrfs subvolume's own anonymous device instead. From the VMA of its inode named as
    /proc/PID/exe (@exe: another file system can have a file with that inode number), else stat()."""
    v = next((v for v in (maps.vmas if maps else ()) if v["ino"] == es.st_ino and v["off"] == 0 and
              v["name"] == exe), None) if exe else None
    return f"{v['maj']:02x}:{v['min']:02x}" if v else f"{os.major(es.st_dev):02x}:{os.minor(es.st_dev):02x}"


def _anon(v):
    """vma_is_anonymous() (pmap's `anon`): no file and no special mapping ([vdso], [vvar], ...),
    or a private mapping of /dev/zero."""
    name = v["name"]
    return (not v["ino"] and (not name or name in ("[heap]", "[stack]") or name.startswith("[anon:"))
            or _dev_zero(v))


def _shmem(v):
    """shmem_file() (pmap's `shmem`): shared anonymous memory, SysV shm, a memfd, or a file on
    tmpfs (mounts as /proc/self/mountinfo lists them; a hugetlbfs memfd is not shmem)."""
    if not v["ino"] or _anon(v):
        return False
    if _anon_shared(v) or v["name"].startswith("/memfd:"):
        return "ht" not in v["vmflags"].split()
    return f"{v['maj']}:{v['min']}" in _tmpfs()


_TMPFS = None


def _tmpfs():
    """{'MAJ:MIN'} (decimal) of the tmpfs mounts in /proc/self/mountinfo."""
    global _TMPFS
    if _TMPFS is None:
        _TMPFS = set()
        with open("/proc/self/mountinfo") as f:
            for line in f:
                left, _, right = line.partition(" - ")
                if right.split()[:1] == ["tmpfs"]:
                    _TMPFS.add(left.split()[2])
    return _TMPFS


def _noread(v):
    """ms_vma_readable() is false: VM_IO/VM_PFNMAP, hugetlb, secretmem, or not a regular file."""
    if {"io", "pf", "ht"} & set(v["vmflags"].split()):
        return True
    name = v["name"]
    if not v["ino"] or _anon_shared(v) or _dev_zero(v) or name.startswith("/memfd:"):
        return False
    if name.startswith(("/secretmem", "/[aio]")) or not name.startswith("/"):
        return True                     # anon_inode:[io_uring], perf, BPF maps, aio rings: not regular files
    if name.startswith("/") and not name.endswith(" (deleted)"):
        try:
            return not stat.S_ISREG(os.stat(name).st_mode)
        except OSError:
            return False
    return False


class Maps:
    """/proc/PID/maps (+ smaps counters) of one process."""

    VMA = re.compile(rb"([0-9a-f]+)-([0-9a-f]+) (\S{4}) ([0-9a-f]+) ([0-9a-f]+):([0-9a-f]+) (\d+) *(.*)$", re.S)

    def __init__(self, pid):
        self.vmas = []
        cur = None
        for line in _read(f"/proc/{pid}/smaps", "rb").split(b"\n"):
            m = self.VMA.match(line)
            if m:
                # maps escapes only '\n' (as \012) in names; everything else is raw
                name = m[8].replace(b"\\012", b"\n").decode("utf-8", "surrogateescape")
                cur = dict(lo=int(m[1], 16), hi=int(m[2], 16), perms=m[3].decode(), off=int(m[4], 16),
                           maj=int(m[5], 16), min=int(m[6], 16), ino=int(m[7]), name=name, rss=0, anon=0,
                           swap=0, vmflags="")
                self.vmas.append(cur)
            elif cur is not None:
                k, _, v = line.decode("ascii", "replace").partition(":")
                if k in ("Rss", "Anonymous", "Swap"):
                    cur[{"Rss": "rss", "Anonymous": "anon", "Swap": "swap"}[k]] = int(v.split()[0]) * 1024 // PAGE
                elif k == "VmFlags":
                    cur["vmflags"] = v

    def at(self, va):
        return next((v for v in self.vmas if v["lo"] <= va < v["hi"]), None)


def stat_fields(pid):
    s = _read(f"/proc/{pid}/stat")
    rest = s[s.rindex(")") + 2:].split()
    return [None, None, None] + rest          # index = field number (state is field 3)


def _uses_mm(pid):
    """Some thread of process @pid still has its mm (the module's ms_process_uses_mm()): an exited
    process whose mm lives on in a CLONE_VM child (vfork) reads as exited."""
    try:
        if stat_fields(pid)[3] not in ("Z", "X"):
            return True
        for t in os.listdir(f"/proc/{pid}/task"):
            s = _read(f"/proc/{pid}/task/{t}/stat")
            if s[s.rindex(")") + 2:].split()[:1] not in (["Z"], ["X"]):
                return True
    except (OSError, ValueError, IndexError):
        pass
    return False


class EmuTransport:
    def __init__(self):
        self.clk = os.sysconf("SC_CLK_TCK")

    def present(self):
        return True

    # ---- requests
    # ms_files[] of module/ms_procfs.c: the keys each file takes, and those it needs
    KEYS = {"proc": ({"pid", "start", "exec"}, {"pid"}),
            "pmap": ({"pid", "start", "exec", "summary"}, {"pid"}),
            "vtop": ({"pid", "start", "exec", "addr"}, {"pid", "addr"}),
            "mem": ({"pid", "start", "exec", "pagecache", "file_at"}, {"pid"})}
    TASK_SIZE_MAX = 0x7FFFFFFFF000

    @classmethod
    def _parse(cls, name, request):
        """{key: value} of a request, checked as ms_req_parse() checks it (EINVAL otherwise): at most
        256 bytes, no NUL, key=value tokens, each key known to this file and given once, the needed ones
        given, values that parse (summary/pagecache 0 or 1), addr below TASK_SIZE_MAX, no pagecache=0
        with file_at."""
        keys, need = cls.KEYS[name]
        text = request[:-1] if request.endswith("\n") else request
        if not request or len(request.encode()) > 256 or "\0" in request:
            raise _err(errno.EINVAL)
        d = {}
        for tok in text.split(" "):
            if not tok:
                continue
            k, sep, v = tok.partition("=")
            if not sep or k not in keys or k in d:
                raise _err(errno.EINVAL)
            try:
                if k in ("addr", "file_at"):
                    n = int(v, 0)
                    ok = 0 <= n < 1 << 64
                elif k in ("summary", "pagecache"):
                    ok = v in ("0", "1")
                else:
                    n = int(v, 10)
                    ok = (-(1 << 31) <= n < 1 << 31) if k == "pid" else 0 <= n < 1 << 64
            except ValueError:
                ok = False
            if not ok:
                raise _err(errno.EINVAL)
            d[k] = v
        if not need <= d.keys():
            raise _err(errno.EINVAL)
        if "addr" in d and int(d["addr"], 0) >= cls.TASK_SIZE_MAX:
            raise _err(errno.EINVAL)            # a kernel address
        if "file_at" in d and d.get("pagecache") == "0":
            raise _err(errno.EINVAL)            # file_at= reads nothing but the page cache
        return d

    def _req(self, request, name):
        if request is None:
            raise _err(errno.ESRCH)             # the module would fall back to the reader: not emulated
        d = self._parse(name, request)
        pid = int(d["pid"])
        if pid <= 0 or not os.path.exists(f"/proc/{pid}/stat"):
            raise _err(errno.ESRCH)
        st = _read(f"/proc/{pid}/status")
        if f"Tgid:\t{pid}\n" not in st or not _read(f"/proc/{pid}/maps"):
            raise _err(errno.ESRCH)
        start = self.start(pid)
        if "start" in d and int(d["start"]) != start:
            raise _err(errno.ESTALE)
        if "exec" in d and int(d["exec"]) != exec_id(pid):
            raise _err(errno.ESTALE)
        return pid, start, d

    def start(self, pid):
        return int(stat_fields(pid)[22]) * 1_000_000_000 // self.clk

    def text(self, name, request=None):
        if request is not None and name not in self.KEYS:
            raise _err(errno.EINVAL)            # this file takes no requests
        if name == "version":
            return f"pmscan 2 protocol 3 kernel={os.uname().release} srcversion=emulator\n"
        if name in ("tasks", "lru", "swap"):
            return self.tasks(name)
        if name == "anchors":
            return ("anchor init_mm: unresolved (emulator)\n"
                    "anchor paging: levels=4 pti=1 page_offset=0xffff888000000000 task_size_max=0x7ffffffff000\n")
        if name == "xcheck":
            n = self.tasks("tasks").count("\ntasks pid=")
            return ("== xcheck ==\n" + "".join(f"== {s}: entries={n} unique_mm={n} lists=1 ==\n"
                                               for s in ("tasks", "lru", "swap")) +
                    "-- tasks \\ lru (expected: 0)\n   count=0\n-- lru \\ tasks (expected: ~0)\n   count=0\n")
        if name not in self.KEYS:
            raise _err(errno.ENOENT)            # no such file
        pid, start, d = self._req(request, name)
        ident = f"id pid={pid} start={start} exec={exec_id(pid)}\n"
        if name == "proc":
            return ident + self.proc(pid)
        if name == "pmap":
            return ident + self.pmap(pid, d.get("summary") == "1")
        if name == "vtop":
            return ident + self.vtop(pid, int(d["addr"], 0))
        raise _err(errno.EINVAL)

    def mem(self, request):
        pid, _, d = self._req(request, "mem")
        return EmuMem(pid, int(d["file_at"], 0) if "file_at" in d else None, d.get("pagecache", "1") == "1",
                      exec_id(pid))

    # ---- files
    def _pids(self):
        return [int(p) for p in os.listdir("/proc") if p.isdigit()]

    def proc(self, pid):
        st = dict(l.split(":\t", 1) for l in _read(f"/proc/{pid}/status").split("\n") if ":\t" in l)
        f = stat_fields(pid)
        exe = os.readlink(f"/proc/{pid}/exe")
        es = os.stat(f"/proc/{pid}/exe")
        maps = Maps(pid)
        edev = _exe_dev(es, maps, exe)
        av = [f" {AUXV.get(t, f'AT_{t}')}={v:#x}" for t, v in auxv(pid)]
        env = _read(f"/proc/{pid}/environ", "rb")
        ld = "".join(c for k, c in ((b"LD_PRELOAD=", "P"), (b"LD_AUDIT=", "A"), (b"LD_LIBRARY_PATH=", "L"))
                     if any(e.startswith(k) for e in env.split(b"\0"))) or "-"
        rss = sum(v["rss"] for v in maps.vmas)
        swap = sum(v["swap"] for v in maps.vmas)
        r = lambda a, b: f"{int(f[a]):#x}-{int(f[b]):#x}"
        return (f"task comm={_escape(_comm(pid))} ppid={st['PPid'].strip()} uid={st['Uid'].split()[0]} "
                f"threads={st['Threads'].strip()} tracer={st['TracerPid'].strip()}\n"
                f"mm addr=ffff000000000000 pgd_pa=0x0 users=1 count=1 vmas={sum(v['name'] != '[vsyscall]' for v in maps.vmas)} rss={rss} swap={swap} "
                f"lists=L- uprobes=0 busy=0\n"
                f"exe dev={edev} ino={es.st_ino} size={es.st_size} "
                f"flags={_exe_flags(exe, es.st_dev)} path={_escape_path(exe)}\n"
                f"auxv{''.join(av)}\n"
                f"ranges arg={r(48, 49)} env={r(50, 51)} code={r(26, 27)} data={r(45, 46)} brk={int(f[47]):#x}-0x0 "
                f"stack={int(f[28]):#x} mmap_base=0x0 task_size=0x7ffffffff000\n"
                f"ldenv {ld}\nargv0 {_argv0(pid)}\n"
                f"vmas exec={sum('x' in v['perms'] for v in maps.vmas)} anon={sum(not v['ino'] for v in maps.vmas)} "
                f"file={sum(bool(v['ino']) for v in maps.vmas)} x_anon=0 wx=0 code_priv=0\n")

    def pmap(self, pid, summary):
        out = [f"# pmap pid={pid} comm={_escape(_comm(pid))} mm=0 pgd=0 pgd_pa=0x0\n"]
        n = extents_n = present = swap = 0
        for v in Maps(pid).vmas:
            name = v["name"]
            if name == "[vsyscall]":
                continue                # not a VMA: the module never lists it
            n += 1
            out.append(f"vma {v['lo']:08x}-{v['hi']:08x} {v['perms']} {v['off']:08x} {v['maj']:02x}:{v['min']:02x} "
                       f"{v['ino']}{' ' + _escape_path(name) if name else ''}\n")
            vf = set(v["vmflags"].split())
            if "ht" in vf:
                out.append("  hugetlb VMA: not walked\n")
            fl = []                     # in ms_vma_attrs() order
            if v["ino"] and _deleted(name):
                fl.append("deleted")
            if _anon_shared(v):
                fl.append("anon_shared")
            elif name.startswith("/memfd:"):
                fl.append("memfd")      # a hugetlbfs memfd too (it is not shmem)
            if _shmem(v):
                fl.append("shmem")
            if _anon(v):
                fl.append("anon")
            if "w" in v["perms"] and "x" in v["perms"]:
                fl.append("wx")
            if vf & {"io", "pf"}:
                fl.append("pfnmap")
            if "ht" in vf:
                fl.append("hugetlb")
            if _noread(v):
                fl.append("noread")
            out.append(f"  @ flags={','.join(fl) or '-'} present={v['rss']} private={v['anon']} "
                       f"swap={v['swap']}\n")
            present += v["rss"]
            swap += v["swap"]
            if not {"pfnmap", "hugetlb"} & set(fl):
                x = extents(pid, v)
                extents_n += len(x)
                if not summary:
                    out += x
        out.append(f"# total vmas={n} map_count={n} extents={extents_n} present={present} swap={swap}\n")
        return "".join(out)

    def vtop(self, pid, addr):
        maps = Maps(pid)
        v = maps.at(addr)
        out = ["paging levels=4 pti=1 pgd_pa=0x0 addr=%#x\n" % addr]
        if v is None:
            prev = max((x["hi"] for x in maps.vmas if x["hi"] <= addr), default=0)
            nxt = min((x["lo"] for x in maps.vmas if x["lo"] > addr and x["name"] != "[vsyscall]"), default=0)
            return "".join(out) + f"gap prev_end={prev:#x} next_start={nxt:#x}\n"
        out.append(f"vma {v['lo']:08x}-{v['hi']:08x} {v['perms']} {v['off']:08x} {v['maj']:02x}:{v['min']:02x} "
                   f"{v['ino']}{' ' + _escape_path(v['name']) if v['name'] else ''}\n")
        e = pagemap(pid, addr)
        if e & (1 << 63):
            out.append(f"leaf level=PTE kind=present pfn={e & ((1 << 55) - 1):#x} pa=0x0\n")
        elif e & (1 << 62):
            out.append(f"leaf level=PTE kind=swap type={e & 31} offset={(e >> 5) & ((1 << 50) - 1):#x}\n")
        else:
            out.append("leaf level=PTE kind=none\n")
        return "".join(out)

    def tasks(self, src):
        out, kthreads = [], 0
        for pid in sorted(self._pids()):
            try:
                st = dict(l.split(":\t", 1) for l in _read(f"/proc/{pid}/status").split("\n") if ":\t" in l)
                if st.get("Kthread", "0").strip() == "1" or "VmSize" not in st:
                    kthreads += 1
                    continue
                out.append(self._task(src, pid, st))
            except (OSError, KeyError, IndexError, ValueError):
                continue
        n = len(out)
        return "\n".join([f"== {src}: entries={n} unique_mm={n} lists=1 kthreads_skipped={kthreads} no_mm=0 "
                          f"dead_skipped=0 =="] + out) + "\n"

    def _task(self, src, pid, st):
        """One walker line; what /proc does not show to a normal user is filled in plausibly."""
        f = stat_fields(pid)
        exe, flags, dev, ino = "?", "-", "00:00", 0
        try:
            exe = os.readlink(f"/proc/{pid}/exe")
            es = os.stat(f"/proc/{pid}/exe")
            dev, ino = _exe_dev(es, None), es.st_ino
            flags = _exe_flags(exe, es.st_dev)
            dev = _exe_dev(es, Maps(pid), exe)  # last: smaps may not be readable
        except OSError:
            pass
        comm = _escape(_comm(pid))
        vmas = x_anon = wx = code_priv = 0
        ld, argv0 = "-", "?"
        try:
            maps = Maps(pid).vmas
            vmas = len(maps) - any(v["name"] == "[vsyscall]" for v in maps)
            x_anon = sum("x" in v["perms"] and not v["ino"] and not v["name"].startswith("[") for v in maps)
            wx = sum("w" in v["perms"] and "x" in v["perms"] for v in maps)
            code_priv = sum(v["anon"] for v in maps if "x" in v["perms"] and v["ino"])
            env = _read(f"/proc/{pid}/environ", "rb").split(b"\0")
            ld = "".join(c for k, c in ((b"LD_PRELOAD=", "P"), (b"LD_AUDIT=", "A"), (b"LD_LIBRARY_PATH=", "L"))
                         if any(e.startswith(k) for e in env)) or "-"
            argv0 = _argv0(pid)
        except OSError:
            pass
        kb = lambda k: int(st.get(k, "0 kB").split()[0])
        return (f"{src} pid={pid} tgid={pid} ppid={st['PPid'].strip()} uid={st['Uid'].split()[0]} "
                f"comm={comm} mm=ffff{pid:012x} pgd=0 pgd_pa=0x0 users=1 count=1 "
                f"mm_id=0 vmas={vmas} vsz={kb('VmSize')} rss={kb('VmRSS')} anon={kb('RssAnon')} "
                f"file={kb('RssFile')} shmem={kb('RssShmem')} swap={kb('VmSwap')} hwm={kb('VmHWM')} "
                f"lck=0 pin=0 data_vm=0 exec_vm=0 stack_vm=0 code=0-0 data=0-0 brk=0-0 stack=0 args=0-0 "
                f"mmap_base=0 memcg=0 flags=L------- thr={st['Threads'].strip()} "
                f"start={int(f[22]) * 1_000_000_000 // self.clk} vma_exec=0 vma_anon=0 vma_file=0 "
                f"x_anon={x_anon} wx={wx} code_priv={code_priv} ld_env={ld} argv0={argv0} exe_flags={flags} "
                f"exe_dev={dev} exe_ino={ino} uprobes=0 tracer={st['TracerPid'].strip()} busy=0 exe={_escape_path(exe)}")


def extents(pid, v):
    """The module's extent lines for one VMA, from pagemap: runs of present or swapped pages.
    PFNs read as 0 without CAP_SYS_ADMIN, and A/D bits are unknown, so runs split only on state."""
    n = (v["hi"] - v["lo"]) // PAGE
    try:
        with open(f"/proc/{pid}/pagemap", "rb") as f:
            f.seek(v["lo"] // PAGE * 8)
            raw = f.read(n * 8)
    except OSError:
        return []
    ents = struct.unpack(f"<{len(raw) // 8}Q", raw)
    bits = "".join(c if c in v["perms"].upper() else "-" for c in "W") + "--" + \
        ("X" if "x" in v["perms"] else "-") + "-----"
    out, i = [], 0
    while i < len(ents):
        state = ents[i] >> 62 & 3              # 2: present, 1: swapped, 0: none
        j = i
        while j + 1 < len(ents) and ents[j + 1] >> 62 & 3 == state:
            j += 1
        if state:
            lo, hi = v["lo"] + i * PAGE, v["lo"] + (j + 1) * PAGE
            if state & 2:
                target, kind = "000000000000-000000000000", "pte"
            else:
                e = ents[i]
                target, kind = f"swap:{e & 31}:{(e >> 5) & ((1 << 50) - 1):#x}", "swap"
            out.append(f"  {lo:012x}-{hi:012x} -> {target} {j - i + 1:6d} x 4K {kind:8s} {bits}\n")
        i = j + 1
    return out


def auxv(pid):
    """[(type, value)] of /proc/PID/auxv up to AT_NULL: pairs of u32 for a 32-bit program (its
    saved_auxv holds compat words), of u64 otherwise (the ELF class of /proc/PID/exe)."""
    aux = _read(f"/proc/{pid}/auxv", "rb")
    try:
        with open(f"/proc/{pid}/exe", "rb") as f:
            is32 = f.read(5) == b"\x7fELF\x01"
    except OSError:
        is32 = False
    fmt = struct.Struct("<II" if is32 else "<QQ")
    out = []
    for t, v in fmt.iter_unpack(aux[:len(aux) // fmt.size * fmt.size]):
        if t == 0:
            break
        out.append((t, v))
    return out


def exec_id(pid):
    """The stand-in for the module's exec counter: the page of AT_ENTRY (see the docstring)."""
    try:
        aux = auxv(pid)
    except OSError:
        raise _err(errno.ESRCH) from None
    return next((v >> 12 for t, v in aux if t == 9), 0)          # AT_ENTRY


def pagemap(pid, va):
    with open(f"/proc/{pid}/pagemap", "rb") as f:
        f.seek(va // PAGE * 8)
        b = f.read(8)
    return struct.unpack("<Q", b)[0] if len(b) == 8 else 0


class EmuMem:
    """`mem` records from pagemap + /proc/PID/mem (only for pages already present)."""

    def __init__(self, pid, file_at, pagecache, ex):
        self.pid, self.pagecache, self.ex = pid, pagecache, ex
        self.maps = Maps(pid)
        es = os.stat(f"/proc/{pid}/exe")
        # the module compares the inode itself: here device and inode (the device as pmap prints it)
        self.exe_key = (_exe_dev(es, self.maps, os.readlink(f"/proc/{pid}/exe")), es.st_ino)
        self.file = None
        if file_at is not None:
            v = self.maps.at(file_at)
            if v is None or not v["ino"] or _anon(v):     # no file, or anonymous (a private /dev/zero)
                raise _err(errno.ENXIO)
            self.file = self._open(v)
            self.fvma = v
            if self.file is None:
                raise _err(errno.EACCES)

    def _open(self, v):
        path = v["name"][:-10] if v["name"].endswith(" (deleted)") else v["name"]     # 3.8: no removesuffix
        for p in (f"/proc/{self.pid}/map_files/{v['lo']:x}-{v['hi']:x}", f"/proc/{self.pid}/root{path}",
                  f"/proc/{self.pid}/exe"):     # a deleted or memfd program: still open through exe
            try:
                f = open(p, "rb")
            except OSError:
                continue
            if os.fstat(f.fileno()).st_ino == v["ino"]:
                return f
            f.close()
        if _pseudo(v["name"]) or _deleted(v["name"]):
            return self._open_fd(v)
        return None

    def _open_fd(self, v):
        """A memfd or deleted file through a descriptor the process still holds (/proc/PID/fd/N: a
        child's are open to us). The module reads such a file's page cache through the VMA itself."""
        d = f"/proc/{self.pid}/fd"
        try:
            fds = os.listdir(d)
        except OSError:
            return None
        for n in fds:
            try:
                st = os.stat(f"{d}/{n}")
                if (st.st_ino, st.st_dev) != (v["ino"], os.makedev(v["maj"], v["min"])) or \
                        not stat.S_ISREG(st.st_mode):
                    continue
                f = open(f"{d}/{n}", "rb")
            except OSError:
                continue
            if os.fstat(f.fileno()).st_ino == v["ino"]:
                return f
            f.close()
        return None

    def pread(self, size, pos):
        if pos >= 1 << 63:
            raise OverflowError("signed integer is greater than maximum")     # as os.pread()
        if pos < 0 or pos % PAGE:
            raise _err(errno.EINVAL)
        if not os.path.exists(f"/proc/{self.pid}/stat") or not _uses_mm(self.pid):
            raise _err(errno.ESRCH)             # like the module: every read rechecks the process
        if exec_id(self.pid) != self.ex:
            raise _err(errno.ESTALE)
        out = bytearray()
        for i in range(size // (PAGE + 64)):
            rec = self._frec(pos + i * PAGE) if self.file else self._vrec(pos + i * PAGE)
            if rec is None:
                break
            out += rec
        return bytes(out)

    def _rec(self, va, pfn, pgoff, ino, dev, kind, flags, data):
        return REC.pack(va, pfn, pgoff, ino, dev, KINDS.index(kind), flags) + (data or bytes(PAGE))

    def _frec(self, pos):
        size = os.fstat(self.file.fileno()).st_size
        if pos >= (size + PAGE - 1) // PAGE * PAGE:
            return None
        data = os.pread(self.file.fileno(), PAGE, pos).ljust(PAGE, b"\0")
        return self._rec(pos, 0, pos // PAGE, self.fvma["ino"], os.makedev(self.fvma["maj"], self.fvma["min"]),
                         "cache", 0, data)

    def _vrec(self, va):
        if va >= 0x7FFFFFFFF000:
            return None
        v = self.maps.at(va)
        if v is None:
            return self._rec(va, 0, (1 << 64) - 1, 0, 0, "novma", 0, None)
        ino = v["ino"]
        dev = os.makedev(v["maj"], v["min"])
        is_file = bool(ino) and not _anon_shared(v) and not _dev_zero(v)
        pgoff = v["off"] // PAGE + (va - v["lo"]) // PAGE if ino else (1 << 64) - 1
        flags = 8 if ino and (f"{v['maj']:02x}:{v['min']:02x}", ino) == self.exe_key else 0
        if _noread(v):
            return self._rec(va, 0, pgoff, ino, dev, "noread", flags, None)
        e = pagemap(self.pid, va)
        if e & (1 << 63):
            try:
                with open(f"/proc/{self.pid}/mem", "rb", buffering=0) as f:
                    f.seek(va)
                    data = f.read(PAGE)
            except OSError:
                return self._rec(va, 0, pgoff, ino, dev, "noread", flags, None)
            pfn = e & ((1 << 55) - 1)           # 0 without CAP_SYS_ADMIN: no physical address then
            if e & (1 << 61):                   # PM_FILE: a page-cache page, shmem included (not anon)
                kind = "file"
            elif not e & (1 << 56) and data == bytes(PAGE):
                kind = "zero"                   # not exclusively mapped and all zeros: the zero page
            else:
                kind = "anon"
            return self._rec(va, pfn, pgoff, ino, dev, kind, flags, data)
        if e & (1 << 62):
            return self._rec(va, 0, pgoff, ino, dev, "swap", flags, None)
        if is_file and self.pagecache:
            f = self._open(v)
            if f is not None:
                with f:
                    data = os.pread(f.fileno(), PAGE, v["off"] + (va - v["lo"])).ljust(PAGE, b"\0")
                return self._rec(va, 0, pgoff, ino, dev, "cache", flags, data)
        return self._rec(va, 0, pgoff, ino, dev, "nopte", flags, None)

    def close(self):
        if self.file:
            self.file.close()
