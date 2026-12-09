# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Yiping Tan
"""One target process: identity, VMAs, memory reads and root filesystem."""
import bisect
import errno
import fcntl
import os
import re
import stat
from collections import OrderedDict

from .kernel import MAX_OFFSET, MEM_BATCH, PAGE, exe_path, pmap_incomplete

PAGE_MASK = ~(PAGE - 1)
CACHE_RUN = 64                          # Process.pages() keeps the records of runs up to this many pages
OPEN_FILES = 32                         # mapped files Process keeps open (the most recently used)
MAX_PASSWD = 1 << 24                    # bytes of a passwd file read
# programs that run a script: their comm and argv[0] describe the script, not themselves
# A snap's files are in /snap/NAME/REVISION/ (a read-only image root mounts), and /snap/NAME/current
# is a symlink to the revision in use. A refresh moves the symlink; a running process keeps the
# files of the revision it started with, which stays mounted until it exits.
SNAP_CURRENT = re.compile(r"^(/snap/[^/]+/)current(/.+)$")
SNAP_REVISION = re.compile(r"^x?[0-9]+$")
INTERPRETERS = re.compile(r"^(python[\d.]*|perl[\d.]*|ruby[\d.]*|node(js)?|bash|dash|sh|zsh|ksh|mksh|fish|"
                          r"lua[\d.]*|luajit|php[\d.]*|java|gjs|gjs-console|tclsh[\d.]*|wish[\d.]*|Rscript|"
                          r"guile[\d.]*|pypy[\d.]*|awk|gawk|mawk)$")


def page_down(a):
    return a & PAGE_MASK


def page_up(a):
    return (a + PAGE - 1) & PAGE_MASK


def _ns_ino(pid):
    try:
        return os.stat(f"/proc/{pid}/ns/mnt").st_ino
    except OSError:
        return None


def open_regular(path):
    """A read-only file object for @path when it is a regular file; OSError otherwise
    (FileNotFoundError when it is missing). Opened without blocking: a FIFO or a device in a root
    the target controls (a chroot in its own user namespace) would block a plain open() for ever."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "not a regular file", path)
        fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) & ~os.O_NONBLOCK)
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def read_passwd(path="/etc/passwd"):
    """{uid: (name, gid, home)} from a passwd file. Read directly, not through NSS, so
    pmscan never loads libnss_* modules into its own process (S0 looks for strangers)."""
    users = {}
    try:
        with open_regular(path) as f:
            text = f.read(MAX_PASSWD).decode("utf-8", "replace")
    except OSError:
        return users
    for line in text.split("\n"):
        p = line.split(":")
        if len(p) >= 6 and p[2].isdigit():
            users.setdefault(int(p[2]), (p[0], int(p[3]) if p[3].isdigit() else -1, p[5]))
    return users


def mount_fstypes(pid=None):
    """{(major, minor): fstype} of the mounts in our mount namespace and in @pid's (mountinfo's
    third field is the superblock's s_dev, the device /proc/PID/maps and the module print), or
    None when neither mountinfo can be read."""
    out, ok = {}, False
    for path in ["/proc/self/mountinfo"] + ([f"/proc/{pid}/mountinfo"] if pid else []):
        try:
            with open(path, "rb") as f:
                text = f.read().decode("utf-8", "surrogateescape")
        except OSError:
            continue
        ok = True
        for line in text.split("\n"):
            left, sep, right = line.partition(" - ")
            f = left.split(" ")
            a, _, b = f[2].partition(":") if len(f) > 2 else ("", "", "")
            if sep and a.isdigit() and b.isdigit():
                out[(int(a), int(b))] = right.split(" ", 1)[0]
    return out if ok else None


def same_dev(st_dev, dev, fstypes=None):
    """Is stat()'s @st_dev the module's @dev ('MAJ:MIN' in hex, the superblock's s_dev, as
    /proc/PID/maps gives it)? They are the same number, with two exceptions where the file is the
    same and the numbers differ: a file on overlayfs has the overlay's st_dev while its VMA shows
    the real file's device (mmap maps the real file: ovl_mmap; overlay's own stat: ovl_map_dev_ino),
    and a file on a btrfs subvolume has the subvolume's anonymous device while its VMA shows the
    file system's (that device is in no mountinfo line; a device that is, such as a tmpfs, is
    another file system). @fstypes (mount_fstypes()) tells them apart; without it the numbers must
    be equal. Two other anonymous devices (two tmpfs mounts, say) are two file systems."""
    try:
        maj, mnr = (int(x, 16) for x in dev.split(":"))
    except (AttributeError, ValueError):
        return False
    sd = (os.major(st_dev), os.minor(st_dev))
    if sd == (maj, mnr):
        return True
    return fstypes is not None and (fstypes.get(sd) == "overlay" or
                                    fstypes.get((maj, mnr)) == "btrfs" and fstypes.get(sd) in (None, "btrfs"))


def same_file(st, dev, ino, fstypes=None):
    """stat result @st is the file the module names by @dev and @ino (see same_dev())."""
    return st is not None and st.st_ino == ino and same_dev(st.st_dev, dev, fstypes)


class Root:
    """Paths as the process sees them: /proc/PID/root, and /proc/PID/map_files."""

    def __init__(self, pid):
        self.pid = pid
        self.base = f"/proc/{pid}/root"
        try:
            os.stat(self.base + "/")
            self.reachable = True
            self.is_host = os.path.samestat(os.stat(self.base + "/"), os.stat("/"))
        except OSError:
            self.reachable = False
            self.is_host = False

    def path(self, p):
        """Host path of @p, with symlinks resolved inside the root (or None).

        An absolute symlink met under /proc/PID/root resolves against *our*
        root, so a container's /lib64 -> /usr/lib64 would leave the container:
        every link is therefore followed here, one component at a time.
        """
        if not p or not p.startswith("/"):
            return None
        if self.is_host:
            return p
        r = self.resolve(p)
        return None if r is None else self.base + r

    def resolve(self, p):
        """@p with its symlinks resolved inside the root: the path from the process's own root, or
        None. Unlike path(), this resolves on the host too. The module and /proc/PID/maps print a
        path from *our* root (d_path()): for a chrooted process that is prefix + resolve(p)."""
        if not p or not p.startswith("/"):
            return None
        todo, done, hops = [x for x in p.split("/") if x], [], 0
        while todo:
            c = todo.pop(0)
            if c == ".":
                continue
            if c == "..":
                if done:
                    done.pop()
                continue
            here = self.base + "/" + "/".join(done + [c])
            try:
                target = os.readlink(here)
            except OSError:
                done.append(c)          # not a link (or missing): keep the name
                continue
            hops += 1
            if hops > 40:
                return None
            if target.startswith("/"):
                done = []
            todo = [x for x in target.split("/") if x] + todo
        return "/" + "/".join(done)

    @property
    def prefix(self):
        """Where this root is, as d_path() prints it from ours ('' for our own root, or when that
        cannot be told): the start of the VMA paths of a process chrooted there."""
        if not hasattr(self, "_prefix"):
            self._prefix = ""
            if self.base and not self.is_host:
                try:
                    t = os.readlink(self.base)
                except OSError:
                    t = ""
                if t.startswith("/") and not t.endswith(" (deleted)"):
                    self._prefix = t.rstrip("/")
        return self._prefix

    @property
    def fstypes(self):
        """mount_fstypes() for this process and us (read once)."""
        if not hasattr(self, "_fstypes"):
            self._fstypes = mount_fstypes(self.pid)
        return self._fstypes

    def same_file(self, st, dev, ino):
        """@st is the file a VMA of this process shows as device @dev and inode @ino (same_dev())."""
        return same_file(st, dev, ino, self.fstypes)

    def stat(self, p):
        try:
            hp = self.path(p) if self.reachable else None
            return os.stat(hp) if hp else None
        except OSError:
            return None

    @property
    def load_root(self):
        """The root the process had before a chroot(), or None when it is not chrooted.

        Daemons such as avahi-daemon (/etc/avahi) and rtkit-daemon (/proc) load their libraries
        first and chroot after, so link_map names are paths in the root they had then: the root of
        their mount namespace. In our namespace that is ours. In another one it is the root of the
        lowest PID there whose root differs from the process's. When there is none (rtkit-daemon
        is alone in the namespace systemd gives it), it is ours: a service's namespace is a copy
        of the host's mounts. Callers compare inodes, so a wrong guess only means "no match"."""
        if not hasattr(self, "_load_root"):
            self._load_root = None
            try:
                here = os.stat(self.base + "/")
                host = Root.__new__(Root)
                host.pid, host.base, host.reachable, host.is_host = self.pid, "", True, True
                top = host
                ns = os.stat(f"/proc/{self.pid}/ns/mnt").st_ino
                if ns != os.stat("/proc/self/ns/mnt").st_ino:
                    for p in sorted(int(p) for p in os.listdir("/proc") if p.isdigit()):
                        if p != self.pid and _ns_ino(p) == ns:
                            r = Root(p)
                            if r.reachable and not os.path.samestat(os.stat(r.base + "/"), here):
                                top = r
                                break
                if self.reachable and not os.path.samestat(here, os.stat((top.base or "") + "/")):
                    self._load_root = top
            except (OSError, ValueError):
                pass
        return self._load_root

    def stat_loaded(self, p, ino=None, dev=None):
        """stat() of a name the loader recorded (link_map, PT_INTERP, a preload): in the process's
        root, or, when it is not there (or not inode @ino, on device @dev when given) and the
        process is chrooted, in the root it had when it loaded it."""
        st = self.stat(p)

        def other(st):
            return ino is not None and (st.st_ino != ino or
                                        dev is not None and not same_dev(st.st_dev, dev, self.fstypes))
        if (st is None or other(st)) and self.load_root is not None:
            st2 = self.load_root.stat(p)
            if st2 is not None:
                return st2
        if (st is None or other(st)) and ino is not None:
            st3 = self._snap_revision(p, other)
            if st3 is not None:
                return st3
        return st

    def _snap_revision(self, p, other):
        """For a name through /snap/NAME/current/: the stat() of the same file in another revision
        of that snap, when it is the loaded file (not @other), else None. The loader opened the
        path when `current` pointed at that revision; a snap refresh has moved it since."""
        m = SNAP_CURRENT.match(p)
        if not m or not self.reachable or ".." in m.group(2).split("/"):
            return None
        try:
            revs = os.listdir(self.path(m.group(1)) or "")
        except OSError:
            return None
        for rev in sorted(revs):
            if SNAP_REVISION.match(rev):
                st = self.stat(m.group(1) + rev + m.group(2))
                if st is not None and not other(st):
                    return st
        return None

    def users(self):
        """The process's own /etc/passwd (a container has its own): {uid: (name, gid, home)}."""
        if not hasattr(self, "_users"):
            self._users = read_passwd(self.path("/etc/passwd") or "") if self.reachable else {}
        return self._users

    def read_text(self, p, limit=1 << 16):
        """(text, None) | (None, 'missing') | (None, 'unreachable')."""
        if not self.reachable:
            return None, "unreachable"
        try:
            with open_regular(self.path(p) or "") as f:
                return f.read(limit).decode("utf-8", "replace"), None
        except FileNotFoundError:
            return None, "missing"
        except OSError:
            return None, "unreachable"

    def open_mapped(self, vma, exe_key=None):
        """A read-only file object for the file @vma maps (the same inode), or None.
        @exe_key: the program's (dev, ino); /proc/PID/exe is tried only for that file.
        map_files and exe are the mapped file itself; a file found by its path must also be on
        the VMA's device: another filesystem can have a file with that inode number. A btrfs
        subvolume or overlay file found by path, whose stat() device differs from the VMA's
        (same_dev()), is taken only when map_files is refused to us (not privileged): when it is
        there but no longer at these bounds (the VMA changed after pmap), the path could name
        another subvolume's file with the same inode number (inode numbers restart in each one)."""
        mf = f"/proc/{self.pid}/map_files/{vma.start:x}-{vma.end:x}"
        candidates = [(mf, False)]
        if exe_key is not None and (vma.dev, vma.ino) == exe_key:
            candidates.append((f"/proc/{self.pid}/exe", False))    # the program, even deleted
        if vma.path and self.reachable:
            candidates.append((self.path(vma.path), True))
            if self.load_root is not None:      # chrooted after loading: the path is outside
                candidates.append((self.load_root.path(vma.path), True))
        loose = False                   # map_files refused (EPERM, EACCES): a differing device may be the file's
        for p, by_name in candidates:
            if not p:
                continue
            try:
                f = open_regular(p)
            except OSError as e:
                if p == mf:
                    loose = e.errno in (errno.EPERM, errno.EACCES)
                continue
            st = os.fstat(f.fileno())
            if (st.st_ino == vma.ino and
                    (not by_name or same_dev(st.st_dev, vma.dev, self.fstypes if loose else None))):
                return f
            f.close()
        if loose and vma.memfd:         # a memfd has no path: a descriptor the process still holds
            return self._open_fd(vma)
        return None

    def _open_fd(self, vma):
        """The file @vma maps through /proc/PID/fd/N, the same device and inode, or None."""
        d = f"/proc/{self.pid}/fd"
        try:
            fds = os.listdir(d)
        except OSError:
            return None
        for n in fds:
            try:
                if not same_file(os.stat(f"{d}/{n}"), vma.dev, vma.ino):
                    continue
                f = open_regular(f"{d}/{n}")
            except OSError:
                continue
            st = os.fstat(f.fileno())
            if same_file(st, vma.dev, vma.ino):
                return f
            f.close()
        return None


class Process:
    """The target: everything comes from one kernel identity (pid, start, exec)."""

    def __init__(self, kernel, pid, passive=False, pagecache=True):
        self.k = kernel
        self.info = kernel.proc(pid)
        self.ident = self.info.ident
        self.pid = self.ident.pid
        _, self.vmas, self.totals = kernel.pmap(self.ident, summary=True)
        # None, or why the run cannot see the whole address space (the caller reports it)
        self.truncated = ("the module's proc response was cut" if self.info.truncated else
                          pmap_incomplete(self.vmas, self.totals))
        rng = self.info.ranges.get("task_size")
        self.task_size = rng if isinstance(rng, int) and 0 < rng <= MAX_OFFSET else MAX_OFFSET
        self.passive = passive
        self.pagecache = pagecache      # False: `mem` fills nothing from the page cache (testing)
        self.root = Root(self.pid)
        self.swapped_in = {}            # page va -> why it was read back
        self.unread = {}                # page va -> kind, for pages that stayed unknown
        self._pages = {}
        self._mem = None
        self._pm = None                 # fd of /proc/PID/mem (-1: cannot be opened)
        self._files = OrderedDict()     # (dev, ino) -> open file object, at most OPEN_FILES (LRU)
        self._file_ids = {}             # (dev, ino) -> (st_dev, st_ino) of the file first opened, or None
        self._vindex = None             # (vmas list, starts) for vma_at()

    # ---- identity and VMAs
    @property
    def comm(self):
        return self.info.comm

    @property
    def exe_path(self):
        """The program's path, without the ' (deleted)' suffix when the module flags it deleted (or
        it is a memfd)."""
        return exe_path(self.info.exe_path, self.info.exe_flags)

    @property
    def exe_key(self):
        return self.info.exe.get("dev"), int(self.info.exe.get("ino", 0))

    def still_same(self):
        """Raise Stale/Gone when the process exec'd or exited since the start of the run. The module
        checks a request's identity when it is written: a `mem` request is opened and closed,
        nothing is read (`proc` would gather the whole process summary)."""
        self.k.mem(self.ident).close()

    def vma_at(self, va):
        """The VMA holding @va, or None (binary search: pmap lists VMAs in address order)."""
        if self._vindex is None or self._vindex[0] is not self.vmas or len(self._vindex[1]) != len(self.vmas):
            self._vindex = (self.vmas, [v.start for v in self.vmas])
        i = bisect.bisect_right(self._vindex[1], va) - 1
        if i >= 0 and self.vmas[i].contains(va):
            return self.vmas[i]
        return None

    def vmas_of(self, dev, ino):
        return [v for v in self.vmas if v.ino == ino and v.dev == dev and v.is_file]

    # ---- memory
    def _memfile(self):
        if self._mem is None:
            self._mem = self.k.mem(self.ident, pagecache=self.pagecache)
        return self._mem

    def pages(self, va, n, cache=True):
        """`mem` records for @n pages from page-aligned @va. With @cache False, or for more than
        CACHE_RUN pages (a whole code segment: kept, they would stay in RAM for the whole run),
        records already cached are still used, but new ones are not stored."""
        va = page_down(va)
        if not cache or n > CACHE_RUN:
            got = {p.vaddr: p for p in self._memfile().pages(va, n)}
            return [self._pages.get(a) or got.get(a) for a in range(va, va + n * PAGE, PAGE)]
        want = [a for a in range(va, va + n * PAGE, PAGE) if a not in self._pages]
        i = 0
        while i < len(want):
            j = i
            while j + 1 < len(want) and want[j + 1] == want[j] + PAGE:
                j += 1
            for p in self._memfile().pages(want[i], j - i + 1):
                self._pages[p.vaddr] = p
            i = j + 1
        return [self._pages.get(a) for a in range(va, va + n * PAGE, PAGE)]

    def page(self, va):
        return self.pages(va, 1)[0]

    def mapped_file(self, vma):
        """A read-only file object for the file @vma maps (Root.open_mapped()), or None. Use it
        before the next call: only the OPEN_FILES most recently used stay open (a process can map
        more files than we may hold descriptors), and the others are opened again when asked for,
        only when they are still the file first opened (its device and inode). A file that could
        not be opened is not tried again."""
        key = (vma.dev, vma.ino)
        f = self._files.get(key)
        if f is not None:
            self._files.move_to_end(key)
            return f
        if key in self._file_ids and self._file_ids[key] is None:
            return None
        f = self.root.open_mapped(vma, self.exe_key)
        if f is not None:
            st = os.fstat(f.fileno())
            first = self._file_ids.setdefault(key, (st.st_dev, st.st_ino))
            if first != (st.st_dev, st.st_ino):
                f.close()
                return None
            self._files[key] = f
            while len(self._files) > OPEN_FILES:
                self._files.popitem(last=False)[1].close()
        else:
            self._file_ids.setdefault(key, None)
        return f

    def close_files(self):
        """Close the mapped files kept open (mapped_file() opens them again when asked)."""
        while self._files:
            self._files.popitem()[1].close()

    def _page_bytes(self, p, why, va=None):
        """The 4,096 bytes the process sees at page @p (the record for @va), or None when unknown."""
        if p is None:
            if va is not None:
                self.unread.setdefault(va, "novma")
            return None
        if p.kind == "busy":                    # it changed while the module read it: once more
            p2 = self._memfile().pages(p.vaddr, 1)
            if p2:
                if p.vaddr in self._pages:
                    self._pages[p.vaddr] = p2[0]
                p = p2[0]
        if p.has_data:
            return p.data
        vma = self.vma_at(p.vaddr)
        if p.kind == "nopte" and vma is not None:
            if vma.private_anon:
                return bytes(PAGE)              # never touched: reads as zeros
            if self.passive and vma.shmem:
                # reading a shmem file can swap the page back in: not with --passive
                self.unread.setdefault(p.vaddr, "shmem")
                return None
            f = self.mapped_file(vma)
            if f is not None:
                try:
                    data = os.pread(f.fileno(), PAGE, vma.file_off(p.vaddr))
                    return data.ljust(PAGE, b"\0")
                except (OSError, OverflowError):
                    pass
        if p.kind in ("swap", "nopte") and not self.passive and vma is not None:
            data = self._proc_mem(p.vaddr)
            if data is not None:
                self.swapped_in.setdefault(p.vaddr, why)
                return data
        self.unread.setdefault(p.vaddr, p.kind)
        return None

    UNREAD = {"swap": "swapped out",
              "nopte": "not in RAM and the file is not readable",
              "shmem": "shared memory not in RAM (not read back with --passive)",
              "other": "a guard page, device memory, or a page being migrated or poisoned",
              "novma": "not mapped",
              "busy": "busy (try again)"}

    def unread_reason(self, start, end):
        """Why bytes in [start, end) could not be read: a short lowercase phrase from the kinds of
        the pages that stayed unknown (C3 of the fix plan; libs words its not_checked with it)."""
        out = []
        for va in sorted(va for va in self.unread if start - PAGE < va < end):
            k = self.unread[va]
            if k == "noread":
                v = self.vma_at(va)
                why = ("device or hugetlb memory" if v is None or v.flags & {"noread", "pfnmap", "hugetlb"}
                       else "a memory error (hwpoison), or not a page of the mapped file" if v.is_file
                       else "a memory error (hwpoison)")
            else:
                why = self.UNREAD.get(k, "not readable")
            if why not in out:
                out.append(why)
        return ", ".join(out) or "not readable"

    def _proc_mem(self, va):
        """Page @va through /proc/PID/mem (this brings it into RAM), or None.

        The file is opened once, and the identity checked after the open: the open pins the mm
        of whatever has the PID then, so a reused PID is refused (Stale) instead of read."""
        if self._pm is None:
            try:
                fd = os.open(f"/proc/{self.pid}/mem", os.O_RDONLY | os.O_CLOEXEC)
            except OSError:
                self._pm = -1
                return None
            try:
                self.still_same()
            except BaseException:
                os.close(fd)
                raise
            self._pm = fd
        if self._pm < 0 or not 0 <= va < MAX_OFFSET - PAGE:
            return None
        try:
            data = os.pread(self._pm, PAGE, va)
        except (OSError, OverflowError, ValueError):
            return None
        return data if len(data) == PAGE else None

    def read(self, va, size, why=""):
        """Bytes [va, va + size) as the process sees them, or None if any page is unknown.

        Read through the module's `mem` file, which never faults anything in.
        A page with no frame resolves as: never-touched private anonymous memory,
        zeros; a file page neither mapped nor cached, the same bytes from the
        mapped file (not for shmem with passive: that could swap it in); a
        swapped-out page, read back through /proc/PID/mem (this brings it into
        RAM and is recorded in `swapped_in`), or unknown with passive. Unknown
        pages are recorded in `unread` (unread_reason() words them).
        """
        if size <= 0:
            return b""
        first = page_down(va)
        if va < 0 or va + size > self.task_size:
            self.unread.setdefault(first, "novma")      # not a user address (a pointer from memory)
            return None
        end = page_up(va + size)
        out = bytearray()
        a = first
        keep = (end - first) // PAGE <= CACHE_RUN
        while a < end:                  # a batch at a time: stop at the first unknown page
            n = min((end - a) // PAGE, MEM_BATCH)
            for i, p in enumerate(self.pages(a, n, cache=keep)):
                b = self._page_bytes(p, why, a + i * PAGE)
                if b is None:
                    return None
                out += b
            a += n * PAGE
        o = va - first
        return bytes(out[o:o + size])

    def word(self, va, size=8, why=""):
        b = self.read(va, size, why)
        return int.from_bytes(b, "little") if b is not None else None

    def cstr(self, va, limit=4096, why=""):
        """NUL-terminated string at @va, or None when a page before its NUL cannot be read (a cut
        name is not the name). A string with no NUL in its first @limit bytes is returned cut at
        @limit (PATH_MAX is 4096 with the NUL: a longer l_name is no path the loader opened).
        Bytes that are not UTF-8 stay as surrogates (surrogateescape), so a path encodes back to
        its own bytes for os.* calls."""
        out = bytearray()
        while len(out) < limit:
            chunk = min(PAGE - (va % PAGE), limit - len(out))
            b = self.read(va, chunk, why)
            if b is None:
                return None
            i = b.find(b"\0")
            if i >= 0:
                return (out + b[:i]).decode("utf-8", "surrogateescape")
            out += b
            va += chunk
        return out.decode("utf-8", "surrogateescape")

    def _env_items(self):
        """[(NAME, value)] of the process's initial environment block, in order (a name can occur
        more than once), or None if unreadable. Read once per run. Bytes that are not UTF-8 stay as
        surrogates (surrogateescape, as in cstr() and the module's paths): a path in LD_PRELOAD
        compares equal to the mapped file's (print them through report.safe())."""
        if not hasattr(self, "_env"):
            self._env = None
            rng = self.info.ranges.get("env")
            if isinstance(rng, tuple) and rng[0] < rng[1] and rng[1] - rng[0] <= 1 << 22:
                b = self.read(rng[0], rng[1] - rng[0], "environment")
                if b is not None:
                    self._env = []
                    for item in b.split(b"\0"):
                        k, sep, v = item.partition(b"=")
                        if sep and k:
                            self._env.append((k.decode("utf-8", "surrogateescape"),
                                              v.decode("utf-8", "surrogateescape")))
        return self._env

    def environ(self):
        """{NAME: value} from the process's environment block, or None if unreadable. A name set
        more than once keeps its first value (env_all() gives every one)."""
        items = self._env_items()
        if items is None:
            return None
        env = {}
        for k, v in items:
            env.setdefault(k, v)
        return env

    def env_all(self, name):
        """Every value of @name in the initial environment block, in order ([] when it is not set),
        or None if the block is unreadable. ld.so reads such a block in order, so for most of its
        variables the last value is the one it used (rtld.c process_envvars)."""
        items = self._env_items()
        if items is None:
            return None
        return [v for k, v in items if k == name]

    def close(self):
        self._pages.clear()             # the page records kept for small reads (their bytes)
        if self._mem is not None:
            self._mem.close()
            self._mem = None
        if self._pm is not None and self._pm >= 0:
            os.close(self._pm)
        self._pm = None
        self.close_files()
