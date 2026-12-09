# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Yiping Tan
"""`pmscan extract`: rebuild the executable from a process's memory.

Writes <name>.mem, .elf, .run, .map, libs.txt and manifest.txt into
DIR/<name>.<pid>/; docs/extract.md describes each file.
"""
import contextlib
import errno
import grp
import hashlib
import io
import os
import re
import secrets
import signal
import stat
import struct
import sys
import time

from . import VERSION, elf as E
from .kernel import DATA_KINDS, PAGE
from .objects import MAX_PHDR_TABLE, Layout, build_image, read_file_cache
from .process import INTERPRETERS, page_down, page_up, read_passwd
from .report import kib, pct, safe, sudo_ids, table

KIND_HELP = {
    "file": "page-cache frames mapped by the process (the file's own pages)",
    "anon": "private copies the process wrote to (relocations, .data, .bss tail)",
    "zero": "the shared zero page",
    "cache": "not mapped by the process, copied from the file's page cache",
    "replaced": "the range is mapped by something other than the program file: its bytes",
    "nopte": "never loaded and not cached: zero-filled",
    "swap": "swapped out: zero-filled",
    "other": "a migration, device, marker (guard) or poisoned entry: zero-filled",
    "busy": "frame kept changing while being pinned: zero-filled",
    "noread": "memory error, or memory the module must not read: zero-filled",
    "novma": "nothing is mapped there: zero-filled",
    "gap": "not loaded by any segment and not cached: zero-filled",
}
TEXT_KINDS = DATA_KINDS + ("replaced",)
# libs.py's `via` of an "extra" object -> how it came (the `also` rows of the summary)
EXTRA_WHY = {
    "dlopen": "dlopen() plugin",
    "dlmopen": "dlmopen() plugin (own namespace)",
    "not in link_map": "not in link_map: not loaded by ld.so",
    "not asked for": "nothing needs it (link_map not readable: dlopen() or a wiped preload)",
}


# ---------------------------------------------------------------- names and folders
NAME_MAX_CHARS = 64                     # output names; a longer one is cut and ends with a hash
REGION_CAP = 64 << 20                   # --flagged saves at most this much of one region
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def safe_name(path):
    """The output name for a program at @path: its file name, made safe.

    At most NAME_MAX_CHARS characters: a longer name (a memfd name may have 249) is cut and
    ends with '-' and 8 hex digits of the SHA-256 of the whole name, so it still names one file.
    """
    p = path[:-10] if path.endswith(" (deleted)") else path
    raw = "memfd-" + p[7:] if p.startswith("/memfd:") else os.path.basename(p)
    base = re.sub(r"[^A-Za-z0-9._+-]", "_", raw).lstrip(".")
    if len(base) > NAME_MAX_CHARS:
        tag = hashlib.sha256(raw.encode("utf-8", "surrogateescape")).hexdigest()[:8]
        base = base[:NAME_MAX_CHARS - 9] + "-" + tag
    return base or "exe"


def user_path(p):
    """'~' is the home of the user who ran sudo."""
    if (p == "~" or p.startswith("~/")) and "SUDO_USER" in os.environ:
        home = next((h for n, _, h in read_passwd().values() if n == os.environ["SUDO_USER"]), None)
        if home:
            return home + p[1:]
    return os.path.expanduser(p)


def sudo_user():
    """(uid, gid, groups, name) of the user who ran sudo, when running as root through sudo; else None.

    The output is written with these credentials (see as_user). The primary group is SUDO_GID;
    without it, the group in /etc/passwd. The name comes from /etc/passwd read directly
    (read_passwd), as everywhere in pmscan; the supplementary groups
    come from os.getgrouplist(), which goes through NSS (it may load libnss_* modules: S0 has
    already run by then) so that groups from LDAP or sssd count too. A user who is not in
    /etc/passwd (LDAP, sssd) is named by SUDO_USER, which sudo sets with SUDO_UID."""
    if os.geteuid() != 0:
        return None
    ids = sudo_ids()
    if not ids or ids[0] == 0:
        return None
    uid, gid = ids
    pw = read_passwd().get(uid)                     # (name, gid, home)
    if gid < 0:
        gid = pw[1] if pw and pw[1] >= 0 else 65534     # no SUDO_GID and no passwd entry: nogroup
    name = pw[0] if pw else os.environ.get("SUDO_USER", "")
    groups = [gid]
    if name:
        try:
            groups = os.getgrouplist(name, gid)
        except (OSError, ValueError):       # ValueError: a NUL in the name
            pass
    return uid, gid, groups, name or str(uid)


def private_group(uid, gid, passwd="/etc/passwd", group="/etc/group", getgrgid=grp.getgrgid):
    """@gid when it is the private group of user @uid, else None. The local files decide (read
    directly): @uid is in @passwd with primary group @gid, @group has a line for @gid (its gid
    field read as a number, as glibc does) that lists no other member, and no other user in
    @passwd has @gid as primary group. NSS (@getgrgid) must then agree: with `files [SUCCESS=merge]
    sss` or the like it can add members the kernel honours at their login. Anything unknown (a
    user or group from LDAP/sssd, an unreadable file, a gid field that is not a number) gives
    None, so group write access is reported."""
    users = read_passwd(passwd)
    me = users.get(uid)
    if me is None or me[1] != gid or any(g == gid and u != uid for u, (_, g, _) in users.items()):
        return None
    found = False
    try:
        with open(group, errors="replace") as f:
            for line in f:
                p = line.rstrip("\n").split(":")
                if len(p) < 4:
                    continue
                f = p[2].strip()
                if not (f.isascii() and f.isdigit()):   # isdigit() alone takes '²', which int() refuses
                    return None             # "+" (NIS compat) or a broken line: unknown members
                if int(f) == gid:
                    found = True
                    if any(m and m != me[0] for m in p[3].split(",")):
                        return None
    except OSError:
        return None
    if not found:
        return None
    try:                                    # after S0, like sudo_user's getgrouplist
        g = getgrgid(gid)
    except (KeyError, OSError, OverflowError):
        return None
    return gid if g.gr_gid == gid and all(m == me[0] for m in g.gr_mem) else None


def shown_path(path):
    """@path relative to the working directory when that is shorter to read, else @path itself
    (also when the working directory has been deleted: this runs after the extraction is done)."""
    try:
        rel = os.path.relpath(path)
    except OSError:
        return path
    return path if rel.startswith("../..") else rel


NFS4_ACL_XATTRS = ("system.nfs4_acl", "system.nfs4_dacl")     # prefixes (system.nfs4_acl_xdr too)
ACL_XATTRS = ("system.posix_acl_access",) + NFS4_ACL_XATTRS


def access_acl(fd):
    """True unless the folder open at @fd is known to have no access ACL: POSIX, or NFSv4 (the
    NFS client lists system.nfs4_acl whenever the server supports ACLs; OpenZFS lists
    system.nfs4_acl_xdr). An O_PATH descriptor: flistxattr refuses it, so through /proc/self/fd."""
    try:
        return any(n.startswith(ACL_XATTRS) for n in os.listxattr(f"/proc/self/fd/{fd}"))
    except OSError as e:
        return e.errno not in (errno.ENOTSUP, errno.EOPNOTSUPP)    # no xattrs there: no ACL


def nfs4_acl(fd):
    """True when the folder open at @fd (O_PATH) lists an NFSv4 ACL. Its mode bits then come only
    from the OWNER@, GROUP@ and EVERYONE@ entries (RFC 8881 6.3.2): another entry can let a named
    user write in a folder whose mode is 755. False when that cannot be told (the mode checks
    still apply)."""
    try:
        return any(n.startswith(NFS4_ACL_XATTRS) for n in os.listxattr(f"/proc/self/fd/{fd}"))
    except OSError:
        return False


_as_user_depth = 0


@contextlib.contextmanager
def as_user(who):
    """Run the block with the effective uid, gid and groups of the user who ran sudo.

    @who is sudo_user()'s answer, found once per run (Output keeps it): it may go through NSS.
    Every write of the output happens inside: the files and folders are that user's from the
    start (no chown), and the kernel checks that user's rights, not root's. A process running as
    the user can rename or replace anything in its own folders while extract runs, so a write as
    root there could be sent anywhere (a symlink to /etc); as the user it cannot. Without sudo
    (@who None) the block runs unchanged.
    """
    global _as_user_depth
    if who is None or _as_user_depth > 0:
        _as_user_depth += 1
        try:
            yield
        finally:
            _as_user_depth -= 1
        return
    uid, gid, groups, _ = who
    old_groups, old_egid = os.getgroups(), os.getegid()
    switched = 0

    def undo():                         # step by step, so that running it twice is harmless
        global _as_user_depth
        nonlocal switched
        if switched == 3:
            _as_user_depth -= 1
            os.seteuid(0)               # the saved set-user-ID is still 0
            switched = 2
        if switched == 2:
            os.setegid(old_egid)
            switched = 1
        if switched == 1:
            os.setgroups(old_groups)
            switched = 0
    try:
        with _signals_held():           # a Ctrl-C half-way cannot leave a mix of credentials
            os.setgroups(groups)
            switched = 1
            os.setegid(gid)
            switched = 2
            os.seteuid(uid)
            switched = 3
            _as_user_depth += 1
        yield
    finally:
        try:
            with _signals_held():
                undo()
        finally:
            undo()                      # entering _signals_held() raised (a signal that came just before)


def _clear(fd):
    """Delete everything in the directory open at @fd, never following a symlink.

    Iterative, with at most one descriptor open besides @fd: a folder nested thousands deep
    (anyone who can write the folder can make one) exhausts neither Python's recursion limit
    nor the descriptor limit. The way back up is '..', checked to be the folder it came from."""
    stack = []                          # [(name, (dev, ino) of the folder holding it)], top down
    cur = fd
    try:
        while True:
            sub = None
            for n in os.listdir(cur):
                st = os.stat(n, dir_fd=cur, follow_symlinks=False)
                if stat.S_ISDIR(st.st_mode):
                    sub = n
                    break
                os.unlink(n, dir_fd=cur)
            if sub is not None:         # empty that one first, then come back here
                me = os.fstat(cur)
                nfd = os.open(sub, DIR_FLAGS, dir_fd=cur)
                if cur != fd:
                    os.close(cur)
                cur = nfd
                stack.append((sub, (me.st_dev, me.st_ino)))
                continue
            if not stack:
                return
            name, key = stack.pop()
            up = os.open("..", DIR_FLAGS, dir_fd=cur)
            os.close(cur)
            cur = up
            st = os.fstat(cur)
            if (st.st_dev, st.st_ino) != key:
                raise OSError(errno.ENOTEMPTY, f"{name} was moved while it was being deleted")
            os.rmdir(name, dir_fd=cur)
            if not stack:               # back at @fd's folder: go on with the caller's descriptor
                os.close(cur)
                cur = fd
    finally:
        if cur != fd:
            os.close(cur)


def _rmtree_at(dir_fd, name):
    fd = os.open(name, DIR_FLAGS, dir_fd=dir_fd)
    try:
        _clear(fd)
    finally:
        os.close(fd)
    os.rmdir(name, dir_fd=dir_fd)


@contextlib.contextmanager
def _signals_held():
    """Hold Ctrl-C, SIGTERM and SIGHUP back for the block (a few renames): they take effect after it."""
    sigs = {signal.SIGINT, signal.SIGTERM, signal.SIGHUP}
    # pthread_sigmask() runs the Python handlers of signals that arrived before it, after
    # changing the mask: KeyboardInterrupt may come out of it with the signals already blocked.
    # The first call changes nothing; the second is inside the try, so the mask is put back.
    old = signal.pthread_sigmask(signal.SIG_BLOCK, ())
    try:
        signal.pthread_sigmask(signal.SIG_BLOCK, sigs)
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, old)


class Output:
    """The output folder DIR/<name>.<pid>/, written so that nobody can redirect it.

    It is built under a temporary name next to its final one, '.<name>.<pid>.part-XXXXXXXX',
    and renamed into place by commit() only when complete: an earlier extraction of the PID is
    replaced only by a complete new one, and a failed run leaves it as it was. Every file and
    subfolder is created relative to an open directory descriptor, with O_EXCL and O_NOFOLLOW (a
    symlink or file planted in the folder is never followed or reused), and under sudo with the
    credentials of the user who ran it (as_user).
    """

    def __init__(self, base, name):
        self.name = name
        self.base = os.path.abspath(user_path(base))
        self.path = os.path.join(self.base, name)
        self.replaced = False
        self.committed = False
        self.base_fd = self.fd = None
        self.tmp = None
        self.old = None                 # the earlier extraction, renamed aside by commit()
        self.warnings = []              # about DIR (_check_base)
        self._dirs = {}
        self.who = who = sudo_user()    # once: it may go through NSS (os.getgrouplist)

        def denied(e):
            return OSError(f"cannot write to {self.base}: {e.strerror or e}" +
                           (f" (the output is written as {safe(who[3])}, the user who ran sudo)" if who else ""))
        with as_user(who):
            try:
                os.makedirs(self.base, mode=0o700, exist_ok=True)
                self.base_fd = os.open(self.base, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            except OSError as e:
                raise denied(e) from None
            self.warnings = self._check_base(*(who[:2] if who else (os.geteuid(), os.getegid())))
            try:
                self._existing()
                tmp = f".{name}.part-{secrets.token_hex(4)}"
                with _signals_held():       # discard() must learn of every folder made
                    os.mkdir(tmp, 0o700, dir_fd=self.base_fd)
                    self.tmp = tmp
                    self.fd = os.open(tmp, DIR_FLAGS, dir_fd=self.base_fd)
                os.fchmod(self.fd, 0o700)
            except PermissionError as e:
                self.discard()
                raise denied(e) from None
            except BaseException:
                self.discard()
                raise
        self._dirs[""] = self.fd

    def _check_base(self, uid, gid):
        """Warnings about DIR and the folders above it: the files are written safely, but whoever
        owns one of them, or may rename in it, can replace or remove the extraction after the run
        (a folder above DIR can be renamed away and a fake DIR put in its place).

        The folders are walked through '..' from the open DIR (the folders the files really are
        in, whatever symlinks the path had), up to the root directory. Write access for the
        group counts unless the group is the writing user's own (user private groups: with umask
        002 every folder a user makes is group-writable) and the folder has no access ACL (with
        one, the group bits are the mask of what named users and groups may do). A folder with an
        NFSv4 ACL gets a note whatever its mode bits: they do not show who may write there."""
        own_group = private_group(uid, gid)
        out = []
        path, names = self.base, os.path.realpath(self.base)    # for the messages only
        fd = self.base_fd
        try:
            st = os.fstat(fd)
            for _ in range(4096):               # a path has fewer levels than PATH_MAX bytes / 2
                n = len(out)
                if st.st_uid not in (uid, 0):
                    out.append(f"{path} belongs to uid {st.st_uid}, not to the writing user or root: "
                               "its owner can replace or delete this extraction")
                elif st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX:
                    acl = False
                    if not st.st_mode & 0o002 and st.st_gid == own_group:
                        acl = access_acl(fd)    # with an ACL the group bits are its mask
                    if st.st_mode & 0o002 or st.st_gid != own_group or acl:
                        out.append(f"{path} is writable by other users (mode {stat.S_IMODE(st.st_mode):o}"
                                   f"{' with an ACL' if acl else ''}, no sticky bit): they can replace "
                                   "or delete this extraction")
                if len(out) == n and nfs4_acl(fd):
                    out.append(f"{path} has an NFSv4 ACL (mode {stat.S_IMODE(st.st_mode):o}): the mode bits "
                               "do not show who may write in it; anyone the ACL lets write there can "
                               "replace or delete this extraction")
                try:                            # O_PATH: needs no read right on the folder
                    up = os.open("..", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=fd)
                except OSError:                 # not searchable by the writing user: stop there
                    break
                if fd != self.base_fd:
                    os.close(fd)
                fd = up
                parent = os.fstat(fd)
                if (parent.st_dev, parent.st_ino) == (st.st_dev, st.st_ino):
                    break                       # the root directory is its own parent
                st, names = parent, os.path.dirname(names)
                path = names
        finally:
            if fd != self.base_fd:
                os.close(fd)
        return out

    def _existing(self):
        """True when DIR/<name>.<pid> is an earlier extraction (or empty); raises for anything else."""
        try:
            st = os.stat(self.name, dir_fd=self.base_fd, follow_symlinks=False)
        except FileNotFoundError:
            return False
        names = None
        if stat.S_ISDIR(st.st_mode):
            fd = os.open(self.name, DIR_FLAGS, dir_fd=self.base_fd)
            try:
                names = os.listdir(fd)
            finally:
                os.close(fd)
        if names is None or (names and "manifest.txt" not in names):
            raise OSError(f"{self.path} exists and is not an earlier extraction: not replacing it")
        return True

    def _dir(self, rel):
        """The descriptor of subfolder @rel ('' for the folder itself), created on first use."""
        if rel not in self._dirs:
            parent, _, leaf = rel.rpartition("/")
            pfd = self._dir(parent)
            os.mkdir(leaf, 0o700, dir_fd=pfd)
            fd = os.open(leaf, DIR_FLAGS, dir_fd=pfd)
            os.fchmod(fd, 0o700)
            self._dirs[rel] = fd
        return self._dirs[rel]

    def write(self, rel, data, mode=0o600):
        """Create file @rel ('libs.txt', 'objects/x.mem') with @data; it must not exist yet."""
        parent, _, leaf = rel.rpartition("/")
        with as_user(self.who):
            fd = os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode,
                         dir_fd=self._dir(parent))
            with os.fdopen(fd, "wb") as f:
                os.fchmod(fd, mode)     # exactly @mode, whatever the umask
                f.write(data)

    def commit(self):
        """Rename the folder into place, replacing an earlier extraction; sets `replaced`.

        From the moment the new folder has its name, discard() leaves it alone: an interruption
        while the earlier extraction is deleted can then cost only that old copy, never both."""
        with as_user(self.who), _signals_held():
            st = os.stat(self.tmp, dir_fd=self.base_fd, follow_symlinks=False)
            me = os.fstat(self.fd)
            if (st.st_dev, st.st_ino) != (me.st_dev, me.st_ino):
                raise OSError(f"{os.path.join(self.base, self.tmp)} was moved or replaced during the run")
            if self._existing():
                self.old = f".{self.name}.old-{secrets.token_hex(4)}"
                os.rename(self.name, self.old, src_dir_fd=self.base_fd, dst_dir_fd=self.base_fd)
            os.rename(self.tmp, self.name, src_dir_fd=self.base_fd, dst_dir_fd=self.base_fd)
            self.committed = True
            self.tmp = None
            self.replaced = self.old is not None
        self._remove_old()

    def _remove_old(self):
        """Delete the earlier extraction, moved aside by commit(); the new one is already in place."""
        if self.old is None:
            return
        try:
            with as_user(self.who):
                _rmtree_at(self.base_fd, self.old)
            self.old = None
        except Exception as e:          # the new extraction is in place: report it, never fail the run
            self._left_old(e.strerror if isinstance(e, OSError) and e.strerror else
                           f"{type(e).__name__}: {e}" if str(e) else type(e).__name__)
        except BaseException:           # Ctrl-C, SIGTERM: say so, then stop
            self._left_old("interrupted")
            raise

    def _left_old(self, why):
        with contextlib.suppress(OSError, ValueError):
            print(f"pmscan: could not delete the earlier extraction, now {safe(os.path.join(self.base, self.old))}: "
                  f"{why}; the new extraction is complete", file=sys.stderr)
        self.old = None

    def discard(self):
        """Delete the unfinished folder (a failed run); an earlier extraction stays as it was.

        Once commit() has renamed the folder into place, nothing is deleted. The unfinished folder
        is emptied only while it still has its temporary name: one moved away during the run is
        left alone."""
        with as_user(self.who), _signals_held():
            if self.committed:
                if self.old is not None:            # interrupted before it could be deleted
                    self._left_old("interrupted")
            else:
                if self.tmp is not None and self.base_fd is not None:
                    with contextlib.suppress(OSError):
                        st = os.stat(self.tmp, dir_fd=self.base_fd, follow_symlinks=False)
                        if self.fd is None:         # failed while creating it: still empty
                            os.rmdir(self.tmp, dir_fd=self.base_fd)
                        else:
                            me = os.fstat(self.fd)
                            if (st.st_dev, st.st_ino) == (me.st_dev, me.st_ino):
                                _clear(self.fd)
                                os.rmdir(self.tmp, dir_fd=self.base_fd)
                if self.old is not None:            # commit() failed after moving it aside: put it back
                    with contextlib.suppress(OSError):
                        try:
                            os.stat(self.name, dir_fd=self.base_fd, follow_symlinks=False)
                        except FileNotFoundError:
                            os.rename(self.old, self.name, src_dir_fd=self.base_fd, dst_dir_fd=self.base_fd)
                    self.old = None
            self.tmp = None
        self.close()

    def close(self):
        for fd in set(self._dirs.values()) | {self.fd, self.base_fd}:
            if fd is not None:
                with contextlib.suppress(OSError):
                    os.close(fd)
        self._dirs, self.fd, self.base_fd = {}, None, None


# ---------------------------------------------------------------- one object's image
class Extraction:
    """An object (the program, or a library) rebuilt from memory."""

    def __init__(self, proc, obj, size=None, swapin=False):
        self.proc, self.obj = proc, obj
        self.header = None              # elf.Elf of the header read from memory
        self.auxv_bias = None
        self.run_unknown = []           # run_copy(): [(lo, hi)] zero-filled, not from RAM
        self.run_zeroed = []            # run_copy(): [(lo, hi)] of the section-table fields it zeroed
        vma = obj.vmas[0]
        self.file_at = None if (obj.is_vdso or not proc.pagecache or "noread" in vma.flags) else vma.start
        self.size = size or obj.size
        self._read_header()
        if self.header is not None:
            self.bias = obj.base - self.header.min_vaddr
            self.layout = Layout.from_elf(self.header, self.bias, self.size)
        else:                           # header in no RAM: the VMAs give the layout
            self.bias = obj.bias
            size = self.size or max((v.offset + v.size for v in obj.vmas), default=0)
            self.layout = Layout.from_vmas(obj.vmas, size)
        self.image = build_image(proc, self.layout, obj.dev, obj.ino, self.file_at, swapin,
                                 special=vma.name if obj.is_vdso else None)
        self.counts = self.image.bytes_by_kind()

    def _read_header(self):
        """ELF header and program headers from memory (never from the file: the image shows what is in memory)."""
        p = self.proc.page(self.obj.base)
        if p is None or not p.has_data or p.data[:4] != b"\x7fELF":
            return
        h = E.Elf(bytes(p.data))
        if not h.ok:
            return
        if h.phdr_end > PAGE:           # program headers past the first page: from memory too
            if h.phdr_end > MAX_PHDR_TABLE:
                return                  # no real program has 1 MiB of program headers
            pages = self.proc.pages(self.obj.base, (page_up(self.obj.base + h.phdr_end) - self.obj.base) // PAGE)
            if any(q is None or not q.has_data for q in pages):
                return                  # not all in RAM: the VMAs give the layout
            h = E.Elf(b"".join(q.data for q in pages)[:h.phdr_end])
        self.header = h if h.phdrs_complete and h.loads else None
        aux = self.proc.info.auxv
        if self.header and (self.obj.dev, self.obj.ino) == self.proc.exe_key and "AT_ENTRY" in aux:
            self.auxv_bias = aux["AT_ENTRY"] - h.entry

    # ---- coverage
    @property
    def total(self):
        return len(self.image.data)

    def missing_in(self, flags_none):
        """[(off, end, kind)] of non-RAM bytes inside PT_LOADs without @flags_none."""
        out = []
        for s in self.layout.segs:
            if s.flags & flags_none:
                continue
            out += self.image.missing(s.off, s.off + s.filesz, TEXT_KINDS)
        return out

    def section_names(self, off, end, ref_elf):
        """'.text .rodata' for file range [off, end), from the file's section headers."""
        names = []
        for s in (ref_elf.sections if ref_elf is not None else []):
            if s.type != E.SHT_NOBITS and s.size and s.offset < end and off < s.offset + s.size and s.name:
                names.append(s.name)
        return " ".join(names) or "(no section)"

    # ---- the three copies
    def elf_copy(self):
        """(bytes, changes) of the analysis copy, or (None, reason)."""
        if self.header is None:
            return None, "the ELF header was not in memory (layout from the VMAs)"
        img = bytearray(self.image.data)
        h = E.Elf(bytes(img[:max(self.header.phdr_end, 64)]))
        changes = []
        if not E.Elf(bytes(img)).sections_complete:
            changes += zero_section_fields(img, h)
        changes += E.unrelocate_dynamic(img, h, self.bias, clear_debug=True)
        return bytes(img), changes

    def run_copy(self, ref_elf):
        """(bytes, sources) of the runnable copy, or (None, reason) when it cannot be built."""
        if self.header is None:
            return None, "the ELF header was not in memory"
        miss = self.missing_in(E.PF_W)
        if miss:
            n = sum(e - o for o, e, _ in miss)
            secs = sorted({self.section_names(o, e, ref_elf) for o, e, _ in miss})
            return None, (f"{kib(n)} of {', '.join(secs)} not in memory "
                          f"({', '.join(sorted({k for _, _, k in miss}))}); try --swapin")
        img = bytearray(self.image.data)
        # where each byte of the copy comes from: the image outside the writable segments
        # (by its kind), the starting values of the writable segments from the page cache or file
        writable = []
        for s in sorted(self.layout.segs, key=lambda s: s.off):
            lo, hi = s.off, min(s.off + s.filesz, len(img))
            if s.flags & E.PF_W and lo < hi:
                if writable and lo <= writable[-1][1]:
                    writable[-1] = (writable[-1][0], max(writable[-1][1], hi))
                else:
                    writable.append((lo, hi))
        src = {"memory": 0, "page cache": 0, "file": 0, "zero-filled": 0}
        self.run_unknown = []           # [(lo, hi)] of zero-filled bytes: not compared with the file
        for o, e, k, *_ in self.image.runs:
            n = (e - o) - sum(max(0, min(e, hi) - max(o, lo)) for lo, hi in writable)
            what = "page cache" if k == "cache" else "memory" if k in TEXT_KINDS else "zero-filled"
            src[what] += n
            if what == "zero-filled":
                self.run_unknown += subtract((o, e), writable)
        cache_only = self.proc.passive and self.obj.vmas[0].shmem     # reading it could swap it in
        f = None if cache_only else self.proc.mapped_file(self.obj.vmas[0])
        for lo, hi in writable:
            data, complete = (read_file_cache(self.proc, self.file_at, lo, hi)
                              if self.file_at is not None else (None, False))
            if complete:
                src["page cache"] += hi - lo
            elif cache_only:
                return None, ("the writable segment's starting values are not all in RAM (shared memory: "
                              "not read back with --passive)" if self.file_at is not None else
                              "the writable segment's starting values were not read (shared memory: not read "
                              "back with --passive, and --no-pagecache)")
            elif f is not None:
                data = os.pread(f.fileno(), hi - lo, lo)
                if len(data) != hi - lo:
                    return None, "the program file is shorter than its writable segment"
                src["file"] += hi - lo
            else:
                return None, ("the writable segment's starting values are neither in the page cache nor "
                              "readable from the file")
            img[lo:hi] = data
        h = E.Elf(bytes(img[:max(self.header.phdr_end, 64)]))
        self.run_zeroed = []
        if not E.Elf(bytes(img)).sections_complete:
            zero_section_fields(img, h)
            self.run_zeroed = [(off, off + struct.calcsize(fmt)) for off, fmt, _ in section_fields(h)]
        return bytes(img), src

    # ---- .map
    def map_text(self, title):
        x, h, proc = self.obj, self.header, self.proc
        lines = [title]
        lines.append(f"# id pid={proc.ident.pid} start={proc.ident.start} exec={proc.ident.exec}")
        lists = proc.info.mm.get("lists", "--")
        lines.append(f"# found by=task-list-walk on_tasks=yes on_lru={'yes' if 'L' in lists else 'no'} "
                     f"on_swap={'yes' if 'S' in lists else 'no'}")
        lines.append(f"# pmscan {VERSION} extract layout={self.layout.how} pagecache={int(proc.pagecache)}")
        if h is not None:
            lines.append(f"# elf class={h.cls} type={'DYN' if h.type == E.ET_DYN else 'EXEC' if h.type == E.ET_EXEC else h.type} "
                         f"machine={h.machine} entry={h.entry:#x} phoff={h.phoff:#x} phnum={h.phnum} "
                         f"shoff={h.shoff:#x} shnum={h.shnum} shentsize={h.shentsize}")
            ab = (f"{self.auxv_bias:#x} {'ok' if self.auxv_bias == self.bias else 'MISMATCH'}"
                  if self.auxv_bias is not None else
                  "- (AT_ENTRY is not this object's)" if (x.dev, x.ino) != proc.exe_key else "- (no AT_ENTRY)")
            lines.append(f"# hdr_va={x.base:x} bias={self.bias:#x} auxv_bias={ab}")
            load_end = max((s.off + s.filesz for s in self.layout.segs), default=0)
            sht_end = h.shoff + h.shnum * h.shentsize if h.shoff else 0
            lines.append(f"# size={self.total} load_end={load_end:#x} sht_end={sht_end:#x}")
            for i, s in enumerate(self.layout.segs):
                p = h.phdrs[s.phdr]
                lines.append(f"seg {i} ph={s.phdr} off={p.offset:#x} filesz={p.filesz:#x} memsz={p.memsz:#x} "
                             f"vaddr={p.vaddr:#x} {p.perms()} va={s.va:x}-{s.va + p.memsz:x} "
                             f"carries={page_down(p.offset):#x}-{p.offset + p.filesz:#x}")
        else:
            lines.append(f"# header not in memory: layout from the VMAs; size={self.total}")
            for i, s in enumerate(self.layout.segs):
                lines.append(f"seg {i} ph=- off={s.off:#x} filesz={s.filesz:#x} va={s.va:x}-{s.va + s.filesz:x}")
        for v in proc.vmas_of(x.dev, x.ino) if not x.is_vdso else x.vmas:
            lines.append(f"vma {v.start:08x}-{v.end:08x} {v.perms} {v.offset:08x} {v.dev} {v.ino} {safe(v.name)}")
        lines.append("# FILE_START-FILE_END KIND SEG VA_START-VA_END PA_START-PA_END")
        for off, end, kind, seg, va, pa in self.image.runs:
            n = end - off
            if seg < 0 or va is None:
                lines.append(f"  {off:08x}-{end:08x} {kind:<6s}  - - -")
            elif pa is not None:
                lines.append(f"  {off:08x}-{end:08x} {kind:<6s} {seg:2d} {va:012x}-{va + n:012x} {pa:012x}-{pa + n:012x}")
            else:
                lines.append(f"  {off:08x}-{end:08x} {kind:<6s} {seg:2d} {va:012x}-{va + n:012x} -")
        tot = " ".join(f"{k}={self.counts.get(k, 0)}" for k in
                       ("file", "anon", "zero", "cache", "replaced", "nopte", "swap", "other", "busy", "noread", "novma", "gap"))
        lines.append(f"# total size={self.total} {tot}")
        return "\n".join(lines) + "\n"


def subtract(r, cuts):
    """[(lo, hi)] of range @r without the ranges @cuts (sorted, not overlapping)."""
    out, (lo, hi) = [], r
    for a, b in cuts:
        if b <= lo or a >= hi:
            continue
        if a > lo:
            out.append((lo, a))
        lo = max(lo, b)
    if lo < hi:
        out.append((lo, hi))
    return out


def section_fields(h):
    """[(offset, struct format, name)] of e_shoff, e_shnum and e_shstrndx in ELF header @h."""
    return ((0x28, "Q", "e_shoff"), (0x3C, "H", "e_shnum"), (0x3E, "H", "e_shstrndx")) if h.is64 else \
           ((0x20, "I", "e_shoff"), (0x30, "H", "e_shnum"), (0x32, "H", "e_shstrndx"))


def zero_section_fields(img, h):
    """Zero e_shoff, e_shnum and e_shstrndx (the table was not in RAM)."""
    out = []
    for off, fmt, name in section_fields(h):
        old, = struct.unpack_from(h.e + fmt, img, off)
        if old:
            struct.pack_into(h.e + fmt, img, off, 0)
            out.append(f"{name} at {off:#x}: {old:#x} -> 0")
    return out


def parse_map(text):
    """A .map file -> dict(header lines, meta, segs, runs [(off, end, kind, seg, va, pa)], total, err).

    The reference reader of the format extract writes (docs/extract.md): the tests check every
    .map with it, and other tools may import it. Keep the format and this reader backward
    compatible: new information goes into new `# ` header lines or new key=value fields.
    """
    m = {"text": text, "header": [], "meta": {}, "exe": {}, "segs": [], "runs": [], "total": {}, "err": None}
    for line in text.splitlines():
        x = re.match(r"# exe pid=(\d+) comm=(.*?) mm=(\S+) pagecache=(\d+) inode_size=(\d+) path=(.*)$", line)
        if x:
            m["exe"] = dict(zip(("pid", "comm", "mm", "pagecache", "inode_size", "path"), x.groups()))
        if line.startswith("# total"):
            m["total"] = {k: int(v) for k, v in (kv.split("=", 1) for kv in line[8:].split())}
        elif line.startswith("# exe ") and ": " in line and "path=" not in line:
            m["err"] = line
        elif line.startswith("# "):
            m["header"].append(line[2:])
        elif line.startswith("seg "):
            m["segs"].append(dict(kv.split("=", 1) for kv in line.split() if "=" in kv))
        elif line.startswith("  "):
            t = line.split()
            off, end = (int(v, 16) for v in t[0].split("-"))
            seg = -1 if t[2] == "-" else int(t[2])
            va = int(t[3].split("-")[0], 16) if t[3] != "-" else None
            pa = int(t[4].split("-")[0], 16) if len(t) > 4 and t[4] != "-" else None
            m["runs"].append((off, end, t[1], seg, va, pa))
    if m["err"] is None and not m["runs"] and not m["total"]:
        m["err"] = text.strip() or "empty map"
    return m


def sha256(data):
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------- interpreters
# How each interpreter's command line names the script it runs. Option letters:
#   inline  the code is on the command line or read from stdin (or a module/main class): no script file
#   arg     takes a value, attached (-Wignore) or as the next argument (-W ignore)
#   rest    takes the rest of its cluster as a value, never the next argument (perl -i.bak)
#   digits  takes the octal digits that follow it in the cluster (perl -l0, -0777, -0x1F)
#   script  its value is the script file (awk -f FILE)
# and long options (--name or --name=value): long_inline, long_arg, long_script.
# words: single-dash words that take a value (tclsh -encoding NAME); with words, any other
# option means no script. positional: the first argument that is not an option is the script.
_SCRIPT_SPECS = [
    (r"python[\d.]*|pypy[\d.]*", dict(inline="cm", arg="WXQ", long_arg={"--check-hash-based-pycs"})),
    (r"bash|dash|sh|zsh|ksh|mksh", dict(inline="cs", arg="oO", plus=True,
                                       long_arg={"--rcfile", "--init-file", "--emulate"})),
    (r"fish", dict(inline="c", arg="Cdo", long_inline={"--command"},
                   long_arg={"--init-command", "--debug", "--debug-output", "--features"})),
    (r"perl[\d.]*", dict(inline="eE", arg="IMm", rest="ixdDV", digits="0lC")),
    (r"ruby[\d.]*", dict(inline="e", arg="IrCE", rest="xiFK", digits="0TW",
                          long_arg={"--enable", "--disable", "--encoding", "--external-encoding",
                                    "--internal-encoding"})),
    (r"node(js)?", dict(inline="ep", arg="rC", long_inline={"--eval", "--print"},
                        long_arg={"--require", "--import", "--loader", "--experimental-loader", "--conditions",
                                  "--input-type", "--title", "--env-file", "--inspect-port", "--disable-warning"})),
    (r"lua[\d.]*|luajit", dict(inline="eb", arg="lj", rest="O")),
    (r"php[\d.]*", dict(inline="rBREa", arg="cdz", script="fF")),
    (r"gjs|gjs-console", dict(inline="c", arg="I", long_inline={"--command"},
                              long_arg={"--include-path", "--coverage-prefix", "--coverage-output", "--profile"})),
    (r"tclsh[\d.]*|wish[\d.]*", dict(words={"-encoding"})),
    (r"Rscript", dict(inline="e")),
    (r"guile[\d.]*", dict(inline="c", arg="lLexC", script="s")),
    (r"awk|gawk|mawk", dict(inline="e", arg="vFiElW", script="f", positional=False,
                            long_inline={"--source"}, long_script={"--file"},
                            long_arg={"--assign", "--field-separator", "--include", "--load", "--exec"})),
    (r"java", dict(arg="", positional=False, script="", long_inline={"--module"},
                   words={"-cp", "-classpath", "--class-path", "-p", "--module-path", "--add-modules",
                          "--upgrade-module-path", "--add-opens", "--add-exports", "--add-reads",
                          "--enable-native-access"},
                   word_inline={"-m"}, word_script={"-jar"})),
]


def program_args(argv, via_loader):
    """The program's own arguments (argv[1:]) from the argument area's strings @argv. Started
    as `ld.so [OPTIONS] PROGRAM ARGS` (@via_loader), the area still holds the loader's command
    line: its options (every argument starting with `--`, as in glibc's rtld.c; those of
    LOADER_VALUE_OPTIONS take a value) and PROGRAM come before ARGS. None when PROGRAM is not
    there."""
    if not via_loader:
        return argv[1:]
    from .libs import LOADER_VALUE_OPTIONS
    i = 1
    while i < len(argv) and argv[i].startswith("--"):
        i += 2 if argv[i] in LOADER_VALUE_OPTIONS else 1
    return argv[i + 1:] if i < len(argv) else None


def script_spec(name):
    """The command-line rules of interpreter @name (a file name), or None for another program."""
    if not INTERPRETERS.match(name):
        return None
    return next((spec for pat, spec in _SCRIPT_SPECS if re.fullmatch(pat, name)), None)


def script_argument(name, args):
    """The script file that interpreter @name runs with arguments @args (argv[1:]), or None: when
    it runs code given on the command line, a module, its standard input, or the arguments cannot
    be read with certainty. Each interpreter's options are parsed with its own rules."""
    spec = script_spec(name)
    if spec is None:
        return None
    inline, arg, rest, digits, script = (set(spec.get(k, "")) for k in ("inline", "arg", "rest", "digits", "script"))
    words = spec.get("words")
    positional = spec.get("positional", True)
    i = 0

    def value(attached):
        nonlocal i
        if attached:
            return attached
        if i < len(args):
            i += 1
            return args[i - 1]
        return None
    while i < len(args):
        a = args[i]
        i += 1
        if a == "--":
            return (args[i] if i < len(args) and args[i] != "-" else None) if positional else None
        if words is not None and a.startswith("-"):
            if a in spec.get("word_script", ()):
                return value("")
            if a in spec.get("word_inline", ()):
                return None
            if a in words:
                value("")
                continue
            if not a.startswith("--") and name.startswith(("tclsh", "wish")):
                return None                     # tclsh: an option first means no script file
        if a.startswith("--") and len(a) > 2:
            opt, eq, val = a.partition("=")
            if opt in spec.get("long_inline", ()):
                return None
            if opt in spec.get("long_script", ()):
                return val if eq else value("")
            if opt in spec.get("long_arg", ()) and not eq:
                value("")
            continue
        if len(a) > 1 and (a[0] == "-" or (a[0] == "+" and spec.get("plus"))):
            j = 1
            while j < len(a):
                c = a[j]
                j += 1
                if c in inline:
                    return None
                if c in script:
                    return value(a[j:])
                if c in arg:
                    value(a[j:])
                    break
                if c in rest:
                    break
                if c in digits:                 # octal, or 0x and hex digits (perl -0x1F)
                    hexa = c == "0" and a[j:j + 1] in ("x", "X")
                    j += hexa
                    while j < len(a) and a[j] in ("0123456789abcdefABCDEF" if hexa else "01234567"):
                        j += 1
            continue
        if not positional:
            return None
        return None if a == "-" else a
    return None


# ---------------------------------------------------------------- the command
FLAGGED_REGION_CHECKS = ("C1", "C2", "C3", "C4", "M5")     # their findings' `where` is in the region


class Extract:
    """Runs `pmscan extract` for one process: files first, then the libs checks."""

    def __init__(self, proc, lb, opts, warnings=()):
        self.proc, self.lb, self.o = proc, lb, opts
        self.warnings = list(warnings)  # S0's "results may be filtered"
        self.script = None              # the script file an interpreter runs (interpreter_script)
        self.files = {}                 # name -> sha256
        self.notes = []                 # manifest lines about what was not written and why
        self.elf_changes = []           # how <name>.elf differs from <name>.mem
        self.run_info = None            # ("written", sources, comparison) or ("not written", why)
        self.replaced = False
        self._objects = {}              # id(object) -> its name in objects/
        self._object_names = set()

    def run(self):
        proc, lb, o = self.proc, self.lb, self.o
        prog = lb.program
        if prog is None:
            raise ValueError("the program is not mapped as an ELF object")
        size = int(proc.info.exe.get("size", 0)) if prog is lb.exe else None
        self.x = Extraction(proc, prog, size=size or None, swapin=o.swapin)
        self.name = safe_name(prog.path if prog.path.startswith("/") else proc.info.exe_path)
        self.out = Output(o.output, f"{self.name}.{proc.pid}")
        self.folder = self.out.path
        self.notes += self.out.warnings
        try:
            self.write_program()
            if o.libs or o.object:
                self.write_objects()
            lb.run()                    # the checks, on the same process identity
            self.script = self.interpreter_script()
            if o.flagged:
                self.write_flagged()
            report = io.StringIO()
            with contextlib.redirect_stdout(report):
                for w in self.warnings:
                    print(f"results may be filtered: {safe(w)}")
                lb.print(verbose=True)
            self.put("libs.txt", report.getvalue())
            proc.still_same()           # it exec'd or exited: never keep a mix of two programs
            truncated = getattr(proc, "truncated", None)
            if truncated:
                self.notes.append(f"incomplete: {truncated}")
            self.write_manifest()
            self.out.commit()
            self.replaced = self.out.replaced
        except BaseException:
            self.out.discard()          # an earlier extraction stays as it was
            raise
        finally:
            self.out.close()
        return self

    def put(self, name, data, mode=0o600):
        b = data.encode("utf-8", "surrogateescape") if isinstance(data, str) else bytes(data)
        self.out.write(name, b, mode)
        self.files[name] = sha256(b)

    def ref_elf(self):
        o = self.lb.program
        return o.elf if o is not None and o.src == "file" else None

    def write_program(self):
        x, n, proc = self.x, self.name, self.proc
        info = proc.info
        title = (f"# exe pid={proc.pid} comm={safe(proc.comm)} mm={info.mm.get('addr', '-')} "
                 f"pagecache={int(proc.pagecache)} inode_size={info.exe.get('size', 0)} path={safe(info.exe_path)}")
        prog = self.lb.program
        if self.lb.via_loader:          # `# exe` is the loader: name the program the image is
            title += (f"\n# program dev={prog.dev} ino={prog.ino} inode_size={prog.size if prog.size else '-'} "
                      f"path={safe(prog.path)}")
        self.put(f"{n}.mem", x.image.data)
        self.put(f"{n}.map", x.map_text(title))
        data, why = x.elf_copy()
        if data is not None:
            self.put(f"{n}.elf", data)
            self.elf_changes = why
        else:
            self.notes.append(f"{n}.elf not written: {why}")
        if self.o.no_run:
            self.run_info = ("not written", "--no-run")
            self.notes.append(f"{n}.run not written: --no-run")
            return
        data, src = x.run_copy(self.ref_elf())
        if data is None:
            self.run_info = ("not written", src)
            self.notes.append(f"{n}.run not written: {src}")
            return
        self.put(f"{n}.run", data, 0o700)
        self.run_info = ("written", src, self.compare_with_file(data))

    def compare_with_file(self, data):
        """How the runnable copy @data compares with the mapped file: 'identical to the mapped
        file', 'same as the mapped file except the zeroed section-table fields', or the parts that
        differ ('differs ...': run_warning() then warns).

        Only bytes that came from RAM (or from the file, for the writable segments) count: the
        zero-filled ones (not in memory) are left out and counted at the end, and so are the
        section-table fields run_copy() zeroed (they do not change how the copy runs). Any other
        difference in the ELF header (e_entry, the program-header fields) counts."""
        x = self.x
        vma = self.lb.program.vmas[0]
        f = self.proc.mapped_file(vma)
        if f is None:
            return "not compared: the mapped file is not readable"
        if self.proc.passive and vma.shmem:     # shared memory: reading it could swap it in
            size = os.fstat(f.fileno()).st_size
            if size != len(data):
                return f"not compared: the mapped file has {size} bytes, the copy {len(data)}"
            if x.file_at is None:
                return "not compared: the mapped file is shared memory (not read back with --passive, and --no-pagecache)"
            ref, complete = read_file_cache(self.proc, x.file_at, 0, len(data))
            if not complete:
                return "not compared: the mapped file is shared memory not all in RAM (not read back with --passive)"
        else:
            ref = os.pread(f.fileno(), max(len(data), 1) + 1, 0)
        if len(ref) != len(data):
            return f"not compared: the mapped file has {len(ref)} bytes, the copy {len(data)}"
        cmp = bytearray(data)
        for lo, hi in x.run_unknown:
            cmp[lo:hi] = ref[lo:hi]
        unknown = sum(hi - lo for lo, hi in x.run_unknown)
        zeroed = False
        for lo, hi in x.run_zeroed:
            zeroed = zeroed or cmp[lo:hi] != ref[lo:hi]
            cmp[lo:hi] = ref[lo:hi]
        from .libs import diff_runs
        runs = diff_runs(ref, cmp)
        hdr = x.header
        ehsize = 64 if hdr is None or hdr.is64 else 52
        where = {}

        def add(k, n):
            where[k] = where.get(k, 0) + n
        for a, b in runs:                       # each run split at the header and phdr-table ends
            if a < ehsize:
                add("the ELF header", min(b, ehsize) - a)
                a = min(b, ehsize)
            if hdr is not None and a < hdr.phdr_end and b > hdr.phoff and a < b:
                lo, hi = max(a, hdr.phoff), min(b, hdr.phdr_end)
                if a < lo:
                    add(x.section_names(a, lo, self.ref_elf()), lo - a)
                add("program headers", hi - lo)
                a = hi
            if a < b:
                add(x.section_names(a, b, self.ref_elf()), b - a)
        tail = f" ({unknown} bytes not in memory, not compared)" if unknown else ""
        if not where:
            return ("same as the mapped file except the zeroed section-table fields" if zeroed else
                    "identical to the mapped file") + tail
        return "differs from the mapped file in " + ", ".join(f"{k} ({v} bytes)" for k, v in where.items()) + tail

    def write_objects(self):
        objs = [self.lb.objs.find(self.o.object)] if self.o.object else \
            [x for x in self.lb.objs if x is not self.lb.program and x.elf is not None]
        if self.o.object and objs[0] is None:
            self.notes.append(f"--object {self.o.object}: no loaded object matches")
            return
        for ob in objs:
            self._write_object(ob)

    def _object_name(self, ob):
        """A name in objects/ that no other object has: two files can have the same name."""
        nm = safe_name(ob.path if ob.path.startswith("/") else ob.name.strip("[]"))
        if nm in self._object_names:
            nm = f"{nm}.{ob.base:x}"
            while nm in self._object_names:
                nm += "_"
        self._object_names.add(nm)
        return nm

    def _write_object(self, ob):
        """Write objects/<name>.mem and .map for @ob, once."""
        if id(ob) in self._objects:
            return
        try:
            ex = Extraction(self.proc, ob, swapin=self.o.swapin)
        except Exception as e:          # one object must not stop the rest
            self._objects[id(ob)] = None
            self.notes.append(f"objects/{ob.name}: not extracted ({e})")
            return
        nm = self._objects[id(ob)] = self._object_name(ob)
        title = f"# object pid={self.proc.pid} name={safe(ob.label)} base={ob.base:#x} path={safe(ob.path)}"
        self.put(f"objects/{nm}.mem", ex.image.data)
        self.put(f"objects/{nm}.map", ex.map_text(title))

    def flagged_regions(self):
        """{(start, end)} of the VMAs that findings of C1-C4 and M5 point at: the one holding the
        finding's address, or, for a finding without one (C1's writable and executable file
        mapping), the writable and executable VMAs of the file it names."""
        out = set()
        for it in self.lb.res.findings:
            if it.id not in FLAGGED_REGION_CHECKS:
                continue
            if not it.where:
                out.update((v.start, v.end) for v in self.proc.vmas
                           if it.object and v.path == it.object and "w" in v.perms and "x" in v.perms)
                continue
            try:
                v = self.proc.vma_at(int(it.where, 16))
            except ValueError:
                continue
            if v is not None and v.name != "[uprobes]":
                out.add((v.start, v.end))
        return out

    def write_flagged(self):
        """anon/<start>-<end>.bin for each flagged region, and objects/ for each object with findings."""
        proc, lb = self.proc, self.lb
        saved = proc.passive
        proc.passive = not self.o.swapin            # swapped-out pages: read back only with --swapin
        try:
            for lo, hi in sorted(self.flagged_regions()):
                end = min(hi, lo + REGION_CAP)
                out = bytearray()
                unknown = from_file = 0
                for va in range(lo, end, PAGE):
                    p = proc.page(va)
                    b = proc.read(va, PAGE, "--flagged")
                    if b is None:
                        unknown += 1
                        b = bytes(PAGE)
                    elif p is not None and not p.has_data and p.kind == "nopte":
                        v = proc.vma_at(va)
                        from_file += v is not None and not v.private_anon      # not in RAM: the file's bytes
                    out += b
                fn = f"anon/{lo:x}-{end:x}.bin"
                self.put(fn, out)
                if end < hi:
                    self.notes.append(f"{fn}: only the first {REGION_CAP >> 20} MiB of the region {lo:x}-{hi:x}")
                if unknown:
                    self.notes.append(f"{fn}: {unknown} pages not in RAM, written as zeros"
                                      + ("" if self.o.swapin else " (--swapin reads swapped-out pages back)"))
                if from_file:
                    self.notes.append(f"{fn}: {from_file} pages not in RAM, read from the mapped file")
        finally:
            proc.passive = saved
        flagged = lb.flagged_objects()
        for ob in lb.objs:
            if ob is not lb.program and id(ob) in flagged and ob.elf is not None:
                self._write_object(ob)

    # ---- manifest and console
    def coverage(self):
        c, total = self.x.counts, self.x.total
        ram = sum(c.get(k, 0) for k in TEXT_KINDS)
        frames = sum(c.get(k, 0) for k in ("file", "anon", "zero", "replaced"))
        return c, total, ram, frames

    def options(self):
        """The options that change what was written or the verdict, as given ('none' without any)."""
        o, out = vars(self.o), []
        for k in ("libs", "object", "flagged", "swapin", "no_run", "passive", "pkg", "no_pagecache"):
            v = o.get(k)
            if v:
                out.append(f"--{k.replace('_', '-')}" + ("" if v is True else f" {v}"))
        out += [f"--allow {a}" for a in o.get("allow") or ()]
        return safe(" ".join(out)) or "none"

    def write_manifest(self):
        proc, x, info = self.proc, self.x, self.proc.info
        c, total, ram, _ = self.coverage()
        L = [f"pmscan {VERSION} extract", f"time        {time.strftime('%Y-%m-%d %H:%M:%S %z')}",
             f"kernel      {os.uname().release}",
             f"process     pid={proc.pid} start={proc.ident.start} exec={proc.ident.exec} comm={safe(proc.comm)}",
             f"exe         {safe(info.exe_path)} dev={info.exe.get('dev')} ino={info.exe.get('ino')} "
             f"size={info.exe.get('size')} flags={info.exe.get('flags')}",
             f"program     {safe(self.lb.program.path)}" + ("  (started through the loader)" if self.lb.via_loader else "")]
        if self.script:
            L.append(f"script      {safe(self.lb.program.name)} runs {safe(self.script)} (not extracted)")
        L += [f"options     {self.options()}",
             f"layout      {x.layout.how}" + (f", load bias {x.bias:#x}" if x.header is not None else ""),
             f"coverage    {ram} of {total} bytes from RAM ({pct(ram, total)})",
             "bytes by kind"]
        for k, v in sorted(c.items(), key=lambda kv: -kv[1]):
            L.append(f"  {k:9s} {v:12d}  {KIND_HELP.get(k, '')}")
        L.append("segments")
        for s in x.layout.segs:
            r = x.image.missing(s.off, s.off + s.filesz, TEXT_KINDS)
            miss = sum(e - o for o, e, _ in r)
            perms = "".join(ch if s.flags & b else "-" for ch, b in (("R", E.PF_R), ("W", E.PF_W), ("X", E.PF_X)))
            L.append(f"  seg {s.index} {perms} off={s.off:#x} size={s.filesz:#x}: "
                     f"{pct(s.filesz - miss, s.filesz)} from RAM")
        if f"{self.name}.elf" in self.files:
            n = len(self.elf_changes)
            L.append(f"elf         {self.name}.elf is {self.name}.mem with {n} change{'s' if n != 1 else ''}"
                     + (":" if n else ""))
            L += [f"  {ch}" for ch in self.elf_changes]
        if self.run_info and self.run_info[0] == "written":
            src = self.run_info[1]
            L.append("run         " + ", ".join(f"{k} {v} bytes" for k, v in src.items() if v)
                     + f"; {self.run_info[2]}")
        if proc.swapped_in:
            L.append(f"swapped in  {len(proc.swapped_in)} pages read back through /proc/PID/mem")
        for n in self.notes:
            L.append(f"note        {safe(n)}")
        for w in self.warnings:
            L.append(f"warning     results may be filtered: {safe(w)}")
        L.append(f"verdict     {safe(self.lb.res.verdict)}")
        L.append("sha256")
        for name, h in sorted(self.files.items()):
            L.append(f"  {h}  {name}")
        self.put("manifest.txt", "\n".join(L) + "\n")

    def as_json(self):
        """The `image` member of the JSON output."""
        ri = self.run_info or ("not written", "")
        return {"folder": self.folder, "name": self.name, "replaced": self.replaced, "size": self.x.total,
                "bytes": dict(self.x.counts), "layout": self.x.layout.how,
                "run": ri[0], "run_detail": ri[2] if ri[0] == "written" else ri[1],
                "run_sources": ri[1] if ri[0] == "written" else None,
                "elf_changes": self.elf_changes, "files": self.files, "notes": self.notes,
                "script": self.script, "via_loader": self.lb.via_loader,
                "only_copy": "memfd" if self.lb.program.memfd else "deleted" if self.lb.program.deleted else None}

    def print(self, verbose=False):
        proc, x, lb = self.proc, self.x, self.lb
        rel = safe(shown_path(self.folder))
        h = x.header
        # as libs, map and ps name it: a memfd without the " (deleted)" d_path() gives it, a deleted
        # file with it (the .map and manifest keep d_path()'s text as it was)
        exe = proc.exe_path if "memfd" in proc.info.exe_flags else proc.info.exe_path
        print(f"{self.name}  pid {proc.pid}  {safe(exe)}")
        if self.replaced:
            print(f"  replaced  the earlier extraction in {rel}/")
        desc = (f"ELF{h.cls} {'DYN' if h.type == E.ET_DYN else 'EXEC'} "
                f"{'x86-64' if h.machine == E.EM_X86_64 else 'i386' if h.machine == E.EM_386 else h.machine}, "
                f"{len(h.loads)} PT_LOAD, load bias {x.bias:#x}") if h else "header not in memory (layout from the VMAs)"
        print(f"  image     {rel}/{self.name}.mem   {x.total:,} bytes   {desc}")
        c, total, ram, frames = self.coverage()
        print(f"  from RAM  {pct(ram, total)}: process frames {pct(frames, total)} (private copies "
              f"{pct(c.get('anon', 0), total)}), page cache {pct(c.get('cache', 0), total)}"
              + (f", replaced {pct(c.get('replaced', 0), total)}" if c.get("replaced") else ""))
        miss = total - ram
        if miss:
            parts = [f"{KIND_HELP[k].split(':')[0]} {kib(v)}" for k, v in c.items() if k not in TEXT_KINDS and v]
            print(f"  missing   {pct(miss, total)}: " + "; ".join(parts))
        if x.image.swapped_in or (self.o.swapin and proc.swapped_in):
            print(f"  swapin    {len(proc.swapped_in)} pages read back through /proc/PID/mem")
        prog = lb.program
        if prog.deleted or prog.memfd:
            print("  only copy " + ("it runs from a memfd: the program exists only in memory" if prog.memfd else
                                    "the executable was deleted or replaced on disk: this image is the only copy"))
        if lb.via_loader:
            print(f"  loader    started through {safe(lb.loader.name)}: the image is the program "
                  f"{safe(prog.path)}, not the loader")
        if self.script:
            print(f"  script    {safe(prog.name)} runs {safe(self.script)}; the script is not extracted")
        ri = self.run_info
        if ri is None or ri[0] != "written":
            why = ri[1] if ri else "--no-run"
            print("  run       not written" + (" (--no-run)" if why == "--no-run" else f": {safe(why)}"))
        else:
            print(f"  run       {rel}/{self.name}.run   runnable; {ri[2]}")
        self.print_needs()
        self.print_checks(rel)
        for n in self.notes:
            if verbose or "not written" not in n:
                print(f"  note      {safe(n)}")

    def interpreter_script(self):
        """The script file an interpreter runs, from its arguments (script_argument), or None.

        The argument area is read passively: a swapped-out page is not read back for this (no
        script named then)."""
        prog = self.lb.program
        rng = self.proc.info.ranges.get("arg")
        if script_spec(prog.name) is None or not isinstance(rng, tuple) or not 0 < rng[1] - rng[0] < 1 << 16:
            return None
        saved = self.proc.passive
        self.proc.passive = True
        try:
            b = self.proc.read(rng[0], rng[1] - rng[0], "arguments")
        finally:
            self.proc.passive = saved
        if b is None:
            return None
        args = program_args([a.decode("utf-8", "surrogateescape") for a in b.rstrip(b"\0").split(b"\0")],
                            self.lb.via_loader)
        return None if args is None else script_argument(prog.name, args)

    def print_needs(self):
        lb = self.lb
        prog = lb.program
        needed = [o for o in lb.objs if o.kind in ("needed", "loader")]
        order = {n: i for i, n in enumerate(prog.elf.needed if prog.elf and prog.elf.ok else [])}
        needed.sort(key=lambda o: (o.kind == "loader", order.get(o.label, order.get(o.name, 999)), o.base))
        # ASKED FOR BY as in the libs table: the object whose DT_NEEDED names it; for the loader,
        # PT_INTERP or ld.so PROGRAM
        rows = [(o.label, o.path, o.via) for o in needed]
        if rows:
            self.print_rows("needs", rows, ["NAME", "PATH", "ASKED FOR BY"])
        else:
            print("  needs     nothing (static program)" if not (prog.elf and prog.elf.ok and prog.elf.interp)
                  else "  needs     -")
        flagged = lb.flagged_objects()
        also = [o for o in lb.objs if o.kind in ("preload", "extra", "extra-dep", "unknown")]
        if not also:
            print("  also      nothing else loaded")
            return
        rows = []
        for o in also:
            why = {"preload": "preloaded (hidden: no preload source names it, see L3)"
                              if o.via == "(hidden)" else f"preloaded ({o.via})", "extra": EXTRA_WHY.get(o.via, o.via),
                   "extra-dep": f"needed by {o.via}", "unknown": "header not readable"}[o.kind]
            rows.append(("!" if id(o) in flagged else "-", o.label, o.path, why))
        self.print_rows("also", rows, ["", "NAME", "PATH", "WHY"])

    @staticmethod
    def print_rows(label, rows, head):
        """A table of the summary: its header row after the row's @label, its rows below it."""
        lines = table(rows, head)
        print(f"  {label:9s} {lines[0]}")
        for line in lines[1:]:
            print(f"            {line}")

    def run_warning(self):
        """Why the runnable copy must not be started outside a sandbox, or None.

        The comparison with the program file decides: the copy takes its writable segments from
        the file, so changes there (GOT, RELRO) are not in it, while changed code is. When the file
        could not be compared, an M finding (changed in memory) on the program decides."""
        ri = self.run_info
        if not ri or ri[0] != "written":
            return None
        if ri[2].startswith("differs"):
            return "the runnable copy differs from the program file on disk (see run above)"
        prog = self.lb.program
        if ri[2].startswith("not compared") and any(i.id.startswith("M") and i.object in (prog.path, prog.label)
                                                    for i in self.lb.res.findings):
            return "the runnable copy contains the code that ran, including the changes above"
        return None

    def print_checks(self, rel):
        res = self.lb.res
        f = res.findings
        nchecks = sum(c.status != "skipped" for c in res.checks.values())
        skipped = [f"{c.id} {c.summary}" if c.summary else c.id for c in res.checks.values() if c.status == "skipped"]
        warn = self.run_warning()
        if not f:
            sk = f", skipped {', '.join(skipped)}" if skipped else ""
            line = (f"no findings in {nchecks} checks{sk}" if res.complete else "no findings, incomplete: "
                    + res.verdict.split("incomplete: ", 1)[-1])
            if res.complete and res.allowed:
                line += f" ({len(res.allowed)} allowed by rule)"
            print(f"  checks    {safe(line)}; details in {rel}/libs.txt")
            if warn:
                print(f"  run     ! {warn}:\n            start it only in a VM or sandbox")
            return
        for i, it in enumerate(f[:8]):
            t = safe(it.text)
            print(f"  {'checks' if i == 0 else '':8s}! {it.id} {t if len(t) <= 150 else t[:147] + '...'}")
        more = f" ({len(f) - 8} more)" if len(f) > 8 else ""
        print(f"            {len(f)} finding{'s' if len(f) != 1 else ''}{more}, see {rel}/libs.txt"
              + ("" if self.o.flagged else "; --flagged saves the flagged objects and regions"))
        if warn:
            print(f"  run     ! {warn}:\n            start it only in a VM or sandbox")
