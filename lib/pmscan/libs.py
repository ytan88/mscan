# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Yiping Tan
"""`pmscan libs`: what code a process has loaded, and what about it is unusual.

Checks L1-L5 (what is loaded), M1-M6 (changed in memory), C1-C4 and P1 (code
outside libraries, tracer); one method per check, named after its ID.
`self_check()` is S0. The rules R1-R9 cited below are described in
docs/libs.md, "How pmscan keeps a clean system clean".
"""
import bisect
import glob
import hashlib
import mmap
import os
import re
import stat
import struct
import subprocess
import sys
import time
from collections import namedtuple
from functools import cached_property

from . import elf as E
from .kernel import KernelError
from .objects import find_objects, identify, read_file_cache, read_link_maps
from .process import PAGE, page_down, page_up
from .report import Result, MARKS, plural, print_items, safe, size, table

KIND_ORDER = ("exe", "loader", "preload", "needed", "extra", "extra-dep", "vdso", "data", "unknown")
CHECKS = (("L1", "closure"), ("L2", "loader view"), ("L3", "preload"), ("L4", "locations"),
          ("L5", "packages"), ("M1", "code pages"), ("M2", "GOT/PLT"), ("M3", "constructors"),
          ("M4", ".dynamic"), ("M5", "program image"), ("M6", "RELRO data"),
          ("C1", "anon code"), ("C2", "orphan code"), ("C3", "ELF in anon"), ("C4", "threads"),
          ("P1", "tracer"))
TMP_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/")
# R4: a JIT is recognised by an engine library that is actually mapped with code, exports one of
# the engine's own symbols, and is a file only root can change (file_trust): a name costs nothing
# to fake. (file-name prefix, prefixes of symbols only that engine exports)
JIT_ENGINES = (("libnode", ("napi_", "_ZN2v8")), ("libv8", ("_ZN2v8",)), ("libjvm", ("JNI_CreateJavaVM",)),
               ("libmozjs", ("_ZN2JS",)), ("libLLVM", ("LLVMInitialize",)), ("libluajit", ("luaJIT_",)),
               ("libcoreclr", ("coreclr_initialize",)), ("liborc-", ("orc_init",)))
PCRE2 = ("libpcre2-", ("pcre2_jit_compile",))
PRELOAD_HINT = ("Harmless uses: stdbuf, fakeroot, valgrind, jemalloc/tcmalloc, MangoHud, the Steam "
                "overlay, snoopy, and the bindtextdomain.so that snaps built on gnome-platform preload.")
AUDIT_HINT = ("Harmless uses: debugging and profiling tools (latrace, sotruss, ltrace-like tracers), and "
              "programs that isolate their plugins.")
# what ld.so's $LIB and $PLATFORM expand to on x86-64 (Debian/Ubuntu, Fedora/Arch, x32 and 32-bit)
DST_LIB = ("lib/x86_64-linux-gnu", "lib64", "lib", "lib/i386-linux-gnu", "lib32", "libx32")
DST_PLATFORM = ("x86_64", "haswell", "xeon_phi", "i686", "i586", "i386")
PCRE2_CHUNK = 0x10000      # sljit's executable allocator: anonymous rwx chunks of this size
R_TLS_X86_64 = {16, 17, 18, 19, 20, 21, 22, 23, 34, 35, 36}     # DTPMOD64 ... TLSDESC: not addresses
R_X86_64_TLSDESC = 36           # a 16-byte slot: ld.so writes both words
LM32 = "32-bit process: its link_map is not read (R9)"
RELRO_CAP = 1 << 26             # M6 reads at most this much RELRO per object
NO_PKG_DB = "no package database"
# options of `ld.so [OPTIONS] PROGRAM` that take a value (glibc's rtld.c)
LOADER_VALUE_OPTIONS = ("--preload", "--audit", "--library-path", "--inhibit-rpath", "--argv0",
                        "--glibc-hwcaps-prepend", "--glibc-hwcaps-mask")
AUDIT_SOURCES = ("LD_AUDIT", "ld.so --audit")
STARTUP_KINDS = ("exe", "loader", "preload", "needed", "vdso")
C4_RESAMPLE = (0.01, 0.02, 0.04, 0.08, 0.16)     # C4: seconds between looks at a running thread
PLT_SECTIONS = (".plt", ".plt.sec", ".plt.got", ".iplt")
GotRules = namedtuple("GotRules", "addrs ifunc canon any_ifunc")
# the variables ld.so reads itself: it walks the environment block, so the last LD_PRELOAD,
# LD_LIBRARY_PATH and LD_BIND_NOW count and every LD_AUDIT (rtld.c process_envvars); getenv() in the
# program, and Process.environ(), see the first
LD_VARS = ("LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "LD_BIND_NOW")
# set twice: an L3 finding (LD_BIND_NOW changes when symbols are bound, not what is loaded)
LD_TWICE = ("LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH")
TWICE_HINT = "A launcher bug, or an attempt to hide a preload from tools that use getenv()."
# M4, M6: an object rebuilt from memory for no reason objects.py recorded (Obj.not_read)
NOT_COPIED = "the mapped file was not read (its headers come from memory)"
ENV_OVERWRITTEN = "the environment block was overwritten (a process title written over it)"
# where ld.so looks without being told (glibc's system directories on x86-64), and the
# subdirectories of a search directory it also tries (glibc-hwcaps/*, and the legacy tls and
# platform directories of older glibc)
SYSTEM_LIB_DIRS = ("/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu", "/lib64", "/usr/lib64", "/lib", "/usr/lib")
HWCAP_SUBDIRS = frozenset(("tls", "x86_64", "haswell", "xeon_phi", "avx512_1"))


class Libs:
    """The analysis of one process. `run()` fills `res`; the attributes hold the views."""

    def __init__(self, proc, pkg=False, rules=()):
        self.proc = proc
        self.pkg = pkg
        self.rules = rules
        self.res = Result("libs")
        self.objs = find_objects(proc)
        self.exe, self.loader, self.vdso = identify(proc, self.objs)
        self.lm = read_link_maps(proc, self.objs, self.exe, self.loader)
        self.program = self._program()
        self.env = proc.environ()
        # a process title written over the block (setproctitle: nginx, postgres, Chromium, Perl's $0):
        # the variables there are lost. What follows the title is what ld.so read (@kept); with
        # nothing left the environment counts as not readable
        self.env_overwritten, kept = self._env_overwritten() if self.env is not None else (False, None)
        if self.env_overwritten:
            self.env = None if kept is None else {}
            for k, v in kept or ():
                self.env.setdefault(k, v)
        self.ld_env, self.env_twice = self._ld_env(kept)
        self.uid = int(proc.info.task.get("uid", -1))
        self.is64 = not (self.program and self.program.elf and self.program.elf.ok and not self.program.elf.is64)
        self._trust = {}                # (path, dev, ino) -> file_trust()
        self.untrusted_jit = []         # [(name, why)]: named like a JIT engine, but not accepted (R4)
        self.jit_obj = None             # the engine's library, when R4 found one in a library
        self.jit = self._jit_engine()
        self.dpkg = Dpkg.of(proc.root)
        self.missing_needed = []
        self.unread_needed = []
        self._memdyn = {}               # id(obj) -> (entries or None, problem) of .dynamic in memory
        self._m1_unreadable = set()
        self._odd = {}                  # (start, end) of an anonymous code region -> _not_jit_code()
        self._heads = {}                # address -> its first 4 bytes (C1, C3), None if not readable
        self._bad_orphans = {}          # id(VMA) -> label: second mappings of a known file whose code differs
                                        # from it or cannot be read (C2)
        self._lm_names = {}             # (id(obj), link_map name) -> lm_names()
        self._every = {}                # symbol name -> {run-time addresses of its definitions} (M6)

    # ------------------------------------------------------------ views
    def _program(self):
        """The program: the executable, or the first link_map entry for `ld.so PROGRAM`."""
        if self.exe is not None and self.exe is self.loader and self.lm.namespaces:
            first = self.lm.namespaces[0][0] if self.lm.namespaces[0] else None
            o = self.objs.by_dynamic(first.l_ld) if first else None
            if o is not None and o is not self.exe:
                return o
        return self.exe

    def _env_overwritten(self):
        """(overwritten, kept): was a process title written over the environment block, and the
        [(NAME, value)] after it (None: nothing left)? The kernel's own test (fs/proc/base.c
        get_mm_cmdline): the title spilled over from argv when the byte at arg_end - 1 is not NUL;
        it runs up to its NUL. A block with no NAME=value item at all is a title and its padding
        (nginx and postgres pad with NULs). One item without '=' (the first, say) is no title: the
        others are what ld.so read."""
        rng = self.proc.info.ranges.get("env")
        if not (isinstance(rng, tuple) and rng[0] < rng[1] and rng[1] - rng[0] <= 1 << 22):
            return False, None
        raw = self.proc.read(rng[0], rng[1] - rng[0], "environment")
        if raw is None:
            return False, None
        if not env_items(raw):
            return True, None
        arg = self.proc.info.ranges.get("arg")
        if not (isinstance(arg, tuple) and arg[0] < arg[1] == rng[0]):
            return False, None
        last = self.proc.read(arg[1] - 1, 1, "command line")
        if last is None or last == b"\0":
            return False, None
        end = raw.find(b"\0")
        return True, (env_items(raw[end + 1:]) or None) if end >= 0 else None

    def _ld_env(self, kept=None):
        """({NAME: value ld.so uses} of LD_VARS, {NAME: [values]} of those set more than once), from
        the items @kept after a process title, else from the whole block."""
        if self.env is None:
            return {}, {}
        out, twice = {}, {}
        for name in LD_VARS:
            vals = ([v for k, v in kept if k == name] if kept is not None else
                    self.proc.env_all(name) or [])          # C10
            if not vals:
                continue
            if len(vals) > 1:
                twice[name] = vals
            out[name] = ":".join(vals) if name == "LD_AUDIT" else vals[-1]
        return out, twice

    @property
    def dynamic(self):
        """Is the program dynamically linked (a loader, PT_INTERP, or started as `ld.so PROGRAM`)?"""
        p = self.program
        return self.loader is not None or bool(p is not None and p.elf and p.elf.ok and p.elf.interp)

    @property
    def via_loader(self):
        return self.program is not None and self.program is not self.exe

    def relocated(self):
        """Objects ld.so relocated: those in a link_map namespace (R6)."""
        return [o for o in self.objs if o.lm is not None and o.elf and o.elf.ok and not o.is_vdso]

    def laid_out(self, o):
        """@o was laid out by the loader or the kernel, so its link-time addresses (plus the bias) are
        where its parts are. An ELF file mapped by hand or only to be read has other things there.
        Without a link_map (static, 32-bit) every object with code is taken as laid out."""
        if o.is_vdso or not (o.elf and o.elf.ok):
            return False
        if o.lm is not None or any(o is x for x in (self.exe, self.program, self.loader)):
            return True
        return not self.lm.ok and o.exec

    def extent(self, o):
        """(start, end) of @o: its image from the headers when it was laid out, else its own VMAs."""
        if self.laid_out(o):
            return o.base, o.end
        return o.base, max(v.end for v in o.vmas)

    @staticmethod
    def ns(o):
        """The link_map namespace of @o, or None when it is in none."""
        return o.lm.ns if o.lm is not None else None

    def lm_names(self, o, name):
        """The names link_map name @name of @o adds for matching DT_NEEDED and preload names: the name
        ld.so opened and its file name (libbar.so for a libbar.so.1 without SONAME, found through a
        symlink). Only when that name is the mapped file's: a library's entry can be renamed, and a
        preload renamed after a needed library would pass for it (L2 reports it). None (not
        readable) and "" add nothing."""
        if not name:
            return set()
        key = (id(o), name)
        if key not in self._lm_names:
            base = os.path.basename(name)
            ok = base in (o.name, o.elf.soname if o.elf else None)
            if not ok and "/" in name and not o.memfd:
                ok = self.same_file(self.stat_lm_name(name, o), o.dev, o.ino)
            self._lm_names[key] = {name, base} if ok else set()
        return self._lm_names[key]

    def stat_lm_name(self, name, o=None):
        """stat() of a path the loader was given (a link_map name of object @o, a preload), or None.
        ld.so keeps a relative path as it was given (LD_PRELOAD=./x.so, dlopen("lib/x.so")): that is
        looked up from the process's current directory, when its root is ours (from another root,
        the walk could leave it)."""
        if name.startswith("/"):
            return self.proc.root.stat_loaded(name, *((o.ino, o.dev) if o is not None else ()))
        if not self.proc.root.is_host:
            return None
        try:
            return os.stat(f"/proc/{self.proc.pid}/cwd/{name}")
        except OSError:
            return None

    def lm_bases(self, o):
        """The file names of lm_names() for @o's own link_map entry."""
        return {os.path.basename(x) for x in self.lm_names(o, o.lm.name if o.lm is not None else None)}

    def obj_at(self, va):
        """The object with a VMA holding @va."""
        return self.objs.at(va)

    def vma_at(self, va):
        return self.proc.vma_at(va)

    def head(self, va):
        """The first 4 bytes at @va (is an ELF header there?), read once for C1 and C3; None if not readable."""
        if va not in self._heads:
            self._heads[va] = self.proc.read(va, 4, "anonymous code (ELF header?)")
        return self._heads[va]

    def unread(self, what, start, end, passive=False):
        """'WHAT not readable (swapped out)': the reason from the page kinds (C3); with @passive,
        also say that --passive kept pmscan from reading swapped-out pages back."""
        why = self.proc.unread_reason(start, end)
        parts = [x for x in (why if why != "not readable" else "",
                             "--passive" if passive and self.proc.passive else "") if x]
        return f"{what} not readable" + (f" ({'; '.join(parts)})" if parts else "")

    def _check(self, cid):
        return self.res.check(cid, dict(CHECKS)[cid])

    def _engine(self, table, record=True):
        """The first object with code that @table ((name prefix, symbol prefixes), ...) recognises as an
        engine (R4), or None. One merely named like an engine is recorded in untrusted_jit."""
        o = self._engine_obj(table, record)
        return o.name if o is not None else None

    def _engine_obj(self, table, record=True):
        for o in self.objs:
            if not o.exec or o.is_vdso or not (o.elf and o.elf.ok):
                continue
            syms = next((sy for pfx, sy in table if o.name.startswith(pfx)), None)
            if syms is None:
                continue
            why = (None if any(n.startswith(syms) for n in o.elf.dynsym_defs) else
                   f"it exports none of the engine's symbols ({', '.join(x + '*' for x in syms)})")
            why = why or self.file_trust(o.path, o.dev, o.ino)
            if why is None:
                return o
            if record and (o.name, why) not in self.untrusted_jit:
                self.untrusted_jit.append((o.name, why))
        return None

    def _jit_engine(self):
        self.jit_obj = self._engine_obj(JIT_ENGINES)
        if self.jit_obj is not None:
            return self.jit_obj.name
        p = self.program
        if p and p.elf and p.elf.ok and any(n.startswith(("_ZN2v8", "napi_")) for n in p.elf.dynsym_defs):
            why = self.file_trust(p.path, p.dev, p.ino)
            if why is None:
                return f"{p.name} (V8)"
            self.untrusted_jit.append((f"{p.name} (V8)", why))
        return None

    @property
    def jit_text(self):
        """The JIT engine for the texts: any process can load an engine library itself (injected code
        can dlopen() liborc), so say when it was not loaded at start-up (L1 kinds)."""
        o = self.jit_obj
        if o is not None and o.kind in ("extra", "extra-dep"):
            if not self.lm.ok:
                return f"{self.jit} (no start-up library asks for it)"
            return f"{self.jit} (loaded with dlopen(), not at start-up)"
        return self.jit

    # ------------------------------------------------------------ who can change a file
    def same_file(self, st, dev, ino):
        """Is @st (a stat result) the file a VMA shows as device @dev ('MM:mm', hex) and inode @ino?
        The device counts (inode numbers repeat across file systems); overlay and btrfs subvolume
        files are matched as process.same_dev() describes."""
        return self.proc.root.same_file(st, dev, ino)

    def file_trust(self, path, dev, ino):
        """None when @path, in the process's root, is the file mapped as (@dev, @ino) and only root can
        change it: root owns it and every directory above it, and none of them is writable by another
        user or group. Else why not (a short phrase). Allow rules that name a path (R8) and the JIT
        engines of R4 count only for such files: a path or a name is free to choose (a user-owned
        /opt, a mount namespace of one's own), the file at a root-owned path is not."""
        key = (path, dev, ino)
        if key not in self._trust:
            self._trust[key] = self._file_trust(path, dev, ino)
        return self._trust[key]

    def _file_trust(self, path, dev, ino):
        if not path or not path.startswith("/"):
            return "it has no path"
        root = self.proc.root
        if not root.reachable:
            return "the process's root is not reachable"
        here = next((r for r in (root, root.load_root) if r is not None and self.same_file(r.stat(path), dev, ino)),
                    None)
        if here is None:
            return f"{path} in the process's root is not the file it maps"
        hp = os.path.realpath(path) if here.is_host else here.path(path)
        base = "" if here.is_host else here.base
        d = hp
        while True:
            try:
                st = os.stat(d)
            except OSError:
                return f"{d[len(base):] or '/'} cannot be examined"
            shown = d[len(base):] or "/"
            if st.st_uid != 0:
                users = root.users()
                return f"{shown} is owned by user {users.get(st.st_uid, (str(st.st_uid),))[0]}"
            who = writable_by_other(st, 0, 0, sticky_ok=False)
            if who:
                return f"{shown} can be changed by {who}"
            if len(d) <= len(base) + 1:
                return None
            d = os.path.dirname(d)
            if len(d) < len(base) + 1:
                d = base + "/"

    def describe(self, va):
        """What lives at run-time address @va: 'libc.so.6 .text fopen', 'anonymous memory 7f..'."""
        o = self.obj_at(va)
        if o is not None:
            return o.where(va)
        v = self.vma_at(va)
        if v is None:
            return f"{va:#x} (nothing mapped)"
        what = v.name or "anonymous memory"
        return f"{what} {v.start:x}-{v.end:x} {v.perms} (+{va - v.start:#x})"

    def replacement(self, path, soname=None):
        """R3: how the file now at @path replaced the one the process loaded. 'package': a newer
        file a package owns; NO_PKG_DB: a newer root-owned file, and no package database to say
        whether a package put it there; None: neither (not newer, not packaged, or not there).
        @soname: the loaded file's DT_SONAME, for an upgrade that renamed the file."""
        return replacement(self.proc.root, self.dpkg, path, self.proc.ident.start, soname)

    def location(self, path):
        return location(self.proc.root, self.uid, path)

    # ------------------------------------------------------------ driver
    def run(self):
        for cid, title in CHECKS:
            self.res.check(cid, title)
        cut = getattr(self.proc, "truncated", None)     # C5: the module cut its output short
        if cut:
            self.res.not_checked("L1", "", f"the module's output was cut short ({cut}): objects may be missing")
        for cid, _ in CHECKS:
            try:
                getattr(self, "check_" + cid)()
            except KernelError:                 # Gone, Stale: the whole run must stop
                raise
            except Exception as e:              # noqa: BLE001 -- one check must not stop the others
                self.res.not_checked(cid, "", f"internal error: {type(e).__name__}: {e}")
        for o in self.objs:                     # M2 and M6 are done with them (parsed again if asked)
            if o.elf is not None:
                o.elf.drop_relocs()
        self.__dict__.pop("got_rules", None)
        self._every.clear()
        self._allow()
        self.res.settle()
        return self.res

    def _allow(self):
        """Apply the allow rules (R8). Rules name the program: for `ld.so PROGRAM`, PROGRAM rather
        than ld.so. A default rule (allow.default) that names the program, or an object by path,
        applies only when that path is the mapped file and only root can change it (file_trust):
        anyone can put a program at /opt/firefox/firefox in a user-owned /opt or in a mount namespace
        of their own. Rules from --allow files are the operator's choice and apply as written."""
        p = self.program
        prog = p.path if self.via_loader and p.path.startswith("/") else self.proc.exe_path
        exe_why = self.file_trust(p.path, p.dev, p.ino) if p is not None else "the program is not mapped"

        def object_ok(path):
            return any(o.path == path and self.file_trust(o.path, o.dev, o.ino) is None for o in self.objs)
        held = self.res.apply_allow(self.rules, prog, exe_ok=exe_why is None, object_ok=object_ok)
        for r in {id(r): r for r, _ in held}.values():
            ids = ", ".join(dict.fromkeys(it.id for x, it in held if x is r))
            if r.exe != "*" and exe_why:
                why = f"it names the program, and {exe_why}"
            else:
                obj = next(it.object for x, it in held if x is r)
                why = f"it names {obj} by path, and " + (next((self.file_trust(o.path, o.dev, o.ino) for o in self.objs
                                                                if o.path == obj), None) or "that file is not mapped")
            rule = " ".join(r.text.split())
            self.res.note(ids.split(",")[0], "", f"the default allow rule `{rule}` was not applied to {ids} "
                          f"findings: {why} (a default rule that names a path counts only for a root-owned file in "
                          "directories only root can write; an --allow file is not limited so).")

    # ------------------------------------------------------------ L: what is loaded
    def check_L1(self):
        """DT_NEEDED closure: give every object a kind and the object that asked for it."""
        c = self._check("L1")
        code = [o for o in self.objs if o.exec and not o.is_vdso and o.elf and o.elf.ok]
        names = {}
        for o in code:
            # the name ld.so used too: a library without SONAME found as libbar.so -> libbar.so.1
            for n in ({o.elf.soname, o.name} | self.lm_bases(o)) - {None, ""}:
                names.setdefault(n, []).append(o)

        order = self.lm_order

        def provider(n, req):
            """The object that satisfies DT_NEEDED @n of @req: in @req's own link_map namespace
            (dlmopen() gives each namespace its own copies); ld.so serves every namespace."""
            cand = self._path_providers(code, n) if "/" in n else names.get(n, [])
            # ld.so takes the library with that SONAME over a file merely named so (a preload of
            # $DIR/libm.so.6 without SONAME does not satisfy libm.so.6), and the first one in
            # link_map order (one opened later by path with the same SONAME does not count)
            cand = sorted(cand, key=lambda o: (o.elf.soname != n, order.get(id(o), (0, 1 << 62))[1]))
            ns = self.ns(req)
            if ns is not None:
                cand = sorted((o for o in cand if self.ns(o) in (ns, None) or o is self.loader),
                              key=lambda o: 0 if self.ns(o) == ns else 1 if o is self.loader else 2)
                return cand[0] if cand else None
            return next((o for o in cand if o.kind and o.elf.soname == cand[0].elf.soname),
                        cand[0] if cand else None)

        def walk(queue, kind):
            while queue:
                o = queue.pop(0)
                for n in o.elf.needed:
                    if n is None:
                        self.unread_needed.append(o)
                        continue
                    t = provider(n, o)
                    if t is None:
                        if kind == "needed":
                            self.missing_needed.append((n, o))
                    elif not t.kind:
                        t.kind, t.via = kind, o.label
                        queue.append(t)

        roots = []
        if self.program is not None:
            self.program.kind, self.program.via = "exe", "-"
            roots.append(self.program)
        if self.loader is not None and not self.loader.kind:
            self.loader.kind = "loader"
            self.loader.via = "ld.so PROGRAM" if self.via_loader else "PT_INTERP"
            roots.append(self.loader)
        for src, entries in self.preload_lists:
            for ent in entries:
                o = self.find_entry(code, ent, audit=src in AUDIT_SOURCES)
                if o is not None and not o.kind:
                    o.kind, o.via = "preload", src
                    roots.append(o)
        for o in self.hidden_preloads:                  # hidden preloads (L3) count as preloads
            if not o.kind:
                o.kind, o.via = "preload", "(hidden)"
                roots.append(o)
        walk([r for r in roots if r.elf and r.elf.ok], "needed")
        rest = [o for o in code if not o.kind]
        wanted = set()
        for o in rest:
            for n in o.elf.needed:
                t = provider(n, o) if n else None
                if t is not None and t is not o:
                    wanted.add(id(t))
        # with a readable link_map, code in none of its namespaces was not loaded by ld.so (L2 says so)
        unlisted = {id(o) for o in rest if self.lm.ok and o.lm is None}
        for group in ([o for o in rest if id(o) not in wanted], rest):
            for o in group:
                if not o.kind:
                    o.kind = "extra"
                    # without link_map, how it came is not known (a wiped preload looks the same)
                    o.via = ("not in link_map" if id(o) in unlisted else "not asked for" if not self.lm.ok else
                             "dlmopen" if self.ns(o) not in (0, None) else "dlopen")
                    walk([o], "extra-dep")
        orphan_files = {(v.dev, v.ino) for v in self.objs.orphans}
        for o in self.objs:
            if o.is_vdso:
                o.kind, o.via = "vdso", "(kernel)"
            elif not o.kind:
                if not o.exec and self.lm.ok and o.lm is None and (o.dev, o.ino) in orphan_files:
                    o.kind, o.via = "extra", "not in link_map"     # its code is mapped apart (C2)
                elif not o.exec:
                    o.kind, o.via = "data", "-"
                else:
                    o.kind, o.via = "unknown", "-"
                    self.res.not_checked("L1", o.name, "ELF header not readable")
        nneed = sum(o.kind == "needed" for o in self.objs)
        npre = sum(o.kind == "preload" for o in self.objs)
        extra = [o for o in self.objs if o.kind == "extra"]
        for o in extra:
            if o.via == "dlmopen":
                self.res.note("L1", o.path, f"{o.label} was loaded with dlmopen() into link_map namespace "
                              f"{self.ns(o)} (no DT_NEEDED asks for it): LD_AUDIT libraries and plugin hosts "
                              "that isolate their plugins do this.", where=o.path)
            elif o.via == "dlopen":
                self.res.note("L1", o.path, f"{o.label} was loaded with dlopen() (no DT_NEEDED asks for it): "
                              "plugins and language extensions do this.", where=o.path)
            elif o.via == "not asked for":
                self.res.note("L1", o.path, f"{o.label} is loaded, and no DT_NEEDED asks for it; how it came is "
                              "not known, as link_map is not read: a plugin opened with dlopen(), or a preload.",
                              where=o.path)
        for n, o in self.missing_needed:
            self.res.note("L1", o.label, f"{o.label} asks for {n}, which is not mapped (lazy loading, "
                          "or a filter/auxiliary library).")
        for o in {id(o): o for o in self.unread_needed}.values():
            self.res.not_checked("L1", o.label, "DT_NEEDED names not readable")
        for o in self.objs.skipped:             # the run's copy budget: only its header is known
            self.res.not_checked("L1", o.label, o.skipped)
        c.summary = (f"{nneed} needed, {npre} preload" + (f", {len(extra)} extra" if extra else ""))

    @cached_property
    def lm_order(self):
        """{id(object): (namespace, index)} of the objects in link_map, the first entry of each."""
        order = {}
        for ns in self.lm.namespaces:
            for i, e in enumerate(ns):
                o = self.objs.by_dynamic(e.l_ld)
                if o is not None:
                    order.setdefault(id(o), (e.ns, i))
        return order

    def _path_providers(self, code, n):
        """The objects a DT_NEEDED (or preload) entry given as a path names: the same path, else the
        same inode, else the same file name."""
        cand = [o for o in code if o.path == n]
        if not cand and n.startswith("/"):
            st = self.proc.root.stat_loaded(n)
            cand = [o for o in code if self.same_file(st, o.dev, o.ino)]
        return cand or [o for o in code if os.path.basename(n) in (o.name, o.elf.soname)]

    @cached_property
    def etc_preload(self):
        """(entries, why) of /etc/ld.so.preload in the process's root, read once per run: why is
        None, 'missing' or 'unreachable'."""
        text, why = self.proc.root.read_text("/etc/ld.so.preload")
        return (preload_entries(text) if text is not None else []), why

    @cached_property
    def loader_args(self):
        """{option: value ld.so uses} of the loader's own command line for `ld.so [OPTIONS] PROGRAM`
        (--preload, --audit, --library-path ...), {} when not started so, None if not readable.
        rtld.c keeps the last --preload and --library-path, and adds every --audit (joined by ':')."""
        args = self._loader_argv()
        if args is None:
            return None
        return {k: ":".join(v) if k == "--audit" else v[-1] for k, v in args.items()}

    def _loader_argv(self):
        """{option: [values, in order]} of the loader's command line, {} or None (loader_args)."""
        if not self.via_loader:
            return {}
        rng = self.proc.info.ranges.get("arg")
        if not isinstance(rng, tuple) or not 0 < rng[1] - rng[0] <= 1 << 21:
            return None
        raw = self.proc.read(rng[0], rng[1] - rng[0], "command line")
        if raw is None:
            return None
        args = [a.decode("utf-8", "replace") for a in raw.split(b"\0")]
        out, i = {}, 1
        while i < len(args) and args[i].startswith("--"):
            if args[i] in LOADER_VALUE_OPTIONS:
                if i + 1 < len(args):
                    out.setdefault(args[i], []).append(args[i + 1])
                i += 2
            else:
                i += 1
        return out

    @cached_property
    def preload_lists(self):
        """[(source, [entries])] of the declared preloads, split the way ld.so splits them."""
        env = self.ld_env
        lists = []
        if "LD_PRELOAD" in env:
            lists.append(("LD_PRELOAD", [e for e in re.split(r"[ :]", env["LD_PRELOAD"]) if e]))
        if "LD_AUDIT" in env:
            lists.append(("LD_AUDIT", [e for e in env["LD_AUDIT"].split(":") if e]))
        largs = self.loader_args or {}
        if "--preload" in largs:
            lists.append(("ld.so --preload", [e for e in re.split(r"[ :]", largs["--preload"]) if e]))
        if "--audit" in largs:
            lists.append(("ld.so --audit", [e for e in largs["--audit"].split(":") if e]))
        entries, _ = self.etc_preload
        if entries:
            lists.append(("/etc/ld.so.preload", entries))
        return lists

    def preload_unknowns(self):
        """Why the list of declared preloads may be incomplete: the sources pmscan could not read."""
        out = []
        if self.env_overwritten:
            out.append(ENV_OVERWRITTEN)
        elif self.env is None:
            out.append("the environment is not readable (LD_PRELOAD, LD_AUDIT)")
        if self.etc_preload[1] == "unreachable":
            out.append("/etc/ld.so.preload is not reachable")
        if self.loader_args is None:
            out.append("the program was started as `ld.so PROGRAM` and the loader's command line "
                       "(--preload, --audit) is not readable")
        return out

    def find_entry(self, objs, entry, audit=False, origin=None):
        """The object a preload entry names (@audit: an audit library entry). ld.so records the entry
        as given in the object's link_map name, so that is matched first: a relative path names a
        file from the directory current at start-up, and the process may have moved since. Then by
        file (a path: same inode, a file name: SONAME or name). $LIB, $PLATFORM and $ORIGIN
        (@origin, by default the program's directory) are tried with every value ld.so may give
        them. Preloads are in link_map namespace 0, audit libraries in namespaces of their own."""
        objs = [o for o in objs if self.ns(o) is None or (self.ns(o) != 0) == audit]
        cands = self.expand_dst(entry, origin) if "/" in entry else [entry]
        for cand in cands:
            o = next((o for o in objs if o.lm is not None and o.lm.name == cand), None)
            if o is not None:
                return o
        if "/" not in entry:
            # ld.so searched for the name and recorded the path it opened, which ends in the name (a
            # symlink by that name, LD_PRELOAD=libeatmydata.so -> libeatmydata.so.1.3.0, counts when
            # it is the mapped file). The first in link_map order is the one it opened: a later file
            # with that SONAME or file name (a preload by path) is another
            order = self.lm_order
            ranked = sorted(objs, key=lambda o: order.get(id(o), (0, 1 << 62))[1])
            return next((o for o in ranked if o.lm is not None and entry in self.lm_bases(o)),
                        next((o for o in ranked if entry in (o.elf.soname, o.name)), None))
        for cand in cands:
            st = self.stat_lm_name(cand)
            if st is not None:
                o = next((o for o in objs if self.same_file(st, o.dev, o.ino)), None)
                if o is not None:
                    return o
            o = next((o for o in objs if o.path == cand), None)
            if o is not None:
                return o
        return None

    def expand_dst(self, entry, origin=None):
        """@entry with ld.so's dynamic string tokens replaced, one candidate per value. $ORIGIN is
        @origin, by default the program's directory."""
        if "$" not in entry:
            return [entry]
        if origin is None and self.program is not None and self.program.path.startswith("/"):
            origin = os.path.dirname(self.program.path)
        values = {"LIB": DST_LIB, "PLATFORM": DST_PLATFORM, "ORIGIN": (origin,) if origin else ()}
        out = [entry]
        for tok, vals in values.items():
            nxt = []
            for c in out:
                if f"${tok}" not in c and f"${{{tok}}}" not in c:
                    nxt.append(c)
                    continue
                for v in vals:
                    nxt.append(c.replace(f"${{{tok}}}", v).replace(f"${tok}", v))
            out = nxt
        return [c for c in out if "$" not in c]

    @cached_property
    def declared(self):
        """{id(object)} of the objects the preload entries name (LD_PRELOAD, ld.so --preload,
        /etc/ld.so.preload), by identity as find_entry() finds them: a file name proves nothing
        (a second libz.so.1 elsewhere)."""
        objs = [o for o in self.objs if o.elf and o.elf.ok]
        out = set()
        for src, entries in self.preload_lists:
            if src not in AUDIT_SOURCES:
                out |= {id(o) for o in (self.find_entry(objs, e) for e in entries) if o is not None}
        return out

    @cached_property
    def hidden_preloads(self):
        """Objects placed before the program's first DT_NEEDED object in link_map with no source."""
        out = []
        p = self.program
        if not self.lm.namespaces or p is None or not (p.elf and p.elf.ok) or p.partial or None in p.elf.needed:
            return out
        needed = {n for n in p.elf.needed if n}
        info = []                       # (object, its file names, its link_map names) in link_map order
        for ent in self.lm.namespaces[0][1:]:
            o = self.objs.by_dynamic(ent.l_ld)
            if o is None or o.is_vdso or o is self.loader:
                continue
            # the name ld.so used (libbar.so for a libbar.so.1 without SONAME) counts as well, when it
            # names the mapped file: a preload can rename its entry after a needed library
            lmn = self.lm_names(o, ent.name)
            info.append((o, {o.label, o.name} | {os.path.basename(x) for x in lmn}, lmn))

        def answers(j, n):
            """Does entry @j answer to DT_NEEDED name @n (one given as a path: by its file name too)?"""
            o, bases, lmn = info[j]
            return n in {o.path} | bases | lmn or "/" in n and os.path.basename(n) in bases
        first = {}

        def entry_for(n):
            """The entry ld.so takes for DT_NEEDED @n: the first with that SONAME (a path: that path),
            else the first that answers to it."""
            if n not in first:
                exact = ((lambda j: n in {info[j][0].path} | info[j][2]) if "/" in n else
                         (lambda j: info[j][0].elf is not None and info[j][0].elf.soname == n))
                first[n] = next((j for j in range(len(info)) if exact(j)),
                                next((j for j in range(len(info)) if answers(j, n)), None))
            return first[n]

        def startup(i):
            """The entries of the start-up closure when entries 0..@i are preloads (or the first needed)."""
            seen, queue = set(range(i + 1)), [p] + [info[j][0] for j in range(i + 1)]
            while queue:
                x = queue.pop(0)
                for n in (x.elf.needed if x.elf and x.elf.ok else ()):
                    j = entry_for(n) if n else None
                    if j is not None and j not in seen:
                        seen.add(j)
                        queue.append(info[j][0])
            return seen
        for i, (o, _, _) in enumerate(info):
            if id(o) in self.declared:
                continue                # a declared preload, whatever it provides: the walk goes on
            provides = {n for n in needed if answers(i, n)}
            if (not provides and all(any(answers(j, n) for j in range(i)) for n in needed)
                    and i in startup(i - 1)):
                # every DT_NEEDED name of the program is a preload's: ld.so then loads the
                # dependencies of the preloads, and the first of them ends the preloads
                break
            # the first entry that satisfies a DT_NEEDED name ends the preloads. Not when a later
            # start-up entry has that SONAME: ld.so matches a bare name by SONAME or by the name it
            # opened, so one of the two came by path. A preload of $DIR/libm.so.6 (no SONAME) does
            # not satisfy libm.so.6, and ld.so loads the real one as well; a preload that carries the
            # SONAME and asks for the real library by path is followed by it
            later = [info[j][0] for j in startup(i) if j > i] if provides else []
            if any(not any(x.elf and x.elf.soname == n for x in later) for n in provides):
                break
            out.append(o)
        return out

    @cached_property
    def hidden_audits(self):
        """Audit libraries no source names: objects outside namespace 0 that export la_version."""
        if not self.lm.ok:
            return []
        objs = [o for o in self.objs if o.elf and o.elf.ok]
        named = set()
        for src, entries in self.preload_lists:
            if src in AUDIT_SOURCES:
                named |= {id(o) for o in (self.find_entry(objs, e, audit=True) for e in entries) if o is not None}
        for o in objs:
            for tag in (E.DT_AUDIT, E.DT_DEPAUDIT):
                v = o.elf.dyn(tag)
                text = o.elf.dynstr(v) if v is not None else None
                origin = os.path.dirname(o.path) if o.path.startswith("/") else None
                for e in (text or "").split(":"):
                    x = self.find_entry(objs, e, audit=True, origin=origin) if e else None
                    if x is not None:
                        named.add(id(x))
        return [o for o in objs if self.ns(o) not in (0, None) and not o.is_vdso and id(o) not in named
                and "la_version" in o.elf.dynsym_defs]

    def check_L2(self):
        """Loader cross-view: the kernel's objects against every link_map namespace."""
        c = self._check("L2")
        if not self.is64:
            self.res.not_checked("L2", "", LM32)
            return
        if not self.lm.ok:
            self.res.not_checked("L2", "", self.lm.error)
            return
        routes = {k: v for k, v in self.lm.r_debug.items() if v}
        if len(set(routes.values())) > 1:
            self.res.finding("L2", self.loader.path if self.loader else "",
                             f"r_debug found through the program's DT_DEBUG ({routes.get('DT_DEBUG', 0):#x}) is not "
                             f"ld.so's _r_debug ({routes.get('_r_debug', 0):#x}): someone points the debugger "
                             "interface at another list.")
        cut = getattr(self.lm, "cut", None)
        whole = not (cut or self.lm.unread)     # every list was read to its end
        if cut and "loops back" in cut:
            self.res.finding("L2", self.loader.path if self.loader else "", f"the loader's list of objects is a loop "
                             f"({cut}): ld.so never makes one; a list edited by hand, to hide what follows.")
        elif cut:
            self.res.not_checked("L2", "", f"the loader's lists were not read to their end: {cut}")
        if self.lm.unread:                      # a list not read to its end (unreadable names: below)
            self.res.not_checked("L2", "", self.lm.unread if isinstance(self.lm.unread, str) else
                                 "part of the loader's lists (link_map) is not readable")
        listed = 0
        orphan_files = {(v.dev, v.ino) for v in self.objs.orphans}
        for o in self.objs:
            code = o.exec or (o.dev, o.ino) in orphan_files
            if not code or o.is_vdso or not (o.elf and o.elf.ok):
                continue
            if o.lm is None and (whole or "loops back" in (cut or "")):
                self.res.finding("L2", o.path, f"{o.label} is mapped with code but is in no link_map "
                                 "namespace: mapped by hand, or unlinked from the loader's list to hide.",
                                 where=f"{o.base:#x}")
            elif o.lm is None:
                self.res.not_checked("L2", o.label, "in none of the loader's lists as far as they were read")
            else:
                listed += 1
        renamed, unsure = False, 0
        for ent in self.lm.entries:
            o = self.objs.by_dynamic(ent.l_ld)
            if o is None:
                at = self.obj_at(ent.l_ld)
                if not ent.l_ld:
                    pass                            # no .dynamic (a static program's own entry)
                elif self.vma_at(ent.l_ld) is None:
                    self.res.finding("L2", ent.name or "?", f"link_map entry {ent.name or '(no name)'} has "
                                     f"nothing mapped at its l_ld {ent.l_ld:#x}: a dangling entry (its object "
                                     "was unmapped behind the loader's back).")
                elif at is not None and (at.elf is None or at.partial):
                    self.res.not_checked("L2", ent.name or at.name, "its object's header is not readable")
                else:
                    self.res.finding("L2", ent.name or "?", f"link_map entry {ent.name or '(no name)'}: its l_ld "
                                     f"{ent.l_ld:#x} is in {self.describe(ent.l_ld)}, not at an object's "
                                     ".dynamic.")
                continue
            if ent.l_addr != o.bias and not o.is_vdso:
                self.res.finding("L2", o.path, f"link_map entry {ent.name or o.label}: l_addr {ent.l_addr:#x} "
                                 f"is not the load bias {o.bias:#x} of the object at its l_ld.")
            if ent.name is None:
                self.res.not_checked("L2", o.label, self.unread("its link_map name", ent.l_name, ent.l_name + 1))
            elif o.is_vdso or o is self.program or (o is self.loader and self.via_loader):
                pass                                # no name, a bare name, the name ld.so was started by
            elif "/" not in (ent.name or "") and not self.lm_names(o, ent.name):
                renamed = True
                self.res.finding("L2", o.path, (f"link_map name {ent.name}" if ent.name else "a link_map entry with no "
                                 "name") + f" is at the l_ld of {o.path} (inode {o.ino}): ld.so names a library by the "
                                 "path it opened, so the entry was renamed, to pass for another library or to hide.")
            elif not ent.name.startswith("/") and not o.memfd:
                # a relative path, as given to LD_PRELOAD or dlopen(): from the current directory, which
                # may have changed since
                st = self.stat_lm_name(ent.name, o)
                if self.same_file(st, o.dev, o.ino):
                    continue
                own = os.path.basename(ent.name) in (o.name, o.elf.soname if o.elf else None)
                if st is not None and not o.deleted and not own:
                    renamed = True
                    self.res.finding("L2", o.path, f"link_map name {ent.name} (from the current directory) does not "
                                     f"name the file mapped at its l_ld (inode {o.ino}): the entry was renamed, or "
                                     "points at another file.")
                elif st is not None and not o.deleted:
                    # the file's own name: the same layout seen from another directory (a renamed preload
                    # with the name of a needed library is L3's hidden preload)
                    unsure += 1
                    self.res.note("L2", o.path, f"link_map name {ent.name} names another file with the same name "
                                  "from the process's current directory: the process changed directory, or the "
                                  "file at that path was replaced, since it was loaded; not compared.")
                elif own:
                    unsure += 1                     # the file's own name, in a directory no longer current
                else:
                    unsure += 1
                    how = ("names no file from the process's current directory" if self.proc.root.is_host else
                           "was not looked up (the process has another root)")
                    self.res.not_checked("L2", o.label, f"link_map name {ent.name} is a relative path that {how}, "
                                         "and is not the mapped file's name: the entry may have been renamed")
            elif ent.name and ent.name.startswith("/") and not o.memfd:
                st = self.proc.root.stat_loaded(ent.name, o.ino, o.dev)
                if st is None and not self.proc.root.reachable:
                    continue
                if not self.same_file(st, o.dev, o.ino):
                    if o.deleted:
                        continue                    # deleted, replaced or upgraded on disk: L4 says which
                    renamed = True
                    self.res.finding("L2", o.path, f"link_map name {ent.name} does not name the file mapped "
                                     f"at its l_ld (inode {o.ino}): the entry was renamed, or points at "
                                     "another file.")
        ns = len(self.lm.namespaces)
        c.summary = f"{plural(listed, 'object')}, {plural(ns, 'namespace')}" + (
            "" if renamed else f", {plural(unsure, 'relative name')} not compared" if unsure
            else ", names match inodes")

    def check_L3(self):
        """Preload and audit: LD_PRELOAD, LD_AUDIT, ld.so --preload/--audit, /etc/ld.so.preload, DT_AUDIT,
        hidden preloads."""
        c = self._check("L3")
        env, lists = self.ld_env, self.preload_lists
        if self.env_overwritten:
            # a note: preloads and audit libraries still show in link_map, and those are not checked
            if self.env is None:
                self.res.note("L3", "", f"{ENV_OVERWRITTEN}: the LD_PRELOAD, LD_AUDIT and LD_LIBRARY_PATH ld.so "
                              "used are not known; preloads and audit libraries are found by their place in link_map "
                              "only.")
            else:
                self.res.note("L3", "", f"{ENV_OVERWRITTEN}, up to {plural(len(self.env), 'variable')} at its end: "
                              "an LD_PRELOAD, LD_AUDIT or LD_LIBRARY_PATH in the part overwritten is not known; "
                              "preloads and audit libraries no variable left names are not reported as hidden.")
        elif self.env is None:
            rng = self.proc.info.ranges.get("env")
            lo, hi = rng if isinstance(rng, tuple) else (0, 0)
            self.res.not_checked("L3", "", self.unread("environment", lo, hi))
        if self.via_loader and self.loader_args is None:
            self.res.not_checked("L3", "", "the loader's command line is not readable (ld.so --preload, --audit)")
        largs = self.loader_args or {}
        what = []
        for src, entries in lists:
            if entries:
                what.append(src)
            for ent in entries:
                o = self.find_entry([o for o in self.objs if o.elf and o.elf.ok], ent, audit=src in AUDIT_SOURCES)
                loaded = f"loaded as {o.label}" if o else "not loaded"
                would = "is" if o else "would be"
                preload = (f"It {would} loaded before the program's own libraries and can replace any function "
                           "they call.")
                audit = f"An audit library {'sees' if o else 'would see'} and can redirect every symbol binding."
                if src == "LD_AUDIT":
                    text = f"{ent} is an audit library (LD_AUDIT={env.get('LD_AUDIT')}); {loaded}. {audit}"
                elif src == "LD_PRELOAD":
                    text = f"{ent} is preloaded by LD_PRELOAD={env.get('LD_PRELOAD')}; {loaded}. {preload}"
                elif src == "ld.so --audit":
                    text = (f"{ent} is an audit library on the loader's command line (ld.so --audit "
                            f"{largs.get('--audit')}); {loaded}. {audit}")
                elif src == "ld.so --preload":
                    text = (f"{ent} is preloaded by the loader's command line (ld.so --preload "
                            f"{largs.get('--preload')}); {loaded}. {preload}")
                else:
                    text = (f"{ent} is listed in /etc/ld.so.preload (in the process's root); {loaded}. Every "
                            "dynamically linked program on the system loads it.")
                self.res.finding("L3", o.path if o else ent, text,
                                 hint=AUDIT_HINT if src in ("LD_AUDIT", "ld.so --audit") else PRELOAD_HINT)
        for o in self.objs:
            if o.elf and o.elf.ok:
                for tag, name in ((E.DT_AUDIT, "DT_AUDIT"), (E.DT_DEPAUDIT, "DT_DEPAUDIT")):
                    v = o.elf.dyn(tag)
                    if v is not None:
                        what.append(name)
                        self.res.finding("L3", o.path, f"{o.label} names an audit library in {name}: "
                                         f"{o.elf.dynstr(v)}.")
        for name, vals in self.env_twice.items():
            if name not in LD_TWICE:
                continue                        # LD_BIND_NOW: when symbols are bound, not what is loaded
            what.append(f"{name} set twice")
            used = "every one of them" if name == "LD_AUDIT" else "the last"
            self.res.finding("L3", "", f"{name} is set {len(vals)} times in the environment "
                             f"({'; '.join(f'{name}={v}' for v in vals)}): ld.so uses {used}, while getenv() and "
                             "tools that read the environment see the first, so it hides what ld.so loads.",
                             hint=TWICE_HINT)
        p = self.program
        if p is not None and (p.partial or not (p.elf and p.elf.ok) or None in p.elf.needed) and self.lm.ok:
            self.res.not_checked("L3", p.label, "hidden preloads: the program's DT_NEEDED list is not known")
        if not self.lm.ok and self.dynamic:
            self.res.not_checked("L3", "", f"hidden preloads and audit libraries are not looked for: {self.lm.error}")
        unknown = self.preload_unknowns()
        sources = ("LD_PRELOAD, LD_AUDIT, /etc/ld.so.preload or loader command-line entry" if self.via_loader
                   else "LD_PRELOAD, LD_AUDIT or /etc/ld.so.preload entry")
        for o in self.hidden_preloads:
            if self.env_overwritten:
                # the claim "wiped its traces" cannot be made: the variables are gone either way
                self.res.not_checked("L3", o.path, f"{o.label} is placed before the program's own libraries in "
                                     f"link_map (a preload); whether a source names it is not known: {'; '.join(unknown)}")
                continue
            what.append("hidden preload")
            if unknown:
                text = (f"{o.label} is placed before the program's own libraries in link_map (a preload), and "
                        f"nothing pmscan could read names it; where it came from is not known: "
                        f"{'; '.join(unknown)}.")
            else:
                text = (f"{o.label} is placed before the program's own libraries in link_map, but no {sources} "
                        "names it: a preload that wiped its traces from the environment.")
            self.res.finding("L3", o.path, text, hint=PRELOAD_HINT)
        audits = ("LD_AUDIT, DT_AUDIT or loader command-line (--audit) entry" if self.via_loader
                  else "LD_AUDIT or DT_AUDIT entry")
        for o in self.hidden_audits:
            where = f"{o.label} exports la_version in link_map namespace {self.ns(o)} (an audit library)"
            if self.env_overwritten:
                self.res.not_checked("L3", o.path, f"{where}; whether a source names it is not known: "
                                     f"{'; '.join(unknown)}")
                continue
            what.append("hidden audit library")
            if unknown:
                text = (f"{where}, and nothing pmscan could read names it; where it came from is not known: "
                        f"{'; '.join(unknown)}.")
            else:
                text = (f"{where}, but no {audits} names it: an audit library that wiped its traces from the "
                        "environment. An audit library sees and can redirect every symbol binding.")
            self.res.finding("L3", o.path, text, hint=AUDIT_HINT)
        for a, b in self.soname_twins():
            what.append("SONAME loaded twice")
            ta, tb = (self.file_trust(x.path, x.dev, x.ino) is None for x in (a, b))
            sev = "note" if ta and tb else "finding"
            if ta and not tb:           # the start-up one is root's: the later file is the odd one
                self.res.add("L3", sev, b.path, f"a second file with the same SONAME {a.elf.soname}, {b.path}, was "
                             f"opened by path after start-up in link_map namespace {self.ns(b)}, while {a.label} "
                             f"({a.path}) satisfies that name.", where=b.path)
                continue
            self.res.add("L3", sev, a.path, f"{b.label} ({b.path}) was opened after start-up in link_map namespace "
                         f"{self.ns(b)}, while {a.label} ({a.path}), another file with the same SONAME "
                         f"{a.elf.soname}, satisfies that name: ld.so loads a SONAME once, so the second was opened "
                         "by path. A library that stands in for another opens the real one that way.",
                         where=a.path)
        for o, n, d, why in self.unnamed_search_dirs():
            trust = self.file_trust(o.path, o.dev, o.ino)
            if why:
                self.res.not_checked("L3", o.path, f"{o.label} satisfies DT_NEEDED {n} from {d}, and {trust}; "
                                     f"whether a search path names that directory is not known: {why}")
                continue
            what.append("library from no search path")
            self.res.finding("L3", o.path, f"{o.label} satisfies DT_NEEDED {n} from {d}, a directory no search path "
                             "names (LD_LIBRARY_PATH, ld.so --library-path, RUNPATH or RPATH of another start-up "
                             f"object, /etc/ld.so.conf, the system directories), and {trust}: a library placed by "
                             f"a wiped LD_LIBRARY_PATH, or a preload that stands in for {n} (or an ld.so.cache built "
                             "from another configuration, as some sandbox runtimes do).", where=o.path)
        if "LD_LIBRARY_PATH" in env:
            self.res.note("L3", "", f"LD_LIBRARY_PATH={env['LD_LIBRARY_PATH']}: libraries are searched there "
                          "first." if env["LD_LIBRARY_PATH"] else "LD_LIBRARY_PATH is set but empty: ld.so ignores it.")
        if "--library-path" in largs:
            self.res.note("L3", "", f"ld.so --library-path {largs['--library-path']}: libraries are searched "
                          "there first." if largs["--library-path"] else
                          "ld.so --library-path is given an empty value: ld.so ignores it.")
        why = self.etc_preload[1]
        c.summary = ", ".join(dict.fromkeys(what)) if what else (
            "none" + ("" if why != "unreachable" else "; /etc/ld.so.preload not reachable"))
        if why == "unreachable":
            self.res.not_checked("L3", "", "the process's root is not reachable (/etc/ld.so.preload)")

    def soname_twins(self):
        """[(a, b)]: two files with one SONAME in one link_map namespace, @a a start-up object
        (needed or preload) and @b opened later (L1 extra). ld.so matches a DT_NEEDED name or a
        dlopen() of a bare name against the SONAMEs already loaded, so @b was opened by path."""
        if not self.lm.ok:
            return []
        groups = {}
        for o in self.objs:
            if o.lm is None or o.is_vdso or o is self.loader or not (o.elf and o.elf.ok and o.elf.soname):
                continue
            groups.setdefault((self.ns(o), o.elf.soname), []).append(o)
        order = self.lm_order
        out = []
        for group in groups.values():
            first = sorted((o for o in group if o.kind in ("needed", "preload")),
                           key=lambda o: order.get(id(o), (0, 1 << 62))[1])
            if not first:
                continue
            a = first[0]
            seen = {(x.dev, x.ino) for x in first}
            for b in group:
                if b.kind in ("extra", "extra-dep") and (b.dev, b.ino) not in seen:
                    seen.add((b.dev, b.ino))
                    out.append((a, b))
        return out

    def unnamed_search_dirs(self):
        """[(object, DT_NEEDED name, directory, why)] of the start-up libraries in a directory that is
        not root's alone (file_trust) and that nothing told ld.so to search. ld.so.cache, the hwcaps
        subdirectories and the system directories only hold what root configured, so a directory
        anyone else can write is searched only because something names it: LD_LIBRARY_PATH,
        ld.so --library-path, a RUNPATH or RPATH (DSTs expanded; the union over the other start-up
        objects, which is more than ld.so searches for each: a library's own entries only serve its
        own DT_NEEDED names, never how it was found), a DT_NEEDED given as a path, or
        /etc/ld.so.conf(.d) in the process's root (or the root it loaded in). @why is None for a
        finding, else why it is not known (the environment or the loader's command line not
        readable, or a search path naming the directory current at start-up). Limit: an
        ld.so.cache built from another configuration (some sandbox runtimes) is not read."""
        if not self.lm.ok or not self.proc.root.reachable:
            return []
        start = [o for o in self.objs if o.kind in ("needed", "preload", "exe", "loader") and self.ns(o) in (0, None)
                 and o.elf and o.elf.ok]
        cands = []
        for o in start:
            if o.kind != "needed" or o.memfd or not o.path.startswith("/") or o.lm is None:
                continue
            if self.file_trust(o.path, o.dev, o.ino) is None:
                continue
            cands.append(o)
        if not cands:
            return []
        unknown = []
        if self.env_overwritten and "LD_LIBRARY_PATH" not in self.ld_env:
            # what is left of the block is its end: an LD_LIBRARY_PATH there is the last, the one ld.so used
            unknown.append(ENV_OVERWRITTEN + " (LD_LIBRARY_PATH)")
        elif self.env is None:
            unknown.append("the environment is not readable (LD_LIBRARY_PATH)")
        if self.loader_args is None:
            unknown.append("the loader's command line is not readable (--library-path)")

        def add(named, rel, d, origin=None):
            for x in self.expand_dst(d, origin) if "$" in d else [d]:
                if x.startswith("/"):
                    named.add(os.path.normpath(x))
                else:
                    rel.append(os.path.normpath(x) if x else ".")
        base, base_rel = set(), []
        for var in (self.ld_env.get("LD_LIBRARY_PATH"), (self.loader_args or {}).get("--library-path")):
            # an empty value is ignored (dl-load.c _dl_init_paths); an empty element of a non-empty
            # list is the directory current at start-up
            for d in re.split(r"[:;]", var) if var else ():
                add(base, base_rel, d)
        own = {}                        # id(object) -> (named, relative) of its RUNPATH, RPATH, DT_NEEDED paths
        for o in start:
            named, rel = set(), []
            # $ORIGIN: the directory of the path ld.so opened (link_map name), or of the mapped file
            origins = {os.path.dirname(x) for x in (o.path, o.lm.name if o.lm is not None else None)
                       if x and x.startswith("/")} or {None}
            for origin in origins:
                for rp in (o.elf.runpath, o.elf.rpath):
                    for d in (rp.split(":") if rp else ()):
                        if d:
                            add(named, rel, d, origin)
                        else:
                            rel.append(".")
                for n in o.elf.needed:
                    if n and "/" in n:
                        add(named, rel, os.path.dirname(n) or "/", origin)
            own[id(o)] = (named, rel)
        base |= set(SYSTEM_LIB_DIRS) | self._ld_so_conf_dirs()
        resolve, resolved = self.proc.root.resolve, {}

        def res(d):
            if d not in resolved:
                resolved[d] = resolve(d)
            return resolved[d]

        def ok(d, named, rel):
            if d in named or any(d.endswith("/" + r) for r in rel):
                return True
            parts = d.split("/")
            for k in range(len(parts) - 1, 1, -1):
                below = parts[k:]
                if "/".join(parts[:k]) in named and (below[0] == "glibc-hwcaps" and len(below) == 2 or
                                                     all(x in HWCAP_SUBDIRS for x in below)):
                    return True
            return False
        prefix = self.proc.root.prefix
        out = []
        for o in cands:
            named = base.union(*(own[id(x)][0] for x in start if x is not o))
            rel = base_rel + [r for x in start if x is not o for r in own[id(x)][1]]
            named |= {r for r in (res(d) for d in list(named)) if r}
            dirs = [os.path.dirname(o.path)]
            if prefix and dirs[0].startswith(prefix + "/"):
                dirs.append(dirs[0][len(prefix):])
            name = o.lm.name
            if name and name.startswith("/") and self.lm_names(o, name):
                dirs.append(os.path.dirname(os.path.normpath(name)))     # the directory ld.so searched
            shown = dirs[-1]
            dirs += [r for r in (res(d) for d in dirs[1:] or dirs) if r]
            if any(ok(d, named, rel) for d in dirs):
                continue
            n = next((n for x in start for n in x.elf.needed if n and n in self.lm_bases(o) | {o.elf.soname}),
                     o.elf.soname or o.name)
            why = unknown + (["a search path names the directory current at start-up (an empty or '.' entry), "
                              "which is not known now"] if "." in rel else [])
            out.append((o, n, shown, "; ".join(why) or None))
        return out

    def _ld_so_conf_dirs(self):
        """The directories /etc/ld.so.conf names, with its include lines followed (globs, relative to
        /etc), in the process's root and in the root it loaded in."""
        out = set()
        for root in (self.proc.root, self.proc.root.load_root):
            if root is None or not root.reachable:
                continue
            todo, seen = ["/etc/ld.so.conf"], set()
            while todo and len(seen) < 256:
                f = todo.pop(0)
                if f in seen:
                    continue
                seen.add(f)
                text, _ = root.read_text(f)
                for line in (text or "").split("\n"):
                    line = line.split("#", 1)[0].strip()
                    if not line:
                        continue
                    if line.startswith("include") and line[7:8].isspace():
                        for pat in line[8:].split():
                            pat = pat if pat.startswith("/") else os.path.join(os.path.dirname(f), pat)
                            hp = root.path(os.path.dirname(pat))
                            if hp:
                                base = "" if root.is_host else root.base
                                todo += sorted(x[len(base):] for x in glob.glob(os.path.join(hp, os.path.basename(pat))))
                        continue
                    if line.startswith("hwcap"):
                        continue
                    d = line.split("=", 1)[0].strip()     # old "DIR=TYPE" lines
                    if d.startswith("/"):
                        out.add(os.path.normpath(d))
        return out

    def check_L4(self):
        """Where objects come from (R2, R3, R5)."""
        c = self._check("L4")
        root = self.proc.root
        if not root.reachable:
            self.res.not_checked("L4", "", "the process's root is not reachable")
        odd = set()
        users = root.users()
        for o in self.objs:
            if o.is_vdso or not o.path.startswith("/") or o.kind == "data":
                continue                        # data: an ELF file mapped to be read, not run
            sev, why = self.location(o.path)
            if sev == "finding" and not root.reachable and not o.memfd and not o.path.startswith(TMP_DIRS):
                sev = None
            if sev:
                if sev == "finding":
                    odd.add(o.path)
                self.res.add("L4", sev, o.path, f"{o.label} ({o.kind}): {why}.", where=o.path)
            if o.deleted and not o.memfd and root.reachable:
                rep = self.replacement(o.path, o.elf.soname if o.elf and o.elf.ok else None)
                if rep == "package":
                    self.res.note("L4", o.path, f"{o.label} was upgraded since the process started (the file "
                                  "on disk is a newer packaged version); a restart loads the new one.")
                elif rep == NO_PKG_DB:
                    self.res.note("L4", o.path, f"{o.label} was replaced on disk since the process started by a "
                                  "newer file root owns; with no package database (dpkg) pmscan cannot tell an "
                                  "upgrade from anything else.")
                else:
                    odd.add(o.path)
                    self.res.finding("L4", o.path, f"{o.label} ({o.kind}) was deleted or replaced on disk after "
                                     "it was loaded, and not by a package upgrade.",
                                     hint="Software that deletes its own files after loading them is hiding.")
            if o.elf and o.elf.ok and root.reachable and self._search_path_odd(o, root, users):
                odd.add(o.path)
        p = self.program
        # `ld.so PROGRAM` does not use PT_INTERP: the loader that runs is the one named on the command line
        if p and p.elf and p.elf.ok and p.elf.interp and self.loader and root.reachable and not self.via_loader:
            st = root.stat_loaded(p.elf.interp, self.loader.ino, self.loader.dev)
            if st is not None and not self.same_file(st, self.loader.dev, self.loader.ino) and not (
                    self.loader.deleted and self.replacement(p.elf.interp, self.loader.elf.soname
                                                             if self.loader.elf and self.loader.elf.ok else None)):
                odd.add(self.loader.path)
                self.res.finding("L4", self.loader.path, f"the loader {self.loader.path} is not the file the program's "
                                 f"PT_INTERP names ({p.elf.interp}).")
        if self.via_loader:
            sev, why = self.location(p.path)
            if self._noexec(p.path):
                odd.add(p.path)
                self.res.finding("L4", p.path, f"the program {p.path} was started as `ld.so PROGRAM` from a noexec "
                                 "mount: a known way around noexec.")
            elif sev == "finding":
                odd.add(p.path)
                self.res.finding("L4", p.path, f"the program {p.path} was started as `ld.so PROGRAM`, and {why}.")
            else:
                self.res.note("L4", p.path, f"the program {p.path} was started through the loader "
                              f"(`ld.so PROGRAM`), " + (f"{why}." if why else "from a normal place."))
        c.summary = f"{plural(len(odd), 'object')} in unusual places" if odd else ""

    def _search_path_odd(self, o, root, users):
        """L4 findings for @o's RUNPATH and RPATH entries that anyone else could plant a library in;
        True when there was one. $ORIGIN, $LIB and $PLATFORM are tried with every value ld.so may
        give them; an empty entry is the current directory (glibc opens the bare file name). With
        a RUNPATH (even an empty one) ld.so ignores the RPATH (glibc's get-dynamic-info.h)."""
        bad = False
        origin = os.path.dirname(o.path) if o.path.startswith("/") else None
        paths = (("RUNPATH", o.elf.runpath),) if o.elf.runpath is not None else (("RPATH", o.elf.rpath),)
        for tag, rp in paths:
            if not rp:
                continue                        # absent, or "" (ld.so ignores an empty one)
            empty = False
            for d in rp.split(":"):
                if not d:
                    if not empty:               # once per tag, however many empty entries
                        bad = empty = True
                        self.res.finding("L4", o.path, f"{o.label} has {tag} {rp} with an empty entry, which is "
                                         "the current directory: whatever directory the program runs in can plant "
                                         "a library it loads.")
                    continue
                cands = self.expand_dst(d, origin) if origin or "ORIGIN" not in d else []
                for d2 in dict.fromkeys(cands):
                    shown = d if d2 == d else f"{d} ({d2})"
                    if not d2.startswith("/") or (os.path.normpath(d2).rstrip("/") + "/").startswith(TMP_DIRS):
                        bad = True
                        self.res.finding("L4", o.path, f"{o.label} has {tag} {shown}, an unusual directory "
                                         "to search for libraries.")
                        break
                    st = root.stat(d2)
                    # a search directory: a sticky bit does not help, anyone may add a library to it
                    who = writable_by_other(st, self.uid, users.get(self.uid, (None, -1))[1], users,
                                            sticky_ok=False) if st else None
                    if who:
                        bad = True
                        self.res.finding("L4", o.path, f"{o.label} has {tag} {shown}, which {who} can write: "
                                         "anyone there can plant a library it loads.")
                        break
        return bad

    def _noexec(self, path):
        try:
            return bool(os.statvfs(self.proc.root.path(path)).f_flag & os.ST_NOEXEC)
        except (OSError, TypeError):
            return False

    def check_L5(self):
        """Package integrity (--pkg): the mapped file's hash against the package database."""
        c = self._check("L5")
        if not self.pkg:
            self.res.skip("L5", "packages", "(--pkg not given)")
            return
        if not self.dpkg.available:
            self.res.not_checked("L5", "", "no package database in the process's root")
            return
        good = unowned = 0
        for o in self.objs:
            if o.is_vdso or not o.path.startswith("/") or o.memfd:
                continue
            f = self.proc.mapped_file(o.vmas[0])
            want = self.dpkg.md5(o.path)
            if want is None:
                unowned += 1
                self.res.note("L5", o.path, f"{o.path} belongs to no package.")
                continue
            if f is None:
                self.res.not_checked("L5", o.path, "mapped file not readable")
                continue
            if self.proc.passive and getattr(o.vmas[0], "shmem", False):
                self.res.not_checked("L5", o.path, "the file is in shared memory (tmpfs), which --passive does not "
                                     "read: that could swap it back in")
                continue
            h = md5()
            f.seek(0)
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
            if h.hexdigest() != want:
                if o.deleted and self.replacement(o.path, o.elf.soname if o.elf and o.elf.ok else None) == "package":
                    continue
                self.res.finding("L5", o.path, f"{o.path} differs from its package ({self.dpkg.owner(o.path)}): "
                                 "md5 does not match the package database.",
                                 hint="A file modified on disk (or in the page cache) is invisible to M1.")
            else:
                good += 1
        c.summary = f"{good} files match their package" + (f", {unowned} unpackaged" if unowned else "")

    # ------------------------------------------------------------ M: changed in memory
    def check_M1(self):
        """Code pages: private copies inside non-writable PT_LOADs, compared with the file (R7)."""
        c = self._check("M1")
        uprobes = self.proc.info.mm.get("uprobes") == "1"
        resident = private = 0
        for o in self.objs:
            if o.is_vdso:
                self._vdso_check(o)
                continue
            if not (o.elf and o.elf.ok):
                continue
            laid = self.laid_out(o)
            if not laid and not o.exec:
                continue                        # an ELF file mapped only to be read: its pages are data
            if o.elf.textrel:
                self.res.note("M1", o.path, f"{o.label} has TEXTREL: the loader writes its code pages.")
                continue
            if laid:
                ro = [(lo, hi) for _, lo, hi in o.load_ranges(flags_none=E.PF_W)]
                rw = [(lo, hi) for _, lo, hi in o.load_ranges(flags_any=E.PF_W)]
            else:                               # mapped by hand: its link-time layout says nothing; its code VMAs
                ro, rw = [(v.start, v.end) for v in o.vmas if v.x and not v.w], []
            stapsdt = self._sdt_sites(o) if uprobes and laid else set()
            for v in o.vmas:
                if not v.w and any(lo < v.end and v.start < hi for lo, hi in ro):
                    resident += v.present or 0
                if not (v.private or v.swap):
                    continue
                for lo, hi in ro:
                    a, b = max(lo, v.start), min(hi, v.end)
                    if a >= b:
                        continue
                    for p in self.proc.pages(a, (b - a) // PAGE):
                        if p is None or any(x <= p.vaddr < y for x, y in rw):
                            continue
                        if p.kind == "anon":
                            private += 1
                            self._compare_code(o, v, p.vaddr, p.data, uprobes, stapsdt)
                        elif p.kind == "swap":
                            private += 1
                            data = self.proc.read(p.vaddr, PAGE, f"code page of {o.label}")
                            if data is not None:
                                self._compare_code(o, v, p.vaddr, data, uprobes, stapsdt)
                                continue
                            why = self.unread("", p.vaddr, p.vaddr + PAGE, passive=True).strip()
                            if uprobes:
                                self.res.note("M1", o.path, f"{o.label}: a private copy of a code page at "
                                              f"{self._where(o, v, p.vaddr)} is {why}; the process has uprobes, "
                                              "which make such copies.")
                            else:
                                self.res.finding("M1", o.path, f"{o.label}: a code page at "
                                                 f"{self._where(o, v, p.vaddr)} has "
                                                 f"a private copy that is {why}: something wrote to the "
                                                 "code; its bytes are not known.")
        c.summary = f"{private} private {'copy' if private == 1 else 'copies'} in {resident} resident read-only " \
                    f"{'page' if resident == 1 else 'pages'}"

    def _where(self, o, v, va):
        """'libc.so.6 .text fopen+0x10' for an object the loader laid out; for one mapped by hand, where
        in its file (its link-time addresses are not where its parts are)."""
        return o.where(va) if self.laid_out(o) else f"{o.label} file offset {v.file_off(va):#x}"

    def _file_page(self, o, v, va):
        return self._ref_page(o, v, v.file_off(va))

    def _file_unread(self, o, v):
        """Why the file of object @o (mapped by VMA @v) could not be read for a comparison."""
        why = getattr(o, "not_read", None) or o.skipped     # objects.py: why pmscan did not read the file
        if why:
            return f"the mapped file is not readable, and pmscan holds no copy of it ({why})"
        if self.proc.passive and getattr(v, "shmem", False):
            return "the mapped file is in shared memory and not in RAM (not read with --passive)"
        return "the mapped file is not readable"

    def _ref_page(self, o, v, off):
        """The file's page at offset @off, as the file VMA @v of object @o maps it (zeros past the end
        of the file), or None when it cannot be read. From the object's copy when that holds it,
        else read from the mapped file: an object rebuilt from memory (the run's copy budget), or one
        whose copy stops short of the file's end (a file over the size pmscan copies)."""
        e = o.elf
        if o.src == "file" and e is not None and (off + PAGE <= e.size or e.size >= (o.size or 0)):
            return bytes(e.data[off:off + PAGE]).ljust(PAGE, b"\0")
        ref = self.file_bytes(v, off, PAGE)
        return ref.ljust(PAGE, b"\0") if ref is not None else None

    def _compare_code(self, o, v, va, data, uprobes, stapsdt):
        ref = self._file_page(o, v, va)
        if ref is None:
            if id(o) not in self._m1_unreadable:
                self._m1_unreadable.add(id(o))
                self.res.not_checked("M1", o.label, self._file_unread(o, v))
            return
        runs = diff_runs(ref, data)
        if not runs:
            self.res.note("M1", o.path, f"{o.label}: identical private copy of the code page at "
                          f"{self._where(o, v, va)} (a breakpoint written and removed, or a write of the same "
                          "bytes).")
            return
        for a, b in runs:
            at = va + a
            where = self._where(o, v, at)
            n = b - a
            new = data[a:b]
            if uprobes and n == 1 and new == b"\xcc" and (("+" not in where.split()[-1]) or o.link(at) in stapsdt):
                self.res.note("M1", o.path, f"{where}: int3 (0xcc) at a function entry or SDT probe site: a "
                              "uprobe (eBPF tracing agents place these).")
                continue
            shown = new[:16].hex(" ") + (" ..." if n > 16 else "")
            self.res.finding("M1", o.path, f"{o.label}: code changed in memory at {where}: {plural(n, 'byte')} "
                             f"({shown}; file: {ref[a:b][:16].hex(' ')})",
                             where=f"{at:#x}",
                             hint="Debuggers write breakpoints (int3, 0xcc); anything else is a patch or hook.")

    def _sdt_sites(self, o):
        """Link-time addresses of the SDT probe sites (stapsdt notes: pc, base, semaphore; one word each)."""
        out, w = set(), o.elf.word
        for name, typ, desc in o.elf.notes:
            if name == "stapsdt" and typ == 3 and len(desc) >= w:
                out.add(int.from_bytes(desc[:w], "little"))
        return out

    def _vdso_check(self, o):
        if o.elf is None or not o.elf.ok:
            self.res.not_checked("M1", "[vdso]", "the process's vDSO is not readable")
            return
        mine, why = ref_vdso(o.elf.cls, o.elf.machine)
        if mine is None:
            self.res.not_checked("M1", "[vdso]", why)
            return
        theirs = bytes(o.elf.data)
        if mine == theirs:
            return
        runs = diff_runs(mine, theirs)
        first = runs[0][0] if runs else 0
        nbytes = sum(hi - lo for lo, hi in runs)
        self.res.finding("M1", "[vdso]", f"[vdso] differs from the kernel's {o.elf.cls}-bit vDSO at offset "
                         f"{first:#x} ({o.elf.symbolize(first) or 'no symbol'}): {plural(nbytes, 'byte')} in "
                         f"{plural(len(runs), 'place')}. Every {o.elf.cls}-bit process gets the same vDSO from "
                         "the kernel.")

    @cached_property
    def got_rules(self):
        """GotRules: per Elf (the objects of one file share one, however often it is mapped), its
        symbol definitions (name -> link-time value, or a frozenset of them for a name defined more
        than once: see defines(); add the object's bias), IFUNC names, canonical PLT entries."""
        addrs, ifunc, canon = {}, {}, {}
        for o in self.objs:
            e = o.elf
            if not (e and e.ok) or id(e) in addrs:
                continue
            a = addrs[id(e)] = {}
            fi = ifunc[id(e)] = set()
            for name, syms in e.dynsym_defs.items():
                vals = {s.value for s in syms}
                a[name] = next(iter(vals)) if len(vals) == 1 else frozenset(vals)
                if any(s.type == E.STT_GNU_IFUNC for s in syms):
                    fi.add(name)
            if e.type == E.ET_EXEC:
                canon[id(e)] = {s.name: s.value for s in e.dynsyms if not s.defined and s.value and s.name}
        any_ifunc = set().union(*ifunc.values()) if ifunc else set()
        return GotRules(addrs, ifunc, canon, any_ifunc)

    def defs_of(self, o):
        """@o's symbol definitions in got_rules.addrs (link-time values), {} when it has none."""
        return self.got_rules.addrs.get(id(o.elf), {}) if o.elf is not None else {}

    @staticmethod
    def defines(defs, name, va):
        """Is @va a definition of @name in @defs (one Elf's got_rules.addrs; @va link-time)?"""
        x = defs.get(name)
        return x == va if isinstance(x, int) else x is not None and va in x

    def defined_anywhere(self, name, va):
        """Is run-time address @va a definition of @name in any object? Built per name, when M6 asks."""
        cache = self._every
        if name not in cache:
            out = set()
            for o in self.objs:
                x = self.defs_of(o).get(name)
                if x is not None:
                    out.update(v + o.bias for v in ((x,) if isinstance(x, int) else x))
            cache[name] = out
        return va in cache[name]

    def _scope_sets(self):
        """(startup set, closure function, order) for the lookup-scope rule (R6). DT_NEEDED names
        resolve within the requester's link_map namespace; ld.so serves every namespace."""
        order = self.lm_order
        # the first in link_map order takes a name, as ld.so matches loaded objects in that order
        code = sorted((o for o in self.objs if o.elf and o.elf.ok and o.exec),
                      key=lambda o: order.get(id(o), (0, 1 << 62))[1])
        names = {}
        for o in code:
            for n in ({o.elf.soname, o.name, o.path} | self.lm_bases(o)) - {None, ""}:
                names.setdefault((self.ns(o), n), o)
        ld = self.loader
        ld_names = {ld.name, ld.label, ld.path} if ld is not None else set()

        def dep(x, n):
            t = names.get((self.ns(x), n))
            if t is None and "/" in n:
                t = names.get((self.ns(x), os.path.basename(n)))
            if t is None and (n in ld_names or os.path.basename(n) in ld_names):
                t = ld
            return t

        def closure(roots):
            seen, todo = set(), list(roots)
            while todo:
                x = todo.pop()
                if id(x) in seen or not (x.elf and x.elf.ok):
                    continue
                seen.add(id(x))
                todo += [t for t in (dep(x, n) for n in x.elf.needed if n) if t is not None]
            return seen
        roots = [o for o in self.objs if o.kind in ("exe", "preload") and self.ns(o) in (0, None)]
        startup = closure(roots) | {id(o) for o in self.objs if o.kind in ("loader", "vdso")}
        return startup, closure, order

    def got_ok(self, o, name, val, rtype, t):
        """R6: is @val an acceptable binding of symbol @name for object @o (target @t)?"""
        _, ifunc, canon, any_ifunc = self.got_rules
        if self.defines(self.defs_of(t), name, val - t.bias):
            return True
        if name in ifunc.get(id(t.elf), ()) and t.in_code(val):
            return True
        if t.is_vdso and name in any_ifunc:
            return True
        if rtype == "GLOB_DAT" and canon.get(id(t.elf), {}).get(name) == val:
            return True
        return False

    def check_M2(self):
        """GOT/PLT targets (R6): exact definitions, IFUNCs, lazy slots, canonical PLT, scope."""
        c = self._check("M2")
        if not self.is64:
            self.res.not_checked("M2", "", LM32)
            return
        if not self.lm.ok:
            self.res.not_checked("M2", "", self.lm.error)
            return
        startup, closure, order = self._scope_sets()
        fixed = {id(o) for o in self.objs if o.kind in ("loader", "vdso")}
        bind_now_env = bool(self.ld_env.get("LD_BIND_NOW"))
        jslot, gdat = E.R_X86_64["JUMP_SLOT"], E.R_X86_64["GLOB_DAT"]
        slots = nobj = lazy = 0
        interposed, late = {}, {}
        for o in self.relocated():
            if o.elf.machine != E.EM_X86_64:
                continue
            nobj += 1
            mine = order.get(id(o), (0, 0))
            earlier = {k for k, v in order.items() if v[0] == mine[0] and v[1] < mine[1]}
            # namespace 0 sees the start-up set; a dlmopen() namespace only its own objects and ld.so
            scope = (startup if mine[0] == 0 else fixed) | closure([o]) | earlier
            lazy_ok = not (o.elf.bind_now or bind_now_env)
            syms = o.elf.dynsyms
            unread = noplt = partial = unmapped = 0
            ulo, uhi = None, 0
            for r in o.elf.relocs.select(types=(jslot, gdat)):
                if not r.sym or r.sym >= len(syms):
                    continue
                s = syms[r.sym]
                if r.type == gdat and s.type not in (E.STT_FUNC, E.STT_GNU_IFUNC):
                    continue
                at = o.rt(r.offset)
                if not o.file_mapped(at, 8):
                    unmapped += 1
                    continue
                val = self.proc.word(at, 8, f"GOT of {o.label}")
                if val is None:
                    unread += 1
                    ulo, uhi = min(at, ulo if ulo is not None else at), max(uhi, at + 8)
                    continue
                slots += 1
                if val == 0:
                    continue
                if r.type == jslot:
                    fv = o.elf.word_at_va(r.offset)
                    if fv is not None and val == (o.rt(fv) if o.elf.type == E.ET_DYN else fv):
                        lazy += 1
                        continue
                kind = "JUMP_SLOT" if r.type == jslot else "GLOB_DAT"
                t = self.obj_at(val)
                if t is None or not (t.in_code(val) or (t.is_vdso and getattr(self.vma_at(val), 'x', False))):
                    self.res.finding("M2", o.path, f"GOT[{s.name}] of {o.label} points to {self.describe(val)}, "
                                     "which is not the code of any loaded object: a hijacked slot.",
                                     where=f"{at:#x}")
                    continue
                if not self.got_ok(o, s.name, val, kind, t):
                    if t is o and s.name not in self.defs_of(o):
                        plt = self._in_plt(o, val)
                        if plt:
                            continue                # its own PLT stub: a slot not bound yet
                        if plt is None:             # no section headers: PLT or not is unknown
                            noplt += 1
                            continue
                    if t.partial or o.partial:
                        partial += 1                # its symbols are not fully known: not checked
                        continue
                    defined = s.name in self.defs_of(t)
                    self.res.finding("M2", o.path, f"GOT[{s.name}] of {o.label} points to {t.where(val)}, "
                                     + ("which is not its definition of " if defined else "which does not define ")
                                     + f"{s.name}: a redirected binding.", where=f"{at:#x}",
                                     hint="Reference case: xz-utils (CVE-2024-3094) bound RSA_public_decrypt "
                                          "into liblzma.")
                    continue
                if id(t) not in scope and not t.is_vdso:
                    if r.type == jslot and lazy_ok and order.get(id(t), (None,))[0] == mine[0]:
                        # bound lazily, at the first call, through the global scope as it was then: a
                        # library opened later with RTLD_GLOBAL is in it
                        late.setdefault((o.label, t.label), set()).add(s.name)
                        continue
                    self.res.finding("M2", o.path, f"GOT[{s.name}] of {o.label} is bound to {t.label}, which is "
                                     f"outside {o.label}'s lookup scope (not in the start-up set, not its "
                                     "dependency, loaded after it): a redirected binding.",
                                     where=f"{at:#x}")
                    continue
                if t is not o and (t.kind == "preload" or (o.kind in STARTUP_KINDS and t.kind in ("extra", "extra-dep"))):
                    interposed.setdefault(t.label, set()).add(s.name)
            if unread:
                self.res.not_checked("M2", o.label, self.unread(plural(unread, "GOT slot"), ulo, uhi))
            if unmapped:
                self.res.not_checked("M2", o.label, f"{plural(unmapped, 'GOT slot')} not mapped from its file")
            if partial:
                self.res.not_checked("M2", o.label, f"{plural(partial, 'GOT slot')}: the symbols of an object "
                                     "are not fully known (its header was rebuilt from memory with holes)")
            if noplt:
                self.res.not_checked("M2", o.label, f"{plural(noplt, 'GOT slot')} point into the object itself and "
                                     "its section headers are not known (its PLT cannot be told apart)")
        for t, names in interposed.items():
            names = sorted(names)
            self.res.note("M2", t, f"{plural(len(names), 'symbol')} bound to {t} (interposition): "
                          f"{', '.join(names[:10])}{' ...' if len(names) > 10 else ''}.")
        for (o, t), names in late.items():
            names = sorted(names)
            self.res.note("M2", t, f"{plural(len(names), 'symbol')} of {o} bound lazily to {t}, which was loaded after "
                          f"it (opened later with RTLD_GLOBAL): {', '.join(names[:10])}"
                          f"{' ...' if len(names) > 10 else ''}.")
        c.summary = f"{plural(slots, 'slot')} in {plural(nobj, 'object')} ({lazy} lazy)" + (
            f"; {sum(len(v) for v in interposed.values())} interposed" if interposed else "")

    @staticmethod
    def _in_plt(o, va):
        """Is run-time address @va in one of @o's PLT sections? None when its sections are unknown."""
        e = o.elf
        if not e.sections_complete:
            return None
        link = o.link(va)
        return any(s.name in PLT_SECTIONS and s.addr <= link < s.addr + s.size for s in e.sections)

    def check_M3(self):
        """Constructors and destructors must point into the object's own code."""
        c = self._check("M3")
        if not self.lm.ok:
            self.res.not_checked("M3", "", self.lm.error)
            return
        n = 0
        for o in self.relocated():
            w = o.elf.word
            for tag, sz, name in ((E.DT_PREINIT_ARRAY, E.DT_PREINIT_ARRAYSZ, ".preinit_array"),
                                  (E.DT_INIT_ARRAY, E.DT_INIT_ARRAYSZ, ".init_array"),
                                  (E.DT_FINI_ARRAY, E.DT_FINI_ARRAYSZ, ".fini_array")):
                a, size_ = o.elf.dyn(tag), o.elf.dyn(sz)
                if a is None or not size_:
                    continue
                va, nb = o.rt(a), min(size_, 1 << 16)
                if not o.file_mapped(va, nb):
                    self.res.not_checked("M3", o.label, f"{name} at {va:#x} is not mapped from its file")
                    continue
                raw = self.proc.read(va, nb, f"{name} of {o.label}")
                if raw is None:
                    self.res.not_checked("M3", o.label, self.unread(name, va, va + nb))
                    continue
                for i in range(len(raw) // w):
                    v = int.from_bytes(raw[i * w:(i + 1) * w], "little")
                    n += 1
                    if v in (0, (1 << (8 * w)) - 1) or o.in_code(v):
                        continue
                    self.res.finding("M3", o.path, f"{o.label} {name}[{i}] = {v:#x} points to "
                                     f"{self.describe(v)}, outside its own code: it runs foreign code when "
                                     "the object is loaded or unloaded.")
            dyn, problem = self.memory_dynamic(o)
            if dyn is None:
                self.res.not_checked("M3", o.label, f"DT_INIT, DT_FINI: {problem}")
                continue
            for tag, name in ((E.DT_INIT, "DT_INIT"), (E.DT_FINI, "DT_FINI")):
                v = next((v for t, v in dyn if t == tag), None)
                if v is None:
                    continue
                va = v if v >= o.base else o.rt(v)
                n += 1
                if not o.in_code(va):
                    self.res.finding("M3", o.path, f"{o.label} {name} = {va:#x} points to {self.describe(va)}, "
                                     "outside its own code.")
        c.summary = plural(n, "entry", "entries") if n else ""

    def memory_dynamic(self, o):
        """(entries, None) of @o's .dynamic as it is in memory: [(tag, value)]; (None, why) when it
        cannot be read, or is not where @o's file is mapped (C6: an object the loader did not lay
        out has other things at its link-time addresses)."""
        if id(o) not in self._memdyn:
            p = o.elf.phdr(E.PT_DYNAMIC) if o.elf and o.elf.ok else None
            if p is None:
                got = None, "no PT_DYNAMIC"
            else:
                va, nb = o.rt(p.vaddr), min(p.filesz, 1 << 16)
                if not o.file_mapped(va, nb):
                    got = None, f".dynamic at {va:#x} is not mapped from its file"
                else:
                    raw = self.proc.read(va, nb, f".dynamic of {o.label}")
                    got = ((E.parse_dynamic(raw, o.elf.is64, o.elf.e), None) if raw is not None else
                           (None, self.unread(".dynamic", va, va + nb)))
            self._memdyn[id(o)] = got
        return self._memdyn[id(o)]

    def check_M4(self):
        """.dynamic in memory against the file, and the structure of headers and .dynamic, for the
        objects the loader laid out (an ELF file mapped by hand or to be read is not compared)."""
        c = self._check("M4")
        n = 0
        for o in self.objs:
            if not self.laid_out(o) or o.elf.phdr(E.PT_DYNAMIC) is None:
                continue
            e = o.elf
            n += 1
            self._structure(o)
            if o.src != "file":
                why = getattr(o, "not_read", None) or (None if o.memfd else NOT_COPIED)
                if why:
                    self.res.not_checked("M4", o.label, f".dynamic not compared with the file: {why}")
                continue
            p = e.phdr(E.PT_DYNAMIC)
            va = o.rt(p.vaddr)
            if p.filesz and not o.file_mapped(va, min(p.filesz, 1 << 16)):
                self.res.finding("M4", o.path, f"{o.label}: its .dynamic at {va:#x} is not mapped from its file "
                                 f"but by {self.describe(va)}: the loader's view of the object was replaced.",
                                 where=f"{va:#x}")
                continue
            mem, problem = self.memory_dynamic(o)
            if mem is None:
                self.res.not_checked("M4", o.label, problem)
                continue
            diffs = []
            for i in range(max(len(mem), len(e.dynamic))):
                f = e.dynamic[i] if i < len(e.dynamic) else None
                m = mem[i] if i < len(mem) else None
                if f == m:
                    continue
                if f and m and f[0] == m[0] and (f[0] == E.DT_DEBUG or
                                                  (f[0] in E.DT_PTR_TAGS and m[1] == o.rt(f[1]) and o.bias)):
                    continue
                diffs.append((i, f, m))
            for i, f, m in diffs[:8]:
                self.res.finding("M4", o.path, f"{o.label} .dynamic[{i}] in memory is {self._dyn_str(e, m)}, the "
                                 f"file has {self._dyn_str(e, f)}: the loader's view of the object was edited.")
            if len(diffs) > 8:
                self.res.finding("M4", o.path, f"{o.label}: {len(diffs) - 8} more .dynamic differences.")
        c.summary = plural(n, "object")

    def _dyn_str(self, e, ent):
        if ent is None:
            return "nothing (end of the table)"
        tag, val = ent
        names = {v: k for k, v in vars(E).items() if k.startswith("DT_") and isinstance(v, int)}
        name = names.get(tag, f"tag {tag & 0xFFFFFFFFFFFFFFFF:#x}")
        if tag in (E.DT_NEEDED, E.DT_SONAME, E.DT_RPATH, E.DT_RUNPATH, E.DT_AUDIT, E.DT_DEPAUDIT):
            return f"{name}={e.dynstr(val) or val}"
        return f"{name}={val:#x}"

    def _structure(self, o):
        e = o.elf
        idx = [i for i, (t, _) in enumerate(e.dynamic) if t == E.DT_NEEDED]
        if idx and idx[-1] - idx[0] + 1 != len(idx):
            self.res.finding("M4", o.path, f"{o.label}: its DT_NEEDED entries are not contiguous in the file "
                             "(entries were added or overwritten after linking).")
        strsz = e.dyn(E.DT_STRSZ) or 0
        for t, v in e.dynamic:
            if t in (E.DT_NEEDED, E.DT_SONAME, E.DT_RPATH, E.DT_RUNPATH) and v >= strsz:
                self.res.finding("M4", o.path, f"{o.label}: a {'DT_NEEDED' if t == E.DT_NEEDED else 'dynamic'} "
                                 f"name points outside its string table ({v:#x} >= DT_STRSZ {strsz:#x}).")
        p = e.phdr(E.PT_DYNAMIC)
        raw = e.read(p.offset, min(p.filesz, 1 << 16)) or b""
        if raw and not E.dynamic_complete(raw, e.is64, e.e):
            self.res.finding("M4", o.path, f"{o.label}: its .dynamic has no DT_NULL terminator.")
        if o is self.program:
            if e.interp and e.dyn(E.DT_DEBUG) is None and e.type == E.ET_EXEC:
                self.res.finding("M4", o.path, f"{o.label}: a dynamically linked executable without DT_DEBUG "
                                 "(the slot is a common target of DT_NEEDED infection).")
            if e.entry and not any(ph.flags & E.PF_X and ph.vaddr <= e.entry < ph.vaddr + ph.memsz for ph in e.loads):
                self.res.finding("M4", o.path, f"{o.label}: e_entry {e.entry:#x} is outside its executable segment.")
            seen_w = False
            for ph in e.loads:
                if ph.flags & E.PF_W:
                    seen_w = True
                elif ph.flags & E.PF_X and seen_w and not e.phdr(E.PT_NOTE):
                    self.res.finding("M4", o.path, f"{o.label}: an executable PT_LOAD after the writable one and no "
                                     "PT_NOTE: the layout of a PT_NOTE-to-PT_LOAD infection.")

    def check_M5(self):
        """The program image: every byte its PT_LOADs give comes from its one file at one bias, and the
        auxiliary vector (AT_ENTRY, AT_PHDR, AT_BASE) agrees with it."""
        c = self._check("M5")
        aux, exe = self.proc.info.auxv, self.exe
        if exe is None or not (exe.elf and exe.elf.ok):
            self.res.not_checked("M5", "", "the executable's ELF header is not known")
            return
        e = exe.elf
        for ph, lo, _ in exe.load_ranges():
            if not ph.filesz:
                continue                    # all bss: no file bytes to compare
            fhi = page_up(exe.rt(ph.vaddr + ph.filesz))
            for v in self.proc.vmas:
                a, b = max(lo, v.start), min(fhi, v.end)
                if a >= b:
                    continue
                same = (v.dev, v.ino) == (exe.dev, exe.ino) and v.file_off(a) == page_down(ph.offset) + (a - lo)
                if not same:
                    self.res.finding("M5", exe.path, f"the program's LOAD at {a:#x}-{b:#x} is mapped by "
                                     f"{v.name or 'anonymous memory'} ({v.perms}), not by {exe.name} at file offset "
                                     f"{page_down(ph.offset) + (a - lo):#x}: its code or data was replaced in memory.",
                                     where=f"{a:#x}")
        missing = [k for k in ("AT_ENTRY", "AT_PHDR") if k not in aux]
        if e.interp and not self.via_loader and not aux.get("AT_BASE"):
            missing.append("AT_BASE")
        if missing:
            self.res.not_checked("M5", "", f"{', '.join(missing)} not in the process's auxiliary vector")
        if "AT_ENTRY" in aux and aux["AT_ENTRY"] != exe.rt(e.entry):
            self.res.finding("M5", exe.path, f"AT_ENTRY {aux['AT_ENTRY']:#x} is not e_entry + bias "
                             f"({exe.rt(e.entry):#x}): the program was started at another address.")
        ph = e.phdr(E.PT_PHDR)
        want = exe.rt(ph.vaddr) if ph else (exe.base + e.phoff)
        if "AT_PHDR" in aux and aux["AT_PHDR"] != want:
            self.res.finding("M5", exe.path, f"AT_PHDR {aux['AT_PHDR']:#x} is not the program headers of "
                             f"{exe.name} ({want:#x}).")
        base = aux.get("AT_BASE", 0)
        if base:
            o = self.objs.by_base(base)
            if o is None:
                self.res.finding("M5", exe.path, f"AT_BASE {base:#x} is not the base of a loaded loader: "
                                 f"{self.describe(base)}.")
            elif getattr(self.objs, "auxv_doubt", None):    # identify() did not take AT_BASE's word
                self.res.finding("M5", exe.path, f"{self.objs.auxv_doubt}: the auxiliary vector was rewritten "
                                 "(prctl PR_SET_MM_MAP needs no privilege for it), to pass another object off as "
                                 "the loader.", where=f"{base:#x}")
            elif not (o.elf and o.elf.ok):
                self.res.not_checked("M5", o.label, f"AT_BASE {base:#x}: the loader's ELF header is not known")
        why = ("static program" if not e.interp and not self.via_loader else
               "started through the loader" if self.via_loader else "")
        c.summary = why

    def check_M6(self):
        """RELRO data: memory against the file with its relocations applied."""
        c = self._check("M6")
        if not self.is64:
            self.res.not_checked("M6", "", LM32)
            return
        if not self.lm.ok:
            self.res.not_checked("M6", "", self.lm.error)
            return
        n = 0
        for o in self.relocated():
            e = o.elf
            if not e.relro or e.machine != E.EM_X86_64:
                continue
            if o.src != "file":
                why = getattr(o, "not_read", None) or (None if o.memfd else NOT_COPIED)
                if why:
                    self.res.not_checked("M6", o.label, f"RELRO not compared with the file: {why}")
                continue
            lo_l = e.relro[0]
            hi_l = page_down(o.rt(e.relro[0] + e.relro[1])) - o.bias
            if hi_l <= lo_l:
                continue
            if hi_l - lo_l > RELRO_CAP:
                self.res.not_checked("M6", o.label, f"PT_GNU_RELRO of {size(hi_l - lo_l)}: larger than pmscan "
                                     f"compares ({size(RELRO_CAP)})")
                continue
            # the part the file gives must be the file's mapping (C6); past p_filesz it is ld.so's zeros
            ph = next((p for p in e.loads if p.vaddr <= lo_l < p.vaddr + p.memsz), None)
            fhi = min(hi_l, ph.vaddr + ph.filesz) if ph else hi_l
            if fhi > lo_l and not o.file_mapped(o.rt(lo_l), fhi - lo_l, cap=RELRO_CAP):
                self.res.not_checked("M6", o.label, f"RELRO at {o.rt(lo_l):#x} is not mapped from its file")
                continue
            if ph and fhi > lo_l and ph.offset + (fhi - ph.vaddr) > e.size and e.size < (o.size or 0):
                self.res.not_checked("M6", o.label, f"its RELRO lies past the first {size(e.size)} of the file, "
                                     "the part pmscan copied")
                continue
            mem = self.proc.read(o.rt(lo_l), hi_l - lo_l, f"RELRO of {o.label}")
            if mem is None:
                self.res.not_checked("M6", o.label, self.unread("RELRO pages", o.rt(lo_l), o.rt(hi_l)))
                continue
            n += 1
            self._relro_compare(o, lo_l, hi_l, mem)
        c.summary = plural(n, "object")

    def _relro_compare(self, o, lo, hi, mem):
        e = o.elf
        ref = loaded_bytes(e, lo, hi - lo)
        dyn = e.phdr(E.PT_DYNAMIC)
        skip = [(dyn.vaddr, dyn.vaddr + dyn.memsz)] if dyn else []      # M4 compares .dynamic
        got = e.dyn(E.DT_PLTGOT)
        if got is not None:             # GOT[0..2]: GNU ld keeps them in RELRO, ld.so writes GOT[1], GOT[2]
            skip.append((got, got + 3 * e.word))
        handled = bytearray(hi - lo)    # 1: written by a relocation (slots need not be aligned)
        R = E.R_X86_64
        syms = e.dynsyms
        bad = []
        for r in e.relocs.select(types=(R["COPY"],)):   # the object's bytes come from the defining library
            if r.sym and r.sym < len(syms):
                skip.append((r.offset, r.offset + max(syms[r.sym].size, 8)))
        for r in e.relocs.select(lo=lo - 15, hi=hi):    # those that write into [lo, hi): at most 16 bytes wide
            width = 16 if r.type == R_X86_64_TLSDESC else 8     # ld.so writes both words of a TLSDESC
            if not lo - width < r.offset < hi:
                continue
            k = r.offset - lo
            a0, b0 = max(k, 0), min(k + width, hi - lo)
            handled[a0:b0] = b"\1" * (b0 - a0)
            if not lo <= r.offset < hi - 7:
                continue                    # straddles an end of the range: only masked
            if any(a <= r.offset < b for a, b in skip) or r.type in R_TLS_X86_64:
                continue
            val = int.from_bytes(mem[k:k + 8], "little")
            if r.type == R["RELATIVE"]:
                add = r.addend if r.addend is not None else int.from_bytes(ref[k:k + 8], "little")
                if val != (o.bias + add) & 0xFFFFFFFFFFFFFFFF:
                    bad.append((r.offset, 8, f"relative pointer is {val:#x}, expected {o.bias + add:#x}"))
            elif r.type == R["IRELATIVE"]:
                if val and not o.in_code(val):      # a resolver may return NULL
                    bad.append((r.offset, 8, f"IFUNC result {val:#x} -> {self.describe(val)} is outside "
                                f"{o.label}'s code"))
            elif r.sym and r.sym < len(syms):
                if r.type not in (R["R_64"], R["GLOB_DAT"], R["JUMP_SLOT"]):
                    continue                    # not an address (SIZE64, PC32 in a TEXTREL object ...): masked only
                s = syms[r.sym]
                if val == 0 or s.type in (E.STT_FUNC, E.STT_GNU_IFUNC) and r.type in (R["GLOB_DAT"], R["JUMP_SLOT"]):
                    continue                    # functions: M2 checks these slots
                add = r.addend or 0
                if not self.defined_anywhere(s.name, val - add):
                    t = self.obj_at(val - add) or self.obj_at(val)
                    if t is not None and (t.partial or self.got_ok(o, s.name, val, "GLOB_DAT", t)):
                        continue
                    bad.append((r.offset, 8, f"pointer to {s.name} is {val:#x} -> {self.describe(val)}, "
                                "not a definition of it"))
        # ld.so, and the start-up code of a static program, write their own RELRO data
        # (_rtld_global_ro, tunables) before it is protected: only relocations are compared there
        if not (o is self.loader or (o is self.program and not e.interp)):
            i = 0
            size_ = hi - lo
            while i < size_:
                if handled[i] or mem[i] == ref[i] or any(a <= lo + i < b for a, b in skip):
                    i += 1
                    continue
                j = i
                while j < size_ and mem[j] != ref[j] and not handled[j]:
                    j += 1
                bad.append((lo + i, j - i, f"{j - i} bytes differ ({bytes(mem[i:i + 8]).hex(' ')}; file: "
                            f"{bytes(ref[i:i + 8]).hex(' ')})"))
                i = j
        for va, _, what in bad[:10]:
            sec = e.section_at(va)
            sym = e.symbolize(va)
            where = " ".join(x for x in (o.label, sec.name if sec else "", sym or f"+{va:#x}") if x)
            self.res.finding("M6", o.path, f"read-only data changed after relocation at {where}: {what}. "
                             "This is how vtable and function-pointer hooks look.", where=f"{o.rt(va):#x}")
        if len(bad) > 10:
            self.res.finding("M6", o.path, f"{o.label}: {len(bad) - 10} more RELRO differences.")

    # ------------------------------------------------------------ C, P: code outside libraries
    def check_C1(self):
        """Anonymous executable memory and W+X mappings (R4: JIT runtimes)."""
        c = self._check("C1")
        n = 0
        for v in self.objs.anonx:
            n += 1
            if v.name == "[uprobes]":
                self.res.note("C1", v.name, f"[uprobes] page at {v.start:#x}: the kernel's uprobe trampolines.")
                continue
            what = f"{v.name + ' ' if v.name else ''}{v.start:x}-{v.end:x} {v.perms} ({size(v.size)})"
            pcre = self._pcre2_jit(v)
            odd = self._not_jit_code(v)
            if odd:                             # R4: these stay findings even in a JIT process
                engine = self.jit_text or pcre
                self.res.finding("C1", v.name or "anon", f"executable anonymous memory {what} {odd}" + (
                                 f": a JIT engine ({engine}) is loaded, but JIT code does not go there." if engine
                                 else "."),
                                 where=f"{v.start:#x}",
                                 hint="Code replaced in place (hollowing) or a library loaded without a file.")
            elif pcre and not self.jit:
                self.res.note("C1", v.name, f"executable anonymous memory {what}: the shape of PCRE2's regex JIT "
                              f"(rwx, whole 64 KiB chunks), and {pcre} is loaded.")
            elif self.jit:
                self.res.note("C1", v.name, f"executable anonymous memory {what}; the process runs the JIT engine "
                              f"{self.jit_text}.")
            else:
                self.res.finding("C1", v.name or "anon", f"executable anonymous memory {what}: code that came "
                                 "from no file.", where=f"{v.start:#x}",
                                 hint="JIT compilers do this; no JIT engine is loaded in this process.")
        # a writable and executable file mapping; one that belongs to no object is C2's (said once)
        by_hand = {id(v) for v in self.objs.orphans if self._c2_own(v)}
        for v in self.proc.vmas:
            if v.is_file and v.w and v.x and id(v) not in by_hand:
                n += 1
                sev = "note" if self.jit else "finding"
                self.res.add("C1", sev, v.path, f"{v.path} is mapped writable and executable at {v.start:x}-{v.end:x}.",
                             where=f"{v.start:#x}")
        if n and not self.jit:
            for name, why in self.untrusted_jit:
                self.res.note("C1", name, f"{name} is named like a JIT engine, but is not taken for one: {why} "
                              "(R4: only an engine that exports its own symbols, in a file only root can change).")
        c.summary = plural(n, "region") if n else ""

    @cached_property
    def pcre2(self):
        """The PCRE2 library (R4 rules: its own symbols, a file only root can change), or None."""
        return self._engine((PCRE2,), record=False)

    def _pcre2_jit(self, v):
        """The PCRE2 library when anonymous code region @v has the shape of its JIT allocator, or None.

        PCRE2's JIT (sljit) maps executable memory as anonymous rwx chunks of 64 KiB. GLib maps
        libpcre2 in almost every desktop process, so this is narrower than R4: only that shape,
        and only with the library mapped (the R4 exceptions apply too)."""
        if v.name or v.perms != "rwxp" or v.size % PCRE2_CHUNK:
            return None
        return self.pcre2

    def _not_jit_code(self, v):
        """Why code region @v (anonymous or shared memory) is not what a JIT makes (R4), or None.
        Cached per region."""
        key = (v.start, v.end)
        cache = self._odd
        if key not in cache:
            cache[key] = None
            for o in self.objs:
                if o.is_vdso:
                    continue
                lo, hi = self.extent(o)
                if lo < v.end and v.start < hi:
                    cache[key] = f"lies inside the image of {o.label} ({lo:x}-{hi:x})"
                    break
            else:
                if self.head(v.start) == b"\x7fELF":
                    cache[key] = "starts with an ELF header"
        return cache[key]

    def file_bytes(self, v, off, n):
        """Bytes [off, off + n) of the file VMA @v maps (fewer at its end), or None when they cannot be
        read. With --passive, a shared-memory file (memfd, tmpfs, /dev/shm) is read from its page cache
        only: reading the file would swap its pages back in."""
        if self.proc.passive and getattr(v, "shmem", False):
            data, complete = read_file_cache(self.proc, v.start, off, off + n)
            return data if complete else None
        f = self.proc.mapped_file(v)
        try:
            return os.pread(f.fileno(), n, off) if f is not None else None
        except OSError:
            return None

    def _file_head(self, v):
        """The first 4 bytes of the file @v maps, or None when they cannot be read: from the file, or
        from memory when @v maps its start."""
        head = self.file_bytes(v, 0, 4)
        if head is None and v.offset == 0 and v.r:
            head = self.head(v.start)
        return head

    def _c2_own(self, v):
        """Does C2 report orphan code mapping @v as its own finding (a file mapped by hand, or shared
        memory with code)? Yes unless an object in link_map maps the same file (a second mapping of a
        library: a note, or C2's patched-copy finding), or link_map is not readable and some object
        maps code of that file itself (not checked). A program without a loader loaded nothing, and
        when no object of the file has code of its own, @v cannot be a second mapping of a library's
        code: both are mapped by hand."""
        mine = self.objs.of_file(v.dev, v.ino)
        if any(o.lm is not None for o in mine):
            return False
        return self.lm.ok or not self.dynamic or not any(o.exec for o in mine)

    def _shm_code(self, v):
        """Is orphan code mapping @v shared memory that holds no ELF file (a memfd, tmpfs or SysV
        segment mapped twice, writable and executable: how JIT engines keep W^X, .NET's doublemapper)?
        None when it is shared memory whose first bytes cannot be read (not in RAM; --passive)."""
        if not (v.memfd or "shmem" in v.flags or "anon_shared" in v.flags):
            return False
        if self.objs.of_file(v.dev, v.ino):
            return False
        head = self._file_head(v)
        return None if head is None else head != b"\x7fELF"

    def check_C2(self):
        """Executable file mappings that belong to no object."""
        c = self._check("C2")
        for v in self.objs.orphans:
            mine = self.objs.of_file(v.dev, v.ino)
            same = [o for o in mine if o.lm is not None]
            if same:                    # the loader knows this file: a second mapping of its code
                o = same[0]
                if self._orphan_copy(o, v):
                    continue
                why = (" (libffi's closure trampolines)" if o.name.startswith("libffi") else
                       " (a JIT engine remapping its built-in code)" if self.jit else "")
                self.res.note("C2", v.path, f"{v.start:x}-{v.end:x} {v.perms} maps {o.label} a second time, "
                              f"outside its image{why}.")
                continue
            if not self._c2_own(v):
                self.res.not_checked("C2", v.path, f"{v.start:x}-{v.end:x} maps {mine[0].label} a second time; "
                                     "whether the loader knows that file is unknown (link_map not readable)")
                continue
            shm = self._shm_code(v)
            if shm is None:             # shared memory whose start is not known: ELF file or JIT code
                why = "; not in RAM, and --passive" if self.proc.passive else ""
                self.res.not_checked("C2", v.path or v.name, f"executable shared memory {v.path or v.name} "
                                     f"{v.start:x}-{v.end:x} {v.perms}: whether it holds an ELF file is not known "
                                     f"(its first bytes cannot be read{why})")
                continue
            if shm:                     # R4: like anonymous code
                what = f"{v.path or v.name} {v.start:x}-{v.end:x} {v.perms} ({size(v.size)})"
                odd = self._not_jit_code(v)
                if odd:
                    self.res.finding("C2", v.path or v.name, f"executable shared memory {what} {odd}" + (
                                     f": a JIT engine ({self.jit_text}) is loaded, but JIT code does not go there."
                                     if self.jit else "."), where=f"{v.start:#x}",
                                     hint="Code replaced in place (hollowing) or a library loaded without a file.")
                elif self.jit:
                    self.res.note("C2", v.path or v.name, f"executable shared memory {what}, not an ELF file: "
                                  f"JIT code mapped a second time to keep W^X; the process runs the JIT engine "
                                  f"{self.jit_text}.")
                else:
                    self.res.finding("C2", v.path or v.name, f"executable shared memory {what}, not an ELF file: "
                                     "code that came from no file.", where=f"{v.start:#x}",
                                     hint="JIT compilers do this; no JIT engine is loaded in this process.")
                continue
            whose = "no object the loader knows" if self.dynamic else "no object (the program has no loader)"
            self.res.finding("C2", v.path or v.name, f"executable mapping {v.start:x}-{v.end:x} {v.perms} of "
                             f"{v.path or v.name} belongs to {whose}: the file was mapped by hand.",
                             where=f"{v.start:#x}")
        c.summary = plural(len(self.objs.orphans), "orphan mapping") if self.objs.orphans else ""

    def _orphan_copy(self, o, v):
        """Compare the private pages of @v, a second mapping of @o's file, with the file (as M1 does
        for the object's own code). True when it was reported (a finding or not checked)."""
        if not (v.private or v.swap):
            return False
        changed, first, unread, nofile = 0, None, None, None
        for p in self.proc.pages(v.start, v.size // PAGE):
            if p is None or p.kind not in ("anon", "swap"):
                continue
            data = p.data if p.kind == "anon" else self.proc.read(p.vaddr, PAGE, f"second mapping of {o.label}")
            if data is None:
                unread = unread or p.vaddr
                continue
            off = v.file_off(p.vaddr)
            ref = self._ref_page(o, v, off)
            if ref is None:
                nofile = nofile or p.vaddr
                continue
            runs = diff_runs(ref, data)
            if runs:
                changed += sum(b - a for a, b in runs)
                if first is None:
                    a, b = runs[0]
                    first = (p.vaddr + a, off + a, data[a:b][:16].hex(" "), ref[a:b][:16].hex(" "))
        if changed:
            self._bad_orphans[id(v)] = o.label
            va, off, new, old = first
            self.res.finding("C2", v.path, f"{v.start:x}-{v.end:x} {v.perms} maps {o.label} a second time, outside "
                             f"its image, and its code differs from the file: {plural(changed, 'byte')}, the first at "
                             f"file offset {off:#x} ({new}; file: {old}).", where=f"{va:#x}",
                             hint="Code patched in a copy of a library is code from no file.")
            return True
        if unread is not None:
            self._bad_orphans[id(v)] = o.label
            what = f"a private copy in the second mapping {v.start:x}-{v.end:x} of {o.label} is"
            self.res.not_checked("C2", v.path, self.unread(what, unread, unread + PAGE, passive=True))
            return True
        if nofile is not None:
            self._bad_orphans[id(v)] = o.label
            self.res.not_checked("C2", v.path, f"a private copy in the second mapping {v.start:x}-{v.end:x} of "
                                 f"{o.label} is not compared: {self._file_unread(o, v)}")
            return True
        return False

    def check_C3(self):
        """An ELF image in anonymous memory."""
        self._check("C3")
        vmas, anonx = self.proc.vmas, {id(v) for v in self.objs.anonx}

        def anon(v):
            return not v.is_file and (not v.name or v.name.startswith(("[anon", "[heap]")))
        for i, v in enumerate(vmas):
            if id(v) not in anonx:
                continue
            # the region itself, or a header page mapped just before it (a loaded image's layout)
            cands = [v] + ([vmas[i - 1]] if i and vmas[i - 1].end == v.start else [])
            for cand in cands:
                if not anon(cand):
                    continue
                head = self.head(cand.start)
                if head is None:
                    self.res.not_checked("C3", cand.name or "anon", self.unread(
                        f"the first page of {cand.start:x}-{cand.end:x}", cand.start, cand.start + 4))
                elif head == b"\x7fELF":
                    self.res.finding("C3", cand.name or "anon", f"an ELF image is loaded in anonymous memory at "
                                     f"{cand.start:#x} ({cand.perms}): a library loaded without a file "
                                     "(reflective loading).", where=f"{cand.start:#x}")
                    break

    def check_C4(self):
        """Threads whose instruction pointer, or a return address on the stack, is in foreign code."""
        c = self._check("C4")
        anonx = {id(v) for v in self.objs.anonx}
        shm_of = {id(v): self._shm_code(v) for v in self.objs.orphans}
        shm = {k for k, x in shm_of.items() if x is not False}        # None: shared memory, start unknown
        # foreign code: anonymous code and every orphan code mapping (C2) but a second mapping of a
        # library the loader knows whose code is the file's
        known = {id(v) for v in self.objs.orphans
                 if any(o.lm is not None for o in self.objs.of_file(v.dev, v.ino)) and id(v) not in self._bad_orphans}
        foreign = sorted((v for v in list(self.objs.anonx) + [v for v in self.objs.orphans if id(v) not in known]
                          if v.name != "[uprobes]"), key=lambda v: v.start)
        starts = [v.start for v in foreign]
        word = 8 if self.is64 else 4            # a 32-bit process pushes 4-byte return addresses

        def where(va):
            i = bisect.bisect_right(starts, va) - 1
            return foreign[i] if i >= 0 and va < foreign[i].end else None

        def odd(v):
            return self._not_jit_code(v) if id(v) in anonx or id(v) in shm else None

        def sev(v):
            # R4: JIT code is a note; a region inside an image or with an ELF header stays a finding,
            # and so does a patched copy of a library
            if odd(v) or id(v) in self._bad_orphans:
                return "finding"
            return "note" if self.jit or (id(v) in anonx and self._pcre2_jit(v)) else "finding"

        def region(v):
            # anonymous code always reads "anonymous memory ..." (what the default allow rules match);
            # other regions are named by their file, and tail() never ends their text in ")."
            if id(v) in anonx:
                return f"anonymous memory {v.name + ' ' if v.name else ''}{v.start:x}-{v.end:x}"
            return f"{v.path or v.name} {v.start:x}-{v.end:x}"

        def tail(v):
            # only plain anonymous code ends in ")." (the shape the default rules allow)
            why = odd(v)
            if why:
                return f": that region {why}, which is not where JIT code goes."
            if id(v) in self._bad_orphans:
                return (f": a second mapping of {self._bad_orphans[id(v)]} whose code differs from the file "
                        "or cannot be read, which C2 reports.")
            if id(v) in shm:
                return (": executable shared memory that holds no ELF file." if shm_of[id(v)] else
                        ": executable shared memory whose first bytes are not known, which C2 could not check.")
            if id(v) not in anonx and not self._c2_own(v):
                return (f": a second mapping of {self.objs.of_file(v.dev, v.ino)[0].label} outside its image; "
                        "whether the loader knows that file is not known, as link_map is not readable.")
            if id(v) not in anonx:
                return ": a file mapped by hand, which C2 reports."
            return "."
        threads = thread_regs(self.proc.pid)
        if threads is None:
            self.res.not_checked("C4", "", f"the thread list (/proc/{self.proc.pid}/task) is not readable")
            threads = []
        # a runnable thread shows no registers: look again a few times (one spinning in injected code
        # never stops)
        regs = {t[0]: t for t in threads}
        for delay in C4_RESAMPLE:
            busy = [tid for tid, t in regs.items() if t[1] == "running"]
            if not busy:
                break
            time.sleep(delay)
            again = {t[0]: t for t in thread_regs(self.proc.pid, busy) or ()}
            for tid in busy:
                regs[tid] = again.get(tid)          # None: exited meanwhile
        threads = [t for t in regs.values() if t is not None]
        running = unreadable = workers = 0
        for tid, state, ip, sp in threads:
            if state == "worker":
                workers += 1                    # io_uring or vhost: runs no user code
                continue
            if state == "running":
                running += 1
                continue
            if state == "unreadable":
                unreadable += 1
                continue
            v = where(ip)
            if v is not None:
                self.res.add("C4", sev(v), v.path or v.name or "anon", f"thread {tid} is executing in {region(v)} "
                             f"(ip {ip:#x}){tail(v)}", where=f"{ip:#x}")
                continue
            sv = self.vma_at(sp) if sp else None
            stack = self.proc.read(sp, min(512, sv.end - sp), f"stack of thread {tid}") if sv else None
            if stack is None:
                self.res.not_checked("C4", "", self.unread(f"the stack of thread {tid} at {sp:#x}", sp, sp + word)
                                     if sv else f"the stack pointer of thread {tid} ({sp:#x}) is not in a mapping")
                continue
            for i in range(0, len(stack) - word + 1, word):
                val = int.from_bytes(stack[i:i + word], "little")
                v = where(val)
                if v is not None:
                    self.res.add("C4", sev(v), v.path or v.name or "anon", f"thread {tid} has a return address "
                                 f"into {region(v)} near the top of its stack ({val:#x} at sp+{i:#x}){tail(v)}",
                                 where=f"{val:#x}")
                    break
        if unreadable:
            self.res.not_checked("C4", "", f"the registers of {plural(unreadable, 'thread')} are not readable "
                                 "(/proc/PID/task/TID/syscall)")
        if running:
            busy = [str(t[0]) for t in threads if t[1] == "running"]
            self.res.not_checked("C4", "", f"{plural(running, 'thread')} ({', '.join(busy[:10])}"
                                 f"{' ...' if len(busy) > 10 else ''}) kept running each time pmscan looked "
                                 f"({len(C4_RESAMPLE) + 1} times over {sum(C4_RESAMPLE):.1f} s): no registers, "
                                 f"so where {'it runs' if running == 1 else 'they run'} is not known; to look, "
                                 f"stop it with kill -STOP {self.proc.pid}, run pmscan, then kill -CONT "
                                 f"{self.proc.pid}")
        c.summary = plural(len(threads), "thread") + (f", {running} running (not looked at)" if running else "") + (
            f", {workers} kernel {'worker' if workers == 1 else 'workers'} (io_uring, vhost: no user code)"
            if workers else "")

    def check_P1(self):
        """A tracer is attached."""
        c = self._check("P1")
        tracer = int(self.proc.info.task.get("tracer", 0))
        if tracer:
            try:
                exe = os.readlink(f"/proc/{tracer}/exe")
            except OSError:
                exe = "?"
            self.res.note("P1", exe, f"process {tracer} ({exe}) is tracing it (TracerPid): a debugger, strace, "
                          "or an injector at work.")
            c.summary = f"traced by {tracer}"
        else:
            c.summary = "none"

    # ------------------------------------------------------------ output
    def flagged_objects(self):
        """{id(object)} of the objects a finding is about. A finding names an object by path or label;
        when several objects have it (a library and a data mapping of its file, two dlmopen copies),
        the address the finding gives picks the one."""
        out = set()
        for it in self.res.findings:
            cands = [o for o in self.objs if it.object in (o.path, o.label)]
            if len(cands) > 1 and it.where.startswith("0x"):
                va = int(it.where, 16)
                hit = [o for o in cands if o.contains(va)] or [o for o in cands if self.extent(o)[0] <= va <
                                                                self.extent(o)[1]]
                cands = hit[:1] or cands
            out.update(id(o) for o in cands)
        return out

    def objects_rows(self, verbose=False):
        order = {k: i for i, k in enumerate(KIND_ORDER)}
        objs = sorted(self.objs, key=lambda o: (order.get(o.kind, 99), o.base))
        rows = []
        flagged = self.flagged_objects()
        for o in objs:
            mark = "!" if id(o) in flagged else " "
            r = [mark, o.kind or "?", o.label, o.via or "-", o.path + (" (deleted)" if o.deleted and not o.memfd else "")]
            if verbose:
                lo, hi = self.extent(o)
                r += [f"{lo:x}-{hi:x}", str(o.ino), o.src or "-", "lm" if o.lm else "-"]
            rows.append(r)
        return rows

    def print(self, verbose=False):
        p, info = self.proc, self.proc.info
        lists = info.mm.get("lists", "--")
        tracer = info.task.get("tracer", "0")
        print(f"Process {p.pid} ({safe(p.comm)})  {safe(p.exe_path)}   root {'/' if p.root.is_host else 'other'}")
        found = ["task-list walk", "MGLRU list" if "L" in lists else "not on an MGLRU list",
                 "swap list" if "S" in lists else "not on swap list"]
        print(f"  found by   {' · '.join(found)}        tracer {'none' if tracer == '0' else tracer}")
        env = self.env
        if env is None:
            print("  env        " + ("overwritten (a process title)" if self.env_overwritten else "not readable"))
        else:
            if self.env_overwritten:
                print("  env        overwritten in part (a process title); what is left:")
            ld = "; ".join(f"{k}={self.ld_env.get(k, v)}" + (f" (set {len(self.env_twice[k])} times)"
                                                             if k in self.env_twice else "")
                           for k, v in env.items() if k.startswith("LD_")) or "no LD_* variables"
            pre, why = self.etc_preload
            etc = ("none" if why == "missing" else "not reachable" if why else
                   safe(" ".join(pre)) or "none (no entries)")
            print(f"  env        {len(env)} variables; {safe(ld)}        /etc/ld.so.preload: {etc}")
        if p.swapped_in:
            whys = sorted(set(p.swapped_in.values()))
            n = plural(len(p.swapped_in), "page")
            print(f"  read       {n} not in RAM read back ({safe(', '.join(whys[:4]))})")
        if self.jit:
            print(f"  jit        {safe(self.jit_text)}")
        nlm = len(self.lm.entries)
        need = sum(o.kind == "needed" for o in self.objs) + 1
        # the loader and the vDSO are in both other views, not in the closure (libc's DT_NEEDED names
        # the loader, but it is kind "loader")
        besides = [x for x, o in (("loader", self.loader), ("vDSO", self.vdso)) if o is not None]
        print(f"\nLoaded ELF objects ({len(self.objs)}): kernel view {len(self.objs)} · loader view "
              + (f"{nlm} ({len(self.lm.namespaces)} namespace{'s' if len(self.lm.namespaces) != 1 else ''})"
                 if self.lm.ok else f"- ({self.lm.error})") + f" · DT_NEEDED closure {need}"
              + (f" (+ {', '.join(besides)})" if besides else ""))
        hdr = ["", "KIND", "NAME", "ASKED FOR BY", "PATH"] + (["RANGE", "INODE", "HEADER", "LM"] if verbose else [])
        for line in table(self.objects_rows(verbose), hdr, indent="  "):
            print(line)
        print("\nChecks")
        print(f"    {'ID'} {'CHECK':14s} {'STATUS':10s} SUMMARY")
        for cid, _ in CHECKS:
            c = self.res.checks[cid]
            status = {"not_checked": "incomplete"}.get(c.status, c.status)
            print(f"  {MARKS.get(c.status, ' ')} {cid} {c.title:14s} {status:10s} {safe(c.summary)}".rstrip())
        print_items(self.res, verbose)
        if verbose:
            print("\nLimits: a kernel rootkit can hide from the module too; a preload aimed at pmscan can filter its "
                  "reads (the self-check catches the common cases); changes also made in the page cache or on disk are invisible "
                  "to M1 (--pkg finds them in packaged files); data-pointer hooks outside the GOT and RELRO are not "
                  "checked; in JIT processes, anonymous code reaches only note level unless it lies inside a loaded "
                  "object or starts with an ELF header, and any process becomes one by loading an engine library "
                  "(the jit row then says it was not loaded at start-up).")
        print(f"Verdict: {safe(self.res.verdict)}")

    def as_json(self):
        return [{"kind": o.kind, "name": o.label, "via": o.via, "path": o.path, "base": o.base, "end": self.extent(o)[1],
                 "inode": o.ino, "dev": o.dev, "header": o.src, "in_link_map": o.lm is not None,
                 "deleted": o.deleted, "memfd": o.memfd} for o in self.objs]


# ---------------------------------------------------------------- helpers
def env_items(raw):
    """[(NAME, value)] of the NAME=value items of environment block bytes @raw, as Process parses
    them (surrogateescape)."""
    out = []
    for item in raw.split(b"\0"):
        k, sep, v = item.partition(b"=")
        if sep and k:
            out.append((k.decode("utf-8", "surrogateescape"), v.decode("utf-8", "surrogateescape")))
    return out


PF_IO_WORKER, PF_USER_WORKER = 0x10, 0x4000     # include/linux/sched.h


def worker_thread(pid, tid):
    """Is thread @tid a kernel worker of the process (an io_uring SQPOLL or io-wq thread, a vhost
    worker)? The kernel sets these flags (stat's 9th field); such a thread runs no user code, and its
    user registers read as 0."""
    try:
        with open(f"/proc/{pid}/task/{tid}/stat", "rb") as f:
            text = f.read().decode("ascii", "replace")
        flags = int(text[text.rindex(")") + 2:].split()[6])
    except (OSError, ValueError, IndexError):
        return False
    return bool(flags & (PF_IO_WORKER | PF_USER_WORKER))


def thread_regs(pid, tids=None):
    """[(tid, state, ip, sp)] of process @pid's threads (or of threads @tids) from
    /proc/PID/task/TID/syscall: state 'ok' (ip and sp known), 'running' (runnable: no registers),
    'worker' (a kernel worker of the process: no user code) or 'unreadable'. A thread that exited
    meanwhile is left out. None when the thread list itself cannot be read (no access, or a process
    hidden from /proc)."""
    if tids is None:
        try:
            tids = sorted(int(t) for t in os.listdir(f"/proc/{pid}/task") if t.isdigit())
        except OSError:
            return None
    out = []
    for tid in tids:
        if worker_thread(pid, tid):
            out.append((tid, "worker", None, None))
            continue
        try:
            with open(f"/proc/{pid}/task/{tid}/syscall", "rb") as f:
                s = f.read().decode("ascii", "replace").split()
        except (FileNotFoundError, ProcessLookupError):
            continue
        except OSError:
            out.append((tid, "unreadable", None, None))
            continue
        if s and s[0] == "running":
            out.append((tid, "running", None, None))
            continue
        try:
            out.append((tid, "ok", int(s[-1], 16), int(s[-2], 16)) if len(s) >= 3 else (tid, "unreadable", None, None))
        except ValueError:
            out.append((tid, "unreadable", None, None))
    return out


def md5():
    """An md5 hash for comparing with the package database, not for security: a FIPS-mode OpenSSL
    refuses plain hashlib.md5() (ValueError). Python 3.8 has no usedforsecurity."""
    try:
        return hashlib.md5(usedforsecurity=False)
    except TypeError:
        return hashlib.md5()


def parse_dev(dev):
    """(major, minor) of a VMA's device 'MM:mm' (hexadecimal, as /proc/PID/maps), or None."""
    a, sep, b = (dev or "").partition(":")
    try:
        return (int(a, 16), int(b, 16)) if sep else None
    except ValueError:
        return None


def preload_entries(text):
    """The entries of an /etc/ld.so.preload file, split the way glibc's rtld.c does: everything from
    `#` to the end of its line is blanked, then names are separated by space, tab, newline or ':'."""
    return [e for e in re.split(r"[ \t\n:]", re.sub(r"#[^\n]*", " ", text)) if e]


def loaded_bytes(e, va, n):
    """Link-time [va, va + n) as the loader maps it: file bytes, zeros past p_filesz."""
    out = bytearray(n)
    for p in e.loads:
        a, b = max(va, p.vaddr), min(va + n, p.vaddr + p.filesz)
        if a < b:
            d = bytes(e.data[p.offset + a - p.vaddr:p.offset + b - p.vaddr]) if p.offset + a - p.vaddr >= 0 else b""
            out[a - va:a - va + len(d)] = d
    return out


def diff_runs(a, b, join=8):
    """[(start, end)] of differing byte ranges, joining runs closer than @join bytes."""
    runs = []
    n = min(len(a), len(b))
    i = 0
    while i < n:
        if a[i] == b[i]:
            i += 1
            continue
        j = i
        while j < n and a[j] != b[j]:
            j += 1
        if runs and i - runs[-1][1] < join:
            runs[-1] = (runs[-1][0], j)
        else:
            runs.append((i, j))
        i = j
    if len(a) != len(b):
        runs.append((n, max(len(a), len(b))))
    return runs


def writable_by_other(st, uid, gid, users=None, sticky_ok=True):
    """Who other than root and the owner (@uid, @gid) can replace the file/dir @st, or None.

    A sticky directory keeps others from replacing what is in it (@sticky_ok), but not from adding
    to it: for a directory searched for libraries, pass sticky_ok=False. The owner of a file can
    always change it, whatever its mode says (chmod)."""
    if st is None:
        return None
    m = st.st_mode
    sticky_dir = sticky_ok and stat.S_ISDIR(m) and m & stat.S_ISVTX
    if m & 0o002 and not sticky_dir:
        return "every user"
    if m & 0o020 and st.st_gid not in (0, gid) and not sticky_dir:
        return f"group {st.st_gid}"
    if st.st_uid not in (0, uid):
        name = (users or {}).get(st.st_uid)
        return f"user {name[0]}" if name else f"uid {st.st_uid}"
    return None


_REF_VDSO = {}


def _vdso_of(pid):
    """The bytes of [vdso] in process @pid, or None."""
    try:
        with open(f"/proc/{pid}/maps", errors="surrogateescape") as f:
            for line in f:
                if line.rstrip().endswith("[vdso]"):
                    lo, hi = (int(x, 16) for x in line.split()[0].split("-"))
                    with open(f"/proc/{pid}/mem", "rb", buffering=0) as m:
                        return os.pread(m.fileno(), hi - lo, lo)
    except OSError:
        pass
    return None


def _i386_pause():
    """A minimal static i386 program that loops on pause(2): an ELF header, one PT_LOAD."""
    base, code = 0x08048000, bytes.fromhex("b81d000000cd80ebf7")    # mov eax,29; int 0x80; jmp
    size = 52 + 32 + len(code)
    eh = (b"\x7fELF\x01\x01\x01" + bytes(9) +
          struct.pack("<HHIIIIIHHHHHH", 2, E.EM_386, 1, base + 84, 52, 0, 0, 52, 32, 1, 0, 0, 0))
    ph = struct.pack("<IIIIIIII", 1, 0, base, base, size, size, 5, 0x1000)
    return eh + ph + code


def _i386_vdso():
    """(bytes, None) of the vDSO the kernel gives a 32-bit x86 process, read from a helper that
    pmscan builds in memory (_i386_pause) and runs for a moment; (None, why) if it cannot run."""
    flags = [getattr(os, "MFD_EXEC", 0x10) | os.MFD_CLOEXEC, os.MFD_CLOEXEC]
    for fl in flags:                    # MFD_EXEC where memfd_noexec is set; older kernels refuse it
        try:
            fd = os.memfd_create("pmscan-vdso32", fl)
            break
        except OSError:
            fd = None
    if fd is None:
        return None, "no memfd for the 32-bit helper"
    try:
        os.write(fd, _i386_pause())
        try:
            p = subprocess.Popen([f"/proc/self/fd/{fd}"], pass_fds=(fd,), stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError as e:
            return None, f"32-bit programs cannot run here ({e.strerror})"
        try:
            data = _vdso_of(p.pid)
        finally:
            p.kill()
            p.wait()
        return (data, None) if data else (None, "the 32-bit helper has no [vdso] (vdso32=0?)")
    finally:
        os.close(fd)


def ref_vdso(cls, machine):
    """(bytes, None) of the vDSO image the kernel gives every process of ELF class @cls (32, 64)
    and @machine: pmscan's own when they match its own, a 32-bit helper's for i386; or (None, why)."""
    key = (cls, machine)
    if key not in _REF_VDSO:
        own = _vdso_of("self")
        mine = E.Elf(own, "[vdso]") if own else None
        if mine is None or not mine.ok:
            _REF_VDSO[key] = None, "pmscan's own vDSO not readable"
        elif (mine.cls, mine.machine) == key:
            _REF_VDSO[key] = own, None
        elif key == (32, E.EM_386) and mine.machine == E.EM_X86_64:
            _REF_VDSO[key] = _i386_vdso()
        else:
            _REF_VDSO[key] = None, f"no reference vDSO for ELF class {cls}, machine {machine}"
    return _REF_VDSO[key]


def start_wall(start_ns):
    """A start time in ns since boot (the module's `start=`) as wall-clock seconds, or None."""
    try:
        with open("/proc/stat") as f:
            btime = next(int(l.split()[1]) for l in f if l.startswith("btime "))
        return btime + start_ns / 1e9
    except (OSError, StopIteration, ValueError):
        return None


def replacement(root, dpkg, path, start_ns, soname=None):
    """R3: 'package' when the file now at @path (in @root) is newer than the process, root owns it,
    and a package owns it in a database only root can change (Dpkg.trusted: not one of a user's own
    root); NO_PKG_DB when it is newer, root owns it, and there is no package database to ask;
    None otherwise. @path may be printed from our root (a chrooted process's VMA path starts with
    its root's place, Root.prefix). When nothing is at @path, an upgrade that renamed the file
    (ld-2.31.so, libstdc++.so.6.0.30 -> .32) left a newer file with the same DT_SONAME @soname in
    the same directory: that one counts.

    A daemon that loads its libraries and then chroots (avahi-daemon into /etc/avahi) mapped files
    of the root it had before: when the process's root has no answer, that root (Root.load_root)
    and its own package database are asked."""
    rep = _replacement(root, dpkg, path, start_ns, soname)
    lr = getattr(root, "load_root", None) if rep is None else None
    if lr is not None:
        rep = _replacement(lr, Dpkg.of(lr), path, start_ns, soname)
    return rep


def _replacement(root, dpkg, path, start_ns, soname):
    pre = getattr(root, "prefix", "")
    if pre and path.startswith(pre + "/"):
        path = path[len(pre):]
    t0 = start_wall(start_ns)
    if not t0:
        return None
    st = root.stat(path)
    if st is None and soname:
        path, st = _renamed(root, dpkg, path, t0, soname)
    if not (st and st.st_ctime > t0 and st.st_uid == 0):
        return None
    if dpkg.available:
        return "package" if dpkg.trusted and dpkg.owner(path) else None
    return NO_PKG_DB


def _renamed(root, dpkg, path, t0, soname, limit=32):
    """(path, stat) of a file in @path's directory, newer than @t0, root's (and a package's, when
    there is a package database), whose DT_SONAME is @soname; (path, None) when there is none.
    Only names that start like @path's (up to its first '.' or '-') are read, at most @limit."""
    d, base = os.path.split(path)
    stem = re.split(r"[.-]", base, maxsplit=1)[0]
    hd = root.path(d) if root.reachable else None
    try:
        names = sorted(n for n in os.listdir(hd) if n != base and n.startswith(stem)) if hd and stem else []
    except OSError:
        names = []
    for n in names[:limit]:
        p = f"{d}/{n}"
        st = root.stat(p)
        if not (st and stat.S_ISREG(st.st_mode) and st.st_ctime > t0 and st.st_uid == 0):
            continue
        if dpkg.available and not (dpkg.trusted and dpkg.owner(p)):
            continue
        hp = root.path(p)
        if hp and _soname(hp)[0] == soname:
            return p, st
    return path, None


def upgraded(root, dpkg, path, start_ns):
    """R3: the file now at @path (in @root) belongs to a package and is newer than the process."""
    return replacement(root, dpkg, path, start_ns) == "package"


def location(root, uid, path):
    """(severity, reason) for where a file lives (R5), or (None, None) when it is ordinary.

    @root: the process's Root; @uid: the process's user (-1: unknown). Who can change the file comes
    first: a name (/tmp/.mount_x, /snap/x) is free to choose, so it only softens a place that is
    otherwise fine."""
    if path.startswith("/memfd:"):
        return "finding", "runs from a memfd: the file exists only in memory"
    st = root.stat(path)
    odd = _owner_problem(root, uid, path) if st is not None else None
    tmp = next((d for d in TMP_DIRS if path.startswith(d)), None)
    if tmp:
        # an AppImage: a FUSE mount on /tmp/.mount_XXXX of the user's own (or root's) files
        if path.startswith("/tmp/.mount_") and st is not None and not odd and _own_mount(root, path, "/tmp"):
            return "note", "in an AppImage mount"
        return "finding", odd or f"in {tmp.rstrip('/')}, which every user can write"
    if st is None:
        return None, None
    if odd:
        return "finding", odd
    if path.startswith("/snap/") and _own_mount(root, path, "/snap", depth=4):
        return "note", "in a snap"
    users = root.users()
    home = users.get(uid, (None, -1, None))[2]
    if uid > 0 and home and home != "/" and path.startswith(home.rstrip("/") + "/"):
        return "note", "in the owner's home"
    return None, None


def _owner_problem(root, uid, path):
    """Why the file at @path, or a directory above it, can be changed by someone other than root and
    the process's user @uid; or why a root process should not load it. None when neither."""
    users = root.users()
    gid = users.get(uid, (None, -1, None))[1]
    d = path
    while d and d != "/":
        s = root.stat(d)
        if s is not None:
            who = writable_by_other(s, uid, gid, users)
            if who:
                return f"{d} can be changed by {who}"
            if uid == 0 and s.st_uid != 0:
                owner = users.get(s.st_uid, (str(s.st_uid),))[0]
                return f"a root process loads {d}, which user {owner} owns"
        d = os.path.dirname(d)
    return None


def _own_mount(root, path, parent, depth=3):
    """Is the directory of @path @depth components deep (/tmp/.mount_x, /snap/name/rev) a mount
    of its own, apart from @parent (another device)? A name alone is free to choose."""
    top = "/".join(path.split("/")[:depth])
    a, b = root.stat(top), root.stat(parent)
    return a is not None and b is not None and a.st_dev != b.st_dev


class Dpkg:
    """The dpkg database in the process's root: owners and md5sums (R3, L5)."""
    _cache = {}                         # (dev, ino) of a root directory -> Dpkg: one per run

    @classmethod
    def of(cls, root):
        """The database of @root, shared by every process with the same root directory."""
        try:
            st = os.stat(root.base + "/") if root.reachable else None
        except OSError:
            st = None
        if st is None:
            return cls(root)
        key = (st.st_dev, st.st_ino)
        if key not in cls._cache:
            cls._cache[key] = cls(root)
        return cls._cache[key]

    def __init__(self, root):
        self.root = root
        self.dir = root.path("/var/lib/dpkg/info") if root.reachable else None
        self.available = bool(self.dir and os.path.isdir(self.dir))
        self._owner = None
        self._md5 = None

    @staticmethod
    def variants(path):
        """usrmerge: a package may list /lib/x.so for /usr/lib/x.so and the other way round."""
        out = [path]
        if path.startswith("/usr/"):
            out.append(path[4:])
        else:
            out.append("/usr" + path)
        return out

    @cached_property
    def trusted(self):
        """Can only root change the database: are /var/lib/dpkg/info and every directory above it
        (in the root) root's, and not writable by others? A root a user owns (an unprivileged user
        namespace) holds a database that user writes: its word on an upgrade counts for nothing."""
        if not self.available:
            return False
        p = "/var/lib/dpkg/info"
        while True:
            st = self.root.stat(p)
            if st is None or st.st_uid != 0 or writable_by_other(st, 0, 0, sticky_ok=False):
                return False
            if p == "/":
                return True
            p = os.path.dirname(p)

    def owner(self, path):
        if not self.available:
            return None
        if self._owner is None:
            self._owner = {}
            for lst in glob.glob(os.path.join(self.dir, "*.list")):
                pkg = os.path.basename(lst)[:-5]
                try:
                    with open(lst, errors="replace") as f:
                        for line in f:
                            self._owner.setdefault(line.rstrip("\n"), pkg)
                except OSError:
                    continue
        return next((self._owner[p] for p in self.variants(path) if p in self._owner), None)

    @cached_property
    def diversions(self):
        """dpkg-divert: ({path: diverting package}, {diverted-to path: (path, diverting package)}).
        The package ':' is a local diversion (no package's file is at the path)."""
        frm, to = {}, {}
        try:
            with open(os.path.join(os.path.dirname(self.dir), "diversions"), errors="replace") as f:
                lines = f.read().split("\n")
        except (OSError, TypeError):
            return frm, to
        for i in range(0, len(lines) - 2, 3):
            a, b, pkg = lines[i:i + 3]
            frm[a], to[b] = pkg, (a, pkg)
        return frm, to

    def md5(self, path):
        """The md5 the package database gives for the file now at @path, or None. With dpkg-divert,
        the file at a diverted path is the diverting package's, and the diverted-to path holds the
        file the other package lists under the original path."""
        if not self.available:
            return None
        if self._md5 is None:
            self._md5 = {}                  # path -> {package: md5}
            for f5 in glob.glob(os.path.join(self.dir, "*.md5sums")):
                pkg = os.path.basename(f5)[:-8].split(":")[0]
                try:
                    with open(f5, errors="replace") as f:
                        for line in f:
                            h, _, p = line.rstrip("\n").partition("  ")
                            if p:
                                self._md5.setdefault("/" + p, {}).setdefault(pkg, h)
                except OSError:
                    continue
        frm, to = self.diversions
        for p in self.variants(path):
            if p in frm:
                return None if frm[p] == ":" else self._md5.get(p, {}).get(frm[p])
            if p in to:
                orig, by = to[p]
                return next((h for k, h in self._md5.get(orig, {}).items() if k != by), None)
            if p in self._md5:
                return next(iter(self._md5[p].values()))
        return None


# ---------------------------------------------------------------- S0
def self_check(k=None, proc=None):
    """S0: reasons why pmscan's own reads may be filtered (empty list: none found).

    With the kernel @k, pmscan's own link_map is read the way a target's is: this also
    tests the link_map reader against a glibc that is known to be sane."""
    out = []
    for key in ("LD_PRELOAD", "LD_AUDIT"):
        if os.environ.get(key):
            out.append(f"{key}={os.environ[key]} is set in pmscan's own environment")
    try:
        with open("/etc/ld.so.preload", errors="replace") as f:
            entries = preload_entries(f.read(1 << 16))
        if entries:
            out.append(f"/etc/ld.so.preload is not empty ({' '.join(entries[:3])}"
                       f"{' ...' if len(entries) > 3 else ''})")
    except OSError:
        pass
    paths, warnings = _own_link_map(k) if k is not None else (None, [])
    out += warnings
    out += _unneeded(paths if paths is not None else _own_mapped_libs())
    if proc is not None:
        diff = compare_maps(proc)
        if diff:
            out.append(diff)
    return out


def _own_link_map(k):
    """(paths in pmscan's own link_map, warnings). Paths is None when the lists could not be read.

    In pmscan's own process every object with code is in a link_map namespace and every
    entry's l_ld is an object's .dynamic: a difference means the reader does not
    understand this glibc (L2, L3 and the expected set cannot be trusted), or that
    pmscan itself is hooked. One retry covers a dlopen() between the two reads."""
    from .process import Process
    why = None
    for _ in range(2):
        try:
            me = Process(k, os.getpid())
        except Exception as e:                          # noqa: BLE001 -- S0 must never stop a run
            return None, [f"pmscan cannot read its own process through the module ({e})"]
        try:
            objs = find_objects(me)
            exe, loader, _ = identify(me, objs)
            lm = read_link_maps(me, objs, exe, loader)
        finally:
            me.close()
        if not lm.ok:
            return None, [f"pmscan cannot read its own link_map ({lm.error}): the loader-view checks "
                          "may not understand this glibc"]
        stray = [e.name or f"{e.l_ld:#x}" for e in lm.entries
                 if e.l_ld and objs.by_dynamic(e.l_ld) is None and not _in_vdso(objs, e.l_ld)]
        unlisted = [o.label for o in objs if o.exec and o.elf and o.elf.ok and not o.is_vdso and o.lm is None]
        if not stray and not unlisted:
            return [e.name for e in lm.entries if e.name], []
        why = "; ".join(x for x in (stray and "entries at no .dynamic: " + ", ".join(stray[:3]),
                                    unlisted and "objects in no list: " + ", ".join(unlisted[:3])) if x)
    return None, [f"pmscan's own link_map does not match its own mappings ({why}): the loader-view "
                  "checks may not understand this glibc, or pmscan itself is hooked"]


def _in_vdso(objs, va):
    return any(o.is_vdso and o.base <= va < o.end for o in objs)


def _own_mapped_libs():
    """Shared objects mapped in pmscan's own process, from /proc/self/maps (no module)."""
    try:
        with open("/proc/self/maps", "rb") as f:
            text = f.read().decode("utf-8", "surrogateescape")
    except OSError:
        return set()
    return {f[5].strip() for f in (line.split(None, 5) for line in text.split("\n")) if len(f) > 5}


# libraries Python's standard modules load on demand (sonames: name, then .so and version numbers)
PY_LIBS = re.compile(r"^(ld-linux[-\w.]*|libc|libm|libz|libexpat|libcrypto|libssl|libffi|liblzma|libbz2|libmpdec|"
                     r"libuuid|libzstd)\.so(\.\d+)*$")


def _root_only(path):
    """@path and every directory above it are root's, and only root can write them."""
    d = os.path.realpath(path)
    while True:
        try:
            st = os.stat(d)
        except OSError:
            return False
        if st.st_uid != 0 or writable_by_other(st, 0, 0, sticky_ok=False):
            return False
        if d == "/":
            return True
        d = os.path.dirname(d)


def _soname(path):
    """(DT_SONAME, [DT_NEEDED names]) of the ELF file at @path, (None, []) when it is none. The file
    is mapped, not read: only the pages its headers and dynamic part lie in are touched (a renamed
    libLLVM is hundreds of MiB). Only a regular file is opened (a FIFO would block)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC)
    except OSError:
        return None, []
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size < 64:
            return None, []
        mm = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
    except (OSError, ValueError):
        return None, []
    finally:
        os.close(fd)
    try:
        e = E.Elf(mm)
        return (e.soname, [x for x in e.needed if x]) if e.ok else (None, [])
    finally:
        try:
            mm.close()
        except BufferError:             # a view still refers to it: freed with it
            pass


def _unneeded(paths):
    """The shared objects among @paths (pmscan's own) that Python does not need. A library counts as
    needed when it is in a root-owned place (_root_only) and its file name or soname is in the
    DT_NEEDED closure of the Python executable and of Python's own extension modules (root-owned,
    under sys.base_prefix or sys.prefix), or is one of the libraries the standard modules load
    (PY_LIBS). Names match whole: a `libssl_hook.so` or `libc.so.6x` is not libssl or libc."""
    exe = os.path.realpath("/proc/self/exe")
    libs = {p for p in paths if p.startswith("/") and ".so" in os.path.basename(p)}
    prefixes = tuple(dict.fromkeys(os.path.realpath(x).rstrip("/") + "/" for x in (sys.base_prefix, sys.prefix)))
    ext_dirs = {os.path.dirname(p) for p in libs
                if os.path.realpath(p).startswith(prefixes) and "/python" in p and _root_only(p)}
    try:
        with open(exe, "rb") as f:
            e = E.Elf(f.read(1 << 26))
        needed = {n for n in e.needed if n}
        interp = e.interp
    except OSError:
        needed, interp = set(), None
    info = {p: _soname(p) for p in libs}
    # what Python's own extension modules need is needed too (libb2, libtinfo, ... vary by distribution)
    for p in libs:
        if os.path.dirname(p) in ext_dirs:
            needed |= set(info[p][1])
    by_name = {}
    for p in libs:
        for n in {os.path.basename(p), info[p][0]} - {None}:
            by_name.setdefault(n, []).append(p)
    seen, todo = set(), list(needed)
    while todo:
        n = todo.pop()
        if n in seen:
            continue
        seen.add(n)
        for p in by_name.get(os.path.basename(n), []):
            todo += info[p][1]
    out = []
    real_interp = os.path.realpath(interp) if interp else None
    for p in sorted(libs):
        b, so = os.path.basename(p), info[p][0]
        if p == interp or os.path.realpath(p) == real_interp:
            continue
        known = b in seen or so in seen or PY_LIBS.match(b) or (so and PY_LIBS.match(so))
        if os.path.dirname(p) in ext_dirs or (known and _root_only(p)):
            continue
        out.append(f"pmscan's own process has {p} loaded, which Python does not need")
    return out


def compare_maps(proc):
    """The module's VMA list against /proc/PID/maps: a difference means filtered reads. The file is
    read as bytes: a name that is not UTF-8 must not stop the run."""
    for attempt in range(2):
        try:
            with open(f"/proc/{proc.pid}/maps", "rb") as f:
                theirs = [l.split(None, 5)[:5] for l in f.read().split(b"\n")]
        except OSError:
            return None
        if attempt:
            _, vmas, _ = proc.k.pmap(proc.ident, summary=True)
        else:
            vmas = proc.vmas
        theirs = [t for t in theirs if len(t) == 5 and not t[0].startswith(b"ffffffffff600000")]
        a = {(v.start, v.end, v.perms, v.offset, v.ino) for v in vmas}
        try:
            b = {tuple(int(x, 16) for x in t[0].split(b"-")) + (t[1].decode("ascii", "replace"), int(t[2], 16),
                                                                int(t[4])) for t in theirs}
        except ValueError:
            return f"/proc/{proc.pid}/maps cannot be parsed"
        if a == b:
            return None
    return (f"/proc/{proc.pid}/maps and the module's VMA list differ ({len(a - b)} only in the module, "
            f"{len(b - a)} only in /proc)")


def analyse(proc, pkg=False, rules=()):
    lb = Libs(proc, pkg=pkg, rules=rules)
    lb.run()
    return lb
