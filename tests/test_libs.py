# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Yiping Tan
"""`pmscan libs`: output helpers, allow rules and the default rules, and checks run on live child
processes through the /proc emulator (tests/emu.py)."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "lib"), HERE]
from pmscan import elf as E, kernel as K, libs as L, report as R  # noqa: E402

# the test programs: tests/build/, or the folder PMSCAN_TEST_BUILD names (make -C tests B=DIR), as test_formats
BUILD = os.path.abspath(os.environ.get("PMSCAN_TEST_BUILD") or os.path.join(HERE, "build"))
VICTIM = os.path.join(BUILD, "victim")
ENV = {"PATH": "/usr/bin:/bin"}         # the caller's LD_PRELOAD and the like would be findings
LIBZ = next((p for p in ("/usr/lib/x86_64-linux-gnu/libz.so.1", "/usr/lib64/libz.so.1", "/lib64/libz.so.1",
                          "/usr/lib/libz.so.1") if os.path.exists(p)), "/usr/lib/x86_64-linux-gnu/libz.so.1")
LIBORC = next((p for p in ("/usr/lib/x86_64-linux-gnu/liborc-0.4.so.0", "/usr/lib64/liborc-0.4.so.0",
                            "/usr/lib/liborc-0.4.so.0") if os.path.exists(p)), None)
LIBC = next((p for p in ("/usr/lib/x86_64-linux-gnu/libc.so.6", "/lib64/libc.so.6", "/usr/lib64/libc.so.6",
                         "/usr/lib/libc.so.6") if os.path.exists(p)), None)
LIBM = next((p for p in ("/usr/lib/x86_64-linux-gnu/libm.so.6", "/lib64/libm.so.6", "/usr/lib64/libm.so.6",
                         "/usr/lib/libm.so.6") if os.path.exists(p)), None)


# ---------------------------------------------------------------- report helpers
class Output(unittest.TestCase):
    def test_wrap_keeps_spacing(self):
        self.assertEqual(R.wrap("  ! L1  x"), "  ! L1  x")
        self.assertEqual(R.wrap("    L3 text   [rule]"), "    L3 text   [rule]")
        lines = R.wrap("  ! M2 " + "word " * 40).split("\n")
        self.assertTrue(lines[0].startswith("  ! M2 word"))
        self.assertTrue(all(len(x) <= 100 for x in lines))
        self.assertTrue(all(x.startswith("        word") for x in lines[1:]))

    def test_wrap_no_blank_lines_and_long_words(self):
        long = "/" + "x" * 150
        for text in ("  ! " + long, "    " + long, "  ! L1 a " + long + " b"):
            lines = R.wrap(text).split("\n")
            self.assertTrue(all(x.strip() for x in lines), lines)
            self.assertIn(long, lines[-1] if text.endswith(long) else R.wrap(text))

    def test_safe(self):
        self.assertEqual(R.safe("libc.so.6"), "libc.so.6")
        self.assertEqual(R.safe("a\nverdict ok\x1b[2J"), "a\\nverdict ok\\x1b[2J")
        self.assertEqual(R.wrap("  ! L3 /tmp/x\nVerdict: no findings"), "  ! L3 /tmp/x\\nVerdict: no findings")
        self.assertEqual(R.table([["a\tb", "c"]]), ["a\\tb  c"])

    def test_safe_doubles_backslashes_when_escaping(self):
        """cli-tests 10: a name with a real control character and one spelling it out differ."""
        self.assertEqual(R.safe("a\x1bb\\x1b"), "a\\x1bb\\\\x1b")
        self.assertEqual(R.safe("a\\x1bb"), "a\\x1bb")                 # nothing to escape: as it is
        for s in ("a\x1b\\b", "plain\\", "\udcff\n"):
            self.assertEqual(R.safe(R.safe(s)), R.safe(s))           # tables and wrap() apply it again

    def test_size_rounds_first(self):
        """cli-tests 11."""
        self.assertEqual([R.size(n) for n in (1023, 1024, 1536, 102359, 1048575, 1 << 20, (1 << 30) - 1)],
                         ["1023", "1K", "1.5K", "100K", "1.0M", "1M", "1.0G"])

    def test_json_not_utf8(self):
        """cli-tests 5: bytes that are not UTF-8 are kept recoverably, and the document is valid."""
        buf = io.StringIO()
        R.dump_json({"path": "/x\udcff", "ok": "/y", "warnings": ["a", "b\udc80"], "n": [{"comm": "c\udcfe"}]}, buf)
        text = buf.getvalue()
        self.assertNotIn("\\udc", text)
        d = json.loads(text)
        self.assertEqual((d["path"], d["path_hex"]), ("/x\ufffd", "2f78ff"))
        self.assertNotIn("ok_hex", d)
        self.assertEqual(d["warnings_hex"], [None, "6280"])
        self.assertEqual(bytes.fromhex(d["n"][0]["comm_hex"]), b"c\xfe")

    def test_plural_and_summary(self):
        self.assertEqual((R.plural(1, "object"), R.plural(2, "object"), R.plural(3, "entry", "entries")),
                         ("1 object", "2 objects", "3 entries"))
        items = [R.Item(i, "not_checked", "", L.LM32) for i in ("L2", "M2", "M3", "M6")]
        items += [R.Item("M2", "not_checked", o, "GOT slots not readable") for o in ("a.so", "b.so")]
        self.assertEqual(R.incomplete_summary(items),
                         f"L2, M2, M3, M6 ({L.LM32}); M2 2 objects (GOT slots not readable)")


class Rules(unittest.TestCase):
    def load(self, text):
        with tempfile.NamedTemporaryFile("w", suffix=".allow", delete=False) as f:
            f.write(text)
        try:
            return R.load_rules(f.name)
        finally:
            os.unlink(f.name)

    def test_hash_in_quotes(self):
        r, = self.load("/usr/bin/x C1 anon '*#1*'   # a comment\n")
        self.assertEqual((r.exe, r.check, r.obj, r.detail), ("/usr/bin/x", "C1", "anon", "*#1*"))
        r, = self.load('/usr/bin/x C1 anon "a \\"#\\" b"\n')
        self.assertEqual(r.detail, 'a "#" b')
        r, = self.load("/usr/bin/x C1 anon#comment\n")
        self.assertEqual(r.obj, "anon")
        with self.assertRaisesRegex(ValueError, r":1: .*quote"):
            self.load("/usr/bin/x C1 anon 'open\n")
        with self.assertRaisesRegex(ValueError, r"\[OBJECT-GLOB \[DETAIL-GLOB\]\]"):
            self.load("a b c d e\n")

    def test_check_id(self):
        """libs r2 5: a mistyped CHECK-ID is an error, not a rule that never matches."""
        for bad in ("/usr/bin/x Ml libfoo.so\n", "/usr/bin/x C9\n", "/usr/bin/x S0\n"):
            with self.assertRaisesRegex(ValueError, r":1: no check .*CHECK-ID is one of L1, "):
                self.load(bad)
        r, = self.load("/usr/bin/x c1\n")
        self.assertEqual(r.check, "C1")

    def default_allows(self, exe, cid, obj, text):
        res = R.Result("libs")
        res.check(cid, "")
        res.finding(cid, obj, text)
        res.apply_allow(R.allow_rules(), exe)
        return bool(res.allowed)

    def test_default_jit_rules_anchored(self):
        """B8: a program merely named like a JIT host gets nothing; hollowing shapes stay findings."""
        plain = "executable anonymous memory 7f00-7f10 rwxp (64K): code that came from no file."
        for exe in ("/usr/lib/firefox/firefox", "/usr/lib64/firefox/firefox", "/opt/google/chrome/chrome",
                    "/usr/bin/qemu-system-x86_64", "/usr/bin/pypy3"):
            self.assertTrue(self.default_allows(exe, "C1", "anon", plain), exe)
            self.assertTrue(self.default_allows(exe, "C4", "anon", "thread 5 is executing in anonymous memory "
                                                "7f00-7f10 (ip 0x7f04)."), exe)
        for exe in ("/home/u/x/firefox/firefox", "/tmp/pypy", "/home/u/.cache/firefox/firefox",
                    "/tmp/qemu-system-x86_64", "/home/u/opt/google/chrome/chrome"):
            self.assertFalse(self.default_allows(exe, "C1", "anon", plain), exe)
        ff = "/usr/lib/firefox/firefox"
        for odd in ("executable anonymous memory 7f00-7f10 r-xp (4K) lies inside the image of libz.so.1 "
                    "(7e00-7f80).",
                    "executable anonymous memory 7f00-7f10 r-xp (4K) starts with an ELF header.",
                    "/usr/lib/x.so is mapped writable and executable at 7f00-7f10."):
            self.assertFalse(self.default_allows(ff, "C1", "anon", odd), odd)
        self.assertFalse(self.default_allows(ff, "C4", "anon", "thread 5 is executing in anonymous memory "
                                             "7f00-7f10 (ip 0x7f04): that region lies inside the image of "
                                             "libz.so.1 (7e00-7f80), which is not where JIT code goes."))
        # libs r2 3: a thread in a file (mapped by hand, a patched copy) is not the plain shape
        self.assertTrue(self.default_allows(ff, "C4", "[anon:x]", "thread 5 has a return address into anonymous "
                                            "memory [anon:x] 7f00-7f10 near the top of its stack (0x7f04 at sp+0x8)."))
        for text in ("thread 7 is executing in /home/u/evil.so 7f00-7f10 (ip 0x7f04).",
                     "thread 7 is executing in /tmp/anonymous memory 7f00-7f10 (ip 0x7f04): a file mapped by "
                     "hand, which C2 reports."):
            self.assertFalse(self.default_allows(ff, "C4", "/home/u/evil.so", text), text)

    def test_default_rules_need_a_trusted_path(self):
        """libs 1: a default rule naming the program counts only when the program is a root-owned
        file at that path (exe_ok); an --allow file rule applies as written."""
        dflt = R.Rule("/opt/firefox*/firefox*", "C1", "*", None, "d", default=True)
        mine = R.Rule("/opt/firefox*/firefox*", "C1", "*", None, "m")
        for rules, ok, want in (([dflt], True, "allowed"), ([dflt], False, "finding"), ([dflt, mine], False, "allowed")):
            res = R.Result("libs")
            it = res.finding("C1", "anon", "x")
            held = res.apply_allow(rules, "/opt/firefox/firefox", exe_ok=ok)
            self.assertEqual(it.severity, want)
            self.assertEqual(bool(held), want == "finding")
        any_exe = R.Rule("*", "M1", "/snap/*", None, "s", default=True)
        res = R.Result("libs")
        it = res.finding("M1", "/snap/x/lib.so", "x")
        res.apply_allow([any_exe], "/usr/bin/x", exe_ok=False, object_ok=lambda p: False)
        self.assertEqual(it.severity, "finding")                     # a path OBJECT-GLOB: the object is checked
        self.assertTrue(all(r.default for r in R.allow_rules()))

    def test_default_gldispatch(self):
        """B7: the rule names the file (path or file name), and only the stub section."""
        obj = "/usr/lib/x86_64-linux-gnu/libGLdispatch.so.0.0.0"
        stub = ("libGLdispatch.so.0: code changed in memory at libGLdispatch.so.0 wtext glBegin: 16 bytes "
                "(...; file: ...)")
        self.assertTrue(self.default_allows("/usr/bin/glxgears", "M1", obj, stub))
        self.assertFalse(self.default_allows("/usr/bin/glxgears", "M1", obj, stub.replace("wtext", ".text")))


# ---------------------------------------------------------------- helpers of the checks
class Helpers(unittest.TestCase):
    def test_preload_entries(self):
        """B5: glibc blanks from `#` to the end of the line, then splits on space, tab, newline, ':'."""
        text = "# libgtk3-nocsd disabled, see ticket 42\n#/usr/lib/libgtk3-nocsd.so.0\n/lib/a.so:b.so\tc.so#x\n"
        self.assertEqual(L.preload_entries(text), ["/lib/a.so", "b.so", "c.so"])
        self.assertEqual(L.preload_entries("\n  # nothing\n"), [])

    def test_writable_by_other(self):
        def st(mode, uid=0, gid=0):
            return types.SimpleNamespace(st_mode=mode, st_uid=uid, st_gid=gid)
        tmp = st(0o41777)
        self.assertIsNone(L.writable_by_other(tmp, 1000, 1000))                 # files in it: sticky protects
        self.assertEqual(L.writable_by_other(tmp, 1000, 1000, sticky_ok=False), "every user")     # B12
        self.assertEqual(L.writable_by_other(st(0o100555, uid=1001), 1000, 1000, {1001: ("bob",)}),
                         "user bob")                                             # B13: the owner can chmod
        self.assertIsNone(L.writable_by_other(st(0o100555, uid=1000), 1000, 1000))


    def test_location(self):
        """libs 2: a name (/tmp/.mount_x, /snap/x) only softens a place that is otherwise fine."""
        D, F = 0o40755, 0o100644

        class Root:
            def __init__(self, files):
                self.files = files

            def stat(self, p):
                t = self.files.get(p.rstrip("/") or "/")
                return types.SimpleNamespace(st_mode=t[0], st_uid=t[1], st_gid=t[1], st_dev=t[2]) if t else None

            def users(self):
                return {0: ("root", 0, "/root"), 1000: ("u", 1000, "/home/u"), 1001: ("bob", 1001, "/home/bob")}
        r = Root({"/": (D, 0, 1), "/tmp": (0o41777, 0, 2), "/tmp/.mount_zz": (D, 1000, 2),
                  "/tmp/.mount_zz/evil.so": (F, 1000, 2), "/tmp/.mount_ok": (D, 1000, 9),
                  "/tmp/.mount_ok/a.so": (F, 1000, 9), "/tmp/.mount_bob": (D, 1001, 9),
                  "/tmp/.mount_bob/a.so": (F, 1001, 9), "/snap": (D, 0, 1), "/snap/x": (D, 0, 1),
                  "/snap/x/1": (D, 0, 3), "/snap/x/1/a.so": (F, 0, 3), "/snap/y": (D, 1000, 1),
                  "/snap/y/1": (D, 1000, 1), "/snap/y/1/a.so": (F, 1000, 1), "/usr": (D, 0, 1),
                  "/usr/lib": (D, 0, 1), "/usr/lib/a.so": (F, 0, 1), "/home": (D, 0, 1), "/home/u": (D, 1000, 1),
                  "/home/u/a.so": (F, 1000, 1)})
        self.assertEqual(L.location(r, 1000, "/tmp/.mount_zz/evil.so")[0], "finding")   # not a mount: a name
        self.assertEqual(L.location(r, 1000, "/tmp/.mount_ok/a.so"), ("note", "in an AppImage mount"))
        self.assertEqual(L.location(r, 0, "/tmp/.mount_ok/a.so")[0], "finding")         # root loads u's file
        self.assertEqual(L.location(r, 1000, "/tmp/.mount_bob/a.so"), ("finding", "/tmp/.mount_bob/a.so can be "
                                                                         "changed by user bob"))
        self.assertEqual(L.location(r, 1000, "/snap/x/1/a.so"), ("note", "in a snap"))
        self.assertEqual(L.location(r, 0, "/snap/y/1/a.so")[0], "finding")
        self.assertEqual(L.location(r, 1000, "/snap/y/1/a.so"), (None, None))     # not a mount: no snap note
        self.assertEqual(L.location(r, 1000, "/usr/lib/a.so"), (None, None))
        self.assertEqual(L.location(r, 1000, "/home/u/a.so"), ("note", "in the owner's home"))
        self.assertEqual(L.location(r, 1000, "/memfd:x")[0], "finding")

    def test_expand_dst(self):
        lb = L.Libs.__new__(L.Libs)
        lb.program = types.SimpleNamespace(path="/opt/app/bin/app")
        self.assertEqual(lb.expand_dst("/x/y.so"), ["/x/y.so"])
        self.assertEqual(lb.expand_dst("$ORIGIN/../lib/a.so"), ["/opt/app/bin/../lib/a.so"])
        self.assertEqual(lb.expand_dst("${ORIGIN}/a.so", "/o"), ["/o/a.so"])
        self.assertEqual(lb.expand_dst("/tmp/$LIB/a.so"), [f"/tmp/{v}/a.so" for v in L.DST_LIB])
        self.assertEqual(len(lb.expand_dst("/$LIB/$PLATFORM")), len(L.DST_LIB) * len(L.DST_PLATFORM))
        self.assertEqual(lb.expand_dst("/$UNKNOWN/a.so"), [])

    def test_runpath_entries(self):
        """libs 9 and 15: an empty RUNPATH entry is the current directory; $LIB is expanded."""
        lb = L.Libs.__new__(L.Libs)
        lb.res, lb.uid, lb.program = R.Result("libs"), 1000, None
        lb.res.check("L4", "")
        tmp = types.SimpleNamespace(st_mode=0o41777, st_uid=0, st_gid=0)
        root = types.SimpleNamespace(stat=lambda p: tmp if p.startswith("/tmp") else None)

        def obj(rp):
            return types.SimpleNamespace(path="/usr/lib/a.so", label="a.so",
                                         elf=types.SimpleNamespace(runpath=rp, rpath=None))
        for rp, bad in (("/usr/lib", False), ("", False), (":/usr/lib", True), ("/usr/lib:", True),
                        ("/a::/b", True), ("/var/$LIB", False), ("/tmp/$LIB", True), ("$ORIGIN/x", False)):
            lb.res.items.clear()
            self.assertEqual(lb._search_path_odd(obj(rp), root, {}), bad, rp)
        lb.res.items.clear()
        lb._search_path_odd(obj(":/usr/lib"), root, {})
        self.assertIn("current directory", lb.res.items[0].text)
        lb.res.items.clear()                    # libs r2 15: one finding per tag
        lb._search_path_odd(obj("/a::/b:"), root, {})
        self.assertEqual(len(lb.res.items), 1, lb.res.items)

    def test_rpath_ignored_with_runpath(self):
        """libs r2 6: with a RUNPATH (even an empty one) ld.so never searches the RPATH."""
        lb = L.Libs.__new__(L.Libs)
        lb.res, lb.uid, lb.program = R.Result("libs"), 1000, None
        lb.res.check("L4", "")
        root = types.SimpleNamespace(stat=lambda p: None)

        def obj(runpath, rpath):
            return types.SimpleNamespace(path="/usr/lib/a.so", label="a.so",
                                         elf=types.SimpleNamespace(runpath=runpath, rpath=rpath))
        for runpath, bad in (("/usr/lib", False), ("", False), (None, True)):
            lb.res.items.clear()
            self.assertEqual(lb._search_path_odd(obj(runpath, "/tmp"), root, {}), bad, runpath)
            self.assertEqual(any("RPATH /tmp" in i.text for i in lb.res.items), bad)

    def test_replacement_chroot_and_renamed(self):
        """core-py r5 15: L4's upgrade test strips a chrooted process's root prefix, and accepts an
        upgrade that renamed the file (a newer root-owned, packaged file with the same DT_SONAME in
        the same directory)."""
        if not os.path.exists(LIBZ):
            self.skipTest("no libz")
        with open(LIBZ, "rb") as f:
            soname = E.Elf(f.read()).soname
        with tmpdir() as tmp:
            os.makedirs(tmp + "/usr/lib")
            shutil.copy(LIBZ, tmp + "/usr/lib/libz.so.1.9.9")         # the upgrade, renamed
            uid = [0]

            class Root:
                prefix, reachable = "/srv/jail", True

                def path(self, p):
                    return tmp + p

                def stat(self, p):
                    try:
                        st = os.stat(tmp + p)
                    except OSError:
                        return None
                    return types.SimpleNamespace(st_mode=st.st_mode, st_ctime=st.st_ctime, st_uid=uid[0])
            dpkg = types.SimpleNamespace(available=True, trusted=True,
                                         owner=lambda p: "zlib1g" if p.startswith("/usr/lib/") else None)
            new = "/srv/jail/usr/lib/libz.so.1.9.9"
            self.assertEqual(L.replacement(Root(), dpkg, new, 0), "package")
            old = "/srv/jail/usr/lib/libz.so.1.2"
            self.assertIsNone(L.replacement(Root(), dpkg, old, 0))
            self.assertEqual(L.replacement(Root(), dpkg, old, 0, soname), "package")
            self.assertIsNone(L.replacement(Root(), dpkg, old, 0, "libother.so.1"))
            # libs r6 7: a database a user can change (a root of one's own) vouches for nothing
            dpkg.trusted = False
            self.assertEqual([L.replacement(Root(), dpkg, p, 0, soname) for p in (new, old)], [None, None])
            dpkg.trusted = True
            uid[0] = 1000                       # a user's file is no upgrade, renamed or in place (libs r6 7)
            self.assertEqual([L.replacement(Root(), dpkg, p, 0, soname) for p in (new, old)], [None, None])
            dpkg.available = False
            self.assertIsNone(L.replacement(Root(), dpkg, new, 0))

    def test_replacement_before_chroot(self):
        """A daemon that loaded its libraries and then chrooted (avahi-daemon into /etc/avahi): its
        root has neither the upgraded file nor a package database, the root it loaded from has both.
        A glibc or libexpat upgrade is then a note, not "replaced, and not by a package upgrade"."""
        with tmpdir() as tmp:
            os.makedirs(tmp + "/host/usr/lib")
            os.makedirs(tmp + "/jail")
            with open(tmp + "/host/usr/lib/libexpat.so.1.11.2", "w") as f:
                f.write("new")

            class Root:
                reachable, load_root = True, None

                def __init__(self, base, prefix=""):
                    self.base, self.prefix = base, prefix

                def path(self, p):
                    return self.base + p

                def stat(self, p):
                    try:
                        st = os.stat(self.base + p)
                    except OSError:
                        return None
                    return types.SimpleNamespace(st_mode=st.st_mode, st_ctime=st.st_ctime, st_uid=0)
            host, jail = Root(tmp + "/host"), Root(tmp + "/jail", "/etc/avahi")
            none = types.SimpleNamespace(available=False, trusted=False, owner=lambda p: None)
            pkgs = types.SimpleNamespace(available=True, trusted=True, owner=lambda p: "libexpat1")
            path = "/usr/lib/libexpat.so.1.11.2"
            with mock.patch.object(L.Dpkg, "of", lambda r: pkgs if r is host else none):
                self.assertIsNone(L.replacement(jail, none, path, 0))       # not chrooted: no other root
                jail.load_root = host
                self.assertEqual(L.replacement(jail, none, path, 0), "package")
                pkgs.owner = lambda p: None                                 # no package owns it there
                self.assertIsNone(L.replacement(jail, none, path, 0))

    def test_soname_maps_the_file(self):
        """libs r6 12: _soname() reads a regular file's SONAME without reading the file; a FIFO is not
        opened for reading (it would block)."""
        if not os.path.exists(LIBZ):
            self.skipTest("no libz")
        with open(LIBZ, "rb") as f:
            e = E.Elf(f.read())
        self.assertEqual(L._soname(LIBZ), (e.soname, [x for x in e.needed if x]))
        with tmpdir() as d:
            os.mkfifo(d + "/fifo")
            with open(d + "/short", "wb") as f:
                f.write(b"\x7fELF")
            self.assertEqual([L._soname(d + x) for x in ("/fifo", "/short", "/missing")], [(None, [])] * 3)

    def test_dpkg_database_trust(self):
        """libs r6 7: a package database in a directory a user owns (an unprivileged user namespace's
        root) is not trusted; the host's, when it has one, is."""
        with tmpdir() as d:
            os.makedirs(d + "/var/lib/dpkg/info")
            root = types.SimpleNamespace(reachable=True, path=lambda p: d + p,
                                         stat=lambda p: os.stat(d + p) if os.path.exists(d + p) else None)
            db = L.Dpkg(root)
            self.assertTrue(db.available)
            self.assertEqual(db.trusted, L._root_only(d + "/var/lib/dpkg/info"))
            if os.geteuid():
                self.assertFalse(db.trusted)
        if os.path.isdir("/var/lib/dpkg/info") and L._root_only("/var/lib/dpkg/info"):
            host = types.SimpleNamespace(reachable=True, path=lambda p: p,
                                         stat=lambda p: os.stat(p) if os.path.exists(p) else None)
            self.assertTrue(L.Dpkg(host).trusted)

    def test_loaded_bytes_short_copy(self):
        """core-py r5 2: a segment that runs past the bytes pmscan holds gives what is there, not zeros
        for the whole segment."""
        e = types.SimpleNamespace(data=b"A" * 100, size=100,
                                  loads=[types.SimpleNamespace(vaddr=0x1000, offset=0, filesz=200)])
        self.assertEqual(bytes(L.loaded_bytes(e, 0x1000 + 90, 20)), b"A" * 10 + b"\0" * 10)

    def test_md5_for_packages(self):
        """libs r2 7: the package hash is not a security use (FIPS-mode OpenSSL)."""
        h = L.md5()
        h.update(b"x")
        self.assertEqual(h.hexdigest(), "9dd4e461268c8034f5c8564e155c67a6")

    def test_same_file_and_dev(self):
        """libs 13: the device counts; on an overlay mount only the inode can be compared."""
        self.assertEqual(L.parse_dev("08:02"), (8, 2))
        self.assertEqual(L.parse_dev("103:0a"), (0x103, 10))
        self.assertIsNone(L.parse_dev("?"))
        lb = L.Libs.__new__(L.Libs)
        from pmscan import process as P
        fstypes = {(0, 50): "overlay", (0, 40): "btrfs", (0, 41): "tmpfs"}
        lb.proc = types.SimpleNamespace(root=types.SimpleNamespace(
            same_file=lambda st, dev, ino: P.same_file(st, dev, ino, fstypes)))
        st = types.SimpleNamespace(st_ino=7, st_dev=os.makedev(8, 2))
        self.assertTrue(lb.same_file(st, "08:02", 7))
        self.assertFalse(lb.same_file(st, "08:02", 8))
        self.assertFalse(lb.same_file(st, "00:2a", 7))              # another file system's inode 7
        self.assertTrue(lb.same_file(types.SimpleNamespace(st_ino=7, st_dev=os.makedev(0, 50)), "08:02", 7))
        self.assertFalse(lb.same_file(None, "08:02", 7))
        self.assertTrue(lb.same_file(types.SimpleNamespace(st_ino=7, st_dev=os.makedev(0, 77)), "00:28", 7))  # btrfs
        self.assertFalse(lb.same_file(types.SimpleNamespace(st_ino=7, st_dev=os.makedev(0, 77)), "00:29", 7))  # tmpfs

    def test_lm_names(self):
        """libs r2 2: a link_map name counts for matching only when it names the mapped file."""
        lb = L.Libs.__new__(L.Libs)
        lb._lm_names = {}
        lb.proc = types.SimpleNamespace(pid=os.getpid(), root=types.SimpleNamespace(
            stat_loaded=lambda *a: None, same_file=lambda st, dev, ino: st is not None and st.st_ino == ino,
            is_host=False))
        o = types.SimpleNamespace(name="libz.so.1.3", elf=types.SimpleNamespace(soname="libz.so.1"), memfd=False,
                                  dev="08:02", ino=7)
        self.assertEqual(lb.lm_names(o, "libz.so.1"), {"libz.so.1"})
        self.assertEqual(lb.lm_names(o, "/usr/lib/libz.so.1"), {"/usr/lib/libz.so.1", "libz.so.1"})
        for name in (None, "", "libm.so.6", "/usr/lib/libm.so.6", "./libm.so.6"):
            self.assertEqual(lb.lm_names(o, name), set(), name)
        lb.proc.root.stat_loaded = lambda *a: types.SimpleNamespace(st_ino=7, st_dev=os.makedev(8, 2))
        self.assertEqual(lb.lm_names(o, "/x/libz.so"), {"/x/libz.so", "libz.so"})     # a symlink to the file

    def test_symbol_definitions(self):
        """libs r4 14: one definition is kept as an int, several as a set; M6 builds its any-object
        view per name."""
        lb = L.Libs.__new__(L.Libs)
        lb._every = {}
        e1, e2 = object(), object()
        # core-py r6 3: one table per Elf, with link-time values; two mappings of e2 share it
        lb.objs = [types.SimpleNamespace(elf=e, bias=b) for e, b in ((e1, 0), (e2, 0x1000), (e2, 0x5000), (None, 0))]
        lb.got_rules = L.GotRules({id(e1): {"f": 0x10, "g": frozenset({0x20, 0x30})}, id(e2): {"f": 0x40}}, {}, {},
                                  set())
        self.assertEqual([L.Libs.defines(lb.defs_of(lb.objs[0]), n, v) for n, v in
                          (("f", 0x10), ("f", 0x11), ("g", 0x30), ("g", 0x10), ("h", 0x10))],
                         [True, False, True, False, False])
        self.assertIs(lb.defs_of(lb.objs[1]), lb.defs_of(lb.objs[2]))
        self.assertEqual([lb.defined_anywhere("f", v) for v in (0x10, 0x1040, 0x5040, 0x40, 0x20)],
                         [True, True, True, False, False])
        self.assertEqual(lb._every, {"f": {0x10, 0x1040, 0x5040}})

    def test_file_bytes_passive_shmem(self):
        """F2 r5 note (b): with --passive, a shared-memory file is read from its page cache only, never
        through the file (that would swap its pages back in)."""
        lb = L.Libs.__new__(L.Libs)
        opened = []
        lb.proc = types.SimpleNamespace(passive=True, mapped_file=lambda v: opened.append(v))
        v = types.SimpleNamespace(start=0x1000, shmem=True)
        real = L.read_file_cache
        try:
            L.read_file_cache = lambda proc, at, lo, hi: (b"\x7fELF"[:hi - lo], at == 0x1000 and lo == 0)
            self.assertEqual(lb.file_bytes(v, 0, 4), b"\x7fELF")
            self.assertIsNone(lb.file_bytes(v, 4096, 4))       # not all in the page cache
        finally:
            L.read_file_cache = real
        self.assertEqual(opened, [])
        lb.proc.passive = False
        self.assertIsNone(lb.file_bytes(v, 0, 4))
        self.assertEqual(opened, [v])

    def test_thread_regs(self):
        """libs 10: an unreadable thread list is None, not 'no threads'."""
        self.assertIsNone(L.thread_regs(2 ** 22 + 12345))
        regs = L.thread_regs(os.getpid())
        self.assertTrue(regs and all(t[1] in ("ok", "running", "unreadable") for t in regs))

    def test_io_uring_worker(self):
        """An io_uring SQPOLL thread (VS Code's cpptools has them) runs no user code, and its registers
        read as 0: C4 must skip it (state 'worker'), not report its stack as not checked."""
        code = ("import ctypes, time\n"
                "libc = ctypes.CDLL(None, use_errno=True)\n"
                "p = ctypes.create_string_buffer(120)\n"
                "ctypes.c_uint32.from_buffer(p, 8).value = 2       # IORING_SETUP_SQPOLL\n"
                "ctypes.c_uint32.from_buffer(p, 16).value = 60000  # sq_thread_idle, ms\n"
                "print(libc.syscall(425, 4, p), flush=True)         # io_uring_setup\n"
                "time.sleep(30)\n")
        p = subprocess.Popen([sys.executable, "-I", "-c", code], stdout=subprocess.PIPE)
        try:
            if int(p.stdout.readline() or -1) < 0:
                self.skipTest("io_uring with SQPOLL refused here")
            for _ in range(50):
                regs = L.thread_regs(p.pid)
                if any(t[1] == "worker" for t in regs):
                    break
                time.sleep(0.05)
            self.assertEqual(sorted(t[1] for t in regs), ["ok", "worker"], regs)
        finally:
            p.kill()
            p.wait()
            p.stdout.close()

    def test_unneeded(self):
        """libs 16: names match whole, and only root-owned places count."""
        out = L._unneeded({"/tmp/python3/x.so", "/usr/lib/x86_64-linux-gnu/libssl_hook.so", "/tmp/libc.so.6",
                           "/opt/x/libc.so.6x"})
        self.assertEqual(len(out), 4, out)
        with self.subTest("a root-owned library"):
            if not os.path.exists(LIBZ):
                self.skipTest("no libz")                # libs r4 13: not a silent pass
            self.assertEqual(L._unneeded({LIBZ}), [])

    def test_dpkg_diversions(self):
        """libs 34: the file at a diverted path is the diverting package's."""
        with tmpdir() as d:
            os.makedirs(d + "/var/lib/dpkg/info")
            for pkg, h in (("orig", "aaa"), ("nvidia:amd64", "bbb")):
                with open(f"{d}/var/lib/dpkg/info/{pkg}.md5sums", "w") as f:
                    f.write(f"{h}  usr/lib/libGL.so.1\n")
            with open(d + "/var/lib/dpkg/diversions", "w") as f:
                f.write("/usr/lib/libGL.so.1\n/usr/lib/libGL.so.1.distrib\nnvidia\n")
            root = types.SimpleNamespace(reachable=True, path=lambda p: d + p)
            db = L.Dpkg(root)
            self.assertEqual((db.md5("/usr/lib/libGL.so.1"), db.md5("/usr/lib/libGL.so.1.distrib")), ("bbb", "aaa"))


# ---------------------------------------------------------------- live processes (emulator)
@contextlib.contextmanager
def tmpdir():
    """A temporary directory by its real path: pmscan names files by the path the kernel gives (no
    symlinks), so a TMPDIR that is a symlink must not make the tests compare two names of one file."""
    with tempfile.TemporaryDirectory() as tmp:
        yield os.path.realpath(tmp)


def libs_json(pid, *extra):
    from pmscan import cli
    from emu import EmuTransport
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cli.main(["libs", str(pid), "--json", *extra], kernel=K.Kernel(EmuTransport()))
    return rc, json.loads(buf.getvalue())


@contextlib.contextmanager
def child(argv, may_fail=False, **kw):
    """A child process that prints 'ready PID' when set up (Yama: only children can be read).
    A child that does not start fails the test (libs r4 12: a crashing victim is a regression);
    the test is skipped only when the program is missing, or with @may_fail (a tool such as
    unshare that the host may not allow)."""
    kw.setdefault("env", ENV)
    if not os.path.exists(argv[0]):
        raise unittest.SkipTest(f"no {argv[0]}")
    p = subprocess.Popen(argv, stdout=subprocess.PIPE, **kw)
    try:
        line = p.stdout.readline().split()
        if len(line) < 2 or line[0] != b"ready":
            try:
                status = p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                status = "still running"
            if may_fail:
                raise unittest.SkipTest(f"{argv[0]} did not start (exit status {status})")
            raise AssertionError(f"{' '.join(map(str, argv))} did not start: exit status {status}, output {line!r}")
        time.sleep(0.2)
        yield int(line[1])
    finally:
        p.kill()
        p.wait()
        p.stdout.close()


def l4(d):
    """Has the run an L4 finding (the checkout under /tmp, say)? Then the exit status is 1."""
    return any(i["id"] == "L4" for i in d["findings"])


READY_PY = ("import ctypes,mmap,os,sys,time\nlibc=ctypes.CDLL(None)\n"
            "libc.mprotect.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]\n"
            "def addr(m): return ctypes.addressof(ctypes.c_char.from_buffer(m))\n"
            "def ready():\n print('ready',os.getpid(),flush=True)\n time.sleep(60)\n")


def ids(d, sev="findings"):
    """(id, text) of the items of @sev, without L4: where the checkout lives (/tmp, a home) is not
    what these tests are about."""
    return [(i["id"], i.get("text") or i.get("reason")) for i in d[sev] if i["id"] != "L4"]


def shifted_dynamic():
    """A library whose PT_DYNAMIC p_vaddr is not its p_offset: mapped whole as data, the bytes at its
    link-time address are something else (libc's are equal on some builds, libm's rarely)."""
    import glob
    cands = ["/usr/lib/x86_64-linux-gnu/libm.so.6", "/lib64/libm.so.6", "/usr/lib/libm.so.6"]
    for d in ("/usr/lib/x86_64-linux-gnu", "/usr/lib64", "/usr/lib"):
        cands += sorted(glob.glob(d + "/lib*.so.*"))[:300]
    for p in cands:
        try:
            with open(p, "rb") as f:
                e = E.Elf(f.read())
        except OSError:
            continue
        d = e.phdr(E.PT_DYNAMIC) if e.ok else None
        if d is not None and d.vaddr != d.offset and d.vaddr + d.filesz <= len(e.data):
            return p
    return None


def build(tmp, name, src, *flags):
    """Compile C source @src into @tmp/@name with cc and @flags; skip the test when that cannot be done
    (no compiler, no 32-bit C library)."""
    cc = shutil.which("cc")
    if not cc:
        raise unittest.SkipTest("no C compiler")
    with open(f"{tmp}/{name}.c", "w") as f:
        f.write(src)
    r = subprocess.run([cc, "-o", f"{tmp}/{name}", f"{tmp}/{name}.c", *flags], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
    if r.returncode:
        raise unittest.SkipTest(f"cc {' '.join(flags)} failed")
    return f"{tmp}/{name}"


# calls pause() from anonymous code, so a return address into it is on the stack
ANON_CALL_C = r"""#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
int main(void) {
    unsigned char *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0), *q = p;
#if defined(__x86_64__)
    uint64_t a = (uint64_t)(uintptr_t)&pause;
    *q++ = 0x48; *q++ = 0xb8; memcpy(q, &a, 8); q += 8;     /* mov rax, imm64 */
    *q++ = 0x48; *q++ = 0x83; *q++ = 0xec; *q++ = 0x08;     /* sub rsp, 8 */
#else
    uint32_t a = (uint32_t)(uintptr_t)&pause;
    *q++ = 0xb8; memcpy(q, &a, 4); q += 4;                  /* mov eax, imm32 */
#endif
    *q++ = 0xff; *q++ = 0xd0;                               /* call *ax */
    *q++ = 0xeb; *q = (unsigned char)-(q - p + 1);          /* jmp p */
    mprotect(p, 4096, PROT_READ | PROT_EXEC);
    printf("ready %d\n", getpid());
    fflush(stdout);
    ((void (*)(void))p)();
    return 0;
}
"""


# a program that needs libm (and libc)
COS_PROG_C = ("#include <math.h>\n#include <stdio.h>\n#include <unistd.h>\nvolatile double x = 1.0;\n"
              "int main(void){printf(\"ready %d %f\\n\", getpid(), cos(x));fflush(stdout);pause();}\n")


def wipe_c(var):
    """C source of a library that blanks the name of environment variable @var (its first two bytes)
    as it is loaded."""
    return ("#include <stdlib.h>\n#include <string.h>\n__attribute__((constructor)) static void wipe(void) {\n"
            f"  char *p = getenv(\"{var}\");\n  if (p) memset(p - strlen(\"{var}=\"), 'X', 2);\n}}\n")


def wipe_value_c(var, ch):
    """C source of a library that overwrites the value of environment variable @var with byte @ch
    (0: LD_LIBRARY_PATH= is left) as it is loaded."""
    return ("#include <stdlib.h>\n#include <string.h>\n__attribute__((constructor)) static void wipe(void) {\n"
            f"  char *p = getenv(\"{var}\");\n  if (p) memset(p, {ch}, strlen(p));\n}}\n")


# a process title: argv[1] = N writes one string from argv[0] over the arguments and N bytes of the
# environment (0: all of its first item), up to a NUL (Chromium's titles hold '='); "first" only
# writes a NUL over the first byte of the environment block
TITLE_C = r"""#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
extern char **environ;
int main(int argc, char **argv) {
    if (!strcmp(argv[1], "first")) {
        environ[0][0] = 0;
    } else {
        char *s = argv[0], *aend = argv[argc - 1] + strlen(argv[argc - 1]) + 1;
        size_t k = strtoul(argv[1], 0, 10), n;
        const char *pat = "--lang=en-US ";
        if (!k)
            k = strlen(environ[0]);
        n = (size_t)(aend - s) + k;
        for (size_t i = 0; i < n; i++)
            s[i] = pat[i % 13];
        s[n] = 0;
    }
    printf("ready %d\n", getpid());
    fflush(stdout);
    pause();
}
"""


def interp(path):
    with open(path, "rb") as f:
        return E.Elf(f.read()).interp


@unittest.skipUnless(os.path.exists(VICTIM), f"no {VICTIM}: run make -C tests (or set PMSCAN_TEST_BUILD) first")
class Live(unittest.TestCase):
    def test_hand_mapped_library(self):
        """B2: a library mapped by hand is in no link_map: no M4 comparison at link-time addresses."""
        if not os.path.exists(LIBZ):
            self.skipTest("no libz")
        with child([VICTIM, "manual", LIBZ]) as pid:
            rc, d = libs_json(pid)
        self.assertEqual(rc, 1)
        self.assertEqual(sorted(i for i, _ in ids(d)), ["C2", "L2"], ids(d))
        z = next(o for o in d["objects"] if o["name"].startswith("libz"))
        self.assertEqual((z["kind"], z["via"], z["in_link_map"]), ("extra", "not in link_map", False))
        self.assertLessEqual(z["end"] - z["base"], 4096)        # its own VMAs, not the span of its headers

    def test_file_mapped_to_read(self):
        """B2: an ELF file mapped read-only (as linkers and debuggers do) is data, never compared."""
        lib = shifted_dynamic()
        if lib is None:
            self.skipTest("no library whose .dynamic has a link-time address other than its file offset")
        code = ("import mmap,os,sys,time\nf=open(sys.argv[1],'rb')\nm=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)"
                "\nm[0:1]\nprint('ready',os.getpid(),flush=True)\ntime.sleep(60)\n")
        with child([sys.executable, "-I", "-c", code, lib]) as pid:
            rc, d = libs_json(pid)
        self.assertFalse([x for x in ids(d) if x[0] in ("M4", "M2", "M3", "M6")], ids(d))
        self.assertIn(rc, (0, 3), ids(d))

    def test_dlmopen_namespace(self):
        """B1: a second namespace with its own libc gives no M2 findings and no L1 confusion."""
        code = ("import ctypes,os,time\nlibc=ctypes.CDLL(None)\nlibc.dlmopen.restype=ctypes.c_void_p\n"
                "libc.dlmopen.argtypes=[ctypes.c_long,ctypes.c_char_p,ctypes.c_int]\n"
                "assert libc.dlmopen(-1,b'libz.so.1',2)\nprint('ready',os.getpid(),flush=True)\ntime.sleep(60)\n")
        with child([sys.executable, "-I", "-c", code]) as pid:
            rc, d = libs_json(pid)
        self.assertFalse([x for x in ids(d) if x[0] in ("M2", "L2")], ids(d))
        z = [o for o in d["objects"] if o["name"] == "libz.so.1"]
        self.assertIn("dlmopen", [o["via"] for o in z])
        libcs = [o for o in d["objects"] if o["name"] == "libc.so.6"]
        self.assertEqual(sorted(o["kind"] for o in libcs), ["extra-dep", "needed"])

    def test_loader_preload(self):
        """B11: `ld.so --preload LIB PROGRAM` names its preload on the command line."""
        ld = interp(VICTIM)
        if not ld or not os.path.exists(ld):
            self.skipTest("no loader")
        with child([ld, "--preload", "libz.so.1", VICTIM, "clean"]) as pid:
            rc, d = libs_json(pid)
        l3 = [t for i, t in ids(d) if i == "L3"]
        self.assertEqual(len(l3), 1, l3)
        self.assertIn("ld.so --preload libz.so.1", l3[0])
        self.assertNotIn("wiped", l3[0])
        z = next(o for o in d["objects"] if o["name"] == "libz.so.1")
        self.assertEqual((z["kind"], z["via"]), ("preload", "ld.so --preload"))

    def test_internal_error_is_not_checked(self):
        """W3: an exception inside a check is a not_checked item, not a traceback."""
        real = L.Libs.check_C3

        def boom(self):
            raise struct_error("bad")
        struct_error = type("error", (Exception,), {})
        L.Libs.check_C3 = boom
        try:
            with child([VICTIM, "clean"]) as pid:
                rc, d = libs_json(pid)
        finally:
            L.Libs.check_C3 = real
        self.assertIn(("C3", "internal error: error: bad"), ids(d, "not_checked"))
        self.assertEqual(rc, 3 if not d["findings"] else 1)

    def test_text_output_plurals(self):
        """The vDSO mode changes 1 byte in 1 place: the counts read in the singular."""
        from pmscan import cli
        from emu import EmuTransport
        with child([VICTIM, "vdso"]) as pid:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                cli.main(["libs", str(pid), "-v"], kernel=K.Kernel(EmuTransport()))
        out = buf.getvalue()
        self.assertIn("1 byte in 1 place", out)
        for bad in (" 1 threads", " 1 objects", " 1 bytes", " 1 places", "(S0 ", "symbol(s)"):
            self.assertNotIn(bad, out)
        self.assertIn("C4 threads", out)
        self.assertRegex(out, r"DT_NEEDED closure 2 \(\+ loader, vDSO\)")      # docs r2 2: what it leaves out

    def test_tamper_modes(self):
        """Each tamper mode of the victim gives its check's finding, and nothing else (L4 aside)."""
        want = {"patch": {"M1"}, "patch-same": set(), "gothijack": {"M2", "C1"}, "gotsame": {"M2"},
                "gotself": {"M2"}, "relro": {"M6", "C1"}, "initarray": {"M3", "M6", "C1"}, "vdso": {"M1"},
                "unlink": {"L2"}, "dangling": {"L2"}, "elf-anon": {"C1", "C3"}, "anon-thread": {"C1", "C4"}}
        for mode, ids_ in want.items():
            with self.subTest(mode=mode), child([VICTIM, mode]) as pid:
                rc, d = libs_json(pid)
                self.assertEqual({i for i, _ in ids(d)}, ids_, ids(d))
                self.assertEqual(rc, 1 if ids_ or l4(d) else 0, ids(d))
        with child([VICTIM, "memfd-exec"]) as pid:
            rc, d = libs_json(pid)
        self.assertTrue(any("memfd" in i["text"] for i in d["findings"] if i["id"] == "L4"), d["findings"])

    def test_data_mapping_written(self):
        """libs 7: an ELF file mapped as data and written (a private copy) is data: no M1."""
        if not os.path.exists(LIBZ):
            self.skipTest("no libz")
        code = (READY_PY + "f=open(sys.argv[1],'rb')\nm=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_COPY)\n"
                "m[0x200]=0x41\nready()\n")
        with child([sys.executable, "-I", "-c", code, LIBZ]) as pid:
            rc, d = libs_json(pid)
        self.assertFalse([x for x in ids(d) if x[0] in ("M1", "M4", "M2", "M3", "M6")], ids(d))

    def test_patched_second_mapping(self):
        """libs 4: a library's code mapped again privately and patched is compared with the file."""
        if not os.path.exists(LIBZ):
            self.skipTest("no libz")
        code = (READY_PY + "z=ctypes.CDLL(sys.argv[1])\nf=open(sys.argv[1],'rb')\n"
                "m=mmap.mmap(f.fileno(),4096,flags=mmap.MAP_PRIVATE,prot=mmap.PROT_READ|mmap.PROT_WRITE,offset=0x3000)\n"
                "m[0x100:0x140]=b'\\xcc'*64\nassert libc.mprotect(addr(m),4096,5)==0\nready()\n")
        with child([sys.executable, "-I", "-c", code, LIBZ]) as pid:
            rc, d = libs_json(pid)
        c2 = [t for i, t in ids(d) if i == "C2"]
        self.assertTrue(any("its code differs from the file: 64 bytes" in t for t in c2), ids(d))
        self.assertEqual(rc, 1)

    def test_shared_memory_code(self):
        """libs 3: W^X double mapping of a memfd that holds no ELF file is anonymous code (R4)."""
        code = (READY_PY + "[ctypes.CDLL(x) for x in sys.argv[1:]]\nfd=os.memfd_create('doublemapper')\n"
                "os.write(fd,b'\\xc3'*4096)\n"
                "a=mmap.mmap(fd,4096,flags=mmap.MAP_SHARED,prot=mmap.PROT_READ|mmap.PROT_WRITE)\n"
                "b=mmap.mmap(fd,4096,flags=mmap.MAP_SHARED,prot=mmap.PROT_READ|mmap.PROT_EXEC)\nready()\n")
        with child([sys.executable, "-I", "-c", code]) as pid:
            rc, d = libs_json(pid)
        c2 = [t for i, t in ids(d) if i == "C2"]
        self.assertTrue(c2 and all("not an ELF file: code that came from no file" in t for t in c2), ids(d))
        self.assertFalse([t for t in c2 if "(deleted)" in t], c2)     # docs r2 12: named as the object table does
        with self.subTest("with a JIT engine"):
            if LIBORC is None:
                self.skipTest("no liborc")
            with child([sys.executable, "-I", "-c", code, LIBORC]) as pid:
                rc, d = libs_json(pid)
            self.assertFalse([t for i, t in ids(d) if i == "C2"], ids(d))
            self.assertTrue(any("doublemapper" in n["text"] and "JIT engine" in n["text"] for n in d["notes"]))
            # libs r2 4: any process can load an engine itself; the texts say when it came with dlopen()
            self.assertTrue(any("loaded with dlopen(), not at start-up" in n["text"] for n in d["notes"]),
                            d["notes"])

    def test_jit_engine_by_name_only(self):
        """libs 12: a library merely named like a JIT engine, outside root's places, is not one."""
        if LIBORC is None:
            self.skipTest("no liborc")
        code = (READY_PY + "ctypes.CDLL(sys.argv[1])\n"
                "m=mmap.mmap(-1,4096,flags=mmap.MAP_PRIVATE,prot=mmap.PROT_READ|mmap.PROT_WRITE|mmap.PROT_EXEC)\n"
                "m[0]=0xc3\nready()\n")
        with child([sys.executable, "-I", "-c", code, LIBORC]) as pid:
            rc, d = libs_json(pid)
        self.assertFalse([x for x in ids(d) if x[0] == "C1"], ids(d))
        with tmpdir() as tmp:
            fake = os.path.join(tmp, os.path.basename(LIBORC))
            with open(LIBORC, "rb") as f, open(fake, "wb") as g:
                g.write(f.read())
            with child([sys.executable, "-I", "-c", code, fake]) as pid:
                rc, d = libs_json(pid)
        self.assertTrue([x for x in ids(d) if x[0] == "C1"], ids(d))
        self.assertTrue(any("named like a JIT engine" in n["text"] for n in d["notes"]), d["notes"])

    def test_ld_so_program_is_not_pt_interp(self):
        """libs 8: `ld.so PROGRAM` does not use PT_INTERP, so another loader is not compared with it."""
        ld = interp(VICTIM)
        if not ld or not os.path.exists(ld):
            self.skipTest("no loader")
        with tmpdir() as tmp:
            copy = os.path.join(tmp, "ld-copy.so")
            with open(ld, "rb") as f, open(copy, "wb") as g:
                g.write(f.read())
            os.chmod(copy, 0o755)
            with child([copy, VICTIM, "clean"]) as pid:
                rc, d = libs_json(pid)
        self.assertFalse([i for i in d["findings"] if "PT_INTERP" in i["text"]], d["findings"])

    def test_untrusted_program_path(self):
        """libs 1: a program at a default rule's path in a mount namespace of one's own gets nothing."""
        with tmpdir() as tmp:
            sh = (f"mount -t tmpfs none /opt && mkdir /opt/firefox && cp {VICTIM} /opt/firefox/firefox && "
                  "exec /opt/firefox/firefox anon-thread")
            unshare = shutil.which("unshare") or "unshare"
            with child([unshare, "-Urm", "sh", "-c", sh], may_fail=True, stderr=subprocess.DEVNULL, cwd=tmp) as pid:
                rc, d = libs_json(pid)
        self.assertEqual(sorted({i for i, _ in ids(d)}), ["C1", "C4"], ids(d))
        self.assertFalse(d["allowed"])
        self.assertTrue(any("default allow rule" in n["text"] for n in d["notes"]), d["notes"])
        self.assertEqual(rc, 1)

    def test_thread_list_not_readable(self):
        """libs 10: no thread list is not checked, not 'ok, 0 threads'."""
        real = L.thread_regs
        L.thread_regs = lambda pid: None
        try:
            with child([VICTIM, "clean"]) as pid:
                rc, d = libs_json(pid)
        finally:
            L.thread_regs = real
        self.assertTrue([r for i, r in ids(d, "not_checked") if i == "C4"], ids(d, "not_checked"))
        self.assertEqual(rc, 1 if l4(d) else 3)

    def test_auxv_missing(self):
        """libs 11: M5 cannot check the entry point without AT_ENTRY."""
        from emu import EmuTransport
        from pmscan.process import Process
        with child([VICTIM, "clean"]) as pid:
            proc = Process(K.Kernel(EmuTransport()), pid)
            try:
                lb = L.Libs(proc)
                del proc.info.auxv["AT_ENTRY"]
                lb.check_M5()
            finally:
                proc.close()
        self.assertTrue(any("AT_ENTRY" in i.text for i in lb.res.unchecked), lb.res.items)

    def test_auxv_base_doubted(self):
        """F2 r3 (core-py 4): AT_BASE that is not the program's loader (a rewritten auxv) is an M5 finding."""
        from emu import EmuTransport
        from pmscan.process import Process
        with child([VICTIM, "clean"]) as pid:
            proc = Process(K.Kernel(EmuTransport()), pid)
            try:
                lb = L.Libs(proc)
                lb.check_M5()
                self.assertFalse(lb.res.findings, lb.res.items)
                lb.objs.auxv_doubt = "AT_BASE 0x1000 is the base of libc.so.6, not of the program's loader"
                lb.check_M5()
            finally:
                proc.close()
        self.assertTrue(any("auxiliary vector was rewritten" in i.text for i in lb.res.findings), lb.res.items)

    def test_library_found_by_another_name(self):
        """libs 5 and 6: DT_NEEDED libbar.so reaches libbar.so.1 (no SONAME) through a symlink."""
        cc = shutil.which("cc")
        if not cc:
            self.skipTest("no C compiler")
        with tmpdir() as tmp:
            with open(tmp + "/bar.c", "w") as f:
                f.write("int bar(void){return 1;}\n")
            with open(tmp + "/m.c", "w") as f:
                f.write("#include <stdio.h>\n#include <unistd.h>\nint bar(void);\n"
                        "int main(){printf(\"ready %d\\n\",getpid());fflush(stdout);bar();pause();}\n")
            subprocess.run([cc, "-shared", "-fPIC", "-o", tmp + "/libbar.so.1", tmp + "/bar.c"], check=True)
            os.symlink("libbar.so.1", tmp + "/libbar.so")
            subprocess.run([cc, "-o", tmp + "/m", tmp + "/m.c", "-L" + tmp, "-lbar", "-Wl,-rpath," + tmp],
                           check=True)
            with child([tmp + "/m"]) as pid:
                rc, d = libs_json(pid)
        self.assertEqual(ids(d), [])
        bar = next(o for o in d["objects"] if o["name"] == "libbar.so.1")
        self.assertEqual((bar["kind"], bar["via"]), ("needed", "m"))
        self.assertFalse([n for n in d["notes"] if "not mapped" in n["text"]], d["notes"])

    def test_stack_scan_32bit(self):
        """libs r2 1: a 32-bit process pushes 4-byte return addresses."""
        with tmpdir() as tmp:
            for flags in (("-m32",), ()):
                with self.subTest(flags=flags):
                    prog = build(tmp, "anoncall" + "".join(flags), ANON_CALL_C, *flags)
                    with child([prog]) as pid:
                        rc, d = libs_json(pid)
                    c4 = [t for i, t in ids(d) if i == "C4"]
                    self.assertTrue(any("return address into anonymous memory" in t for t in c4), ids(d))

    def test_preload_renamed_after_needed_library(self):
        """libs r2 2: a preload that wipes LD_PRELOAD and renames its link_map entry after a library the
        program needs (a bare name, or the path of the real one) is still a hidden preload, and L2 says
        the name is not its file's."""
        with tmpdir() as tmp:
            prog = build(tmp, "prog", "#include <math.h>\n#include <stdio.h>\n#include <unistd.h>\n"
                         "volatile double x = 1.0;\nint main(void){printf(\"ready %d %f\\n\", getpid(), cos(x));"
                         "fflush(stdout);pause();}\n", "-lm")
            evil = build(tmp, "evil.so", "#define _GNU_SOURCE\n#include <dlfcn.h>\n#include <link.h>\n"
                         "#include <stdlib.h>\n#include <string.h>\nextern char **environ;\n"
                         "static char fake[256];\n__attribute__((constructor)) static void init(void) {\n"
                         "  for (char **e = environ; *e; e++) if (!strncmp(*e, \"LD_PRELOAD=\", 11)) memset(*e, 'X', 2);\n"
                         "  Dl_info di; struct link_map *lm;\n"
                         "  dladdr1((void *)init, &di, (void **)&lm, RTLD_DL_LINKMAP);\n"
                         "  strncpy(fake, getenv(\"EVIL_NAME\"), 255); lm->l_name = fake;\n}\n",
                         "-shared", "-fPIC")
            libm = next((p for p in ("/usr/lib/x86_64-linux-gnu/libm.so.6", "/lib64/libm.so.6", "/usr/lib/libm.so.6")
                         if os.path.exists(p)), "/usr/lib/libm.so.6")
            for name in ("libm.so.6", "", libm):
                with self.subTest(name=name):
                    with child([prog], env=dict(ENV, LD_PRELOAD=evil, EVIL_NAME=name)) as pid:
                        rc, d = libs_json(pid)
                    found = ids(d)
                    self.assertTrue([t for i, t in found if i == "L3" and "wiped its traces" in t], found)
                    self.assertTrue([t for i, t in found if i == "L2" and "link_map" in t], found)
                    e = next(o for o in d["objects"] if o["name"] == "evil.so")
                    self.assertEqual((e["kind"], e["via"]), ("preload", "(hidden)"))

    def test_thread_in_hand_mapped_file(self):
        """libs r2 3 and 9: a thread running in a file mapped by hand is no JIT thread for the default
        rules; a writable and executable file of no object is reported once (C2), and one of an
        object's file is C1 with its address."""
        code = (READY_PY + "import threading\nd=sys.argv[1]\n"
                "open(d+'/code.bin','wb').write(b'\\xb8\\x22\\0\\0\\0\\x0f\\x05\\xeb\\xf7'+b'\\x90'*4087)\n"
                "f=open(d+'/code.bin','rb')\n"
                "m=mmap.mmap(f.fileno(),4096,flags=mmap.MAP_PRIVATE,prot=mmap.PROT_READ|mmap.PROT_WRITE)\n"
                "assert libc.mprotect(addr(m),4096,7)==0\n"
                "fn=ctypes.CFUNCTYPE(None)(addr(m))\nthreading.Thread(target=fn,daemon=True).start()\n"
                "time.sleep(0.2)\nready()\n")
        with tmpdir() as tmp:
            with child([sys.executable, "-I", "-c", code, tmp]) as pid:
                rc, d = libs_json(pid)
        c4 = [i for i in d["findings"] if i["id"] == "C4"]
        # on tmpfs the file is shared memory with code (R4), elsewhere a file mapped by hand: both C2
        self.assertTrue(c4 and all("code.bin" in i["text"] and not i["text"].endswith(").") for i in c4), ids(d))
        self.assertEqual([i for i, _ in ids(d) if i in ("C1", "C2")], ["C2"], ids(d))
        res = R.Result("libs")
        for i in c4:
            res.check("C4", "")
            res.finding("C4", i["object"], i["text"])
        res.apply_allow(R.allow_rules(), "/usr/lib/firefox/firefox")
        self.assertFalse(res.allowed)
        with self.subTest("a library mapped writable and executable a second time"):
            if not os.path.exists(LIBZ):
                self.skipTest("no libz")
            code = (READY_PY + "z=ctypes.CDLL(sys.argv[1])\nf=open(sys.argv[1],'rb')\n"
                    "m=mmap.mmap(f.fileno(),4096,flags=mmap.MAP_PRIVATE,prot=mmap.PROT_READ|mmap.PROT_WRITE,"
                    "offset=0x3000)\nassert libc.mprotect(addr(m),4096,7)==0\nready()\n")
            with child([sys.executable, "-I", "-c", code, LIBZ]) as pid:
                rc, d = libs_json(pid)
            c1 = [i for i in d["findings"] if i["id"] == "C1"]
            self.assertTrue(c1 and all(i["where"].startswith("0x") for i in c1), d["findings"])

    def test_thread_in_hand_mapped_code_of_an_object(self):
        """libs r3 2 and 4: a thread in code mapped by hand from a file that also has an object (its
        ELF header mapped read-only elsewhere, in no link_map) is C4; the writable and executable
        mapping is C2's alone, not C1 as well."""
        if not os.path.exists(LIBZ):
            self.skipTest("no libz")
        code = (READY_PY + "import shutil,threading\np=sys.argv[1]+'/split.so'\nshutil.copy(sys.argv[2],p)\n"
                "g=open(p,'r+b')\ng.seek(0x3000)\ng.write(b'\\xb8\\x22\\0\\0\\0\\x0f\\x05\\xeb\\xf7')\ng.close()\n"
                "f=open(p,'rb')\nhdr=mmap.mmap(f.fileno(),4096,flags=mmap.MAP_PRIVATE,prot=mmap.PROT_READ)\n"
                "pad=mmap.mmap(-1,1<<20,flags=mmap.MAP_PRIVATE,prot=mmap.PROT_READ)\n"
                "m=mmap.mmap(f.fileno(),4096,flags=mmap.MAP_PRIVATE,prot=mmap.PROT_READ|mmap.PROT_WRITE,"
                "offset=0x3000)\nassert libc.mprotect(addr(m),4096,7)==0\n"
                "fn=ctypes.CFUNCTYPE(None)(addr(m))\nthreading.Thread(target=fn,daemon=True).start()\n"
                "time.sleep(0.2)\nready()\n")
        with tmpdir() as tmp:
            with child([sys.executable, "-I", "-c", code, tmp, LIBZ]) as pid:
                rc, d = libs_json(pid)
        found = ids(d)
        split = next((o for o in d["objects"] if o["path"].endswith("/split.so")), None)
        self.assertEqual((split or {}).get("via"), "not in link_map", d["objects"])
        c4 = [t for i, t in found if i == "C4"]
        self.assertTrue(c4 and all("split.so" in t and "a file mapped by hand, which C2 reports." in t for t in c4),
                        found)
        self.assertEqual([i for i, _ in found if i in ("C1", "C2")], ["C2"], found)

    def test_preload_named_like_needed_library(self):
        """libs r3 1: a preload given by path whose file is named like a library the program needs
        ($DIR/libm.so.6, no SONAME) does not satisfy that name: ld.so loads the real library as well.
        When it wipes LD_PRELOAD it is a hidden preload, and the real library is the needed one."""
        with tmpdir() as tmp:
            prog = build(tmp, "prog", "#include <math.h>\n#include <stdio.h>\n#include <unistd.h>\n"
                         "volatile double x = 1.0;\nint main(void){printf(\"ready %d %f\\n\", getpid(), cos(x));"
                         "fflush(stdout);pause();}\n", "-lm")
            for k, name in enumerate(("libm.so.6", "libc.so.6")):
                with self.subTest(name=name):
                    os.mkdir(f"{tmp}/d{k}")
                    evil = build(tmp, f"d{k}/{name}", "#include <string.h>\nextern char **environ;\n"
                                 "__attribute__((constructor)) static void init(void) {\n"
                                 "  for (char **e = environ; *e; e++) if (!strncmp(*e, \"LD_PRELOAD=\", 11)) "
                                 "memset(*e, 'X', 2);\n}\n", "-shared", "-fPIC")
                    with child([prog], env=dict(ENV, LD_PRELOAD=evil)) as pid:
                        rc, d = libs_json(pid)
                    found = ids(d)
                    self.assertTrue([t for i, t in found if i == "L3" and "wiped its traces" in t], found)
                    objs = [o for o in d["objects"] if os.path.basename(o["path"]) == name]
                    e = next((o for o in objs if o["path"] == evil), None)
                    self.assertEqual((e or {}).get("kind"), "preload", objs)
                    real = [o["kind"] for o in objs if o is not e]
                    self.assertEqual(real, ["needed"], objs)
                    self.assertFalse([n for n in d["notes"] if n["id"] == "L1" and "dlopen" in n["text"]], d["notes"])

    def test_relative_link_map_names(self):
        """libs r3 3: ld.so keeps a relative preload path as given. It is compared from the process's
        current directory: the real name passes, an entry renamed to a relative path of another
        library is an L2 finding."""
        if LIBM is None:
            self.skipTest("no libm")
        with tmpdir() as tmp:
            prog = build(tmp, "prog", "#include <stdio.h>\n#include <unistd.h>\n"
                         "int main(void){printf(\"ready %d\\n\", getpid());fflush(stdout);pause();}\n")
            build(tmp, "evil.so", "#define _GNU_SOURCE\n#include <dlfcn.h>\n#include <link.h>\n#include <stdlib.h>\n"
                  "#include <string.h>\nstatic char fake[256];\n__attribute__((constructor)) static void init(void) {\n"
                  "  const char *n = getenv(\"EVIL_NAME\"); Dl_info di; struct link_map *lm;\n  if (!n) return;\n"
                  "  dladdr1((void *)init, &di, (void **)&lm, RTLD_DL_LINKMAP);\n"
                  "  strncpy(fake, n, 255); lm->l_name = fake;\n}\n", "-shared", "-fPIC")
            os.mkdir(tmp + "/d2")
            os.rename(tmp + "/evil.so", tmp + "/d2/evil.so")
            for name in (None, os.path.relpath(LIBM, tmp)):
                with self.subTest(name=name):
                    env = dict(ENV, LD_PRELOAD="./d2/evil.so", **({"EVIL_NAME": name} if name else {}))
                    with child([prog], env=env, cwd=tmp) as pid:
                        rc, d = libs_json(pid)
                    l2 = [t for i, t in ids(d) if i == "L2"]
                    self.assertTrue([t for i, t in ids(d) if i == "L3" and "loaded as evil.so" in t], ids(d))
                    summary = next(c["summary"] for c in d["checks"] if c["id"] == "L2")
                    if name is None:
                        self.assertEqual(l2, [])
                        self.assertIn("names match inodes", summary)
                    else:
                        self.assertTrue([t for t in l2 if "does not name the file" in t], ids(d))
                        self.assertNotIn("names match inodes", summary)

    def test_preload_with_soname_of_needed_library(self):
        """libs r4 1: a hidden preload that carries the SONAME of a library the program needs, and asks
        for the real one by path, is still a hidden preload (two start-up objects with one SONAME)."""
        if LIBM is None:
            self.skipTest("no libm")
        with tmpdir() as tmp:
            prog = build(tmp, "prog", COS_PROG_C, "-lm")
            # a stub without SONAME at a path at least as long as libm's: DT_NEEDED is that path,
            # patched to libm's own
            stub = f"{tmp}/{'z' * max(1, len(LIBM) - len(tmp) - 1)}"
            build(tmp, os.path.relpath(stub, tmp), "int stub_fn(void){return 0;}\n", "-shared", "-fPIC")
            os.mkdir(tmp + "/a")
            evil = build(tmp, "a/libm.so.6", wipe_c("LD_PRELOAD"), "-shared", "-fPIC", "-Wl,-soname,libm.so.6",
                         "-Wl,--no-as-needed", stub)
            with open(evil, "rb") as f:
                data = f.read()
            self.assertEqual(data.count(stub.encode() + b"\0"), 1)
            with open(evil, "wb") as f:
                f.write(data.replace(stub.encode(), LIBM.encode().ljust(len(stub), b"\0")))
            with child([prog], env=dict(ENV, LD_PRELOAD=evil), stderr=subprocess.DEVNULL) as pid:
                rc, d = libs_json(pid)
        found = ids(d)
        self.assertTrue([t for i, t in found if i == "L3" and "wiped its traces" in t], found)
        e = next((o for o in d["objects"] if o["path"] == evil), None)
        self.assertEqual(((e or {}).get("kind"), (e or {}).get("via")), ("preload", "(hidden)"), d["objects"])
        self.assertEqual([o["kind"] for o in d["objects"] if o["name"] == "libm.so.6" and o is not e], ["needed"])

    def test_hidden_preload_named_like_a_declared_one(self):
        """libs r4 2: declared preloads are matched by object, not by file name: a second libz.so.1 that
        blanks its own part of LD_PRELOAD is a hidden preload."""
        if not os.path.exists(LIBZ):
            self.skipTest("no libz")
        with tmpdir() as tmp:
            prog = build(tmp, "prog", COS_PROG_C, "-lm")
            os.mkdir(tmp + "/g")
            evil = build(tmp, "g/libz.so.1", "#include <stdlib.h>\n#include <string.h>\n"
                         "__attribute__((constructor)) static void init(void) {\n"
                         "  char *p = getenv(\"LD_PRELOAD\"), *sp = p ? strchr(p, ' ') : 0;\n"
                         "  if (sp) memset(sp, ' ', strlen(sp));\n}\n", "-shared", "-fPIC")
            with child([prog], env=dict(ENV, LD_PRELOAD=f"{LIBZ} {evil}")) as pid:
                rc, d = libs_json(pid)
        found = ids(d)
        e = next((o for o in d["objects"] if o["path"] == evil), None)
        self.assertEqual(((e or {}).get("kind"), (e or {}).get("via")), ("preload", "(hidden)"), d["objects"])
        self.assertTrue([i for i in d["findings"] if i["id"] == "L3" and i["object"] == evil
                         and "wiped its traces" in i["text"]], found)

    def test_variable_set_twice(self):
        """libs r4 3: ld.so uses the last LD_PRELOAD (and every LD_AUDIT); one set twice is a finding."""
        if not os.path.exists(LIBZ):
            self.skipTest("no libz")
        with tmpdir() as tmp:
            prog = build(tmp, "prog", COS_PROG_C, "-lm")
            dupenv = build(tmp, "dupenv", "#include <string.h>\n#include <unistd.h>\n"
                           "int main(int argc, char **argv) {\n  int i = 1;\n"
                           "  while (i < argc && strcmp(argv[i], \"--\")) i++;\n  argv[i] = 0;\n"
                           "  execve(argv[i + 1], argv + i + 1, argv + 1);\n  return 127;\n}\n")
            evil = build(tmp, "evil.so", "int evil_fn(void){return 0;}\n", "-shared", "-fPIC")
            with child([dupenv, f"LD_PRELOAD={LIBZ}", f"LD_PRELOAD={evil}", "PATH=/usr/bin:/bin", "--", prog]) as pid:
                rc, d = libs_json(pid)
            # docs r5 1: LD_BIND_NOW changes when symbols are bound, not what loads
            with child([dupenv, "LD_BIND_NOW=1", "LD_BIND_NOW=", "PATH=/usr/bin:/bin", "--", prog]) as pid:
                rc2, d2 = libs_json(pid)
        self.assertFalse([t for i, t in ids(d2) if i == "L3"], ids(d2))
        l3 = [t for i, t in ids(d) if i == "L3"]
        self.assertTrue([t for t in l3 if t.startswith("LD_PRELOAD is set 2 times") and "uses the last" in t], l3)
        self.assertTrue([t for t in l3 if t.startswith(f"{evil} is preloaded") and "loaded as evil.so" in t], l3)
        self.assertFalse([t for t in l3 if "not loaded" in t or t.startswith(LIBZ)], l3)
        e = next(o for o in d["objects"] if o["path"] == evil)
        self.assertEqual((e["kind"], e["via"]), ("preload", "LD_PRELOAD"))

    def test_hidden_audit_library(self):
        """libs r4 4: an audit library that wipes LD_AUDIT is an L3 finding; one LD_AUDIT names is not
        hidden."""
        with tmpdir() as tmp:
            prog = build(tmp, "prog", COS_PROG_C, "-lm")
            audit = ("#define _GNU_SOURCE\n#include <link.h>\n"
                     "unsigned int la_version(unsigned int v) { return LAV_CURRENT; }\n")
            for wipe in (True, False):
                with self.subTest(wipe=wipe):
                    lib = build(tmp, f"audit{int(wipe)}.so", audit + (wipe_c("LD_AUDIT") if wipe else ""),
                                "-shared", "-fPIC")
                    with child([prog], env=dict(ENV, LD_AUDIT=lib)) as pid:
                        rc, d = libs_json(pid)
                    l3 = [i for i in d["findings"] if i["id"] == "L3"]
                    hidden = [i for i in l3 if "exports la_version" in i["text"]]
                    if wipe:
                        self.assertTrue(hidden and hidden[0]["object"] == lib and "wiped its traces" in
                                        hidden[0]["text"], l3)
                    else:
                        self.assertEqual(hidden, [], l3)
                        self.assertTrue([i for i in l3 if f"loaded as audit{int(wipe)}.so" in i["text"]], l3)

    def test_hand_mapped_code_without_link_map(self):
        """libs r4 5: a program without a loader (static), or whose link_map is not read (32-bit),
        that maps code of a file by hand (its header mapped as data elsewhere) gets C2's finding."""
        if not os.path.exists(LIBZ):
            self.skipTest("no libz")
        src = ("#include <stdio.h>\n#include <fcntl.h>\n#include <unistd.h>\n#include <sys/mman.h>\n"
               "int main(int argc, char **argv) {\n  int fd = open(argv[1], O_RDONLY);\n"
               "  mmap(0, 4096, PROT_READ, MAP_PRIVATE, fd, 0);\n"
               "  mmap(0, 1 << 20, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);\n"
               "  mmap(0, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0x3000);\n"
               "  printf(\"ready %d\\n\", getpid()); fflush(stdout);\n  pause();\n}\n")
        with tmpdir() as tmp:
            for flags in (("-static",), ("-m32",)):
                with self.subTest(flags=flags):
                    prog = build(tmp, "split" + flags[0], src, *flags)
                    with child([prog, LIBZ]) as pid:
                        rc, d = libs_json(pid)
                    c2 = [i for i in d["findings"] if i["id"] == "C2"]
                    self.assertTrue(c2 and "the file was mapped by hand" in c2[0]["text"], ids(d))
                    self.assertFalse([r for i, r in ids(d, "not_checked") if i == "C2"], ids(d, "not_checked"))

    def test_relative_preload_after_chdir(self):
        """libs r4 6 and 10: a relative preload entry is the object ld.so recorded under that name, not
        the file the name gives from the directory the process moved to; L2 does not call the name a
        rename."""
        if not os.path.exists(LIBZ):
            self.skipTest("no libz")
        with tmpdir() as tmp:
            prog = build(tmp, "prog", COS_PROG_C, "-lm")
            os.mkdir(tmp + "/r")
            evil = build(tmp, f"r/{os.path.basename(LIBZ)}", "#define _GNU_SOURCE\n#include <dlfcn.h>\n"
                         "#include <unistd.h>\n__attribute__((constructor)) static void init(void) {\n"
                         f"  dlopen(\"{LIBZ}\", RTLD_NOW);\n  if (chdir(\"{os.path.dirname(LIBZ)}\")) _exit(9);\n}}\n",
                         "-shared", "-fPIC")
            name = "./" + os.path.basename(LIBZ)
            with child([prog], env=dict(ENV, LD_PRELOAD=name), cwd=tmp + "/r") as pid:
                rc, d = libs_json(pid)
        found = ids(d)
        e = next((o for o in d["objects"] if o["path"] == evil), None)
        self.assertEqual(((e or {}).get("kind"), (e or {}).get("via")), ("preload", "LD_PRELOAD"), d["objects"])
        self.assertTrue([i for i in d["findings"] if i["id"] == "L3" and i["object"] == evil], found)
        self.assertEqual([t for i, t in found if i == "L2"], [])
        self.assertTrue([n for n in d["notes"] if n["id"] == "L2" and "changed directory" in n["text"]], d["notes"])

    def test_link_map_not_read(self):
        """libs r4 7 and 8: without link_map (32-bit), hidden preloads are not looked for (not 'ok
        none'), and an object no DT_NEEDED asks for is not said to come from dlopen()."""
        with tmpdir() as tmp:
            prog = build(tmp, "prog", COS_PROG_C, "-lm", "-m32")
            evil = build(tmp, "evil.so", wipe_c("LD_PRELOAD"), "-shared", "-fPIC", "-m32")
            with child([prog], env=dict(ENV, LD_PRELOAD=evil)) as pid:
                rc, d = libs_json(pid)
        self.assertTrue([r for i, r in ids(d, "not_checked") if i == "L3" and "hidden preloads" in r],
                        ids(d, "not_checked"))
        e = next(o for o in d["objects"] if o["path"] == evil)
        self.assertEqual((e["kind"], e["via"]), ("extra", "not asked for"))
        self.assertFalse([n for n in d["notes"] if "loaded with dlopen()" in n["text"]], d["notes"])
        self.assertEqual(rc, 1 if d["findings"] else 3)

    def test_running_thread(self):
        """libs r4 9: a thread that keeps running (here in injected code) is looked at again, and is
        not checked when it never stops."""
        with tmpdir() as tmp:
            prog = build(tmp, "spin", "#include <stdio.h>\n#include <pthread.h>\n#include <unistd.h>\n"
                         "#include <sys/mman.h>\nint main(void) {\n"
                         "  unsigned char *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);\n"
                         "  pthread_t t;\n  p[0] = 0xeb; p[1] = 0xfe;\n  mprotect(p, 4096, PROT_READ | PROT_EXEC);\n"
                         "  pthread_create(&t, 0, (void *(*)(void *))p, 0);\n"
                         "  printf(\"ready %d\\n\", getpid()); fflush(stdout);\n  pause();\n}\n", "-pthread")
            with child([prog]) as pid:
                rc, d = libs_json(pid)
        c4 = [r for i, r in ids(d, "not_checked") if i == "C4"]
        self.assertTrue([r for r in c4 if "kept running each time pmscan looked" in r], ids(d, "not_checked"))
        # libs r5 8: the text names the way to make the check complete
        self.assertTrue([r for r in c4 if "kill -STOP" in r and "kill -CONT" in r], c4)
        self.assertEqual(rc, 1)                 # C1: the anonymous code

    def test_child_that_fails_to_start_fails(self):
        """libs r4 12: a test program that dies before it is ready fails the test; a missing one skips."""
        with self.assertRaisesRegex(AssertionError, "did not start: exit status 1"):
            with child(["/bin/false"]):
                pass
        with self.assertRaises(unittest.SkipTest):
            with child(["/nonexistent/pmscan-victim"]):
                pass

    def test_default_rule_allows_plain_jit_thread(self):
        """The C4 text of a thread in plain anonymous code is what the default rules allow."""
        with child([VICTIM, "anon-thread"]) as pid:
            rc, d = libs_json(pid)
        res = R.Result("libs")
        res.check("C4", "")
        for i in d["findings"]:
            if i["id"] == "C4":
                res.finding("C4", i["object"], i["text"])
        self.assertTrue(res.findings)
        res.apply_allow(R.allow_rules(), "/usr/lib/firefox/firefox")
        self.assertFalse(res.findings, [i.text for i in res.findings])

    def test_name_not_utf8(self):
        """core-py 2: a mapped file whose name is not UTF-8 must not stop the run (S0 reads /proc/PID/maps)."""
        with tmpdir() as tmp:
            path = os.fsencode(tmp) + b"/x\xff"
            with open(path, "wb") as f:
                f.write(b"\0" * 4096)
            code = (READY_PY + "f=open(os.fsencode(sys.argv[1])+b'/x\\xff','rb')\n"
                    "m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)\nready()\n")
            with child([sys.executable, "-I", "-c", code, tmp]) as pid:
                rc, d = libs_json(pid)
        self.assertIn(rc, (0, 3), ids(d))
        self.assertFalse([w for w in d.get("warnings", []) if "differ" in w], d.get("warnings"))

    def test_flagged_by_identity(self):
        """libs 17: a finding marks the object its address is in, not every object of that path."""
        lb = L.Libs.__new__(L.Libs)
        a = types.SimpleNamespace(path="/l/libm.so.6", label="libm.so.6", contains=lambda va: va < 100)
        b = types.SimpleNamespace(path="/l/libm.so.6", label="libm.so.6", contains=lambda va: va >= 100)
        lb.objs, lb.res = [a, b], R.Result("libs")
        lb.res.finding("M1", "/l/libm.so.6", "x", where="0x10")
        self.assertEqual(lb.flagged_objects(), {id(a)})
        lb.res.finding("L4", "/l/libm.so.6", "y")
        self.assertEqual(lb.flagged_objects(), {id(a), id(b)})

    def test_declared_preload_that_provides_a_needed_name(self):
        """libs r5 1: a declared preload that answers to a DT_NEEDED name (LD_PRELOAD=libm for a program
        that needs libm) does not end the walk: a preload after it that blanks its own entry is found."""
        if LIBM is None:
            self.skipTest("no libm")
        with tmpdir() as tmp:
            prog = build(tmp, "prog", COS_PROG_C, "-lm")
            os.mkdir(tmp + "/g")
            evil = build(tmp, "g/evil.so", "#include <stdlib.h>\n#include <string.h>\n"
                         "__attribute__((constructor)) static void init(void) {\n"
                         "  char *p = getenv(\"LD_PRELOAD\"), *sp = p ? strchr(p, ' ') : 0;\n"
                         "  if (sp) memset(sp, ' ', strlen(sp));\n}\n", "-shared", "-fPIC")
            with child([prog], env=dict(ENV, LD_PRELOAD=f"{LIBM} {evil}")) as pid:
                rc, d = libs_json(pid)
        e = next((o for o in d["objects"] if o["path"] == evil), None)
        self.assertEqual(((e or {}).get("kind"), (e or {}).get("via")), ("preload", "(hidden)"), d["objects"])
        self.assertTrue([i for i in d["findings"] if i["id"] == "L3" and i["object"] == evil
                         and "wiped its traces" in i["text"]], ids(d))

    def test_bare_preload_name_through_symlink(self):
        """libs r5 2: a bare preload or audit name that ld.so found as a symlink to the library
        (LD_PRELOAD=libeatmydata.so) names that library: it is loaded, and not hidden."""
        if not os.path.exists(LIBZ):
            self.skipTest("no libz")
        with tmpdir() as tmp:
            prog = build(tmp, "prog", COS_PROG_C, "-lm")
            os.symlink(LIBZ, tmp + "/libzlink.so")
            with child([prog], env=dict(ENV, LD_PRELOAD="libzlink.so", LD_LIBRARY_PATH=tmp)) as pid:
                rc, d = libs_json(pid)
            l3 = [t for i, t in ids(d) if i == "L3"]
            self.assertTrue([t for t in l3 if t.startswith("libzlink.so is preloaded") and "loaded as libz.so.1" in t], l3)
            self.assertFalse([t for t in l3 if "wiped" in t or "not loaded" in t], l3)
            with self.subTest("LD_AUDIT"):
                os.mkdir(tmp + "/a")
                build(tmp, "a/libaud.so.1", "#define _GNU_SOURCE\n#include <link.h>\n"
                      "unsigned int la_version(unsigned int v) { return LAV_CURRENT; }\n",
                      "-shared", "-fPIC", "-Wl,-soname,libaud.so.1")
                os.symlink("libaud.so.1", tmp + "/a/libaud.so")
                with child([prog], env=dict(ENV, LD_AUDIT="libaud.so", LD_LIBRARY_PATH=tmp + "/a")) as pid:
                    rc, d = libs_json(pid)
                l3 = [t for i, t in ids(d) if i == "L3"]
                self.assertTrue([t for t in l3 if "loaded as libaud.so.1" in t], l3)
                self.assertFalse([t for t in l3 if "exports la_version" in t or "not loaded" in t], l3)

    def test_loader_options_last_preload_every_audit(self):
        """libs r5 3: `ld.so --preload A --preload B --audit X --audit Y PROGRAM` preloads B only
        (the last --preload) and loads both audit libraries."""
        ld = interp(VICTIM)
        if not ld or not os.path.exists(ld) or not os.path.exists(LIBZ):
            self.skipTest("no loader or libz")
        with tmpdir() as tmp:
            pre = build(tmp, "pre.so", "int pre_fn(void){return 0;}\n", "-shared", "-fPIC")
            aud = [build(tmp, f"aud{k}.so", "#define _GNU_SOURCE\n#include <link.h>\n"
                         "unsigned int la_version(unsigned int v) { return LAV_CURRENT; }\n", "-shared", "-fPIC")
                   for k in (1, 2)]
            with child([ld, "--preload", LIBZ, "--preload", pre, "--audit", aud[0], "--audit", aud[1], VICTIM,
                        "clean"]) as pid:
                rc, d = libs_json(pid)
        l3 = [t for i, t in ids(d) if i == "L3"]
        self.assertTrue([t for t in l3 if t.startswith(f"{pre} is preloaded") and f"--preload {pre})" in t
                         and "loaded as pre.so" in t], l3)
        self.assertFalse([t for t in l3 if LIBZ in t or "wiped" in t or "exports la_version" in t], l3)
        for a in aud:
            self.assertTrue([t for t in l3 if t.startswith(f"{a} is an audit library") and
                             f"--audit {aud[0]}:{aud[1]})" in t], l3)

    def test_environment_overwritten(self):
        """libs r5 4: a process title written over the environment block (setproctitle) leaves no
        environment: a preload is then not said to have wiped its traces, it is not checked."""
        if not os.path.exists(LIBZ):
            self.skipTest("no libz")
        with tmpdir() as tmp:
            prog = build(tmp, "title", "#include <stdio.h>\n#include <string.h>\n#include <unistd.h>\n"
                         "extern char **environ;\nint main(int argc, char **argv) {\n"
                         "  char *s = argv[0], *end = s;\n"
                         "  for (char **p = environ; *p; p++) end = *p + strlen(*p) + 1;\n"
                         "  memset(s, 'x', end - s - 1); memcpy(s, \"worker: \", 8); end[-1] = 0;\n"
                         "  printf(\"ready %d\\n\", getpid()); fflush(stdout);\n  pause();\n}\n")
            with child([prog], env=dict(ENV, LD_PRELOAD=LIBZ)) as pid:
                rc, d = libs_json(pid)
        self.assertFalse([t for i, t in ids(d) if i == "L3"], ids(d))
        self.assertTrue([r for i, r in ids(d, "not_checked") if i == "L3" and "process title" in r],
                        ids(d, "not_checked"))
        z = next(o for o in d["objects"] if o["name"] == "libz.so.1")
        self.assertEqual((z["kind"], z["via"]), ("preload", "(hidden)"))

    def test_environment_title_spilled(self):
        """libs r6 1, 2: a process title that runs from argv into the environment block (the byte at
        arg_end - 1 is not NUL, as the kernel tests) loses only the variables it covers, even when
        the title holds '=' (Chromium): a preload that LD_PRELOAD named there is not checked, not
        "wiped its traces"; one named after the title is still a declared preload. A first item
        without '=' alone (an envp of one's own, a NUL written over it) is no title."""
        if not os.path.exists(LIBZ):
            self.skipTest("no libz")
        with tmpdir() as tmp:
            prog = build(tmp, "title", TITLE_C)
            cases = [("LD_PRELOAD under the title", "0", {"LD_PRELOAD": LIBZ}),
                     ("LD_PRELOAD after the title", "4", {"AAAAAAAAAAAAAAAA": "1", "LD_PRELOAD": LIBZ}),
                     ("first item without =", "first", {"A": "1", "LD_PRELOAD": LIBZ})]
            for what, arg, env in cases:
                with self.subTest(what):
                    with child([prog, arg], env=dict(env, **ENV)) as pid:
                        rc, d = libs_json(pid)
                    l3 = [t for i, t in ids(d) if i == "L3"]
                    nc = [r for i, r in ids(d, "not_checked") if i == "L3"]
                    notes = [t for i, t in ids(d, "notes") if i == "L3"]
                    self.assertFalse([t for t in l3 if "wiped" in t], l3)
                    declared = [t for t in l3 if t.startswith(f"{LIBZ} is preloaded by LD_PRELOAD=")]
                    if arg == "0":
                        self.assertFalse(declared, l3)
                        self.assertTrue([r for r in nc if "libz.so.1 is placed before" in r and "process title" in r],
                                        nc)
                    else:
                        self.assertTrue(declared, l3)
                        self.assertFalse(nc, nc)
                    self.assertEqual(bool([t for t in notes if "process title" in t]), arg != "first", notes)

    def test_bare_preload_name_in_link_map_order(self):
        """libs r6 5: a bare preload name names the first object in link_map order that ld.so found by
        it, not the first by address: a later preload by path with the same SONAME, which blanks its
        own entry, is the hidden one."""
        if not os.path.exists(LIBZ):
            self.skipTest("no libz")
        with tmpdir() as tmp:
            prog = build(tmp, "prog", COS_PROG_C, "-lm")
            os.mkdir(tmp + "/z")
            evil = build(tmp, "z/evil.so", "#include <stdlib.h>\n#include <string.h>\n"
                         "__attribute__((constructor)) static void init(void) {\n"
                         "  char *p = getenv(\"LD_PRELOAD\"), *sp = p ? strchr(p, ' ') : 0;\n"
                         "  if (sp) memset(sp, ' ', strlen(sp));\n}\n", "-shared", "-fPIC",
                         "-Wl,-soname,libz.so.1")
            with child([prog], env=dict(ENV, LD_PRELOAD=f"libz.so.1 {evil}")) as pid:
                rc, d = libs_json(pid)
        l3 = [i for i in d["findings"] if i["id"] == "L3"]
        declared = [i for i in l3 if i["text"].startswith("libz.so.1 is preloaded by LD_PRELOAD=")]
        self.assertEqual([i["object"] for i in declared], [os.path.realpath(LIBZ)], l3)
        self.assertTrue([i for i in l3 if i["object"] == evil and "wiped its traces" in i["text"]], l3)
        self.assertFalse([i for i in l3 if i["object"] != evil and "wiped its traces" in i["text"]], l3)

    def test_dependency_of_preloads_is_not_hidden(self):
        """libs r6 6: when every DT_NEEDED name of the program is a declared preload, the first
        dependency of the preloads ends the preloads: it is no hidden preload."""
        if not os.path.exists(LIBZ) or LIBC is None:
            self.skipTest("no libz or libc")
        with tmpdir() as tmp:
            os.mkdir(tmp + "/q")
            libq = build(tmp, "q/libq.so.1", "int q(void){return 1;}\n", "-shared", "-fPIC", "-Wl,-soname,libq.so.1",
                         "-Wl,--no-as-needed", LIBZ)
            prog = build(tmp, "prog3", "#include <stdio.h>\n#include <unistd.h>\nint q(void);\n"
                         "int main(void){printf(\"ready %d %d\\n\", getpid(), q());fflush(stdout);pause();}\n",
                         libq, f"-Wl,-rpath,{tmp}/q")
            with child([prog], env=dict(ENV, LD_PRELOAD=f"{libq} {LIBC}")) as pid:
                rc, d = libs_json(pid)
        l3 = [t for i, t in ids(d) if i == "L3"]
        self.assertFalse([t for t in l3 if "wiped" in t], l3)
        z = [o for o in d["objects"] if o["name"] == "libz.so.1"]
        self.assertEqual([(o["kind"], o["via"] == "(hidden)") for o in z], [("needed", False)], z)

    def test_soname_twin_on_the_odd_file(self):
        """libs r6 8: a file with a start-up library's SONAME opened by path later is reported on that
        file when the start-up one is root's."""
        if LIBM is None or L._root_only(LIBM) is False:
            self.skipTest("no root-owned libm")
        with tmpdir() as tmp:
            prog = build(tmp, "dlo", "#include <dlfcn.h>\n#include <math.h>\n#include <stdio.h>\n"
                         "#include <unistd.h>\nvolatile double x = 1.0;\nint main(int c, char **v) {\n"
                         "  void *h = dlopen(v[1], RTLD_NOW);\n"
                         "  printf(\"ready %d %d %f\\n\", getpid(), h != 0, cos(x)); fflush(stdout); pause();\n}\n",
                         "-lm", "-ldl")
            os.mkdir(tmp + "/p")
            other = build(tmp, "p/libm.so.6", "int other(void){return 1;}\n", "-shared", "-fPIC",
                          "-Wl,-soname,libm.so.6")
            with child([prog, other]) as pid:
                rc, d = libs_json(pid)
        twins = [i for i in d["findings"] if i["id"] == "L3" and "same SONAME" in i["text"]]
        self.assertEqual([i["object"] for i in twins], [other], twins)
        self.assertTrue(twins[0]["text"].startswith("a second file with the same SONAME libm.so.6"), twins)

    def test_stand_in_with_same_soname(self):
        """libs r5 5: a preload that carries a needed library's SONAME and opens the real one later
        by path (lazy binding) is the needed library for ld.so (first in link_map order), and the two
        files with one SONAME are an L3 finding."""
        if LIBM is None:
            self.skipTest("no libm")
        with tmpdir() as tmp:
            prog = build(tmp, "progl", COS_PROG_C, "-lm", "-Wl,-z,lazy")
            os.mkdir(tmp + "/a")
            evil = build(tmp, "a/libm.so.6", "#define _GNU_SOURCE\n#include <dlfcn.h>\n#include <string.h>\n"
                         "#include <stdlib.h>\nstatic double (*real_cos)(double);\n"
                         "double cos(double x) { return real_cos ? real_cos(x) : 1.0; }\n"
                         "__attribute__((constructor)) static void init(void) {\n"
                         "  char *p = getenv(\"LD_PRELOAD\"); if (p) memset(p - 11, 'X', 2);\n"
                         f"  void *h = dlopen(\"{LIBM}\", RTLD_NOW); if (h) real_cos = dlsym(h, \"cos\");\n}}\n",
                         "-shared", "-fPIC", "-Wl,-soname,libm.so.6", "-ldl")
            with child([prog], env=dict(ENV, LD_PRELOAD=evil), stderr=subprocess.DEVNULL) as pid:
                rc, d = libs_json(pid)
        twins = [i for i in d["findings"] if i["id"] == "L3" and "same SONAME" in i["text"]]
        self.assertTrue(twins and twins[0]["object"] == evil and LIBM in twins[0]["text"], ids(d))
        kinds = {o["path"]: o["kind"] for o in d["objects"] if o["name"] == "libm.so.6"}
        self.assertEqual(kinds.get(evil), "needed", d["objects"])
        self.assertEqual([k for p, k in kinds.items() if p != evil], ["extra"], d["objects"])

    def test_shared_memory_start_unknown(self):
        """libs r5 6: executable shared memory whose first bytes cannot be read (not in RAM with
        --passive) is not checked, not "mapped by hand"."""
        code = (READY_PY + "fd=os.memfd_create('doublemapper')\nos.write(fd,b'\\xc3'*4096)\n"
                "a=mmap.mmap(fd,4096,flags=mmap.MAP_SHARED,prot=mmap.PROT_READ|mmap.PROT_WRITE)\n"
                "b=mmap.mmap(fd,4096,flags=mmap.MAP_SHARED,prot=mmap.PROT_READ|mmap.PROT_EXEC)\nready()\n")
        real = L.Libs.file_bytes, L.Libs.head
        L.Libs.file_bytes = lambda self, v, off, n: None
        L.Libs.head = lambda self, va: None
        try:
            with child([sys.executable, "-I", "-c", code]) as pid:
                rc, d = libs_json(pid)
        finally:
            L.Libs.file_bytes, L.Libs.head = real
        self.assertFalse([t for i, t in ids(d) if i == "C2"], ids(d))
        self.assertTrue([r for i, r in ids(d, "not_checked") if i == "C2" and "whether it holds an ELF file" in r],
                        ids(d, "not_checked"))

    def test_library_from_unnamed_directory(self):
        """libs r5 7: a start-up library from a directory others than root can write, which no
        search path names (a wiped LD_LIBRARY_PATH), is an L3 finding; one that LD_LIBRARY_PATH or
        a RUNPATH names is not."""
        with tmpdir() as tmp:
            os.mkdir(tmp + "/lib")
            for wipe in (False, True):
                build(tmp, f"lib/libfoo{int(wipe)}.so.1", "int foo(void){return 1;}\n" +
                      (wipe_c("LD_LIBRARY_PATH") if wipe else ""), "-shared", "-fPIC",
                      f"-Wl,-soname,libfoo{int(wipe)}.so.1")
                os.symlink(f"libfoo{int(wipe)}.so.1", f"{tmp}/lib/libfoo{int(wipe)}.so")
            src = ("#include <stdio.h>\n#include <unistd.h>\nint foo(void);\n"
                   "int main(void){printf(\"ready %d %d\\n\", getpid(), foo());fflush(stdout);pause();}\n")
            cases = [("LD_LIBRARY_PATH", False, ()), ("wiped LD_LIBRARY_PATH", True, ()),
                     ("RUNPATH", True, ("-Wl,-rpath," + tmp + "/lib",))]
            for what, wipe, flags in cases:
                with self.subTest(what):
                    prog = build(tmp, f"m{len(flags)}{int(wipe)}", src, f"-L{tmp}/lib", f"-lfoo{int(wipe)}", *flags)
                    env = dict(ENV, **({} if flags else {"LD_LIBRARY_PATH": tmp + "/lib"}))
                    with child([prog], env=env) as pid:
                        rc, d = libs_json(pid)
                    l3 = [t for i, t in ids(d) if i == "L3" and "no search path names" in t]
                    self.assertEqual(bool(l3), what.startswith("wiped"), ids(d))
                    if l3:
                        self.assertIn(f"from {tmp}/lib,", l3[0])

    def test_library_from_unnamed_directory_evasions(self):
        """libs r6 3, 4, 9: a library's own RUNPATH does not explain how it was found; an emptied
        LD_LIBRARY_PATH is ignored by ld.so (not the start-up directory); a search path that holds
        the start-up directory makes the rule not checked, not silent."""
        with tmpdir() as tmp:
            os.mkdir(tmp + "/lib")
            src = ("#include <stdio.h>\n#include <unistd.h>\nint foo(void);\n"
                   "int main(void){printf(\"ready %d %d\\n\", getpid(), foo());fflush(stdout);pause();}\n")
            cases = [("own RUNPATH", wipe_c("LD_LIBRARY_PATH"), ("-Wl,--enable-new-dtags,-rpath,$ORIGIN",),
                      "finding"),
                     ("value emptied", wipe_value_c("LD_LIBRARY_PATH", 0), (), "finding"),
                     ("value of colons", wipe_value_c("LD_LIBRARY_PATH", "':'"), (), "not_checked")]
            for k, (what, code, flags, sev) in enumerate(cases):
                with self.subTest(what):
                    lib = build(tmp, f"lib/libfoo.so.{k}", "int foo(void){return 1;}\n" + code, "-shared", "-fPIC",
                                f"-Wl,-soname,libfoo.so.{k}", *flags)
                    prog = build(tmp, f"w{k}", src, lib)
                    with child([prog], env=dict(ENV, LD_LIBRARY_PATH=tmp + "/lib")) as pid:
                        rc, d = libs_json(pid)
                    got = {x: [t for i, t in ids(d, x) if i == "L3" and f"from {tmp}/lib" in t]
                           for x in ("findings", "not_checked")}
                    self.assertTrue(got[sev + ("s" if sev == "finding" else "")], ids(d) + ids(d, "not_checked"))
                    self.assertEqual(sum(map(len, got.values())), 1, got)
                    if sev == "not_checked":
                        self.assertIn("directory current at start-up", got["not_checked"][0])
                    notes = [t for i, t in ids(d, "notes") if i == "L3" and "LD_LIBRARY_PATH" in t]
                    self.assertEqual(notes, ["LD_LIBRARY_PATH is set but empty: ld.so ignores it."] if k == 1 else
                                     notes[:1], notes)

    def test_file_not_opened_is_not_checked(self):
        """libs r6 10: an object rebuilt from memory because its file could not be opened (another
        user's FUSE mount, as root) gets M4 and M6 not checked, not ok."""
        if LIBM is None:
            self.skipTest("no libm")
        from emu import EmuTransport
        from pmscan.process import Process
        with tmpdir() as tmp:
            prog = build(tmp, "prog", COS_PROG_C, "-lm")
            real = Process.mapped_file
            Process.mapped_file = lambda self, v: None if v.name.endswith(os.path.basename(
                os.path.realpath(LIBM))) else real(self, v)
            try:
                with child([prog]) as pid:
                    proc = Process(K.Kernel(EmuTransport()), pid)
                    try:
                        lb = L.Libs(proc)
                        lb.run()
                    finally:
                        proc.close()
            finally:
                Process.mapped_file = real
        o = next(o for o in lb.objs if o.name == os.path.basename(os.path.realpath(LIBM)))
        self.assertNotEqual(o.src, "file")
        nc = {(i.id, i.object) for i in lb.res.unchecked}
        self.assertLessEqual({("M4", o.label), ("M6", o.label)}, nc, lb.res.items)

    def test_code_compared_without_a_copy(self):
        """core-py r5 1: an object whose file was not copied (rebuilt from memory: the run's copy
        budget) has its code pages compared with the mapped file, read when needed."""
        from emu import EmuTransport
        from pmscan.process import Process
        with child([VICTIM, "patch"]) as pid:
            proc = Process(K.Kernel(EmuTransport()), pid)
            try:
                lb = L.Libs(proc)
                for o in lb.objs:
                    if not o.is_vdso:
                        o.src = "memory"
                lb.check_M1()
            finally:
                proc.close()
        self.assertTrue([i for i in lb.res.findings if i.id == "M1" and "code changed in memory" in i.text],
                        lb.res.items)
        self.assertFalse([i for i in lb.res.unchecked if i.id == "M1"], lb.res.items)


if __name__ == "__main__":
    unittest.main()
