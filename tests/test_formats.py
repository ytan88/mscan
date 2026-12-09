# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Yiping Tan
"""The fixed formats: kernel-file parsers, allow rules, JSON, output names, the
output folder, the .map round trip, the self-check, exit codes, and helpers of
ps and map.
"""
import contextlib
import hashlib
import io
import json
import os
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "lib"), HERE]
from pmscan import addrspace, cli, extract as X, kernel as K, ps, report as R  # noqa: E402
from pmscan.extract import parse_map, safe_name  # noqa: E402

# the test programs: tests/build/, or the folder PMSCAN_TEST_BUILD names (make -C tests B=DIR)
BUILD = os.path.abspath(os.environ.get("PMSCAN_TEST_BUILD") or os.path.join(HERE, "build"))
VICTIM = os.path.join(BUILD, "victim")
NO_VICTIM = f"no {VICTIM}: run make -C tests (or set PMSCAN_TEST_BUILD) first; the live extract tests did not run"


@contextlib.contextmanager
def victim(mode):
    """tests/build/victim MODE, started with a minimal environment (the caller's LD_PRELOAD and the
    like would be findings), as a child of this process (Yama); yields its PID."""
    p = subprocess.Popen([VICTIM, mode], stdout=subprocess.PIPE, env={"PATH": "/usr/bin:/bin"})
    try:
        pid = int(p.stdout.readline().split()[1])
        time.sleep(0.2)
        yield pid
    finally:
        p.kill()
        p.wait()
        p.stdout.close()


_no_sudo = mock.patch.dict(os.environ)


def setUpModule():
    """Run as root under sudo (`sudo make test`), Output would switch to SUDO_UID and could not
    write into the root-owned temporary folders: the tests that want sudo set it up themselves."""
    _no_sudo.start()
    for k in ("SUDO_UID", "SUDO_GID", "SUDO_USER"):
        os.environ.pop(k, None)


def tearDownModule():
    _no_sudo.stop()


# ---------------------------------------------------------------- recorded module output
TASKS = r"""== tasks: entries=2 unique_mm=2 lists=0 kthreads_skipped=336 no_mm=1 dead_skipped=0 ==
tasks pid=1974 tgid=1974 ppid=1 uid=0 comm=cron mm=ffff8c150d5de200 pgd=ffff8c1514f72000 pgd_pa=0x0000000114f72000 users=1 count=1 mm_id=0 vmas=54 vsz=9628 rss=2816 anon=224 file=2560 shmem=32 swap=100 hwm=2816 lck=0 pin=0 data_vm=388 exec_vm=1864 stack_vm=132 code=651f791a0000-651f791a7b8d data=651f791aac70-651f791ab2a0 brk=651f9a2c0000-651f9a2e1000 stack=7ffd1c3ff2c0 args=7ffd1c3ff2d0-7ffd1c3ff2e0 mmap_base=7f3a40c00000 memcg=123 flags=LS------ thr=1 start=1201734567 vma_exec=12 vma_anon=10 vma_file=44 x_anon=0 wx=0 code_priv=0 ld_env=- argv0=cron exe_flags=- exe_dev=08:02 exe_ino=919555 uprobes=0 tracer=0 busy=0 exe=/usr/sbin/cron
tasks pid=4242 tgid=4242 ppid=1 uid=1000 comm=Web\040Content mm=ffff8c150d5d0000 pgd=ffff8c1514f00000 pgd_pa=0x0000000114f00000 users=3 count=1 mm_id=0 vmas=900 vsz=1 rss=2 anon=1 file=1 shmem=0 swap=0 hwm=2 lck=0 pin=0 data_vm=0 exec_vm=0 stack_vm=0 code=0-0 data=0-0 brk=0-0 stack=0 args=0-0 mmap_base=0 memcg=0 flags=L-K---D- thr=30 start=99 vma_exec=0 vma_anon=0 vma_file=0 x_anon=2 wx=1 code_priv=0 ld_env=P? argv0=? exe_flags=deleted exe_dev=08:02 exe_ino=1 uprobes=1 tracer=0 busy=0 exe=/usr/lib/firefox/firefox (deleted)
"""
XCHECK = r"""== xcheck ==
== tasks: entries=204 unique_mm=204 lists=0 kthreads_skipped=336 no_mm=0 dead_skipped=0 ==
== lru: entries=204 unique_mm=204 lists=171 kthreads_skipped=0 no_mm=0 dead_skipped=0 ==
== swap: walker unavailable (-2) ==
-- tasks \ lru (expected: 0; >0 only for processes mid-fork/exec)
   count=0
-- lru \ tasks (expected: ~0; mm kept alive briefly by a get_task_mm() user)
   mm=ffff8c15deadbeef pid=4243 comm=ev\040il users=1
   count=1
"""
PROC = r"""id pid=1974 start=1201734567 exec=0
task comm=cron ppid=1 uid=0 threads=1 tracer=0
mm addr=ffff8c150d5de200 pgd_pa=0x0000000114f72000 users=1 count=1 vmas=54 rss=707 swap=25 lists=L- uprobes=0 busy=0
exe dev=08:02 ino=919555 size=60160 flags=- path=/usr/sbin/my cron
auxv AT_SYSINFO_EHDR=0x7ffd1c502000 AT_PHDR=0x651f7919d040 AT_ENTRY=0x651f791a1230 AT_BASE=0x7f3a40a00000
ranges arg=0x7ffd1c3ff2d0-0x7ffd1c3ff2e0 env=0x7ffd1c3ff2e0-0x7ffd1c3fffde stack=0x7ffd1c3ff2c0
ldenv -
argv0 my\040cron
vmas exec=12 anon=10 file=44 x_anon=0 wx=0 code_priv=0
"""
PMAP = r"""id pid=1974 start=1201734567 exec=0
# pmap pid=1974 comm=cron mm=ffff8c150d5de200 pgd=ffff8c1514f72000 pgd_pa=0x0000000114f72000
vma 651f791a0000-651f791a8000 r-xp 00003000 08:02 919555 /usr/sbin/cron
  @ dev=08:02 ino=919555 flags=- present=7 private=0 swap=0
  651f791a0000-651f791a7000 -> 00011eed8000-00011eedf000      7 x 4K pte      A--X-----
vma 7f0000000000-7f0000200000 rw-p 00000000 00:00 0
  @ dev=00:00 ino=0 flags=wx,hugetlb present=0 private=0 swap=1
  hugetlb VMA: not walked
  7f0000000000-7f0000001000 -> swap:0:0x1a2b      1 x 4K swap     W--------
  7f0000001000-7f0000002000 -> 000000001000-000000002000      1 x 4K pte      ----SZ--- zero-page
# total vmas=2 map_count=2 extents=3 present=7
"""
VTOP = r"""id pid=1974 start=1201734567 exec=0
paging levels=4 pti=1 pgd_pa=0x114f72000 addr=0x651f791a1abc
vma 651f791a0000-651f791a8000 r-xp 00003000 08:02 919555 /usr/sbin/cron
PGD idx=0xca entry_pa=0x114f72650 val=0x8000000113371067 next_pa=0x113371000 flags=P,W,U,A,NX
pti user_pgd_pa=0x114f73000 entry_pa=0x114f73650 val=0x0000000113371067
PUD idx=0x7d entry_pa=0x1133713e8 val=0x0000000116a8e067 next_pa=0x116a8e000 flags=P,W,U,A
PMD idx=0x1c8 entry_pa=0x116a8ee40 val=0x000000010f2e1067 next_pa=0x10f2e1000 flags=P,W,U,A
PTE idx=0x1a1 entry_pa=0x10f2e1d08 val=0x000000011eed9025 flags=P,U,A
leaf level=PTE kind=present pfn=0x11eed9 pa=0x11eed9abc
frame pa=0x11eed9abc kind=file mapcount=3 refcount=4 index=4 same_file=1
"""


class Parsers(unittest.TestCase):
    def test_version(self):
        v = K.parse_version("pmscan 2 protocol 1 kernel=7.0.0-44-generic srcversion=ABC\n")
        self.assertEqual((v["version"], v["protocol"], v["kernel"]), (2, 1, "7.0.0-44-generic"))
        self.assertEqual(K.parse_version("garbage"), {})

    def test_parse_map_forged_path(self):
        """A program path that looks like the `# exe` fields after it cannot stand in for them:
        comm (at most 15 characters) ends at the first ` mm=`."""
        line = ("# exe pid=42 comm=evil mm=ffff1 pagecache=1 inode_size=999 "
                "path=/tmp/a mm=ffff2 pagecache=1 inode_size=1 path=/usr/sbin/sshd")
        exe = parse_map(line + "\n# total size=0\n")["exe"]
        self.assertEqual(exe, {"pid": "42", "comm": "evil", "mm": "ffff1", "pagecache": "1", "inode_size": "999",
                               "path": "/tmp/a mm=ffff2 pagecache=1 inode_size=1 path=/usr/sbin/sshd"})
        exe = parse_map("# exe pid=1 comm=a mm=b mm=ffff3 pagecache=0 inode_size=5 path=/x\n")["exe"]
        self.assertEqual((exe["comm"], exe["mm"]), ("a mm=b", "ffff3"))   # a comm with " mm=" in it

    def test_unescape(self):
        self.assertEqual(K.unescape(r"Web\040Content"), "Web Content")
        self.assertEqual(K.unescape(r"caf\303\251"), "café")
        self.assertEqual(K.unescape(r"a\134b"), "a\\b")
        self.assertEqual(K.unescape("plain"), "plain")

    def test_tasks(self):
        tasks, summary = K.parse_tasks(TASKS)
        self.assertEqual(len(tasks), 2)
        self.assertEqual(summary["kthreads_skipped"], 336)
        cron, ff = tasks
        self.assertEqual((cron.num("rss"), cron["exe"], cron["flags"]), (2816, "/usr/sbin/cron", "LS------"))
        self.assertEqual(ff["comm"], "Web Content")
        self.assertEqual(ff["exe"], "/usr/lib/firefox/firefox (deleted)")
        self.assertEqual(ff.num("missing", -1), -1)

    def test_xcheck(self):
        x = K.parse_xcheck(XCHECK)
        self.assertEqual(x["walks"]["lru"]["lists"], 171)
        self.assertTrue(x["walks"]["swap"]["unavailable"])
        (a, b, lst, n), = [d for d in x["diffs"] if d[0] == "lru"]
        self.assertEqual((a, b, n, lst[0]["pid"], lst[0]["comm"]), ("lru", "tasks", 1, "4243", "ev il"))

    def test_proc(self):
        p = K.parse_proc(PROC)
        self.assertEqual(p.ident, K.Ident(1974, 1201734567, 0))
        self.assertEqual((p.comm, p.exe_path, p.argv0, p.ldenv), ("cron", "/usr/sbin/my cron", "my cron", "-"))
        self.assertEqual(p.auxv["AT_ENTRY"], 0x651f791a1230)
        self.assertEqual(p.ranges["arg"], (0x7ffd1c3ff2d0, 0x7ffd1c3ff2e0))
        self.assertEqual(p.ranges["stack"], 0x7ffd1c3ff2c0)
        with self.assertRaises(K.KernelError):
            K.parse_proc("task comm=x\n")

    def test_pmap_and_extents(self):
        ident, vmas, totals = K.parse_pmap(PMAP)
        self.assertEqual(ident.pid, 1974)
        code, anon = vmas
        self.assertEqual((code.path, code.offset, code.present, code.x, code.is_file), ("/usr/sbin/cron", 0x3000, 7,
                                                                                         True, True))
        self.assertEqual(code.file_off(0x651f791a1abc), 0x4abc)
        self.assertEqual((anon.flags, anon.hugetlb, anon.anonymous, len(anon.extents)), ({"wx", "hugetlb"}, True,
                                                                                         True, 2))
        self.assertEqual(totals["extents"], 3)
        x = K.parse_extent(code.extents[0])
        self.assertEqual((x["pa"], x["count"], x["kind"], x["bits"], x["zero"]), (0x11eed8000, 7, "pte", "A--X-----",
                                                                                  False))
        s, z = (K.parse_extent(t) for t in anon.extents)
        self.assertEqual((s["kind"], s["target"], "pa" in s), ("swap", "swap:0:0x1a2b", False))
        self.assertTrue(z["zero"])
        g = K.parse_extent("74f7d6d01000-74f7d6d02000 -> -      1 x 4K marker   ---------")
        self.assertEqual((g["kind"], g["target"], g["count"], "pa" in g), ("marker", "-", 1, False))

    def test_vtop(self):
        w = K.parse_vtop(VTOP)
        self.assertEqual([n for n, _ in w["levels"]], ["PGD", "PUD", "PMD", "PTE"])
        self.assertEqual(w["levels"][0][1]["flags"], "P,W,U,A,NX")
        self.assertEqual((w["leaf"]["kind"], w["frame"]["same_file"], w["pti"]["user_pgd_pa"]),
                         ("present", "1", "0x114f73000"))
        g = K.parse_vtop("id pid=1 start=1 exec=0\npaging levels=5 pti=0 pgd_pa=0x1 addr=0x10\n"
                         "gap prev_end=0x0 next_start=0x400000\n")
        self.assertEqual((g["vma"], g["gap"]["next_start"]), (None, 0x400000))

    def test_walk_table_has_a_header(self):
        """map PID ADDR: the page-table levels are a table with a header row, one row per level."""
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            addrspace.print_walk(K.parse_vtop(VTOP), None)
        lines = buf.getvalue().splitlines()
        self.assertRegex(lines[1], r"^  LEVEL\[INDEX\] +ENTRY AT +VALUE +NEXT TABLE +FLAGS$")
        self.assertRegex(lines[2], r"^  PGD\[0x0ca\] +pa 0x114f72650 +0x8000000113371067 +PUD at pa 0x113371000 +"
                                   r"P W U A NX \(NX: kernel copy only\)$")
        self.assertRegex(lines[5], r"^  PTE\[0x1a1\] +pa 0x10f2e1d08 +0x000000011eed9025 +- +P U A, executable$")
        heads = [lines[1].index(h) for h in ("ENTRY AT", "VALUE", "NEXT TABLE", "FLAGS")]
        self.assertEqual([lines[2].index(c) for c in ("pa 0x114f72650", "0x8000", "PUD at", "P W")], heads)

    def test_extent_header_lines_up(self):
        """map --phys: the header of the extent rows starts each column where the rows do."""
        v = types.SimpleNamespace(is_file=True, private=0, present=7)
        row = addrspace.extent_row(v, "651f791a0000-651f791a7000 -> 00011eed8000-00011eedf000      "
                                      "7 x 4K pte      A--X-----")[0]
        head = addrspace.EXTENT_HEAD
        for h, c in (("->", "->"), ("BACKED BY", "pa 0001"), ("KIND", "pte"), ("FLAGS", "A--X"), ("SOURCE", "file")):
            self.assertEqual(head.index(h), row.index(c), (h, head, row))

    def test_anchors(self):
        a = K.parse_anchors("== anchors ==\nanchor init_mm: mm=ffff1 via=kallsyms pgd=ffff2 pgd_pa=0x1\n"
                            "anchor paging: levels=4 pti=1 page_offset=0xffff888000000000 task_size_max=0x7ffffffff000\n")
        self.assertEqual((a["init_mm"]["via"], a["paging"]["levels"]), ("kallsyms", "4"))


# ---------------------------------------------------------------- allow rules
class Rules(unittest.TestCase):
    def load(self, text):
        with tempfile.NamedTemporaryFile("w", suffix=".allow", delete=False) as f:
            f.write(text)
        try:
            return R.load_rules(f.name)
        finally:
            os.unlink(f.name)

    def test_format(self):
        rules = self.load("# comment\n\n*/node C1 *   # trailing\n/usr/bin/x M2 libc.so.6 '*fopen*'\n")
        self.assertEqual([(r.exe, r.check, r.obj, r.detail) for r in rules],
                         [("*/node", "C1", "*", None), ("/usr/bin/x", "M2", "libc.so.6", "*fopen*")])
        for bad in ("* L2\n", "* M1\n", "onlyone\n", "a b c d e\n"):
            with self.subTest(rule=bad), self.assertRaisesRegex(ValueError, r":1: "):
                self.load(bad)

    def test_match_and_apply(self):
        res = R.Result("libs")
        res.check("M2", "GOT")
        res.finding("M2", "/usr/lib/x86_64-linux-gnu/libc.so.6", "slot fopen -> anon")
        res.finding("M2", "/usr/lib/libz.so.1", "slot inflate -> anon")
        res.apply_allow(self.load("/usr/bin/x M2 libc.so.6 '*fopen*'\n"), "/usr/bin/x")
        self.assertEqual([i.object for i in res.allowed], ["/usr/lib/x86_64-linux-gnu/libc.so.6"])
        self.assertEqual(len(res.findings), 1)

    def test_default_file(self):
        rules = R.allow_rules()
        self.assertTrue(rules, "allow.default is missing or empty")
        l3 = [r for r in rules if r.check == "L3"]
        self.assertEqual(len(l3), 1, "one preload is allowed by default: snaps' bindtextdomain.so (R8)")

    def test_default_snap_preload(self):
        """The one default L3 rule allows snaps' bindtextdomain.so, and nothing near it."""
        rules = R.allow_rules()
        snap = "/snap/snapd-desktop-integration/391"
        lib = f"{snap}/gnome-platform/lib/x86_64-linux-gnu/bindtextdomain.so"
        env = f"LD_PRELOAD=:{snap}/gnome-platform/$LIB/bindtextdomain.so"

        def text(how, loaded):
            return (f"{snap}/gnome-platform/$LIB/bindtextdomain.so is preloaded by {how}; {loaded}. "
                    "It is loaded before the program's own libraries and can replace any function they call.")
        cases = [   # (exe, object, text, allowed?)
            (f"{snap}/usr/bin/snapd-desktop-integration", lib, text(env, "loaded as bindtextdomain.so"), True),
            ("/usr/bin/gnome-shell", lib, text(env, "loaded as bindtextdomain.so"), False),
            (f"{snap}/usr/bin/x", "/tmp/gnome-platform/lib/x86_64-linux-gnu/bindtextdomain.so",
             text(env, "loaded as bindtextdomain.so"), False),
            (f"{snap}/usr/bin/x", f"{snap}/gnome-platform/$LIB/bindtextdomain.so", text(env, "not loaded"), False),
            (f"{snap}/usr/bin/x", f"{snap}/gnome-platform/lib/x86_64-linux-gnu/libhook.so",
             text(env, "loaded as libhook.so"), False),
            (f"{snap}/usr/bin/x", lib, text("LD_AUDIT=x", "loaded as bindtextdomain.so").replace(
                "is preloaded by", "is an audit library"), False),
        ]
        for exe, obj, txt, want in cases:
            with self.subTest(exe=exe, obj=obj):
                res = R.Result("libs")
                res.check("L3", "preload")
                res.finding("L3", obj, txt)
                res.apply_allow(rules, exe)
                self.assertEqual(bool(res.allowed), want)


# ---------------------------------------------------------------- JSON and names
class Json(unittest.TestCase):
    def test_schema(self):
        res = R.Result("libs")
        res.check("L3", "preload")
        res.finding("L3", "/tmp/x.so", "a preload", where="0x1", hint="h")
        res.not_checked("M2", "libc.so.6", "swapped out")
        proc = types.SimpleNamespace(pid=1, ident=K.Ident(1, 2, 0), info=types.SimpleNamespace(exe_path="/x"))
        d = json.loads(json.dumps(R.envelope("libs", {"kernel": "k"}, proc, res, objects=[])))
        self.assertEqual(d["schema"], 1)
        self.assertLessEqual({"schema", "command", "pmscan_version", "kernel", "time", "process", "complete",
                              "verdict", "findings", "notes", "not_checked", "objects"}, set(d))
        self.assertEqual(set(d["process"]), {"pid", "start", "exec", "exe", "root", "host_root"})
        self.assertEqual(set(d["findings"][0]), {"id", "severity", "object", "where", "text", "hint"})
        self.assertEqual(set(d["not_checked"][0]), {"id", "object", "reason"})
        self.assertFalse(d["complete"])

    def test_container_root(self):
        """A process in another mount namespace reads back as root "/": null, host_root false."""
        me = os.getpid()
        for is_host, want in ((True, ("/", True)), (False, (None, False))):
            proc = types.SimpleNamespace(pid=me, ident=K.Ident(me, 2, 0), info=types.SimpleNamespace(exe_path="/x"),
                                         root=types.SimpleNamespace(is_host=is_host))
            d = R.envelope("libs", {"kernel": "k"}, proc)["process"]
            self.assertEqual((d["root"], d["host_root"]), want)

    def test_safe_name(self):
        for path, name in (("/usr/sbin/cron", "cron"), ("/tmp/x y (deleted)", "x_y"),
                           ("/memfd:evil (deleted)", "memfd-evil"), ("/opt/.hidden", "hidden"), ("/", "exe"),
                           ("/a/b;rm -rf", "b_rm_-rf"), ("/usr/bin/g++", "g++")):
            self.assertEqual(safe_name(path), name, path)

    def test_object_names_are_unique(self):
        """Two loaded files with the same name (other directories, dlmopen) get two names in objects/."""
        x = X.Extract(None, None, types.SimpleNamespace())

        def obj(path, base):
            return types.SimpleNamespace(path=path, name=os.path.basename(path), base=base)
        names = [x._object_name(obj(p, b)) for p, b in (("/usr/lib/libz.so.1", 0x7f0000), ("/opt/x/libz.so.1", 0x7f8000),
                                                         ("/usr/lib/libc.so.6", 0x7e0000))]
        self.assertEqual(names, ["libz.so.1", "libz.so.1.7f8000", "libc.so.6"])

    def test_safe_name_length(self):
        """A long name (a memfd name may have 249 characters) still gives a folder name that works."""
        long1, long2 = "/memfd:" + "a" * 249, "/memfd:" + "a" * 248 + "b"
        n1, n2 = safe_name(long1), safe_name(long2)
        self.assertLessEqual(len(n1), X.NAME_MAX_CHARS)
        self.assertNotEqual(n1, n2)
        self.assertEqual(n1, safe_name(long1 + " (deleted)"))
        self.assertTrue(n1.startswith("memfd-aaaa"))
        self.assertEqual(len(safe_name("/opt/" + "x" * 300)), X.NAME_MAX_CHARS)
        with tempfile.TemporaryDirectory() as d:
            out = X.Output(d, f"{n1}.4194304")
            try:
                out.write("manifest.txt", b"x")
                out.commit()
            finally:
                out.close()
            self.assertTrue(os.path.isfile(os.path.join(d, f"{n1}.4194304", "manifest.txt")))


# ---------------------------------------------------------------- ps and map helpers
class Helpers(unittest.TestCase):
    def test_kthread_names(self):
        for name in ("kworker/0:1", "[kworker/0:1]", "ksoftirqd/3", "rcu_preempt", "jbd2/sda1-8", "[kthreadd]"):
            self.assertTrue(ps.KTHREAD_NAME.match(name), name)
        for name in ("kworkerd", "migration-tool", "cron", "irqbalance"):
            self.assertFalse(ps.KTHREAD_NAME.match(name), name)

    def test_hints(self):
        tasks, _ = K.parse_tasks(TASKS)
        cron, ff = (ps.Row(t, {0: ("root", 0, "/root")}) for t in tasks)
        hint = ps.Hinter()
        hint._odd_path = lambda r: False        # these look at the host's files: not under test here
        hint._upgraded = lambda r: False
        self.assertEqual(hint(cron), [])
        h = hint(ff)
        for want in ("deleted", "preload", "jit", "wx", "uprobes", "renamed?"):
            self.assertIn(want, h)
        self.assertEqual(ff.flags, "L-K-D")
        hint._upgraded = lambda r: True
        self.assertIn("upgraded", hint(ff))
        self.assertNotIn("deleted", hint(ff))
        hint._odd_path = lambda r: True
        self.assertIn("odd-path", hint(cron))

    def test_exe_column(self):
        """EXE names a memfd as libs and map do (no " (deleted)"); a deleted file keeps the suffix."""
        memfd = TASKS.splitlines()[1].replace("exe_flags=-", "exe_flags=memfd").replace(
            "exe=/usr/sbin/cron", "exe=/memfd:x (deleted)")
        tasks, _ = K.parse_tasks("\n".join([TASKS.splitlines()[0], memfd, TASKS.splitlines()[2]]) + "\n")
        m, ff = (ps.Row(t, {}) for t in tasks)
        self.assertEqual((m.exe_shown, ff.exe_shown), ("/memfd:x", "/usr/lib/firefox/firefox (deleted)"))
        args = types.SimpleNamespace(long=False, kernel=False, deep=False, verbose=False)
        body = "\n".join(ps.process_table([m, ff], args))
        self.assertIn("/memfd:x", body)
        self.assertNotIn("/memfd:x (deleted)", body)

    def test_tree_keeps_every_row(self):
        """--tree: a parent cycle (10 <-> 11) drops no row, and a deep chain needs no recursion."""
        def row(pid, ppid):
            return types.SimpleNamespace(pid=pid, ppid=ppid, depth=0)
        rows = [row(1, 0), row(10, 11), row(11, 10), row(12, 1), row(13, 13)]
        out = ps.ordered(rows, ps.SORT["pid"], True)
        self.assertEqual(sorted(r.pid for r in out), [1, 10, 11, 12, 13])
        self.assertEqual([(r.pid, r.depth) for r in out], [(1, 0), (12, 1), (13, 0), (10, 0), (11, 1)])
        chain = [row(1, 0)] + [row(i, i - 1) for i in range(2, 5001)]
        out = ps.ordered(chain, ps.SORT["pid"], True)
        self.assertEqual((len(out), out[-1].depth), (5000, 4999))

    def test_table_escapes_names(self):
        """A comm or exe with control characters cannot forge rows or drive the terminal."""
        tasks, _ = K.parse_tasks(TASKS)
        tasks[0]["comm"] = "\033[8m\nok"
        tasks[0]["exe"] = "/tmp/x\ry"
        rows = [ps.Row(t, {}) for t in tasks]
        args = types.SimpleNamespace(long=False, kernel=False, deep=False, verbose=True)
        lines = ps.process_table(rows, args)
        self.assertEqual(len(lines), 3)
        text = "\n".join(lines)
        self.assertNotIn("\033", text)
        self.assertNotIn("\r", text)
        self.assertIn("\\x1b[8m\\nok", text)

    def test_collapse(self):
        self.assertEqual(addrspace.collapse([".note.gnu.build-id", ".interp", ".gnu.hash", ".dynsym",
                                             ".gnu.version", ".rela.dyn", ".rela.plt", ".data.rel.ro", ".data"]),
                         [".note.gnu.build-id", ".interp", ".gnu.*", ".dynsym", ".rela.*", ".data.rel.ro", ".data"])


class Interpreters(unittest.TestCase):
    def test_script_argument(self):
        """The `script` row: each interpreter's own option rules; no guess when unsure."""
        cases = [
            ("sh", "-e /etc/init.d/foo", "/etc/init.d/foo"), ("bash", "-e x.sh", "x.sh"),
            ("python3", "-Es /usr/bin/tool", "/usr/bin/tool"), ("python3", "-W ignore x.py", "x.py"),
            ("python3", "-X dev x.py", "x.py"), ("python3", "-Wignore x.py", "x.py"), ("python3", "-c code", None),
            ("python3", "-m pip install", None), ("python3", "-", None), ("python3.12", "-u -B /a/b.py arg", "/a/b.py"),
            ("node", "-r dotenv/config app.js", "app.js"), ("node", "--require=x app.js", "app.js"),
            ("node", "--inspect app.js", "app.js"), ("node", "-e 1", None), ("node", "--eval=1", None),
            ("perl", "-I /opt/lib x.pl", "x.pl"), ("perl", "-wle print", None), ("perl", "-Mstrict -w x.pl", "x.pl"),
            ("perl", "-0777 -n x.pl f", "x.pl"), ("perl", "-i.bak -p x.pl", "x.pl"),
            ("bash", "-o pipefail x.sh", "x.sh"), ("bash", "+o posix x.sh", "x.sh"), ("bash", "-c ls", None),
            ("bash", "-s", None), ("bash", "", None), ("bash", "--rcfile r -i x.sh", "x.sh"), ("dash", "-- x", "x"),
            ("ruby", "-I lib -r foo x.rb", "x.rb"), ("ruby", "-e 1", None),
            ("awk", "-F: {print} f", None), ("gawk", "-f prog.awk in", "prog.awk"), ("gawk", "--file=p.awk", "p.awk"),
            ("java", "-Xmx1g -cp a.jar Main", None), ("java", "-jar app.jar", "app.jar"), ("java", "-m mod/Main", None),
            ("tclsh", "-encoding utf-8 s.tcl", "s.tcl"), ("tclsh8.6", "s.tcl", "s.tcl"), ("wish", "-sync", None),
            ("lua5.4", "-l socket s.lua", "s.lua"), ("php", "-f x.php", "x.php"), ("php", "-r echo;", None),
            ("php8.1", "-d x=1 y.php", "y.php"), ("guile", "-s x.scm", "x.scm"), ("Rscript", "-e 1", None),
            ("Rscript", "--vanilla x.R", "x.R"), ("fish", "-c ls", None), ("gjs", "-I /x app.js", "app.js"),
            ("cron", "x", None),
        ]
        for name, line, want in cases:
            with self.subTest(name=name, args=line):
                self.assertEqual(X.script_argument(name, line.split()), want)

    def test_started_through_the_loader(self):
        """`ld.so [OPTIONS] PROGRAM ARGS`: the loader's options and PROGRAM are not the script."""
        ld = "/lib64/ld-linux-x86-64.so.2"
        cases = [
            ([ld, "/usr/bin/python3", "sleeper.py"], "python3", "sleeper.py"),
            ([ld, "--library-path", "/opt", "--inhibit-cache", "/usr/bin/python3", "-u", "s.py"], "python3", "s.py"),
            ([ld, "--argv0", "x", "/bin/sh", "-c", "cmd"], "sh", None),
            ([ld, "/usr/bin/python3"], "python3", None),
        ]
        for argv, prog, want in cases:
            with self.subTest(argv=argv):
                self.assertEqual(X.script_argument(prog, X.program_args(argv, True)), want)
        self.assertEqual(X.program_args(["python3", "x.py"], False), ["x.py"])
        self.assertIsNone(X.program_args([ld, "--audit", "a.so"], True))      # no PROGRAM


class ExtractConsole(unittest.TestCase):
    """The `checks` and `run` rows of the extract summary."""

    def console(self, res, run_detail):
        x = X.Extract.__new__(X.Extract)
        prog = types.SimpleNamespace(path="/usr/bin/victim", label="victim")
        x.lb = types.SimpleNamespace(res=res, program=prog)
        x.o = types.SimpleNamespace(flagged=False)
        x.run_info = ("written", {"memory": 1}, run_detail)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            x.print_checks("out/victim.1")
        return buf.getvalue()

    def test_no_findings(self):
        """No findings: the allowed ones are counted, and a copy that differs from the file is
        still flagged (an M1 note for a uprobe, or an allowed M1 finding)."""
        res = R.Result("extract")
        res.check("M1", "code pages")
        res.finding("M1", "/usr/bin/victim", "changed code").severity = "allowed"
        text = self.console(res, "differs from the mapped file in .text (1 bytes)")
        self.assertIn("no findings in 1 checks (1 allowed by rule); details in out/victim.1/libs.txt", text)
        self.assertIn("run     ! the runnable copy differs from the program file on disk", text)
        self.assertIn("start it only in a VM or sandbox", text)
        text = self.console(res, "identical to the mapped file (4096 bytes not in memory, not compared)")
        self.assertNotIn("run     !", text)

    def test_also_rows(self):
        """The `also` rows say how each extra object came, from libs' `via`."""
        def obj(label, kind, via):
            return types.SimpleNamespace(label=label, name=label, path="/lib/" + label, kind=kind, via=via, base=0)
        objs = [obj("a.so", "extra", "dlopen"), obj("b.so", "extra", "dlmopen"),
                obj("c.so", "extra", "not in link_map"), obj("d.so", "extra", "not asked for"),
                obj("e.so", "extra-dep", "a.so"), obj("f.so", "preload", "LD_PRELOAD"),
                obj("g.so", "preload", "(hidden)"), obj("ld.so", "loader", "ld.so PROGRAM")]
        prog = types.SimpleNamespace(elf=None, label="victim")
        x = X.Extract.__new__(X.Extract)
        x.lb = types.SimpleNamespace(program=prog, objs=objs, flagged_objects=lambda: {id(objs[2])})
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            x.print_needs()
        text = buf.getvalue()
        self.assertEqual(text.count("dlopen() plugin"), 1, text)
        self.assertRegex(text, r"b\.so +/lib/b\.so +dlmopen\(\) plugin \(own namespace\)")
        self.assertRegex(text, r"! +c\.so +/lib/c\.so +not in link_map: not loaded by ld\.so")
        # each table has a header row, on the line of its label
        self.assertRegex(text, r"(?m)^  needs +NAME +PATH +ASKED FOR BY$")
        self.assertRegex(text, r"(?m)^  also +NAME +PATH +WHY$")
        self.assertRegex(text, r"d\.so +/lib/d\.so +nothing needs it \(link_map not readable")
        self.assertRegex(text, r"e\.so +/lib/e\.so +needed by a\.so")
        self.assertRegex(text, r"f\.so +/lib/f\.so +preloaded \(LD_PRELOAD\)")
        self.assertRegex(text, r"g\.so +/lib/g\.so +preloaded \(hidden: no preload source names it, see L3\)")
        self.assertNotIn("((hidden))", text)
        # the loader row says how the loader came: started as `ld.so PROGRAM`, not through PT_INTERP
        self.assertRegex(text, r"(?m)^ +ld\.so +/lib/ld\.so +ld\.so PROGRAM$")
        objs[-1].via = "PT_INTERP"
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            x.print_needs()
        self.assertRegex(buf.getvalue(), r"(?m)^ +ld\.so +/lib/ld\.so +PT_INTERP$")


class RunComparison(unittest.TestCase):
    """compare_with_file(): only the section-table fields run_copy() zeroed are left out; any other
    change, in the ELF header too, makes the copy differ (and run_warning() warn)."""

    def compare(self, copy, zeroed):
        ref = bytearray(8192)
        ref[:4] = b"\x7fELF"
        ref[0x18:0x20] = (0x1040).to_bytes(8, "little")     # e_entry
        ref[0x28:0x30] = (0x1800).to_bytes(8, "little")     # e_shoff
        ref[0x3c:0x40] = b"\x1d\x00\x1c\x00"                # e_shnum, e_shstrndx
        data = bytearray(ref)
        copy(data)
        with tempfile.NamedTemporaryFile() as f:
            f.write(ref)
            f.flush()
            x = X.Extract.__new__(X.Extract)
            x.proc = types.SimpleNamespace(mapped_file=lambda v: f, passive=False)
            x.lb = types.SimpleNamespace(program=types.SimpleNamespace(vmas=[None], src="memory", path="/v", label="v"),
                                         res=R.Result("extract"))
            hdr = types.SimpleNamespace(is64=True, phoff=64, phdr_end=64 + 56)
            zero = [(0x28, 0x30), (0x3c, 0x3e), (0x3e, 0x40)] if zeroed else []
            x.x = types.SimpleNamespace(run_unknown=[], run_zeroed=zero, header=hdr,
                                        section_names=lambda a, b, r: ".text")
            x.run_info = ("written", {"memory": len(data)}, x.compare_with_file(bytes(data)))
        return x.run_info[2], x.run_warning()

    def test_section_fields_only(self):
        def zero(d):
            d[0x28:0x30] = bytes(8)
            d[0x3c:0x40] = bytes(4)
        self.assertEqual(self.compare(lambda d: None, False), ("identical to the mapped file", None))
        self.assertEqual(self.compare(zero, True),
                         ("same as the mapped file except the zeroed section-table fields", None))

    def test_entry_point_changed(self):
        """e_entry changed in memory: the copy starts elsewhere than the program file does."""
        def moved(d):
            d[0x28:0x30] = bytes(8)
            d[0x3c:0x40] = bytes(4)
            d[0x18] = 0x80
        detail, warn = self.compare(moved, True)
        self.assertEqual(detail, "differs from the mapped file in the ELF header (1 bytes)")
        self.assertIn("differs from the program file on disk", warn)

    def test_run_across_the_header_end(self):
        def patch(d):
            d[60:70] = b"\xcc" * 10                         # e_shnum..e_shstrndx and the first program header
        detail, warn = self.compare(patch, False)
        self.assertEqual(detail, "differs from the mapped file in the ELF header (4 bytes), program headers (6 bytes)")
        self.assertIsNotNone(warn)

    def test_run_across_the_program_headers_end(self):
        """Only the 56 bytes of the table count as program headers; the rest goes by section."""
        def patch(d):
            d[60:400] = b"\xcc" * 340
        detail, _ = self.compare(patch, False)
        self.assertEqual(detail, "differs from the mapped file in the ELF header (4 bytes), "
                                 "program headers (56 bytes), .text (280 bytes)")


class Signals(unittest.TestCase):
    """A signal that arrived just before a mask change: pthread_sigmask() raises KeyboardInterrupt
    after changing the mask (CPython runs the handlers then)."""

    def test_signals_held_restores_the_mask(self):
        real = signal.pthread_sigmask
        before = real(signal.SIG_BLOCK, ())

        def late_signal(how, sigs):
            old = real(how, sigs)
            if how == signal.SIG_BLOCK and signal.SIGINT in set(sigs):
                raise KeyboardInterrupt
            return old
        try:
            with mock.patch.object(signal, "pthread_sigmask", late_signal), self.assertRaises(KeyboardInterrupt):
                with X._signals_held():
                    self.fail("the block ran")
            self.assertEqual(real(signal.SIG_BLOCK, ()), before)
        finally:
            real(signal.SIG_SETMASK, before)

    def test_credentials_come_back(self):
        """as_user(): the restore runs even when entering _signals_held() for it raises."""
        state, uses = {"euid": 0, "egid": os.getegid(), "groups": os.getgroups()}, []
        real_held = X._signals_held

        @contextlib.contextmanager
        def held():
            uses.append(1)
            if len(uses) == 2:                  # the restore
                raise KeyboardInterrupt
            with real_held():
                yield
        patches = [mock.patch.object(os, "setgroups", lambda v: state.__setitem__("groups", v)),
                   mock.patch.object(os, "setegid", lambda v: state.__setitem__("egid", v)),
                   mock.patch.object(os, "seteuid", lambda v: state.__setitem__("euid", v)),
                   mock.patch.object(X, "_signals_held", held)]
        with contextlib.ExitStack() as stack:
            for pt in patches:
                stack.enter_context(pt)
            with self.assertRaises(KeyboardInterrupt):
                with X.as_user((1234, 1235, [1235], "alice")):
                    self.assertEqual(state["euid"], 1234)
        self.assertEqual(state, {"euid": 0, "egid": os.getegid(), "groups": os.getgroups()})
        self.assertEqual(X._as_user_depth, 0)


class FlaggedRegions(unittest.TestCase):
    def test_finding_without_an_address(self):
        """C1's writable and executable file mapping has no `where`: its wx VMAs are saved."""
        def vma(start, perms, path):
            return types.SimpleNamespace(start=start, end=start + 0x1000, perms=perms, path=path, name=path)
        vmas = [vma(0x1000, "r-xp", "/tmp/x"), vma(0x2000, "rwxp", "/tmp/x"), vma(0x3000, "rwxp", "/tmp/y"),
                vma(0x5000, "r-xp", "")]
        res = R.Result("extract")
        res.finding("C1", "/tmp/x", "/tmp/x is mapped writable and executable at 2000-3000.")
        res.finding("C1", "anon", "executable anonymous memory", where="0x5000")
        res.finding("M1", "/tmp/y", "changed code", where="0x3000")         # not a region check
        x = X.Extract.__new__(X.Extract)
        x.lb = types.SimpleNamespace(res=res)
        x.proc = types.SimpleNamespace(vmas=vmas, vma_at=lambda va: next((v for v in vmas if v.start <= va < v.end),
                                                                         None))
        self.assertEqual(sorted(x.flagged_regions()), [(0x2000, 0x3000), (0x5000, 0x6000)])


# ---------------------------------------------------------------- the output folder
class OutputFolder(unittest.TestCase):
    """extract writes as root into a folder the user owns: nobody may redirect those writes."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.d = os.path.realpath(self._tmp.name)       # TMPDIR may be reached through a symlink
        with contextlib.suppress(OSError):              # ... or have a default ACL: not inherited here
            os.removexattr(self.d, "system.posix_acl_access")
        with contextlib.suppress(OSError):
            os.removexattr(self.d, "system.posix_acl_default")
        self.base = os.path.join(self.d, "out")
        self.elsewhere = os.path.join(self.d, "etc")     # what an attacker points the writes at
        os.mkdir(self.elsewhere)

    def tearDown(self):
        self._tmp.cleanup()

    def tmp_path(self, out):
        return os.path.join(self.base, out.tmp)

    def test_swapped_folder_is_not_followed(self):
        """The folder renamed away and replaced by a symlink: the writes stay in the real folder."""
        out = X.Output(self.base, "victim.42")
        try:
            out.write("victim.mem", b"m")
            moved = os.path.join(self.d, "moved")
            os.rename(self.tmp_path(out), moved)
            os.symlink(self.elsewhere, self.tmp_path(out))
            out.write("libs.txt", b"l")
            out.write("objects/libc.so.6.mem", b"o")
            self.assertEqual(os.listdir(self.elsewhere), [])
            self.assertEqual(sorted(os.listdir(moved)), ["libs.txt", "objects", "victim.mem"])
            with self.assertRaisesRegex(OSError, "moved or replaced"):
                out.commit()                # never renames the attacker's symlink into place
            self.assertFalse(os.path.lexists(os.path.join(self.base, "victim.42")))
        finally:
            out.discard()
        self.assertEqual(os.listdir(self.elsewhere), [])

    def test_planted_names_are_not_followed(self):
        """A symlink planted where a file or subfolder will go makes the write fail, not follow it."""
        out = X.Output(self.base, "victim.42")
        try:
            os.symlink(os.path.join(self.elsewhere, "libs.txt"), os.path.join(self.tmp_path(out), "libs.txt"))
            os.symlink(self.elsewhere, os.path.join(self.tmp_path(out), "objects"))
            with self.assertRaises(FileExistsError):
                out.write("libs.txt", b"l")
            with self.assertRaises(FileExistsError):
                out.write("objects/x.mem", b"x")
        finally:
            out.discard()
        self.assertEqual(os.listdir(self.elsewhere), [])

    def test_modes(self):
        out = X.Output(self.base, "victim.42")
        try:
            out.write("victim.mem", b"m")
            out.write("victim.run", b"r", 0o700)
            out.write("anon/1000-2000.bin", b"a")
            out.commit()
        finally:
            out.close()
        f = os.path.join(self.base, "victim.42")

        def mode(p):
            return stat.S_IMODE(os.stat(os.path.join(f, p)).st_mode)
        self.assertEqual((mode("."), mode("victim.mem"), mode("victim.run"), mode("anon"), mode("anon/1000-2000.bin")),
                         (0o700, 0o600, 0o700, 0o700, 0o600))

    def earlier(self, files=("manifest.txt",)):
        f = os.path.join(self.base, "victim.42")
        os.makedirs(f)
        for n in files:
            with open(os.path.join(f, n), "w") as fh:
                fh.write("old")
        return f

    def test_replace_only_when_complete(self):
        f = self.earlier()
        out = X.Output(self.base, "victim.42")
        out.write("manifest.txt", b"new")
        out.discard()                       # the run failed: the earlier extraction stays
        with open(os.path.join(f, "manifest.txt")) as fh:
            self.assertEqual(fh.read(), "old")
        self.assertEqual(os.listdir(self.base), ["victim.42"])
        out = X.Output(self.base, "victim.42")
        try:
            out.write("manifest.txt", b"new")
            out.commit()
        finally:
            out.close()
        self.assertTrue(out.replaced)
        with open(os.path.join(f, "manifest.txt")) as fh:
            self.assertEqual(fh.read(), "new")
        self.assertEqual(os.listdir(self.base), ["victim.42"])

    def test_refuse_what_is_not_an_extraction(self):
        self.earlier(files=("notes.txt",))
        with self.assertRaisesRegex(OSError, "not an earlier extraction"):
            X.Output(self.base, "victim.42")
        os.symlink(self.elsewhere, os.path.join(self.base, "link.1"))
        with self.assertRaisesRegex(OSError, "not an earlier extraction"):
            X.Output(self.base, "link.1")
        open(os.path.join(self.base, "file.1"), "w").close()
        with self.assertRaisesRegex(OSError, "not an earlier extraction"):
            X.Output(self.base, "file.1")
        self.assertEqual(sorted(os.listdir(self.base)), ["file.1", "link.1", "victim.42"])
        os.mkdir(os.path.join(self.base, "empty.1"))
        out = X.Output(self.base, "empty.1")       # an empty folder may be replaced
        out.discard()

    def test_writes_as_the_sudo_user(self):
        """Under sudo, every change to the file system (DIR's parents, the folder, subfolders, files,
        the renames of commit() and the deletes of discard()) is made with the user's credentials,
        and root's come back afterwards, also after an error."""
        calls, ops = [], []
        state = {"euid": 0}

        def rec(name):
            def f(v):
                calls.append((name, v))
                if name == "seteuid":
                    state["euid"] = v
            return f

        def as_who(name, real, creates=None):
            def f(*a, **kw):
                if creates is None or a[1] & creates:
                    ops.append((name, state["euid"]))
                return real(*a, **kw)
            return f
        self.earlier()                      # commit() replaces it: rename aside, then delete
        patches = [mock.patch.object(X, "sudo_user", return_value=(1234, 1235, [1235, 27], "alice")),
                   mock.patch.object(os, "setgroups", rec("setgroups")),
                   mock.patch.object(os, "setegid", rec("setegid")),
                   mock.patch.object(os, "seteuid", rec("seteuid")),
                   mock.patch.object(os, "open", as_who("open O_CREAT", os.open, os.O_CREAT))]
        patches += [mock.patch.object(os, n, as_who(n, getattr(os, n)))
                    for n in ("makedirs", "mkdir", "rename", "rmdir", "unlink")]
        with contextlib.ExitStack() as stack:
            for pt in patches:
                stack.enter_context(pt)
            out = X.Output(self.base, "victim.42")
            out.write("victim.mem", b"m")
            out.write("anon/1-2.bin", b"a")
            out.write("manifest.txt", b"m")
            out.commit()
            out.close()
            self.assertEqual(state["euid"], 0)
            del calls[:]
            out = X.Output(os.path.join(self.base, "a", "b"), "victim.42")
            out.write("victim.mem", b"m")
            out.write("objects/x.mem", b"x")
            with mock.patch.object(out, "_dir", side_effect=OSError(28, "No space left on device")):
                with self.assertRaises(OSError):
                    out.write("anon/x.bin", b"x")
            out.discard()
            self.assertEqual(X.sudo_user.call_count, 2)    # once per Output: it may go through NSS
        self.assertEqual(calls[:3], [("setgroups", [1235, 27]), ("setegid", 1235), ("seteuid", 1234)])
        self.assertEqual(calls[3], ("seteuid", 0))
        self.assertEqual(calls[-1], ("setgroups", os.getgroups()))
        self.assertEqual(state["euid"], 0)
        names = {n for n, _ in ops}
        self.assertLessEqual({"makedirs", "mkdir", "open O_CREAT", "rename", "rmdir", "unlink"}, names, ops)
        self.assertEqual([op for op in ops if op[1] != 1234], [])
        self.assertEqual(sorted(os.listdir(self.base)), ["a", "victim.42"])
        self.assertEqual(os.listdir(os.path.join(self.base, "a", "b")), [])

    def test_interrupted_while_deleting_the_earlier_one(self):
        """Ctrl-C while commit() deletes the earlier extraction: the new one stays in place, and
        discard() (as Extract.run calls it) deletes nothing; only the old copy is left aside."""
        f = self.earlier()
        out = X.Output(self.base, "victim.42")
        out.write("manifest.txt", b"new")
        err = io.StringIO()
        with mock.patch.object(X, "_rmtree_at", side_effect=KeyboardInterrupt), contextlib.redirect_stderr(err):
            with self.assertRaises(KeyboardInterrupt):
                try:
                    out.commit()
                except BaseException:
                    out.discard()
                    raise
        with open(os.path.join(f, "manifest.txt")) as fh:
            self.assertEqual(fh.read(), "new")
        left = sorted(os.listdir(self.base))
        self.assertEqual(left[1:], ["victim.42"])
        self.assertTrue(left[0].startswith(".victim.42.old-"), left)
        self.assertIn("could not delete the earlier extraction", err.getvalue())
        self.assertIn("the new extraction is complete", err.getvalue())

    def test_deeply_nested_earlier_one(self):
        """An earlier extraction nested deeper than the recursion and descriptor limits is still
        deleted, without a traceback (anyone who can write the folder can make one)."""
        f = self.earlier()
        os.symlink(self.elsewhere, os.path.join(f, "link"))         # never followed
        with open(os.path.join(self.elsewhere, "keep"), "w"):
            pass
        fd = os.open(f, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for _ in range(1500):                                   # > sys.getrecursionlimit(), > 1024 fds
                os.mkdir("d", dir_fd=fd)
                with open(os.open("x", os.O_WRONLY | os.O_CREAT, 0o600, dir_fd=fd), "w"):
                    pass
                nfd = os.open("d", os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
                os.close(fd)
                fd = nfd
        finally:
            os.close(fd)
        out = X.Output(self.base, "victim.42")
        out.write("manifest.txt", b"new")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            out.commit()
        out.close()
        self.assertEqual((os.listdir(self.base), err.getvalue()), (["victim.42"], ""))
        self.assertEqual(os.listdir(self.elsewhere), ["keep"])

    def test_error_while_deleting_the_earlier_one(self):
        """Any error deleting the earlier extraction is reported with its name; the run succeeds."""
        self.earlier()
        out = X.Output(self.base, "victim.42")
        out.write("manifest.txt", b"new")
        err = io.StringIO()
        with mock.patch.object(X, "_rmtree_at", side_effect=RecursionError("too deep")), \
                contextlib.redirect_stderr(err):
            out.commit()
        out.close()
        self.assertIn("could not delete the earlier extraction", err.getvalue())
        self.assertIn("RecursionError: too deep; the new extraction is complete", err.getvalue())
        self.assertNotIn("interrupted", err.getvalue())

    def mine(self, warnings):
        """The warnings about the test's own folders (those above it are the caller's business)."""
        return [w for w in warnings if w.startswith((self.base, os.path.realpath(self.d)))]

    def test_dir_others_can_write(self):
        """DIR writable by others without the sticky bit (or another user's): a warning."""
        os.mkdir(self.base)
        os.chmod(self.base, 0o777)
        out = X.Output(self.base, "victim.42")
        out.discard()
        self.assertEqual(len(self.mine(out.warnings)), 1, out.warnings)
        self.assertIn("is writable by other users (mode 777, no sticky bit)", out.warnings[0])
        os.chmod(self.base, 0o1777)                 # as /tmp: others cannot rename what is not theirs
        out = X.Output(self.base, "victim.42")
        out.discard()
        self.assertEqual(self.mine(out.warnings), [])
        os.chmod(self.base, 0o700)
        with mock.patch.object(os, "geteuid", return_value=os.getuid() + 1):
            out = X.Output(self.base, "victim.42")
            out.discard()
        if os.stat(self.base).st_uid != 0:
            self.assertIn("belongs to uid", out.warnings[0])

    def test_folder_above_dir_others_can_write(self):
        """A folder above DIR that others may rename in: they can swap DIR itself, so a warning
        naming that folder (the walk goes through '..', the folders the files are really in)."""
        top = os.path.join(self.d, "shared")
        base = os.path.join(top, "a", "out")
        os.makedirs(base)
        for d in (base, os.path.dirname(base)):
            os.chmod(d, 0o755)
        os.chmod(top, 0o777)
        link = os.path.join(self.d, "link")
        os.symlink(os.path.join(top, "a"), link)            # DIR given through a symlink
        out = X.Output(os.path.join(link, "out"), "victim.42")
        out.discard()
        mine = self.mine(out.warnings)
        self.assertEqual(len(mine), 1, out.warnings)
        self.assertTrue(mine[0].startswith(os.path.realpath(top) + " is writable by other users (mode 777, "),
                        mine[0])
        os.chmod(top, 0o1777)
        out = X.Output(base, "victim.42")
        out.discard()
        self.assertEqual(self.mine(out.warnings), [])

    def test_own_private_group_may_write(self):
        """With umask 002 a user's folders are group-writable: no warning when that group is the
        user's private group, a warning when other users are in it."""
        os.mkdir(self.base)
        os.chmod(self.base, 0o775)
        gid = os.stat(self.base).st_gid
        with mock.patch.object(X, "private_group", return_value=gid):
            out = X.Output(self.base, "victim.42")
            out.discard()
        self.assertEqual(self.mine(out.warnings), [])
        with mock.patch.object(X, "private_group", return_value=None):
            out = X.Output(self.base, "victim.42")
            out.discard()
        self.assertEqual(len(self.mine(out.warnings)), 1, out.warnings)
        self.assertIn("is writable by other users (mode 775, no sticky bit)", out.warnings[0])

    def test_private_group(self):
        passwd, group = os.path.join(self.d, "passwd"), os.path.join(self.d, "group")
        with open(passwd, "w") as f:
            f.write("alice:x:1000:1000::/home/alice:/bin/sh\nbob:x:1001:1001::/home/bob:/bin/sh\n"
                    "carol:x:1002:100::/home/carol:/bin/sh\ndave:x:1003:100::/home/dave:/bin/sh\n")
        with open(group, "w") as f:
            f.write("alice:x:1000:\nbob:x:1001:bob,alice\nusers:x:100:\n")
        nss = {}                                    # gid -> members NSS adds (none: as the files say)

        def getgrgid(gid):
            return types.SimpleNamespace(gr_gid=gid, gr_mem=nss.get(gid, []))

        def pg(uid, gid, group=group):
            return X.private_group(uid, gid, passwd, group, getgrgid)
        self.assertEqual(pg(1000, 1000), 1000)
        self.assertIsNone(pg(1001, 1001))           # alice is in bob's group
        self.assertIsNone(pg(1002, 100))            # dave's primary group too
        # fails closed: anything the local files do not show gives None (group write is reported)
        self.assertIsNone(pg(1000, 1000, os.path.join(self.d, "none")))     # no group file
        self.assertIsNone(pg(1234800001, 1234800513))                       # user not in passwd (sssd)
        self.assertIsNone(pg(1000, 4242))           # not alice's primary group
        nss[1000] = ["alice", "mallory"]            # nsswitch `files [SUCCESS=merge] sss`
        self.assertIsNone(pg(1000, 1000))
        nss.clear()
        self.assertIsNone(X.private_group(1000, 1000, passwd, group, mock.Mock(side_effect=KeyError(1000))))
        with open(group, "w") as f:
            f.write("bob:x:1001:\n")
        self.assertIsNone(pg(1000, 1000))           # no line for the group
        self.assertEqual(pg(1001, 1001), 1001)
        with open(group, "w") as f:                 # glibc reads the gid as a number: 01000 is 1000
            f.write("alice:x:1000:\nstaff:x:01000:bob\n")
        self.assertIsNone(pg(1000, 1000))
        with open(group, "w") as f:                 # NIS compat: members not known
            f.write("alice:x:1000:\n+:::\n")
        self.assertIsNone(pg(1000, 1000))
        with open(group, "w", encoding="utf-8") as f:   # isdigit() takes these, int() or glibc does not
            f.write("alice:x:1000:\nodd:x:\u00b2:\nodd2:x:\u0661\u0660\u0660\u0660:bob\n")
        self.assertIsNone(pg(1000, 1000))

    def test_group_write_through_an_acl(self):
        """On a folder with an access ACL the group bits are the mask: a named user may write
        although the group is the user's private one, so the warning stays and says so."""
        os.mkdir(self.base)
        os.chmod(self.base, 0o775)
        gid = os.stat(self.base).st_gid
        # user::rwx user:65534:rwx group::rwx mask::rwx other::r-x (acl_ea_header version 2)
        acl = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", tag, perm, i) for tag, perm, i in
                                              [(1, 7, 0xffffffff), (2, 7, 65534), (4, 7, 0xffffffff),
                                               (0x10, 7, 0xffffffff), (0x20, 5, 0xffffffff)])
        try:
            os.setxattr(self.base, "system.posix_acl_access", acl)
        except OSError as e:
            self.skipTest(f"no POSIX ACL here: {e}")
        self.assertTrue(stat.S_IMODE(os.stat(self.base).st_mode) & 0o020)
        with mock.patch.object(X, "private_group", return_value=gid):
            out = X.Output(self.base, "victim.42")
            out.discard()
        mine = self.mine(out.warnings)
        self.assertEqual(len(mine), 1, out.warnings)
        self.assertIn("is writable by other users (mode 775 with an ACL, no sticky bit)", mine[0])
        os.removexattr(self.base, "system.posix_acl_access")
        os.chmod(self.base, 0o775)
        with mock.patch.object(X, "private_group", return_value=gid):
            out = X.Output(self.base, "victim.42")
            out.discard()
        self.assertEqual(self.mine(out.warnings), [])

    def test_nfs4_acl_whatever_the_mode(self):
        """An NFSv4 ACL can let a named user write in a folder of mode 755 (its mode bits come from
        OWNER@, GROUP@ and EVERYONE@ only): a note, once, whatever the mode bits say."""
        os.mkdir(self.base)
        os.chmod(self.base, 0o755)
        real = X.nfs4_acl
        with mock.patch.object(X, "nfs4_acl", return_value=True) as n4:
            out = X.Output(self.base, "victim.42")
            out.discard()
        self.assertTrue(n4.called)
        mine = self.mine(out.warnings)
        self.assertEqual(len([w for w in mine if w.startswith(self.base + " ")]), 1, out.warnings)
        self.assertIn(self.base + " has an NFSv4 ACL (mode 755): the mode bits do not show who may write", mine[0])
        os.chmod(self.base, 0o777)                  # already reported: no second line for it
        with mock.patch.object(X, "nfs4_acl", return_value=True):
            out = X.Output(self.base, "victim.42")
            out.discard()
        mine = [w for w in self.mine(out.warnings) if w.startswith(self.base + " ")]
        self.assertEqual(len(mine), 1, out.warnings)
        self.assertIn("is writable by other users (mode 777", mine[0])
        fd = os.open(self.d, os.O_PATH | os.O_DIRECTORY)
        try:
            for names, nfs4 in [(["system.nfs4_acl"], True), (["system.nfs4_acl_xdr"], True),
                                (["system.nfs4_dacl"], True), (["system.posix_acl_access"], False), ([], False)]:
                with mock.patch.object(os, "listxattr", return_value=names):
                    self.assertEqual(real(fd), nfs4, names)
            with mock.patch.object(os, "listxattr", side_effect=OSError(13, "Permission denied")):
                self.assertFalse(real(fd))
        finally:
            os.close(fd)

    def test_nfs4_acl_counts(self):
        """An NFSv4 (or OpenZFS NFSv4) ACL can grant write beyond the mode bits, as a POSIX one can."""
        fd = os.open(self.d, os.O_PATH | os.O_DIRECTORY)
        try:
            for names, acl in [(["system.nfs4_acl"], True), (["user.x", "system.nfs4_dacl"], True),
                               (["system.nfs4_acl_xdr"], True), (["system.posix_acl_access"], True),
                               (["system.posix_acl_default", "security.selinux"], False), ([], False)]:
                with mock.patch.object(os, "listxattr", return_value=names):
                    self.assertEqual(X.access_acl(fd), acl, names)
            with mock.patch.object(os, "listxattr", side_effect=OSError(95, "Operation not supported")):
                self.assertFalse(X.access_acl(fd))
            with mock.patch.object(os, "listxattr", side_effect=OSError(13, "Permission denied")):
                self.assertTrue(X.access_acl(fd))
        finally:
            os.close(fd)

    def test_shown_path_with_the_working_directory_deleted(self):
        """The summary prints after the extraction is in place: a deleted working directory
        must not turn it into an error (exit 2, 'nothing produced')."""
        gone = os.path.join(self.d, "gone")      # self.d is a physical path, as os.getcwd() gives
        os.mkdir(gone)
        cwd = os.open(".", os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.chdir(gone)
            self.assertEqual(X.shown_path(os.path.join(gone, "out")), "out")
            os.rmdir(gone)
            self.assertEqual(X.shown_path("/abs/out"), "/abs/out")
        finally:
            os.fchdir(cwd)
            os.close(cwd)

    def test_failed_rename_puts_the_earlier_one_back(self):
        f = self.earlier()
        out = X.Output(self.base, "victim.42")
        out.write("manifest.txt", b"new")
        real, n = os.rename, []

        def rename(*a, **kw):
            n.append(a)
            if len(n) == 2:                 # the new folder into place
                raise OSError(18, "Invalid cross-device link")
            return real(*a, **kw)
        with mock.patch.object(os, "rename", rename), self.assertRaises(OSError):
            try:
                out.commit()
            except BaseException:
                out.discard()
                raise
        self.assertEqual(os.listdir(self.base), ["victim.42"])
        with open(os.path.join(f, "manifest.txt")) as fh:
            self.assertEqual(fh.read(), "old")

    def test_signals_wait_for_the_renames(self):
        """SIGTERM during commit()'s renames takes effect after them, as Terminated (cli.main)."""
        done, before = [], signal.getsignal(signal.SIGTERM)
        with self.assertRaises(cli.Terminated):
            with cli._stop_cleanly():
                with X._signals_held():
                    os.kill(os.getpid(), signal.SIGTERM)
                    done.append(1)
                done.append(2)
        self.assertEqual(done, [1])
        self.assertIs(signal.getsignal(signal.SIGTERM), before)

    @unittest.skipIf(os.geteuid() == 0, "root may write anywhere")
    def test_unwritable_dir(self):
        os.mkdir(self.base, 0o500)
        try:
            with self.assertRaisesRegex(OSError, "cannot write to .*out: Permission denied"):
                X.Output(self.base, "victim.42")
        finally:
            os.chmod(self.base, 0o700)

    def test_no_switch_without_sudo(self):
        """sudo_user(): the sudo user's ids as root under sudo, None otherwise; the name and primary
        group from /etc/passwd read directly (no pwd module)."""
        users = {1234: ("alice", 1300, "/home/alice")}
        with mock.patch.object(X, "read_passwd", return_value=users), \
                mock.patch.object(os, "getgrouplist", return_value=[1235, 27]) as gl:
            with mock.patch.dict(os.environ, {"SUDO_UID": "1234", "SUDO_GID": "1235"}):
                with mock.patch.object(os, "geteuid", return_value=1000):
                    self.assertIsNone(X.sudo_user())
                with mock.patch.object(os, "geteuid", return_value=0):
                    self.assertEqual(X.sudo_user(), (1234, 1235, [1235, 27], "alice"))
                gl.assert_called_with("alice", 1235)
            with mock.patch.dict(os.environ, {"SUDO_UID": "1234"}), mock.patch.object(os, "geteuid", return_value=0):
                os.environ.pop("SUDO_GID", None)
                self.assertEqual(X.sudo_user()[:2], (1234, 1300))       # no SUDO_GID: the passwd group
            with mock.patch.dict(os.environ, {"SUDO_UID": "4321"}), mock.patch.object(os, "geteuid", return_value=0):
                os.environ.pop("SUDO_GID", None)
                os.environ.pop("SUDO_USER", None)
                self.assertEqual(X.sudo_user(), (4321, 65534, [65534], "4321"))
            gl.reset_mock()
            with mock.patch.dict(os.environ, {"SUDO_UID": "1234800001", "SUDO_GID": "1234800513",
                                              "SUDO_USER": "jdoe@corp"}), \
                    mock.patch.object(os, "geteuid", return_value=0):      # an sssd user: not in passwd
                self.assertEqual(X.sudo_user(), (1234800001, 1234800513, [1235, 27], "jdoe@corp"))
                gl.assert_called_once_with("jdoe@corp", 1234800513)
            with mock.patch.dict(os.environ, {"SUDO_UID": "0"}), mock.patch.object(os, "geteuid", return_value=0):
                self.assertIsNone(X.sudo_user())                        # sudo from root: nobody to switch to
            with mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(os, "geteuid", return_value=0):
                self.assertIsNone(X.sudo_user())


# ---------------------------------------------------------------- command line
class CommandLine(unittest.TestCase):
    def help(self, command):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), mock.patch.dict(os.environ, {"COLUMNS": "100"}), \
                self.assertRaises(SystemExit):
            cli.main([command, "--help"])
        return " ".join(buf.getvalue().split())

    def test_passive_help(self):
        """extract's --passive also says what it does to the runnable copy; libs' does not."""
        sentence = "A program in shared memory (memfd, tmpfs, /dev/shm) is not read back for the runnable copy"
        self.assertIn(sentence, self.help("extract"))
        self.assertIn("never bring a page back into RAM", self.help("libs"))
        self.assertNotIn(sentence, self.help("libs"))

    def test_raise_nofile(self):
        """The soft limit on open files goes up to the hard one (a process can map hundreds of files)."""
        with mock.patch.object(cli.resource, "getrlimit", return_value=(1024, 524288)), \
                mock.patch.object(cli.resource, "setrlimit") as setr:
            cli.raise_nofile()
            setr.assert_called_once_with(cli.resource.RLIMIT_NOFILE, (524288, 524288))
        with mock.patch.object(cli.resource, "getrlimit", return_value=(4096, 4096)), \
                mock.patch.object(cli.resource, "setrlimit") as setr:
            cli.raise_nofile()
            setr.assert_not_called()
        with mock.patch.object(cli.resource, "getrlimit", return_value=(1024, 4096)), \
                mock.patch.object(cli.resource, "setrlimit", side_effect=ValueError("not allowed")):
            cli.raise_nofile()                      # runs with the limit there is
        with mock.patch.object(cli, "raise_nofile") as rn, contextlib.redirect_stdout(io.StringIO()), \
                mock.patch.dict(cli.COMMANDS, {"ps": lambda k, a: 0}):
            self.assertEqual(cli.main(["ps"], kernel=types.SimpleNamespace(version=lambda: {})), 0)
        rn.assert_called_once_with()


# ---------------------------------------------------------------- exit codes
class ExitCodes(unittest.TestCase):
    def run_main(self, command, kernel):
        err = io.StringIO()
        with mock.patch.dict(cli.COMMANDS, {"ps": command}), contextlib.redirect_stderr(err), \
                contextlib.redirect_stdout(io.StringIO()):
            rc = cli.main(["ps"], kernel=kernel)
        return rc, err.getvalue()

    def kernel(self):
        return types.SimpleNamespace(version=lambda: {"kernel": "k"})

    def test_internal_error(self):
        """A bug exits 2 with its traceback, never 1 ("findings")."""
        def boom(k, args):
            return {}["missing"]
        rc, err = self.run_main(boom, self.kernel())
        self.assertEqual(rc, R.EXIT_ERROR)
        self.assertIn("Traceback", err)
        self.assertIn("KeyError", err)

    def test_broken_pipe(self):
        def pipe(k, args):
            raise BrokenPipeError()
        self.assertEqual(self.run_main(pipe, self.kernel()), (cli.EXIT_PIPE, ""))

    def test_error_message_is_escaped(self):
        def bad(k, args):
            raise OSError("cannot write to /tmp/\x1b[2Jx")
        rc, err = self.run_main(bad, self.kernel())
        self.assertEqual(rc, R.EXIT_ERROR)
        self.assertNotIn("\x1b", err)


# ---------------------------------------------------------------- .map round trip
EVIL_COMM = "\nverdict     ok\x1b[2J"       # a name that would forge a manifest line and clear the screen


class EvilKernel(K.Kernel):
    """The emulator, with a process name full of control characters (prctl(PR_SET_NAME) allows them)."""

    def proc(self, target):
        p = super().proc(target)
        p.task["comm"] = EVIL_COMM
        return p


@unittest.skipUnless(os.path.exists(VICTIM), NO_VICTIM)
class MapRoundTrip(unittest.TestCase):
    """extract on a live victim (through the /proc emulator), then parse_map of what it wrote."""

    def extract(self, pid, out, allow, *opts):
        from emu import EmuTransport
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(["extract", str(pid), "-o", out, "--allow", allow, *opts], kernel=EvilKernel(EmuTransport()))
        self.assertIn(rc, (0, 3), buf.getvalue())
        return buf.getvalue()

    def test_round_trip(self):
        with victim("clean") as pid, tempfile.TemporaryDirectory() as out:
            # the checkout may be anywhere, /tmp included: L4 ("in /tmp") is not under test
            allow = os.path.join(out, "test.allow")
            with open(allow, "w") as f:
                f.write("*/victim L4 *\n")
            image = json.loads(self.extract(pid, out, allow, "--json"))["image"]
            folder = image["folder"]
            self.assertTrue(os.path.isabs(folder))
            self.assertEqual(image["run"], "written", image["run_detail"])
            self.assertFalse(image["run_detail"].startswith("differs"), image["run_detail"])
            self.assertEqual(sum(image["run_sources"].values()),
                             os.path.getsize(os.path.join(folder, "victim.run")), image["run_sources"])
            with open(os.path.join(folder, "victim.map")) as f:
                text = f.read()
            m = parse_map(text)
            self.assertIsNone(m["err"])
            runs = m["runs"]
            self.assertEqual(runs[0][0], 0)
            self.assertTrue(all(a[1] == b[0] for a, b in zip(runs, runs[1:])), "runs are not contiguous")
            total = m["total"]
            self.assertEqual(runs[-1][1], total["size"])
            self.assertEqual(os.path.getsize(os.path.join(folder, "victim.mem")), total["size"])
            for kind in {r[2] for r in runs}:
                self.assertEqual(sum(r[1] - r[0] for r in runs if r[2] == kind), total[kind], kind)
            self.assertEqual(sum(total[k] for k in total if k != "size"), total["size"])

            # the name cannot forge a line or reach the terminal raw
            self.assertIn("comm=\\nverdict     ok\\x1b[2J mm=", text.splitlines()[0])
            with open(os.path.join(folder, "manifest.txt")) as f:
                manifest = f.read().splitlines()
            verdicts = [l for l in manifest if l.startswith("verdict")]
            self.assertEqual(len(verdicts), 1, verdicts)
            self.assertTrue(verdicts[0].startswith("verdict     no findings"), verdicts)
            self.assertIn(f"options     --allow {allow}", manifest)
            self.assertFalse(any("\x1b" in l for l in manifest))
            sums = manifest[manifest.index("sha256") + 1:]
            self.assertEqual(sorted(l.split()[1] for l in sums), sorted(set(image["files"]) - {"manifest.txt"}))
            for line in sums:
                h, name = line.split()
                with open(os.path.join(folder, name), "rb") as f:
                    self.assertEqual(hashlib.sha256(f.read()).hexdigest(), h, name)

            # again, as text: the earlier extraction is replaced, and only by a complete one
            console = self.extract(pid, out, allow)
            self.assertIn("  replaced  the earlier extraction", console)
            self.assertNotIn("\x1b", console)
            self.assertEqual(sorted(os.listdir(out)), sorted(["test.allow", os.path.basename(folder)]))

    def test_uncached_bytes_are_not_differences(self):
        """Bytes in neither the process nor the page cache are zero-filled: they are not compared
        with the file (no false "start it only in a VM" warning). S0's warnings reach the folder."""
        from pmscan import libs as L
        with victim("clean") as pid, tempfile.TemporaryDirectory() as out:
            allow = os.path.join(out, "test.allow")
            with open(allow, "w") as f:
                f.write("*/victim L4 *\n")
            with mock.patch.object(L, "self_check", return_value=["a stranger in the reader"]):
                image = json.loads(self.extract(pid, out, allow, "--json", "--no-pagecache"))["image"]
            self.assertEqual(image["run"], "written", image["run_detail"])
            self.assertFalse(image["run_detail"].startswith("differs"), image["run_detail"])
            self.assertRegex(image["run_detail"], r"\(\d+ bytes not in memory, not compared\)$")
            with open(os.path.join(image["folder"], "manifest.txt")) as f:
                self.assertIn("warning     results may be filtered: a stranger in the reader\n", f.read())
            with open(os.path.join(image["folder"], "libs.txt")) as f:
                self.assertEqual(f.readline(), "results may be filtered: a stranger in the reader\n")
            self.assertEqual((image["script"], image["via_loader"], image["only_copy"]), (None, False, None))

    def test_started_through_the_loader(self):
        """`ld.so PROGRAM`: the image is the program; its .map names it (# exe is the loader)."""
        from emu import EmuTransport
        from pmscan import elf as E
        with open(VICTIM, "rb") as f:
            ld = E.Elf(f.read()).interp
        if not ld or not os.path.exists(ld):
            self.skipTest("no loader")
        p = subprocess.Popen([ld, VICTIM, "clean"], stdout=subprocess.PIPE, env={"PATH": "/usr/bin:/bin"})
        try:
            pid = int(p.stdout.readline().split()[1])
            time.sleep(0.2)
            with tempfile.TemporaryDirectory() as out, contextlib.redirect_stdout(io.StringIO()) as buf:
                cli.main(["extract", str(pid), "-o", out, "--json", "--no-run"], kernel=K.Kernel(EmuTransport()))
                image = json.loads(buf.getvalue())["image"]
                with open(os.path.join(image["folder"], "victim.map")) as f:
                    head = f.read().splitlines()[:8]
        finally:
            p.kill()
            p.wait()
            p.stdout.close()
        self.assertTrue(image["via_loader"])
        self.assertTrue(head[0].startswith("# exe ") and head[0].endswith(f"path={os.path.realpath(ld)}")
                        or head[0].endswith(f"path={ld}"), head[0])
        self.assertTrue(head[1].startswith("# program dev="), head[1])
        self.assertTrue(head[1].endswith(f" path={os.path.realpath(VICTIM)}"), head[1])
        self.assertIn(f" inode_size={os.path.getsize(VICTIM)} ", head[1])
        self.assertIn("auxv_bias=- (AT_ENTRY is not this object's)", "\n".join(head))

    def test_sigterm_leaves_nothing_behind(self):
        """SIGTERM (or SIGHUP) during extract: the unfinished folder is deleted, exit 143."""
        from emu import EmuTransport
        from pmscan import libs as L

        def killed(lb):
            os.kill(os.getpid(), signal.SIGTERM)
        with victim("clean") as pid, tempfile.TemporaryDirectory() as out:
            with mock.patch.object(L.Libs, "run", killed), contextlib.redirect_stdout(io.StringIO()):
                rc = cli.main(["extract", str(pid), "-o", out], kernel=K.Kernel(EmuTransport()))
            self.assertEqual((rc, os.listdir(out)), (128 + signal.SIGTERM, []))


@unittest.skipUnless(os.path.exists(VICTIM), NO_VICTIM)
class Flagged(unittest.TestCase):
    def test_flagged_with_object(self):
        """--flagged still saves the objects with findings when --object saved another one."""
        from emu import EmuTransport
        with victim("patch") as pid, tempfile.TemporaryDirectory() as out:     # M1 in libc
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["extract", str(pid), "-o", out, "--json", "--flagged", "--no-run",
                               "--object", "ld-linux-x86-64.so.2"], kernel=K.Kernel(EmuTransport()))
            d = json.loads(buf.getvalue())
            self.assertEqual(rc, 1)
            libc = [f["object"] for f in d["findings"] if f["id"] == "M1"]
            self.assertTrue(libc, d["findings"])
            files = set(d["image"]["files"])
            self.assertIn("objects/ld-linux-x86-64.so.2.mem", files)
            self.assertIn(f"objects/{os.path.basename(libc[0])}.mem", files)
            self.assertIn("--no-run", d["image"]["run_detail"])


@unittest.skipUnless(os.path.exists(VICTIM), NO_VICTIM)
class PassiveShmem(unittest.TestCase):
    """extract --passive on a program run from a memfd: its file is shared memory, so reading it
    could swap its pages back in. Only its page cache is read; what is not there is not compared
    or not written."""

    def extract(self, pid, *opts):
        from emu import EmuTransport
        real_pread, real_preadv, bad = os.pread, os.preadv, []

        def check(fd):
            try:
                name = os.readlink(f"/proc/self/fd/{fd}")
            except OSError:
                return
            caller = sys._getframe(2).f_code.co_filename
            if name.startswith("/memfd:") and os.path.basename(caller) != "emu.py":    # emu: the page cache
                bad.append((caller, sys._getframe(2).f_lineno))

        def pread(fd, *a):
            check(fd)
            return real_pread(fd, *a)

        def preadv(fd, *a):
            check(fd)
            return real_preadv(fd, *a)
        with tempfile.TemporaryDirectory() as out, contextlib.redirect_stdout(io.StringIO()) as buf, \
                mock.patch.object(os, "pread", pread), mock.patch.object(os, "preadv", preadv):
            cli.main(["extract", str(pid), "--passive", "-o", out, "--json", *opts], kernel=K.Kernel(EmuTransport()))
        self.assertEqual(bad, [], "the memfd was read through its file")
        return json.loads(buf.getvalue())["image"]

    def test_summary_names_the_memfd(self):
        """The summary's first line names a memfd program as libs, map and ps do: no " (deleted)"."""
        from emu import EmuTransport
        with victim("memfd-exec") as pid, tempfile.TemporaryDirectory() as out, \
                contextlib.redirect_stdout(io.StringIO()) as buf:
            cli.main(["extract", str(pid), "--passive", "--no-run", "-o", out], kernel=K.Kernel(EmuTransport()))
        # (S0's "results may be filtered" can come first, e.g. with LD_PRELOAD set)
        self.assertRegex(buf.getvalue(), r"(?m)^[^ ]+  pid [0-9]+  /memfd:[^ ]+$")

    def test_memfd_program(self):
        real = X.read_file_cache
        with victim("memfd-exec") as pid:
            image = self.extract(pid)           # every page in the page cache: compared with it
            self.assertEqual((image["run"], image["run_detail"]), ("written", "identical to the mapped file"))
            self.assertEqual(image["run_sources"]["file"], 0, image["run_sources"])
            # the starting values of the writable segment not all in RAM: no runnable copy
            with mock.patch.object(X, "read_file_cache", lambda *a: (b"", False)):
                image = self.extract(pid)
            self.assertEqual(image["run"], "not written", image)
            self.assertIn("not read back with --passive", image["run_detail"])
            # they are, but the rest of the file is not: written, not compared
            with mock.patch.object(X, "read_file_cache", lambda proc, at, lo, hi:
                                   real(proc, at, lo, hi) if lo else (bytes(hi - lo), False)):
                image = self.extract(pid)
            self.assertEqual((image["run"], image["run_detail"]),
                             ("written", "not compared: the mapped file is shared memory not all in RAM "
                              "(not read back with --passive)"))


@unittest.skipUnless(os.path.exists(VICTIM), NO_VICTIM)
class FlaggedRegion(unittest.TestCase):
    def test_anon_thread(self):
        """--flagged saves the anonymous code a thread runs in (C1, C4) into anon/."""
        from emu import EmuTransport
        with victim("anon-thread") as pid, tempfile.TemporaryDirectory() as out:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["extract", str(pid), "-o", out, "--json", "--flagged", "--no-run"],
                              kernel=K.Kernel(EmuTransport()))
            d = json.loads(buf.getvalue())
            self.assertEqual(rc, 1)
            self.assertLessEqual({"C1", "C4"}, {f["id"] for f in d["findings"]}, d["findings"])
            bins = [n for n in d["image"]["files"] if n.startswith("anon/")]
            self.assertEqual(len(bins), 1, d["image"]["files"])
            with open(os.path.join(d["image"]["folder"], bins[0]), "rb") as f:
                data = f.read()
            self.assertEqual(len(data), 4096)
            self.assertEqual(data[:9], bytes([0xb8, 0x22, 0, 0, 0, 0x0f, 0x05, 0xeb, 0xf7]))    # PAUSE_LOOP
            self.assertFalse([n for n in d["image"]["notes"] if n.startswith("anon/")], d["image"]["notes"])


@unittest.skipUnless(os.path.exists(VICTIM), NO_VICTIM)
class PsLive(unittest.TestCase):
    """ps through the emulator: the walks, the header, the table, hints and JSON."""

    def ps(self, *opts):
        from emu import EmuTransport
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(["ps", *opts], kernel=K.Kernel(EmuTransport()))
        return rc, buf.getvalue()

    def test_memfd_program(self):
        with victim("memfd-exec") as pid:
            rc, text = self.ps("--json")
            rc2, tree = self.ps("--tree", "--hints")
        self.assertIn(rc, (0, 1), text[-300:])
        d = json.loads(text)
        me = [p for p in d["processes"] if p["pid"] == pid]
        self.assertEqual(len(me), 1)
        self.assertIn("memfd", me[0]["hints"])
        self.assertIn("memfd", me[0]["exe_flags"])
        self.assertEqual(d["processes"], sorted(d["processes"], key=lambda p: p["pid"]))
        self.assertIn(rc2, (0, 1))
        lines = tree.splitlines()
        self.assertTrue(lines[0].startswith("pmscan ps "), lines[0])
        self.assertTrue(lines[-1].startswith("hints: "), lines[-1])
        row = [l for l in lines if l.split()[:1] == [str(pid)]]
        self.assertEqual(len(row), 1, tree)
        self.assertIn(" /memfd:victim ", row[0] + " ")
        self.assertNotIn("(deleted)", row[0])
        parent = [l for l in lines if l.split()[:1] == [str(os.getpid())]]       # kept: an ancestor (--tree)
        self.assertEqual(len(parent), 1, tree)
        c = next(l for l in lines if l.split()[:1] == ["PID"]).index("COMM")

        def depth(l):
            return len(l[c:]) - len(l[c:].lstrip(" "))
        self.assertEqual(depth(row[0]) - depth(parent[0]), 2, (parent[0], row[0]))


# ---------------------------------------------------------------- S0
class SelfCheck(unittest.TestCase):
    """S0 reads pmscan's own link_map with the reader `libs` uses on targets (through the emulator)."""

    def test_own_link_map(self):
        from pmscan import libs
        from emu import EmuTransport
        k = K.Kernel(EmuTransport())
        paths, warnings = libs._own_link_map(k)
        self.assertEqual(warnings, [])
        self.assertTrue(any(os.path.basename(p).startswith("libc.so") for p in paths), paths)

    def test_reader_that_misreads_is_caught(self):
        from pmscan import libs
        from emu import EmuTransport
        real = libs.read_link_maps

        def skewed(proc, objs, exe, loader, **kw):      # l_ld read one word off: as a wrong layout would
            lm = real(proc, objs, exe, loader, **kw)
            for o in objs:
                o.lm = None
            lm.namespaces = [[e._replace(l_ld=e.l_ld + 8) for e in ns] for ns in lm.namespaces]
            return lm
        libs.read_link_maps = skewed
        try:
            paths, warnings = libs._own_link_map(K.Kernel(EmuTransport()))
        finally:
            libs.read_link_maps = real
        self.assertIsNone(paths)
        self.assertIn("does not match its own mappings", warnings[0])


if __name__ == "__main__":
    unittest.main()
