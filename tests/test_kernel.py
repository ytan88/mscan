# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Yiping Tan
"""The kernel-file protocol (line framing, escaping, truncation) and the readers built on it:
process.py and objects.py against hostile names, addresses and headers.
"""
import contextlib
import errno
import io
import os
import shutil
import signal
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
from pmscan import addrspace, kernel as K, objects as O  # noqa: E402
from pmscan import process as P  # noqa: E402
from pmscan.process import Process, Root, mount_fstypes, read_passwd, same_dev  # noqa: E402
import emu  # noqa: E402

IDENT = "id pid=1974 start=1201734567 exec=0\n"
PROC = IDENT + ("task comm=cron ppid=1 uid=0 threads=1 tracer=0\n"
                "mm addr=ffff8c150d5de200 pgd_pa=0x1 users=1 count=1 vmas=2 rss=7 swap=0 lists=L- uprobes=0 busy=0\n"
                "exe dev=08:02 ino=919555 size=60160 flags={flags} path={path}\n"
                "auxv AT_ENTRY=0x401000\n"
                "ranges arg=0x7ffd00000000-0x7ffd00000010 env=0x7ffd00000010-0x7ffd00000020 task_size=0x7ffffffff000\n"
                "ldenv -\nargv0 cron\nvmas exec=1 anon=1 file=1 x_anon=0 wx=0 code_priv=0\n")
PMAP = IDENT + ("# pmap pid=1974 comm=cron mm=0 pgd=0 pgd_pa=0x0\n"
                "vma 00400000-00401000 r-xp 00000000 08:02 919555 {name}\n"
                "  @ flags={flags} present=1 private=0 swap=0\n"
                "vma 7f0000000000-7f0000002000 rw-p 00000000 00:00 0\n"
                "  @ flags=anon present=0 private=0 swap=0\n"
                "vma 7f0000010000-7f0000011000 rw-s 00000000 00:01 77 /dev/zero (deleted)\n"
                "  @ flags=anon_shared,shmem present=0 private=0 swap=0\n"
                "{total}")
TOTAL = "# total vmas=3 map_count=3 extents=0 present=1\n"


class FakeTransport:
    """Canned text responses, and `mem` records of the given kinds ({va: kind}; the rest novma)."""

    def __init__(self, proc=None, pmap=None, pages=None, exe_flags="-", exe="/usr/sbin/cron",
                 name="/usr/sbin/cron", vflags="-", total=TOTAL, vtop=""):
        self.texts = {"version": "pmscan 2 protocol 3 kernel=k srcversion=x\n",
                      "proc": proc or PROC.format(flags=exe_flags, path=exe),
                      "pmap": pmap or PMAP.format(name=name, flags=vflags, total=total),
                      "anchors": "anchor paging: levels=4 pti=1 task_size_max=0x7ffffffff000\n",
                      "vtop": IDENT + vtop}
        self.pages = pages or {}
        self.preads = []
        self.requests = []              # (file, request) in order

    def present(self):
        return True

    def text(self, name, request=None):
        self.requests.append((name, request))
        return self.texts[name]

    def mem(self, request):
        t = self
        self.requests.append(("mem", request))

        class Reader:
            def pread(self, size, pos):
                t.preads.append(pos)
                out = b""
                for i in range(size // K.REC_SIZE):
                    va = pos + i * K.PAGE
                    kind = t.pages.get(va, "novma")
                    data = b"\x42" * K.PAGE if kind in K.DATA_KINDS else bytes(K.PAGE)
                    if isinstance(kind, tuple):         # (kind, its bytes)
                        kind, data = kind
                    out += K._REC.pack(va, 1, 0, 0, 0, K.KINDS.index(kind), 0) + data
                return out

            def close(self):
                pass
        return Reader()


def proc_of(passive=True, **kw):
    t = FakeTransport(**kw)
    return Process(K.Kernel(t), 1974, passive=passive), t


# ---------------------------------------------------------------- line framing (C1)
class Framing(unittest.TestCase):
    """Only '\\n' ends a line: names with other line breaks cannot forge lines."""

    BREAKS = ("\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", " ", " ")

    def test_proc_exe_path(self):
        for br in self.BREAKS:
            with self.subTest(br=repr(br)):
                forged = f"/tmp/x{br}id pid=1 start=0 exec=0{br}task comm=sshd uid=0 tracer=0{br}mm uprobes=0"
                p = K.parse_proc(PROC.format(flags="-", path=forged))
                self.assertEqual(p.ident, K.Ident(1974, 1201734567, 0))
                self.assertEqual((p.comm, p.task["uid"], p.mm["uprobes"]), ("cron", "0", "0"))
                self.assertEqual(p.exe_path, forged)

    def test_first_line_wins(self):
        p = K.parse_proc(PROC.format(flags="-", path="/x") + "id pid=1 start=0 exec=0\ntask comm=sshd uid=0\n")
        self.assertEqual((p.ident.pid, p.comm), (1974, "cron"))
        ident, _, _ = K.parse_pmap(PMAP.format(name="/x", flags="-", total=TOTAL) + "id pid=1 start=0 exec=0\n")
        self.assertEqual(ident.pid, 1974)
        w = K.parse_vtop(IDENT + "vma 00400000-00401000 r-xp 00000000 08:02 1 /a\n"
                         "vma 00500000-00501000 r-xp 00000000 08:02 1 /b\nid pid=1 start=0 exec=0\n")
        self.assertEqual((w["ident"].pid, w["vma"].name), (1974, "/a"))

    def test_pmap_names(self):
        for br in self.BREAKS:
            with self.subTest(br=repr(br)):
                name = f"/tmp/lib.so{br}  @ dev=0:0 ino=0 flags=- present=0{br}vma 1000-2000 r-xp 0 08:01 1 /usr/bin/legit"
                _, vmas, totals = K.parse_pmap(PMAP.format(name=name, flags="deleted,wx", total=TOTAL))
                self.assertEqual(len(vmas), 3)
                self.assertEqual((vmas[0].name, vmas[0].flags), (name, {"deleted", "wx"}))
                self.assertIsNone(K.pmap_incomplete(vmas, totals))

    def test_vma_name_fields(self):
        """One space separates the fields: a name's leading spaces or NBSP stay in it."""
        for name in ("  x", "\xa0lib.so", " a b"):
            v = K.parse_vma_line(f"00400000-00401000 r-xp 00000000 08:02 1 {name}")
            self.assertEqual(v.name, name)
        self.assertEqual(K.parse_vma_line("00400000-00401000 rw-p 00000000 00:00 0").name, "")

    def test_tasks_rows(self):
        line = ("tasks pid=5 tgid=5 ppid=1 uid=1000 comm=a mm=0 flags=L------- argv0=a exe_flags=- "
                "exe=/tmp/a{br}tasks pid=1 tgid=1 ppid=0 uid=0 comm=init exe=/sbin/init")
        for br in self.BREAKS:
            tasks, summary = K.parse_tasks("== tasks: entries=1 unique_mm=1 ==\n" + line.format(br=br) + "\n")
            self.assertEqual([t["pid"] for t in tasks], ["5"], repr(br))
            self.assertIsNone(summary["truncated"])


# ---------------------------------------------------------------- escaping (C1)
class Escaping(unittest.TestCase):
    NAMES = ["/usr/lib/libc.so.6", "/tmp/a b (deleted)", "/tmp/x\ny", "/tmp/back\\slash", "/tmp/lit\\012eral",
             "/tmp/café", "/tmp/\x7f\x01\x1f", "/tmp/ x", os.fsdecode(b"/tmp/bad\xff\xfeutf8"),
             "/tmp/\x0c\r\t"]

    def test_path_round_trip(self):
        for name in self.NAMES:
            with self.subTest(name=repr(name)):
                text = emu._escape_path(name)
                self.assertNotIn("\n", text)
                self.assertFalse(any(c < " " or c == "\x7f" for c in text), repr(text))
                self.assertEqual(K.unescape(text), name)
                self.assertEqual(os.fsencode(K.unescape(text)), os.fsencode(name))

    def test_comm_round_trip(self):
        for comm in ("cron", "Web Content", "\nid pid=1", "a\\b", "\x1b[8m", "été"):
            text = emu._escape(comm)
            self.assertFalse(any(c <= " " or c >= "\x7f" for c in text), repr(text))
            self.assertEqual(K.unescape(text), comm)

    def test_unescape_strict(self):
        self.assertEqual(K.unescape(r"a\777b"), r"a\777b")       # not a byte: left alone
        self.assertEqual(K.unescape(r"\134012"), "\\012")         # an escaped backslash, then text

    def test_parsers_unescape(self):
        p = K.parse_proc(PROC.format(flags="deleted", path=r"/tmp/x\012y (deleted)"))
        self.assertEqual(p.exe_path, "/tmp/x\ny (deleted)")
        v = K.parse_vma_line(r"00400000-00401000 r-xp 00000000 08:02 1 /tmp/a\015b")
        self.assertEqual(v.name, "/tmp/a\rb")
        tasks, _ = K.parse_tasks("tasks pid=5 comm=a\\040b argv0=- exe=/tmp/\\134x\n")
        self.assertEqual((tasks[0]["comm"], tasks[0]["exe"]), ("a b", "/tmp/\\x"))


# ---------------------------------------------------------------- deleted, by flag
class Deleted(unittest.TestCase):
    def test_vma(self):
        _, vmas, _ = K.parse_pmap(PMAP.format(name="/tmp/x (deleted)", flags="-", total=TOTAL))
        self.assertEqual((vmas[0].path, vmas[0].deleted), ("/tmp/x (deleted)", False))   # its real name
        _, vmas, _ = K.parse_pmap(PMAP.format(name="/tmp/x (deleted)", flags="deleted", total=TOTAL))
        self.assertEqual((vmas[0].path, vmas[0].deleted), ("/tmp/x", True))
        v = K.parse_vma_line("00400000-00401000 r-xp 00000000 08:02 1 /tmp/x (deleted)")      # vtop: no flags
        self.assertEqual((v.path, v.deleted), ("/tmp/x", True))
        self.assertFalse(vmas[2].private_anon)            # shared anonymous memory is shmem
        self.assertTrue(vmas[1].private_anon)
        z = K.parse_vma_line("7f0000000000-7f0000001000 r-xp 00000000 00:06 5 /dev/zero")
        self.assertEqual((z.is_file, z.anonymous, z.private_anon, z.path), (False, True, True, None))
        z = K.parse_vma_line("7f0000000000-7f0000001000 rw-s 00000000 00:01 7 /dev/zero (deleted)")
        self.assertFalse(z.private_anon)

    def test_exe_path(self):
        proc, _ = proc_of(exe="/tmp/x (deleted)")
        self.assertEqual(proc.exe_path, "/tmp/x (deleted)")
        proc, _ = proc_of(exe="/tmp/x (deleted)", exe_flags="deleted,memfs")
        self.assertEqual(proc.exe_path, "/tmp/x")


# ---------------------------------------------------------------- truncation (C5)
class Truncation(unittest.TestCase):
    def test_pmap(self):
        proc, _ = proc_of()
        self.assertIsNone(proc.truncated)
        proc, _ = proc_of(total="# truncated\n")
        self.assertIn("cut at its size limit", proc.truncated)
        proc, _ = proc_of(total="")
        self.assertIn("no total line", proc.truncated)
        proc, _ = proc_of(total="# total vmas=3 map_count=9\n")
        self.assertIn("of 9", proc.truncated)

    def test_tasks_and_xcheck(self):
        _, s = K.parse_tasks("== tasks: entries=1 unique_mm=1 TRUNCATED (raise max_entries) ==\n")
        self.assertIn("max_entries", s["truncated"])
        _, s = K.parse_tasks("== tasks: entries=1 unique_mm=1 ==\ntasks pid=1 exe=/x\n# truncated\n")
        self.assertIn("size limit", s["truncated"])
        x = K.parse_xcheck("== xcheck ==\n== tasks: entries=1 unique_mm=1 ==\n"
                           "== lru: entries=1 unique_mm=1 TRUNCATED (raise max_entries) ==\n")
        self.assertIsNone(x["walks"]["tasks"]["truncated"])
        self.assertIn("max_entries", x["walks"]["lru"]["truncated"])
        self.assertTrue(x["truncated"].startswith("lru:"))
        self.assertIn("size limit", K.parse_xcheck("== xcheck ==\n# truncated\n")["truncated"])


# ---------------------------------------------------------------- addresses
class Addresses(unittest.TestCase):
    def test_memfile_bounds(self):
        """Offsets >= 2**63 or < 0 give no records (os.pread would raise OverflowError/EINVAL)."""
        class Boom:
            def pread(self, size, pos):
                raise AssertionError(f"pread at {pos:#x}")
        m = K.MemFile(Boom())
        for pos in (1 << 63, (1 << 64) - K.PAGE, -K.PAGE):
            self.assertEqual(m.pages(pos, 4), [])

    def test_unknown_kind(self):
        t = FakeTransport()
        k = K.Kernel(t)
        rec = K._REC.pack(0x1000, 0, 0, 0, 0, K.MS_PG_NR, 0) + bytes(K.PAGE)

        class R:
            def pread(self, size, pos):
                return rec if pos == 0x1000 else b""
        self.assertEqual(K.MemFile(R()).pages(0x1000, 1)[0].kind, "other")    # not "gap"
        self.assertTrue(k.version())

    def test_read_outside(self):
        proc, t = proc_of(pages={0x400000: "file"})
        for va in (-0x10, 1 << 63, 0xffffffffffff0000, 0x7ffffffff000 - 8):
            self.assertIsNone(proc.read(va, 16))
        self.assertEqual(t.preads, [])
        self.assertEqual(proc.unread_reason(0xffffffffffff0000, 0xffffffffffff0010), "not mapped")
        self.assertEqual(proc.read(0x400000, 4), b"\x42" * 4)

    def test_parse_addr(self):
        self.assertEqual(addrspace.parse_addr("0x7f00"), 0x7f00)
        self.assertEqual(addrspace.parse_addr("7F00"), 0x7f00)
        for bad in ("-0x10", "1_000", "", "0x", "zz"):
            with self.assertRaisesRegex(ValueError, "hexadecimal"):
                addrspace.parse_addr(bad)


# ---------------------------------------------------------------- page kinds (C3, C4)
class PageKinds(unittest.TestCase):
    def test_nopte(self):
        """No PTE: zeros only in private anonymous memory; shmem is not read with passive."""
        proc, _ = proc_of(pages={0x7f0000000000: "nopte", 0x7f0000010000: "nopte"})
        self.assertEqual(proc.read(0x7f0000000000, 8), bytes(8))
        self.assertIsNone(proc.read(0x7f0000010000, 8))
        self.assertIn("shared memory", proc.unread_reason(0x7f0000010000, 0x7f0000010008))

    def test_reasons(self):
        proc, _ = proc_of(pages={0x7f0000000000: "swap", 0x7f0000001000: "busy"})
        self.assertIsNone(proc.read(0x7f0000000000, 8))
        self.assertEqual(proc.unread_reason(0x7f0000000000, 0x7f0000000008), "swapped out")
        self.assertIsNone(proc.read(0x7f0000001000, 8))
        self.assertEqual(proc.unread_reason(0x7f0000001000, 0x7f0000001008), "busy (try again)")
        self.assertEqual(proc.unread_reason(0x7f0000000000, 0x7f0000002000), "swapped out, busy (try again)")
        self.assertEqual(proc.unread_reason(0x10, 0x20), "not readable")

    def test_noread_reasons(self):
        """noread in a file VMA: a memory error, or (protocol 3) a page that is not the file's."""
        proc, _ = proc_of(pages={0x400000: "noread", 0x7f0000000000: "noread"})
        self.assertIsNone(proc.read(0x400000, 8))
        self.assertIn("not a page of the mapped file", proc.unread_reason(0x400000, 0x400008))
        self.assertIsNone(proc.read(0x7f0000000000, 8))
        self.assertEqual(proc.unread_reason(0x7f0000000000, 0x7f0000000008), "a memory error (hwpoison)")
        proc, _ = proc_of(vflags="hugetlb,noread", pages={0x400000: "noread"})
        proc.read(0x400000, 8)
        self.assertEqual(proc.unread_reason(0x400000, 0x400008), "device or hugetlb memory")

    def test_busy_retry_not_swapped_in(self):
        """A busy page read again is plain data, not a page brought back in."""
        proc, t = proc_of(pages={0x400000: "file"})
        vma = proc.vma_at(0x400000)
        busy = K.Page(0x400000, 0, 0, vma.ino, 0, "busy", bytes(K.PAGE))
        kind, data, back = O._source(proc, busy, 0x400000, 0, vma.dev, vma.ino, True)
        self.assertEqual((kind, data[:1], back), ("file", b"\x42", 0))

    def test_vma_at(self):
        proc, _ = proc_of()
        for va, start in ((0x400000, 0x400000), (0x400fff, 0x400000), (0x7f0000001000, 0x7f0000000000)):
            self.assertEqual(proc.vma_at(va).start, start)
        for va in (0, 0x401000, 0x7f0000002000, 1 << 62):
            self.assertIsNone(proc.vma_at(va))


# ---------------------------------------------------------------- objects from hostile headers
def elf64(loads, phoff=64, shoff=0, shnum=0):
    """An ELF64 header + program headers: loads = [(offset, vaddr, filesz, memsz, flags)]."""
    h = b"\x7fELF\x02\x01\x01" + bytes(9)
    h += struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, phoff, shoff, 0, 64, 56, len(loads), 64, shnum, 0)
    for off, va, fs, ms, fl in loads:
        h += struct.pack("<IIQQQQQQ", 1, fl, off, va, va, fs, ms, 0x1000)
    return h.ljust(K.PAGE, b"\0")


class FakeProc:
    """Enough of Process for find_objects(): VMAs, a mapped file or memory, no link_map."""

    def __init__(self, vmas, files=None, memory=None):
        self.vmas, self.files, self.memory = vmas, files or {}, memory or {}
        self.passive, self.swapped_in, self.unread = True, {}, {}

    def mapped_file(self, v):
        return self.files.get(v.start)

    def read(self, va, size, why=""):
        base = K.PAGE * (va // K.PAGE)
        out = b""
        for a in range(base, va + size, K.PAGE):
            if a not in self.memory:
                return None
            out += self.memory[a]
        return out[va - base:va - base + size]

    def pages(self, va, n, cache=True):
        return [K.Page(va + i * K.PAGE, 1, 0, 1, 0, "anon", self.memory[va + i * K.PAGE])
                if va + i * K.PAGE in self.memory else None for i in range(n)]

    def vma_at(self, va):
        return next((v for v in self.vmas if v.contains(va)), None)


def vma(start, end, perms, off=0, ino=5, name="/x/lib.so"):
    v = K.Vma(start, end, perms, off, "08:01", ino, name)
    v.has_attrs = True
    return v


class HostileObjects(unittest.TestCase):
    def test_broken_header_is_orphan(self):
        with tempfile.TemporaryFile() as f:
            f.write(b"\x7fELF\x03\x01" + bytes(58) + b"\xc3" * 4096)
            f.flush()
            v = vma(0x400000, 0x401000, "r-xp")
            objs = O.find_objects(FakeProc([v], files={0x400000: f}))
            self.assertEqual((len(objs.all), objs.orphans, objs.anonx), (0, [v], []))

    def test_huge_header_from_memory(self):
        """A header from memory cannot make us allocate what it asks: it is refused or capped."""
        v = vma(0x400000, 0x402000, "r-xp")
        for fs, ms in ((1 << 62, 1 << 62), (1 << 34, 1 << 34), (1 << 40, 0x1000), ((1 << 64) - 1, (1 << 64) - 1)):
            with self.subTest(filesz=hex(fs)):
                p = FakeProc([v], memory={0x400000: elf64([(0, 0, fs, ms, 5)])})
                objs = O.find_objects(p)
                if objs.all:
                    o = objs.all[0]
                    self.assertLessEqual(o.size, 0x2000 + O.SECTION_SLACK)
                else:
                    self.assertEqual(objs.orphans, [v])

    def test_sane_header_from_memory(self):
        v = vma(0x400000, 0x402000, "r-xp")
        p = FakeProc([v], memory={0x400000: elf64([(0, 0, 0x1800, 0x1800, 5)])})
        o, = O.find_objects(p).all
        self.assertEqual((o.src, o.size, o.end), ("memory", 0x1800, 0x402000))

    def test_program_headers_past_the_first_page(self):
        """80 PT_LOADs (the table ends past 4096), the code one last: all are read, or none."""
        loads = [(0, 0, 0x1000, 0x1000, 4)] + [(0x1000, 0x1000, 0x10, 0x10, 4)] * 78 + \
            [(0x1000, 0x1000, 0x1000, 0x1000, 5)]
        h = elf64(loads).ljust(2 * K.PAGE, b"\0")
        self.assertGreater(64 + 80 * 56, K.PAGE)
        v = vma(0x400000, 0x402000, "r-xp")
        e, partial, _ = O._elf_from_memory(FakeProc([v], memory={0x400000: h[:K.PAGE], 0x401000: h[K.PAGE:]}), v)
        self.assertEqual((len(e.loads), e.loads[-1].flags, partial), (80, 5, False))
        # the second page unreadable: the header is unknown, not a header with 72 of its 80 loads
        e, partial, _ = O._elf_from_memory(FakeProc([v], memory={0x400000: h[:K.PAGE]}), v)
        self.assertIsNone(e)

    def test_end_from_vmas_unless_laid_out(self):
        """An object no loader laid out ends with its VMAs, not with its headers' span."""
        with tempfile.NamedTemporaryFile() as f:
            f.write(elf64([(0, 0, 0x1000, 0x1000, 4), (0x1000, 0x20000, 0x1000, 0x1000, 5)]))
            f.write(b"\xc3" * 0x1000)
            f.flush()
            v = vma(0x400000, 0x401000, "r--p")
            with open(f.name, "rb") as g:
                objs = O.find_objects(FakeProc([v], files={0x400000: g}))
                o, = objs.all
                self.assertEqual((o.end, o.image_end), (0x401000, 0x421000))
                o.from_kernel = True
                self.assertEqual(o.end, 0x421000)
                self.assertIs(objs.at(0x400800), o)
                self.assertIsNone(objs.at(0x401000))


class CopyBudget(unittest.TestCase):
    """Object files not owned by root are copied: once per file, only the part the parser uses, and at
    most MAX_COPIED bytes of data per process (r4 core-py 1), the program's and executed files' first
    (r5 core-py 1)."""

    def write(self, path, body, size, sparse=False):
        with open(path, "wb") as f:
            f.write(body)
            if sparse:                  # holes, and one byte at the end
                f.seek(size - 1)
                f.write(b"\xff")
            else:
                f.write(b"\x01" * (size - len(body)))

    def test_one_copy_per_file(self):
        with tempfile.TemporaryDirectory() as d:
            n = 8 << 20
            self.write(d + "/big.so", elf64([(0, 0, n, n, 5)]), n, sparse=True)
            vs = [vma(0x10000000 + i * 0x1000000, 0x10000000 + i * 0x1000000 + K.PAGE, "r-xp") for i in range(16)]
            with open(d + "/big.so", "rb") as f:
                with mock.patch.object(O, "_copy_file", wraps=O._copy_file) as cp:
                    objs = O.find_objects(FakeProc(vs, files={v.start: f for v in vs}))
            self.assertEqual(len(objs.all), 16)
            self.assertEqual(len({id(o.elf) for o in objs}), 1)
            self.assertEqual(cp.call_count, 1)

    def test_only_what_the_header_names(self):
        """A 6 MiB tail no header field names is not copied; mapped bytes are."""
        with tempfile.TemporaryDirectory() as d:
            self.write(d + "/x.so", elf64([(0, 0, 0x2000, 0x2000, 5)]), 6 << 20)
            v = vma(0x400000, 0x402000, "r-xp")
            with open(d + "/x.so", "rb") as f:
                o, = O.find_objects(FakeProc([v], files={v.start: f})).all
                self.assertEqual((o.size, o.elf.size, o.src), (6 << 20, 0x2000, "file"))
                w = vma(0x500000, 0x500000 + K.PAGE, "r--p", off=0x300000)     # a second mapping, far in
                o, = O.find_objects(FakeProc([v, w], files={v.start: f, w.start: f})).all
                self.assertEqual(o.elf.size, 0x301000)

    def test_budget(self):
        """Past MAX_COPIED a file is rebuilt from memory; past that too, only its header is read."""
        with tempfile.TemporaryDirectory() as d:
            n = 256 << 10
            for k in "ab":
                self.write(f"{d}/{k}.so", elf64([(0, 0, n, n, 5)]), n)
            va, vb = vma(0x400000, 0x401000, "r-xp", ino=5), vma(0x800000, 0x801000, "r-xp", ino=6)
            mem = {0x400000: elf64([(0, 0, n, n, 5)]), 0x800000: elf64([(0, 0, n, n, 5)])}
            with open(d + "/a.so", "rb") as fa, open(d + "/b.so", "rb") as fb:
                for budget, srcs, skipped in ((2 * n, ["file", "file"], 0), (n + K.PAGE, ["file", "memory"], 0),
                                              (n + 100, ["file", "memory"], 1)):
                    with self.subTest(budget=budget), mock.patch.object(O, "MAX_COPIED", budget):
                        objs = O.find_objects(FakeProc([va, vb], files={va.start: fa, vb.start: fb}, memory=mem))
                        self.assertEqual([o.src for o in objs], srcs)
                        self.assertEqual(len(objs.skipped), skipped)
                        # r5 core-py 6: the object whose file the budget refused says so
                        self.assertEqual([o.name for o in objs.not_read], [] if srcs[1] == "file" else ["lib.so"])
                        if srcs[1] == "memory":
                            self.assertIn("copy budget", objs.all[1].not_read)
                        if skipped:
                            o = objs.skipped[0]
                            self.assertTrue(o.partial and o.elf.ok)
                            self.assertIn("MiB", o.skipped)

    def test_sparse_decoys(self):
        """r5 core-py 1: holes are not charged, the program and the executed files are copied first, and
        a broken header costs its header only."""
        if not holes_reported():           # r6 core-py 7
            self.skipTest("TMPDIR's filesystem does not report holes (SEEK_HOLE)")
        with tempfile.TemporaryDirectory() as d:
            n = 256 << 10
            big = 64 << 20
            self.write(d + "/sparse.so", elf64([(0, 0, big, big, 4)]), big, sparse=True)    # holes: free
            self.write(d + "/data.so", elf64([(0, 0, n, n, 4)]), n)                          # read, not executed
            self.write(d + "/broken.so", b"\x7fELF\x03\x01" + bytes(58), big, sparse=True)
            self.write(d + "/lib.so", elf64([(0, 0, n, n, 5)]), n)
            vs = [vma(0x400000, 0x401000, "r--p", ino=1), vma(0x10000000, 0x10001000, "r--p", ino=1, off=big - K.PAGE),
                  vma(0x500000, 0x501000, "r--p", ino=3), vma(0x600000, 0x601000, "r--p", ino=4),
                  vma(0x20000000, 0x20001000, "r--p", ino=4, off=big - K.PAGE),
                  vma(0x700000, 0x701000, "r-xp", ino=5)]
            names = ("sparse", "sparse", "data", "broken", "broken", "lib")
            fs = {v.start: open(f"{d}/{nm}.so", "rb") for v, nm in zip(vs, names)}
            try:
                with mock.patch.object(O, "MAX_COPIED", n + 4 * K.PAGE), \
                        mock.patch.object(O, "_copy_file", wraps=O._copy_file) as cp:
                    objs = O.find_objects(FakeProc(vs, files=fs))
                    copied = sorted(c.args[1] for c in cp.call_args_list)
                by = {o.ino: o for o in objs}
                self.assertEqual(by[5].src, "file")             # the code file, though mapped last
                self.assertEqual(by[1].src, "file")             # the sparse decoy cost one page
                self.assertIsNone(by[1].not_read)
                self.assertNotIn(3, by)                         # data.so: refused, and no memory to read
                self.assertEqual(copied[0], K.PAGE)             # broken.so: its header, not 64 MiB
            finally:
                for f in fs.values():
                    f.close()
            # the same with data.so executed too: two code files of one cost, the lower address first
            vs[2] = vma(0x500000, 0x501000, "r-xp", ino=3)
            fs = {v.start: open(f"{d}/{nm}.so", "rb") for v, nm in zip(vs, names)}
            try:
                with mock.patch.object(O, "MAX_COPIED", n + 4 * K.PAGE):
                    p = FakeProc(vs, files=fs, memory={0x700000: elf64([(0, 0, n, n, 5)])})
                    objs = O.find_objects(p)
                by = {o.ino: o for o in objs}
                self.assertEqual([by[3].src, by[5].src], ["file", "memory"])
                self.assertIn("copy budget", by[5].not_read)
            finally:
                for f in fs.values():
                    f.close()

    def test_past_memory_image_limit(self):
        """r5 core-py 2: a file copy is not cut at MAX_MEMORY_IMAGE (only the budget bounds it)."""
        with tempfile.TemporaryDirectory() as d:
            n = 512 << 10
            self.write(d + "/x.so", elf64([(0, 0, 0x1000, 0x1000, 4)]), n, sparse=True)
            with open(d + "/x.so", "r+b") as f:
                f.seek(n - 2 * K.PAGE)
                f.write(b"\x90" * K.PAGE)
            vs = [vma(0x400000, 0x401000, "r--p"), vma(0x401000, 0x402000, "r-xp", off=n - 2 * K.PAGE)]
            with open(d + "/x.so", "rb") as f, mock.patch.object(O, "MAX_MEMORY_IMAGE", 64 << 10):
                o, = O.find_objects(FakeProc(vs, files={v.start: f for v in vs})).all
                self.assertEqual((o.src, o.elf.size), ("file", n - K.PAGE))
                self.assertEqual(o.elf.read(n - 2 * K.PAGE, 4), b"\x90" * 4)
                with mock.patch.object(O, "MAX_FILE_COPY", 256 << 10):  # larger than a copy can be: not cut, refused
                    o, = O.find_objects(FakeProc(vs, files={v.start: f for v in vs})).all
                    self.assertEqual(o.src, None)
                    # r6 core-py 11: its own reason, not "the copy budget was used up"
                    self.assertIn("larger than pmscan copies", o.not_read)

    def test_section_scan_budget(self):
        """r5 core-py 11: past MAX_SHDR_SCAN section headers, a table is taken whole, not scanned."""
        with tempfile.TemporaryDirectory() as d:
            sh = 0x2000
            body = elf64([(0, 0, 0x1000, 0x1000, 5)], shoff=sh, shnum=8)
            self.write(d + "/x.so", body, sh + 8 * 64 + K.PAGE)
            with open(d + "/x.so", "r+b") as f:     # section 1: past the table, loaded (SHF_ALLOC)
                f.seek(sh + 64)
                f.write(struct.pack("<IIQQQQ", 0, 1, 2, 0, sh + 8 * 64, 0x100))
            with open(d + "/x.so", "rb") as f:
                read = O._pread(f.fileno())
                size = os.fstat(f.fileno()).st_size
                b = O._Budget()
                self.assertEqual(O._extent(read, size, budget=b), sh + 8 * 64 + 0x100)
                self.assertEqual(b.scan, O.MAX_SHDR_SCAN - 8)
                b.scan = 7
                self.assertEqual(O._extent(read, size, budget=b), sh + 8 * 64)
                self.assertEqual(b.scan, 7)
                self.assertEqual(O._extent(read, size, sections=False), 0x1000)

    def test_unsupported_seek_data(self):
        """Where SEEK_DATA is not supported, the whole file is data (not zeros)."""
        with tempfile.TemporaryFile() as f:
            f.write(b"\x7fELF" + b"x" * 8188)
            f.flush()
            real = os.lseek

            def lseek(fd, off, how):
                if how in (os.SEEK_DATA, os.SEEK_HOLE):
                    raise OSError(errno.EINVAL, "not supported")
                return real(fd, off, how)
            with mock.patch.object(O.os, "lseek", lseek):
                self.assertEqual(bytes(O._copy_file(f.fileno(), 8192)[8000:8004]), b"xxxx")

    def test_copy_charges_data_only(self):
        if not holes_reported():           # r6 core-py 7
            self.skipTest("TMPDIR's filesystem does not report holes (SEEK_HOLE)")
        with tempfile.TemporaryFile() as f:
            f.write(b"\x7fELF")
            f.seek(32 << 20)
            f.write(b"end")
            f.flush()
            b = O._Budget(1 << 20)
            O._copy_file(f.fileno(), (32 << 20) + 3, b)
            self.assertGreater(b.left, (1 << 20) - 3 * 65536)
            b = O._Budget(2)
            with self.assertRaises(O._OverBudget):
                O._copy_file(f.fileno(), (32 << 20) + 3, b)
            self.assertEqual(b.left, 2)


class FakeCache:
    """`mem file_at=` over a page cache {file offset: bytes} (the rest not in RAM) of the file
    @ino on device @dev (vma()'s by default)."""

    def __init__(self, cache, ino=5, dev=os.makedev(8, 1)):
        self.cache, self.requests, self.ino, self.dev = cache, [], ino, dev

    def mem(self, ident, file_at=None, pagecache=True):
        self.requests.append(file_at)
        c, ino, dev = self.cache, self.ino, self.dev

        class M:
            def pages(self, first, n):
                return [K.Page(first + i * K.PAGE, 1, 0, ino, dev, "cache", c[first + i * K.PAGE])
                        if first + i * K.PAGE in c else
                        K.Page(first + i * K.PAGE, 1, 0, ino, dev, "swap", None) for i in range(n)]

            def close(self):
                pass
        return M()


class PassiveShmem(unittest.TestCase):
    """--passive: an object file in shared memory (memfd, tmpfs) is read from its page cache through the
    module, never through the file, which would swap its pages back in (r4 core-py 2)."""

    def test_from_page_cache(self):
        body = elf64([(0, 0, 0x2000, 0x2000, 5)]) + b"\xc3" * K.PAGE
        with tempfile.TemporaryFile() as f:
            f.write(body)
            f.flush()
            v = vma(0x400000, 0x402000, "r-xp", name="/memfd:x")
            v.flags.add("shmem")
            for cache, src in (({0: body[:K.PAGE], K.PAGE: body[K.PAGE:]}, "file"), ({0: body[:K.PAGE]}, "memory")):
                with self.subTest(src=src):
                    p = FakeProc([v], files={v.start: f}, memory={0x400000: body[:K.PAGE]})
                    p.k, p.ident = FakeCache(cache), None
                    with mock.patch.object(O, "_copy_file") as cp, mock.patch.object(O.os, "pread") as pr:
                        o, = O.find_objects(p).all
                    self.assertEqual((cp.call_count, pr.call_count), (0, 0))
                    self.assertEqual(o.src, src)
                    self.assertEqual(set(p.k.requests), {0x400000})
                    if src == "file":
                        self.assertEqual(bytes(o.elf.data[K.PAGE:2 * K.PAGE]), b"\xc3" * K.PAGE)
                    else:
                        self.assertTrue(o.partial)        # the code page is in no RAM: not swapped in

    def test_records_of_another_file(self):
        """r6 core-py 10: `file_at=` reads what is mapped at the address when the request is opened: page
        records of another file than the VMA's (remapped since) are not used."""
        v = vma(0x400000, 0x402000, "r-xp", name="/memfd:x")
        p = FakeProc([v])
        for ino, dev, complete in ((5, os.makedev(8, 1), True), (6, os.makedev(8, 1), False),
                                   (5, os.makedev(8, 2), False)):
            with self.subTest(ino=ino, dev=dev):
                p.k, p.ident = FakeCache({0: b"\x01" * K.PAGE}, ino, dev), None
                self.assertEqual(O.read_file_cache(p, 0x400000, 0, 16)[1], complete)
                self.assertEqual(O.read_file_cache(p, 0x400000, 0, 16, ("08:01", 5))[1], complete)


class CacheReader(unittest.TestCase):
    def test_closed_after_an_error(self):
        """r5 core-py 9: a `mem file_at=` file whose read fails is closed, not leaked."""
        closed = []

        class M:
            def pages(self, first, n):
                raise K.KernelError("no")

            def close(self):
                closed.append(1)
        p = types.SimpleNamespace(k=types.SimpleNamespace(mem=lambda ident, file_at=None: M()), ident=None)
        self.assertEqual(O.read_file_cache(p, 0x400000, 0, 100), (bytes(100), False))
        self.assertEqual(closed, [1])


VICTIM = os.path.join(os.path.abspath(os.environ.get("PMSCAN_TEST_BUILD") or os.path.join(HERE, "build")), "victim")
LIBZ = next((p for p in ("/usr/lib/x86_64-linux-gnu/libz.so.1", "/lib/x86_64-linux-gnu/libz.so.1",
                         "/usr/lib64/libz.so.1") if os.path.exists(p)), None)


@unittest.skipUnless(os.path.exists(VICTIM) and LIBZ, "tests/build/victim or libz missing")
class PassiveMemfd(unittest.TestCase):
    def test_memfd_library(self):
        """r5 core-py 8: a memfd library is read from its page cache with --passive (the emulator
        accepts `file_at=` on it, as the module does), not rebuilt from memory."""
        p = subprocess.Popen([VICTIM, "memfd-lib", LIBZ], stdout=subprocess.PIPE)
        try:
            self.assertTrue(p.stdout.readline().startswith(b"ready"))
            proc = Process(K.Kernel(emu.EmuTransport()), p.pid, passive=True)
            try:
                v = next(v for v in proc.vmas if v.memfd and v.offset == 0)
                emu.EmuTransport().mem(f"pid={p.pid} file_at={v.start:#x}").close()
                o, = [o for o in O.find_objects(proc) if o.memfd]
                self.assertEqual((o.src, o.not_read), ("file", None))
            finally:
                proc.close()
        finally:
            p.kill()
            p.wait()
            p.stdout.close()


# ---------------------------------------------------------------- identify(): AT_BASE and PT_INTERP
def elf64_interp(interp=None):
    """An ELF64 header with one PT_LOAD and, when given, a PT_INTERP naming @interp."""
    n = 2 if interp else 1
    h = b"\x7fELF\x02\x01\x01" + bytes(9)
    h += struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 64, 0, 0, 64, 56, n, 64, 0, 0)
    h += struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, 0x1000, 0x1000, 0x1000)
    if interp:
        s = interp.encode() + b"\0"
        h += struct.pack("<IIQQQQQQ", 3, 4, 0x200, 0x200, 0x200, len(s), len(s), 1)
        h = h.ljust(0x200, b"\0") + s
    return h.ljust(K.PAGE, b"\0")


class Identify(unittest.TestCase):
    """identify() takes AT_BASE only for the file PT_INTERP names; else it looks for that file.
    The process's root is a directory laid out as on Debian/Ubuntu: PT_INTERP /lib64/ld-linux-x86-64.so.2
    is a symlink to /lib/x86_64-linux-gnu/..., and /lib a symlink to usr/lib."""
    INTERP = "/lib64/ld-linux-x86-64.so.2"
    REAL = "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
    LIBC = "/usr/lib/x86_64-linux-gnu/libc.so.6"

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pmscan-identify.")
        self.addCleanup(shutil.rmtree, self.tmp)
        os.makedirs(self.tmp + "/usr/lib/x86_64-linux-gnu")
        os.makedirs(self.tmp + "/lib64")
        os.makedirs(self.tmp + "/usr/bin")
        os.symlink("usr/lib", self.tmp + "/lib")
        os.symlink("/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", self.tmp + self.INTERP)
        for p in (self.REAL, self.LIBC, "/usr/bin/prog"):
            with open(self.tmp + p, "wb") as f:
                f.write(b"x")
        st = os.stat(self.tmp + self.REAL)
        self.dev = f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}"
        self.ino = {p: os.stat(self.tmp + p).st_ino for p in (self.REAL, self.LIBC, "/usr/bin/prog")}
        root = Root.__new__(Root)
        root.pid, root.base, root.reachable, root.is_host = None, self.tmp, True, False
        root._load_root, root._fstypes = None, {}
        self.root = root

    def obj(self, start, path, ino, interp=None, deleted=False, elf=True):
        v = K.Vma(start, start + K.PAGE, "r-xp", 0, self.dev, ino, path + (" (deleted)" if deleted else ""))
        v.has_attrs = True
        if deleted:
            v.flags.add("deleted")
        return O.Obj(v, O.E.Elf(elf64_interp(interp), path) if elf else None, "file", K.PAGE)

    def identify(self, base, upgraded=False, deleted_libc=False, extra=()):
        exe = self.obj(0x400000, "/usr/bin/prog", self.ino["/usr/bin/prog"], interp=self.INTERP)
        ld_ino = self.ino[self.REAL] + 1000 if upgraded else self.ino[self.REAL]
        ld = self.obj(0x7f0000000000, self.REAL, ld_ino, deleted=upgraded)
        libc = self.obj(0x7f0000100000, self.LIBC, self.ino[self.LIBC], deleted=deleted_libc)
        objs = O.Objects([exe, *extra, libc, ld], [], [])
        bases = {"ld": ld.base, "libc": libc.base, "exe": exe.base, None: 0}
        bases.update({o.path: o.base for o in extra})
        proc = types.SimpleNamespace(info=types.SimpleNamespace(auxv={"AT_BASE": bases[base], "AT_PHDR": 0x400040}),
                                     exe_key=(self.dev, self.ino["/usr/bin/prog"]), root=self.root)
        got = O.identify(proc, objs)
        return got, (exe, ld, libc), objs.auxv_doubt

    def test_loader(self):
        for upgraded in (False, True):
            for base in ("ld", None):
                with self.subTest(upgraded=upgraded, at_base=base):
                    (exe, loader, _), (e, ld, _), doubt = self.identify(base, upgraded=upgraded)
                    self.assertIs(exe, e)
                    self.assertIs(loader, ld)
                    self.assertIsNone(doubt)
                    self.assertTrue(ld.from_kernel)

    def test_forged_at_base(self):
        """AT_BASE on libc or on the program is refused; the loader is found by PT_INTERP."""
        for base in ("libc", "exe"):
            for upgraded in (False, True):
                with self.subTest(at_base=base, upgraded=upgraded):
                    (_, loader, _), (_, ld, libc), doubt = self.identify(base, upgraded=upgraded,
                                                                         deleted_libc=upgraded)
                    self.assertIs(loader, ld)
                    self.assertIn(f"AT_BASE {(libc.base if base == 'libc' else 0x400000):#x}", doubt)
                    self.assertIn(self.INTERP, doubt)

    def test_deleted_elsewhere_is_not_the_loader(self):
        """A deleted file named like the loader, but not at PT_INTERP's target, is refused."""
        fake = self.obj(0x7f0000200000, "/tmp/x/ld-linux-x86-64.so.2", 77, deleted=True)
        (_, loader, _), (_, ld, _), doubt = self.identify(fake.path, extra=(fake,))
        self.assertIs(loader, ld)
        self.assertIn("ld-linux-x86-64.so.2, not of the program's loader", doubt)

    def test_ld_so_program(self):
        """`ld.so PROGRAM`: the kernel ran the loader (no PT_INTERP) as the program; AT_BASE is 0."""
        exe = self.obj(0x7f0000000000, self.REAL, self.ino[self.REAL])
        objs = O.Objects([exe], [], [])
        proc = types.SimpleNamespace(info=types.SimpleNamespace(auxv={"AT_BASE": 0}),
                                     exe_key=(self.dev, self.ino[self.REAL]), root=self.root)
        self.assertEqual(O.identify(proc, objs), (exe, exe, None))
        self.assertIsNone(objs.auxv_doubt)

    def run_identify(self, objs, base, root, exe):
        proc = types.SimpleNamespace(info=types.SimpleNamespace(auxv={"AT_BASE": base, "AT_PHDR": exe.base + 0x40}),
                                     exe_key=(exe.dev, exe.ino), root=root)
        all_ = O.Objects(objs, [], [])
        got = O.identify(proc, all_)
        return got[1], all_.auxv_doubt

    def test_chroot_exec(self):
        """A program exec'd inside a chroot whose loader was then upgraded: its VMA paths are printed
        from our root (the chroot's place in front), PT_INTERP resolves inside the chroot (r4 core-py 3)."""
        self.root._prefix = self.tmp
        exe = self.obj(0x400000, self.tmp + "/usr/bin/prog", self.ino["/usr/bin/prog"], interp=self.INTERP)
        ld = self.obj(0x7f0000000000, self.tmp + self.REAL, self.ino[self.REAL] + 1000, deleted=True)
        libc = self.obj(0x7f0000100000, self.tmp + self.LIBC, self.ino[self.LIBC], deleted=True)
        for base in (ld.base, 0):
            with self.subTest(at_base=base):
                loader, doubt = self.run_identify([exe, libc, ld], base, self.root, exe)
                self.assertIs(loader, ld)
                self.assertIsNone(doubt)
        # a forged AT_BASE on (deleted) libc is still refused
        loader, doubt = self.run_identify([exe, libc, ld], libc.base, self.root, exe)
        self.assertIs(loader, ld)
        self.assertIn(f"AT_BASE {libc.base:#x}", doubt)
        # without the root's place, the deleted loader is not the one PT_INTERP names
        self.root._prefix = ""
        loader, doubt = self.run_identify([exe, libc, ld], ld.base, self.root, exe)
        self.assertIsNone(loader)

    def test_jail_with_its_own_loader(self):
        """A daemon loaded from the host, then chrooted into a jail with its own copy of ld.so: the jail's
        file at PT_INTERP is another inode; the one it loaded is in its load root (r4 core-py 4)."""
        jail = tempfile.mkdtemp(prefix="pmscan-jail.")
        self.addCleanup(shutil.rmtree, jail)
        os.makedirs(jail + "/lib64")
        with open(jail + self.INTERP, "wb") as f:
            f.write(b"jail copy")
        root = Root.__new__(Root)
        root.pid, root.base, root.reachable, root.is_host = None, jail, True, False
        root._load_root, root._fstypes, root._prefix = self.root, {}, jail
        exe = self.obj(0x400000, "/usr/bin/prog", self.ino["/usr/bin/prog"], interp=self.INTERP)
        ld = self.obj(0x7f0000000000, self.REAL, self.ino[self.REAL])
        libc = self.obj(0x7f0000100000, self.LIBC, self.ino[self.LIBC])
        for base in (ld.base, 0):
            with self.subTest(at_base=base):
                loader, doubt = self.run_identify([exe, libc, ld], base, root, exe)
                self.assertIs(loader, ld)
                self.assertIsNone(doubt)
        loader, doubt = self.run_identify([exe, libc, ld], libc.base, root, exe)
        self.assertIs(loader, ld)
        self.assertIn(f"AT_BASE {libc.base:#x}", doubt)

    def test_versioned_loader_upgraded(self):
        """glibc < 2.34: PT_INTERP's link named ld-2.31.so; a release upgrade removed it and the link now
        names ld-2.35.so. The deleted ld-2.31.so in that directory is the loader (r4 core-py 5); a deleted
        file there not named like a loader, or a loader name elsewhere, is not."""
        d = "/usr/lib/x86_64-linux-gnu"
        os.unlink(self.tmp + self.INTERP)
        os.symlink("/lib/x86_64-linux-gnu/ld-2.35.so", self.tmp + self.INTERP)
        with open(self.tmp + d + "/ld-2.35.so", "wb") as f:
            f.write(b"new")
        exe = self.obj(0x400000, "/usr/bin/prog", self.ino["/usr/bin/prog"], interp=self.INTERP)
        ld = self.obj(0x7f0000000000, d + "/ld-2.31.so", 4242, deleted=True)
        libc = self.obj(0x7f0000100000, d + "/libc-2.31.so", 4343, deleted=True)
        evil = self.obj(0x7f0000200000, "/tmp/x/ld-2.31.so", 4444, deleted=True)
        for base in (ld.base, 0):
            with self.subTest(at_base=base):
                loader, doubt = self.run_identify([exe, libc, ld], base, self.root, exe)
                self.assertIs(loader, ld)
                self.assertIsNone(doubt)
        for o in (libc, evil):
            with self.subTest(forged=o.path):
                loader, doubt = self.run_identify([exe, o], o.base, self.root, exe)
                self.assertIsNone(loader)
                self.assertIn(f"AT_BASE {o.base:#x}", doubt)

    def test_resolve(self):
        """Root.resolve() follows links inside the root, also for the host's root (path() does not)."""
        self.assertEqual(self.root.resolve(self.INTERP), self.REAL)
        self.root.is_host = True
        self.assertEqual(self.root.resolve(self.INTERP), self.REAL)
        self.assertEqual(self.root.path(self.INTERP), self.INTERP)
        self.assertIsNone(self.root.resolve("lib64"))


# ---------------------------------------------------------------- through the emulator
class OddNames(unittest.TestCase):
    """A child with a hostile comm and a file name with line breaks, read through tests/emu.py."""

    CHILD = r"""
import ctypes, mmap, os, sys
f = open(sys.argv[1], "rb")
m = mmap.mmap(f.fileno(), 4096, prot=mmap.PROT_READ)
ctypes.CDLL(None).prctl(15, b"\nid pid=1 x", 0, 0, 0)
print("ready", flush=True)
sys.stdin.read()
"""

    def test_child(self):
        with tempfile.TemporaryDirectory() as d:
            # the real path: maps names files by it (TMPDIR may be a symlink)
            path = os.path.join(os.fsencode(os.path.realpath(d)), b"lib\x0cid pid=1 start=0\rvma 1-2 \\ \xff.so")
            with open(path, "wb") as f:
                f.write(b"data" * 1024)
            p = subprocess.Popen([sys.executable, "-I", "-c", self.CHILD, path], stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE)
            try:
                self.assertEqual(p.stdout.readline().strip(), b"ready")
                time.sleep(0.05)
                k = K.Kernel(emu.EmuTransport())
                proc = Process(k, p.pid, passive=True)
                try:
                    self.assertEqual(proc.pid, p.pid)
                    self.assertEqual(proc.comm, "\nid pid=1 x")
                    self.assertIsNone(proc.truncated)
                    mine = [v for v in proc.vmas if v.path is not None and os.fsencode(v.path) == path]
                    self.assertEqual(len(mine), 1, [v.name for v in proc.vmas])
                    self.assertEqual(proc.read(mine[0].start, 4), b"data")
                finally:
                    proc.close()
            finally:
                p.stdin.close()
                p.wait()
                p.stdout.close()


# ---------------------------------------------------------------- round 2: flags (C7, C9)
class Flags(unittest.TestCase):
    def test_memfd_path(self):
        """A memfd is never `deleted`; its path loses the ' (deleted)' d_path() gives every memfd."""
        _, vmas, _ = K.parse_pmap(PMAP.format(name="/memfd:x (deleted)", flags="memfd,shmem", total=TOTAL))
        v = vmas[0]
        self.assertEqual((v.path, v.deleted, v.memfd, v.shmem, v.is_file), ("/memfd:x", False, True, True, True))
        v = K.parse_vma_line("00400000-00401000 r-xp 00000000 00:01 1 /memfd:x (deleted)")     # vtop: no flags
        self.assertEqual((v.path, v.deleted), ("/memfd:x", False))
        proc, _ = proc_of(exe="/memfd:x (deleted)", exe_flags="memfd,memfs")
        self.assertEqual(proc.exe_path, "/memfd:x")
        self.assertEqual(K.exe_path("/x (deleted)", set()), "/x (deleted)")
        self.assertEqual(K.exe_path("/x (deleted)", {"deleted"}), "/x")

    def test_anon_flag(self):
        """`anon` (vma_is_anonymous) decides, not the name /dev/zero."""
        _, vmas, _ = K.parse_pmap(PMAP.format(name="/dev/zero", flags="anon", total=TOTAL))
        z = vmas[0]
        self.assertEqual((z.is_file, z.anonymous, z.private_anon, z.path), (False, True, True, None))
        _, vmas, _ = K.parse_pmap(PMAP.format(name="/dev/zero", flags="-", total=TOTAL))    # a file of that name
        self.assertEqual((vmas[0].is_file, vmas[0].anonymous, vmas[0].path), (True, False, "/dev/zero"))

    def test_shmem_passive(self):
        """A file VMA the module flags `shmem` (tmpfs) is not read back with --passive."""
        proc, t = proc_of(vflags="shmem", pages={0x400000: "nopte"})
        self.assertIsNone(proc.read(0x400000, 8))
        self.assertIn("shared memory", proc.unread_reason(0x400000, 0x400008))
        self.assertFalse(K.parse_pmap(PMAP.format(name="/x", flags="-", total=TOTAL))[1][0].shmem)

    def test_mem_flags(self):
        rec = K._REC.pack(0x1000, 5, 0, 1, 0, K.KINDS.index("file"), K.FR_EXE | K.FR_WRITE) + bytes(K.PAGE)

        class R:
            def pread(self, size, pos):
                return rec
        self.assertEqual(K.MemFile(R()).pages(0x1000, 1)[0].flags, K.FR_EXE | K.FR_WRITE)
        self.assertEqual(K.Page(0, 0, 0, 0, 0, "anon", b"").flags, 0)


# ---------------------------------------------------------------- round 2: readers
class Readers(unittest.TestCase):
    def test_cstr(self):
        """A name keeps its bytes; a name whose NUL is on an unreadable page is unknown, not cut."""
        page = b"/tmp/dir\xff/libz.so\0".ljust(K.PAGE, b"\0")
        proc, _ = proc_of(pages={0x7f0000000000: ("anon", page)})
        self.assertEqual(os.fsencode(proc.cstr(0x7f0000000000)), b"/tmp/dir\xff/libz.so")
        proc, _ = proc_of(pages={0x7f0000000000: ("anon", b"a" * K.PAGE), 0x7f0000001000: "swap"})
        self.assertIsNone(proc.cstr(0x7f0000000ff0))

    def test_long_runs_not_cached(self):
        """Records of a long run (a whole segment) are not kept for the rest of the run."""
        from pmscan.process import CACHE_RUN
        base = 0x7f0000000000
        n = K.MEM_BATCH + 3                         # two batches, the second one short
        proc, _ = proc_of(pages={base + i * K.PAGE: "anon" for i in range(n)})
        self.assertEqual(len(proc.read(base, n * K.PAGE)), n * K.PAGE)
        self.assertEqual(len(proc._pages), 0)
        proc.pages(base, CACHE_RUN + 1)
        self.assertEqual(len(proc._pages), 0)
        proc.read(base, 2 * K.PAGE)
        self.assertEqual(len(proc._pages), 2)

    def test_still_same_is_cheap(self):
        """still_same() writes a `mem` request with the identity; it does not ask for `proc`."""
        proc, t = proc_of()
        t.requests.clear()
        proc.still_same()
        self.assertEqual([n for n, _ in t.requests], ["mem"])
        self.assertIn("start=1201734567 exec=0", t.requests[0][1])
        with self.assertRaises(K.Stale):            # through the emulator: another exec is refused
            K.Kernel(emu.EmuTransport()).mem(K.Ident(os.getpid(), 1, 0))

    def test_gap_after_the_last_vma(self):
        """next_start=0 (no VMA follows) is the end of the address space, not 0."""
        proc, t = proc_of(vtop="paging levels=4 pti=1 pgd_pa=0x0 addr=0x7f0000100000\n"
                               "gap prev_end=0x7f0000011000 next_start=0x0\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            addrspace.explain(proc.k, proc, O.Objects([], [], []), 0x7f0000100000, types.SimpleNamespace(json=False))
        self.assertIn("the gap 7f0000011000-7ffffffff000 (", out.getvalue())
        self.assertIn("end of the address space", out.getvalue())

    def test_explain_uses_pmap_flags(self):
        """Shared anonymous memory is not "/dev/zero + file offset": the pmap VMA's flags say what it
        is (vtop's VMA line has none) (round 2 core-py 7)."""
        proc, t = proc_of(vtop="paging levels=4 pti=1 pgd_pa=0x0 addr=0x7f0000010008\n"
                               "vma 7f0000010000-7f0000011000 rw-s 00000000 00:01 77 /dev/zero (deleted)\n"
                               "refused pfnmap\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            addrspace.explain(proc.k, proc, O.Objects([], [], []), 0x7f0000010008, types.SimpleNamespace(json=False))
        self.assertNotIn("file offset", out.getvalue())
        self.assertIn("(shared anonymous memory)", out.getvalue())

    def test_dynamic_only_where_laid_out(self):
        ph = types.SimpleNamespace(vaddr=0x2000, filesz=0x100)
        o = types.SimpleNamespace(elf=types.SimpleNamespace(phdr=lambda t: ph, is64=True, e="<"),
                                  rt=lambda va: 0x400000 + va, file_mapped=lambda va, n: False)
        proc = types.SimpleNamespace(read=lambda *a: self.fail("read memory not laid out"))
        dyn, why = addrspace.memory_dynamic(proc, o)
        self.assertIsNone(dyn)
        self.assertIn("not mapped as the headers lay it out", why)

    def test_same_dev(self):
        self.assertTrue(same_dev(os.makedev(8, 2), "08:02"))
        self.assertTrue(same_dev(os.makedev(259, 0x12), "103:12"))
        self.assertFalse(same_dev(os.makedev(8, 3), "08:02"))
        self.assertFalse(same_dev(os.makedev(0, 45), "08:02"))      # a tmpfs file, the VMA on a disk
        self.assertFalse(same_dev(os.makedev(8, 2), "?"))
        # two anonymous devices: equal only where stat() and the VMA are known to differ (round 3)
        fs = {(0, 33): "tmpfs", (0, 31): "tmpfs", (0, 50): "overlay", (0, 40): "btrfs"}
        self.assertFalse(same_dev(os.makedev(0, 33), "00:1f"))      # two tmpfs mounts
        self.assertFalse(same_dev(os.makedev(0, 33), "00:1f", fs))
        self.assertTrue(same_dev(os.makedev(0, 50), "08:02", fs))   # overlay file, VMA on the real one
        self.assertTrue(same_dev(os.makedev(0, 77), "00:28", fs))   # btrfs subvolume
        # a btrfs VMA, the file found by path on a tmpfs (one with that inode number, round 4)
        self.assertFalse(same_dev(os.makedev(0, 33), "00:28", fs))
        self.assertFalse(same_dev(os.makedev(0, 50), "00:28", {(0, 40): "btrfs", (0, 50): "proc"}))
        self.assertFalse(same_dev(os.makedev(0, 77), "00:21", fs))  # a tmpfs VMA
        self.assertFalse(same_dev(os.makedev(0, 77), "00:28"))      # mountinfo unknown: must be equal

    def test_mount_fstypes(self):
        fs = mount_fstypes(os.getpid())
        st = os.stat("/proc")
        self.assertEqual(fs.get((os.major(st.st_dev), os.minor(st.st_dev))), "proc")

    def test_env_all(self):
        """C10: env_all() gives every value of a name in order; environ() keeps the first."""
        page = bytearray(K.PAGE)
        page[0x10:0x20] = b"A=1\0A=2\0B=3\0".ljust(16, b"\0")
        proc, _ = proc_of(pages={0x7ffd00000000: ("anon", bytes(page))})
        self.assertEqual((proc.env_all("A"), proc.env_all("B"), proc.env_all("C")), (["1", "2"], ["3"], []))
        self.assertEqual(proc.environ(), {"A": "1", "B": "3"})
        proc, _ = proc_of()             # not readable
        self.assertEqual((proc.env_all("A"), proc.environ()), (None, None))

    def test_env_bytes(self):
        """r5 core-py 4: a value that is not UTF-8 keeps its bytes (surrogateescape), as a VMA path does."""
        page = bytearray(K.PAGE)
        page[0x10:0x20] = b"P=/d\xff/l.so".ljust(16, b"\0")
        proc, _ = proc_of(pages={0x7ffd00000000: ("anon", bytes(page))})
        v, = proc.env_all("P")
        self.assertEqual(os.fsencode(v), b"/d\xff/l.so")

    def test_open_mapped_checks_the_device(self):
        """A file found by its path must be on the VMA's device, not only have its inode number."""
        with tempfile.NamedTemporaryFile() as f:
            st = os.fstat(f.fileno())
            root = Root(os.getpid())
            root.is_host = True
            right = f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}"
            for dev, found in ((right, True), ("fe:fe", False)):
                v = K.Vma(0x1000, 0x2000, "r--p", 0, dev, st.st_ino, f.name)
                v.has_attrs = True
                g = root.open_mapped(v)
                self.assertEqual(g is not None, found, dev)
                if g:
                    g.close()
        # r4 core-py 9: a btrfs VMA and an unlisted (subvolume) st_dev: taken by path only when map_files is
        # refused to us; when it fails otherwise (the VMA changed after pmap) the path may name another file
        with tempfile.NamedTemporaryFile() as f:
            st = os.fstat(f.fileno())
            root = Root(os.getpid())
            root.is_host = True
            root._fstypes = {(0xfe, 0x01): "btrfs"}
            v = K.Vma(0x1000, 0x2000, "r--p", 0, "fe:01", st.st_ino, f.name)
            v.has_attrs = True
            real_open = os.open

            def failing(code):
                def op(p, *a, **kw):
                    if "/map_files/" in p:
                        raise OSError(code, os.strerror(code))
                    return real_open(p, *a, **kw)
                return op
            for code, found in ((errno.EPERM, True), (errno.ENOENT, False)):
                with self.subTest(map_files=errno.errorcode[code]):
                    with mock.patch.object(os, "open", failing(code)):
                        g = root.open_mapped(v)
                    self.assertEqual(g is not None, found)
                    if g:
                        g.close()

    def test_link_map_loop_and_32bit(self):
        R, A = 0x10000, 0x20000
        mem = {R: struct.pack("<iiQ", 1, 0, A).ljust(48, b"\0"), A: struct.pack("<QQQQQ", 0, 0, 0, A, 0)}
        proc = types.SimpleNamespace(read=lambda va, n, why="": mem.get(va, b"")[:n] or None)
        objs = O.Objects([], [], [])
        with mock.patch.object(O, "find_r_debug", return_value={"_r_debug": R}):
            lm = O.read_link_maps(proc, objs, None, None)
            self.assertEqual((len(lm.entries), lm.ok), (1, True))
            self.assertIn("loops back", lm.cut)
            loader = types.SimpleNamespace(elf=types.SimpleNamespace(ok=True, is64=False))
            self.assertIn("32-bit", O.read_link_maps(proc, objs, None, loader).error)

    def test_link_map_unread_name_vs_cut(self):
        """Round 3: an unreadable l_name keeps the walk whole (lm.unread_names); an unreadable
        link_map node cuts it (lm.unread, with the reason)."""
        R, A, B = 0x10000, 0x20000, 0x30000
        mem = {R: struct.pack("<iiQ", 1, 0, A).ljust(48, b"\0"),
               A: struct.pack("<QQQQQ", 0, 0x99000, 0, B, 0), B: struct.pack("<QQQQQ", 0, 0, 0, 0, A)}
        proc = types.SimpleNamespace(read=lambda va, n, why="": mem.get(va, b"")[:n] or None,
                                     cstr=lambda va, n, why="": None, unread_reason=lambda a, b: "swapped out")
        objs = O.Objects([], [], [])
        with mock.patch.object(O, "find_r_debug", return_value={"_r_debug": R}):
            lm = O.read_link_maps(proc, objs, None, None)
            self.assertEqual((len(lm.entries), lm.unread, lm.cut), (2, None, None))
            self.assertEqual([e.addr for e in lm.unread_names], [A])
            del mem[B]
            lm = O.read_link_maps(proc, objs, None, None)
            self.assertEqual(len(lm.entries), 1)
            self.assertEqual(lm.unread, "the link_map at 0x30000 (namespace 0) is not readable (swapped out)")
            self.assertTrue(lm.ok)

    def test_link_map_later_namespace_unreadable(self):
        """Round 4: an unreadable r_debug of a later namespace cuts the list (lm.unread); namespace 0,
        read in full, stands (lm.ok). Only an unreadable first r_debug is an error."""
        R, R2, A = 0x10000, 0x50000, 0x20000
        mem = {R: struct.pack("<iiQ", 2, 0, A).ljust(40, b"\0") + struct.pack("<Q", R2),
               A: struct.pack("<QQQQQ", 0, 0, 0, 0, 0)}
        proc = types.SimpleNamespace(read=lambda va, n, why="": mem.get(va, b"")[:n] or None,
                                     cstr=lambda va, n, why="": "", unread_reason=lambda a, b: "swapped out")
        objs = O.Objects([], [], [])
        with mock.patch.object(O, "find_r_debug", return_value={"_r_debug": R}):
            lm = O.read_link_maps(proc, objs, None, None)
            self.assertEqual((len(lm.namespaces), len(lm.entries), lm.ok), (1, 1, True))
            self.assertEqual(lm.unread, "the r_debug of namespace 1 at 0x50000 is not readable (swapped out)")
        with mock.patch.object(O, "find_r_debug", return_value={"_r_debug": R2}):
            lm = O.read_link_maps(proc, objs, None, None)
            self.assertEqual((lm.entries, lm.error, lm.unread), ([], "r_debug is not readable (swapped out)",
                                                                  "r_debug is not readable (swapped out)"))

    def test_static_only_without_interp(self):
        """"static program" only for a program without PT_INTERP (round 2 core-py 3)."""
        proc = types.SimpleNamespace()
        objs = O.Objects([], [], [])

        def prog(interp, dynamic=None):
            return types.SimpleNamespace(elf=types.SimpleNamespace(ok=True, is64=True, interp=interp,
                                                                   dynamic=dynamic or []),
                                         dyn_va=0x403000 if dynamic else None)
        ld = "/lib64/ld-linux-x86-64.so.2"
        with mock.patch.object(O, "find_r_debug", return_value={}):
            self.assertIn("static program", O.read_link_maps(proc, objs, prog(None), None).error)
            # round 4: "DT_DEBUG is 0" only when the program has a DT_DEBUG entry that holds 0
            why = O.read_link_maps(proc, objs, prog(ld, [(O.E.DT_DEBUG, 0)]), None).error
            self.assertEqual(why, "r_debug not found (the program's DT_DEBUG is 0, and the loader was not identified)")
            why = O.read_link_maps(proc, objs, prog(ld), types.SimpleNamespace(elf=None)).error
            self.assertEqual(why, "r_debug not found (the program has no DT_DEBUG entry, and ld.so exports no "
                                  "_r_debug)")
            why = O.read_link_maps(proc, objs, None, None).error
            self.assertEqual(why, "r_debug not found (the program's header is not known, and the loader was not "
                                  "identified)")

    def test_fill_in_batches(self):
        """An image is read MEM_BATCH records at a time, not a whole segment at once."""
        n = K.MEM_BATCH + 44
        v = vma(0x400000, 0x400000 + n * K.PAGE, "r--p")
        p = FakeProc([v], memory={0x400000 + i * K.PAGE: bytes([i % 251]) * K.PAGE for i in range(n)})
        calls, pages = [], p.pages
        p.pages = lambda va, k, cache=True: calls.append(k) or pages(va, k, cache)
        img = O.build_image(p, O.Layout([O.Seg(0, 0, 0, n * K.PAGE, 0x400000, 4)], n * K.PAGE, "header"),
                            v.dev, v.ino)
        self.assertEqual(calls, [K.MEM_BATCH, 44])
        self.assertEqual(img.data[299 * K.PAGE], 299 % 251)

    def test_copy_sparse_file(self):
        """A file read into memory keeps its bytes; its holes are not read (they cost no RAM)."""
        with tempfile.TemporaryFile() as f:
            f.write(b"\x7fELF")
            f.seek(32 << 20)
            f.write(b"end")
            f.flush()
            data = O._copy_file(f.fileno(), (32 << 20) + 3)
            self.assertEqual((len(data), data[:4], data[-3:], data[1 << 20]), ((32 << 20) + 3, b"\x7fELF", b"end", 0))
            f.truncate(10)
            self.assertEqual(len(O._copy_file(f.fileno(), 100)), 10)

    def test_remote_files_not_mapped(self):
        """A root-owned file is mapped, unless it is on a FUSE or network filesystem: then it is copied."""
        path = os.path.realpath("/usr/bin/env")
        with open(path, "rb") as f:
            st = os.fstat(f.fileno())
            if st.st_uid or st.st_mode & 0o022:
                self.skipTest("/usr/bin/env is not root-owned")
            for remote, fd in ((frozenset(), f.fileno()), ({(os.major(st.st_dev), os.minor(st.st_dev))}, -1)):
                with mock.patch.object(O.mmap, "mmap", wraps=O.mmap.mmap) as m:
                    e, _ = O._elf_from_file(f, "env", remote)
                self.assertTrue(e.ok)
                self.assertEqual(m.call_args[0][0], fd)


# ---------------------------------------------------------------- round 2: the emulator
class EmuRequests(unittest.TestCase):
    """Requests are checked as the module checks them (ms_req_parse)."""

    def test_refused(self):
        t, me = emu.EmuTransport(), os.getpid()
        for name, req in (("vtop", f"pid={me} summary=1"), ("pmap", f"pid={me} file_at=0x1000"),
                          ("proc", f"pid={me} pid={me}"), ("vtop", f"pid={me}"), ("proc", "start=1"),
                          ("vtop", f"pid={me} addr=0x800000000000"), ("pmap", f"pid={me} summary=2"),
                          ("proc", f"pid={me} x"), ("tasks", f"pid={me}"), ("proc", "pid=x"),
                          ("proc", f"pid={me}\0 start=1"), ("mem", f"pid={me} file_at=0x1000 pagecache=0")):
            with self.subTest(name=name, req=req):
                with self.assertRaises(OSError) as cm:
                    (t.mem if name == "mem" else lambda r: t.text(name, r))(req)
                self.assertEqual(cm.exception.errno, errno.EINVAL)

    def test_accepted(self):
        t, me = emu.EmuTransport(), os.getpid()
        self.assertTrue(t.text("vtop", f"pid={me} addr=0x1000\n").startswith("id "))
        self.assertTrue(t.text("pmap", f"pid={me} start={t.start(me)} summary=1").startswith("id "))
        t.mem(f"pid={me} pagecache=0").close()

    def test_exited(self):
        """An exited (zombie) process reads as exited (ESRCH), as the module's ms_process_uses_mm()."""
        p = subprocess.Popen(["sleep", "30"])
        try:
            m = emu.EmuTransport().mem(f"pid={p.pid}")
            self.assertTrue(m.pread(emu.PAGE + 64, 0) is not None)
            os.kill(p.pid, 9)
            for _ in range(200):
                if emu.stat_fields(p.pid)[3] == "Z":
                    break
                time.sleep(0.01)
            with self.assertRaises(OSError) as cm:
                m.pread(emu.PAGE + 64, 0)
            self.assertEqual(cm.exception.errno, errno.ESRCH)
            m.close()
        finally:
            p.kill()
            p.wait()

    def test_file_at_anonymous(self):
        """file_at= on a private /dev/zero mapping (an anonymous VMA) is ENXIO, as in the module (r4
        module-mem 1): no page cache backs it."""
        import ctypes
        import mmap
        t, me = emu.EmuTransport(), os.getpid()
        with open("/dev/zero", "rb") as f:
            m = mmap.mmap(f.fileno(), K.PAGE, flags=mmap.MAP_PRIVATE, prot=mmap.PROT_READ | mmap.PROT_WRITE)
        try:
            c = ctypes.c_char.from_buffer(m)
            addr = ctypes.addressof(c)
            del c
            with self.assertRaises(OSError) as cm:
                t.mem(f"pid={me} file_at={addr:#x}")
            self.assertEqual(cm.exception.errno, errno.ENXIO)
        finally:
            m.close()

    def test_pagecache_only_by_address(self):
        """pagecache=0 with file_at is refused before a request is written (round 2 module-mem 2)."""
        proc, t = proc_of()
        t.requests.clear()
        with self.assertRaises(ValueError):
            proc.k.mem(proc.ident, file_at=0x400000, pagecache=False)
        self.assertEqual(t.requests, [])


class EmuFlags(unittest.TestCase):
    """The emulator flags pseudo files as the module does: no `deleted`; `anon` and `shmem` (C7, C9)."""

    CHILD = r"""
import mmap, os, sys
fd = os.memfd_create("pmscan-test")
os.ftruncate(fd, 4096)
a = mmap.mmap(fd, 4096)
b = mmap.mmap(-1, 4096, flags=mmap.MAP_SHARED)
z = open("/dev/zero", "rb")
c = mmap.mmap(z.fileno(), 4096, flags=mmap.MAP_PRIVATE, prot=mmap.PROT_READ)
print("ready", flush=True)
sys.stdin.read()
"""

    def test_child(self):
        p = subprocess.Popen([sys.executable, "-I", "-c", self.CHILD], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        try:
            self.assertEqual(p.stdout.readline().strip(), b"ready")
            proc = Process(K.Kernel(emu.EmuTransport()), p.pid, passive=True)
            try:
                memfd = [v for v in proc.vmas if v.name.startswith("/memfd:pmscan-test")]
                self.assertEqual(len(memfd), 1)
                self.assertEqual((memfd[0].path, memfd[0].deleted), ("/memfd:pmscan-test", False))
                self.assertLessEqual({"memfd", "shmem"}, memfd[0].flags)
                shared = [v for v in proc.vmas if "anon_shared" in v.flags]
                self.assertTrue(shared)
                self.assertTrue(all("shmem" in v.flags and not v.deleted and not v.is_file for v in shared))
                zero = [v for v in proc.vmas if v.name == "/dev/zero"]
                self.assertEqual(len(zero), 1)
                self.assertEqual(("anon" in zero[0].flags, zero[0].is_file, zero[0].private_anon), (True, False, True))
                heap = [v for v in proc.vmas if v.name == "[heap]"]
                self.assertTrue(all("anon" in v.flags for v in heap))
                self.assertTrue(all("anon" not in v.flags and "shmem" not in v.flags for v in proc.vmas
                                    if v.name.startswith(("[vdso]", "[vvar]")) or v.name == proc.exe_path))
            finally:
                proc.close()
        finally:
            p.stdin.close()
            p.wait()
            p.stdout.close()

    def test_exe_flags(self):
        self.assertEqual(emu._exe_flags("/memfd:x (deleted)", os.stat("/").st_dev), "memfd,memfs")

    def test_pseudo_and_noread(self):
        """Round 3 (r2 core-py 5, 6): hugetlb and aio pseudo files are not `deleted`; SHM_HUGETLB is
        not shared anonymous memory (its file is hugetlbfs); anon_inode mappings are noread."""
        def v(name, vmflags="rd mr mw me", ino=5):
            return dict(name=name, vmflags=vmflags, ino=ino, perms="rw-s", maj=0, min=1)
        for name in ("/anon_hugepage (deleted)", "/[aio] (deleted)", "/SYSV00000000 (deleted)"):
            self.assertFalse(emu._deleted(name), name)
        self.assertTrue(emu._deleted("/tmp/x (deleted)"))
        self.assertTrue(emu._anon_shared(v("/SYSV00000000 (deleted)")))
        self.assertFalse(emu._anon_shared(v("/SYSV00000000 (deleted)", "rd sh mr mw me ht")))
        for name in ("anon_inode:[io_uring]", "anon_inode:[perf_event]", "/[aio] (deleted)"):
            self.assertTrue(emu._noread(v(name)), name)
        for name in ("/dev/zero (deleted)", "[anon_shmem:x]", "/memfd:x"):
            self.assertFalse(emu._noread(v(name)), name)
        self.assertFalse(emu._noread(v("[heap]", ino=0)))

    def test_exe_dev_from_maps(self):
        """The program's dev is the VMA's (s_dev), not stat()'s (a btrfs subvolume's own device)."""
        es = types.SimpleNamespace(st_ino=42, st_dev=os.makedev(0, 77))
        maps = types.SimpleNamespace(vmas=[dict(ino=42, off=0, name="/usr/bin/x", maj=0, min=0x28)])
        self.assertEqual(emu._exe_dev(es, maps, "/usr/bin/x"), "00:28")
        self.assertEqual(emu._exe_dev(es, types.SimpleNamespace(vmas=[])), "00:4d")
        # round 4: a file on another device with the same inode number is not the program
        maps.vmas.insert(0, dict(ino=42, off=0, name="/mnt/other.so", maj=0, min=0x30))
        self.assertEqual(emu._exe_dev(es, maps, "/usr/bin/x"), "00:28")

    def test_exe_flag(self):
        """FR_EXE marks the pages of the program's own file, and no other file's (r4 core-py 8)."""
        t, me = emu.EmuTransport(), os.getpid()
        exe = os.readlink("/proc/self/exe")
        maps = emu.Maps(me)
        mine = next(v for v in maps.vmas if v["name"] == exe)
        other = next(v for v in maps.vmas if v["ino"] and v["name"].startswith("/") and v["name"] != exe
                     and not emu._noread(v))
        m = K.MemFile(t.mem(f"pid={me}"))
        try:
            for v, want in ((mine, K.FR_EXE), (other, 0)):
                with self.subTest(name=v["name"]):
                    self.assertEqual(m.pages(v["lo"], 1)[0].flags & K.FR_EXE, want)
        finally:
            m.close()


@unittest.skipUnless(shutil.which("gcc"), "gcc missing")
class Emu32(unittest.TestCase):
    """C8: the auxv of a 32-bit program holds u32 pairs."""

    def test_auxv(self):
        with tempfile.TemporaryDirectory() as d:
            d = os.path.realpath(d)     # maps names files by their real path (TMPDIR may be a symlink)
            src, exe = os.path.join(d, "t.c"), os.path.join(d, "t32")
            with open(src, "w") as f:
                f.write("#include <unistd.h>\nint main(void) { char c; return read(0, &c, 1) < 0; }\n")
            if subprocess.run(["gcc", "-m32", "-o", exe, src], capture_output=True).returncode:
                self.skipTest("no 32-bit toolchain (gcc -m32)")
            p = subprocess.Popen([exe], stdin=subprocess.PIPE)
            try:
                for _ in range(100):                 # until the loader has mapped the program
                    with open(f"/proc/{p.pid}/maps") as f:
                        if exe in f.read() and emu.exec_id(p.pid):
                            break
                    time.sleep(0.01)
                info = K.Kernel(emu.EmuTransport()).proc(p.pid)
                maps = emu.Maps(p.pid).vmas
                prog = [v for v in maps if v["name"] == exe]
                ld = [v for v in maps if "ld-linux" in v["name"]]
                self.assertEqual(info.auxv.get("AT_PAGESZ"), 4096)
                self.assertTrue(any(v["lo"] <= info.auxv["AT_ENTRY"] < v["hi"] for v in prog))
                self.assertEqual(info.auxv.get("AT_BASE"), min(v["lo"] for v in ld))
            finally:
                p.stdin.close()
                p.wait()


# ---------------------------------------------------------------- final round (r6 core-py)
class NonRegularFiles(unittest.TestCase):
    """r6 core-py 1: a FIFO in the target's root (an unprivileged user can own one: unshare -Ur, chroot)
    never blocks pmscan: only regular files are opened, and without blocking."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pmscan-fifo.")
        self.addCleanup(shutil.rmtree, self.tmp)
        os.makedirs(self.tmp + "/etc")
        for n in ("ld.so.preload", "passwd", "lib.so"):
            os.mkfifo(f"{self.tmp}/etc/{n}")
        with open(self.tmp + "/etc/hostname", "w") as f:
            f.write("box\n")
        old = signal.signal(signal.SIGALRM, self._blocked)
        self.addCleanup(signal.signal, signal.SIGALRM, old)
        signal.alarm(10)
        self.addCleanup(signal.alarm, 0)
        self.root = Root.__new__(Root)
        self.root.pid, self.root.base, self.root.reachable, self.root.is_host = os.getpid(), self.tmp, True, False
        self.root._load_root, self.root._fstypes = None, {}

    @staticmethod
    def _blocked(*a):
        raise AssertionError("blocked opening a FIFO")     # not an OSError: read_text() would take it

    def test_read_text_and_passwd(self):
        self.assertEqual(self.root.read_text("/etc/ld.so.preload"), (None, "unreachable"))
        self.assertEqual(self.root.read_text("/etc/hostname"), ("box\n", None))
        self.assertEqual(self.root.read_text("/etc/missing"), (None, "missing"))
        self.assertEqual(self.root.users(), {})
        self.assertEqual(read_passwd(self.tmp + "/etc/passwd"), {})

    def test_open_mapped(self):
        st = os.stat(self.tmp + "/etc/lib.so")
        v = K.Vma(0x1000, 0x2000, "r-xp", 0, f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}",
                  st.st_ino, "/etc/lib.so")
        v.has_attrs = True
        self.assertIsNone(self.root.open_mapped(v))
        fd = os.open(self.tmp + "/etc/lib.so", os.O_RDWR)     # a descriptor of it: /proc/self/fd/N
        try:
            self.assertIsNone(self.root._open_fd(v))
        finally:
            os.close(fd)


class SnapRefresh(unittest.TestCase):
    """A snap refresh moves /snap/NAME/current to the new revision; a running process keeps the files
    of the old one. Its loader names (link_map, PT_INTERP) go through `current`, and must still be
    taken for the files it mapped: else every snap process gets L2, M5 and M6 findings after a refresh."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pmscan-snap.")
        self.addCleanup(shutil.rmtree, self.tmp)
        for rev in ("2307", "2322", "notarev"):
            os.makedirs(f"{self.tmp}/snap/core24/{rev}/usr/lib")
            os.symlink("usr/lib", f"{self.tmp}/snap/core24/{rev}/lib")
            for n in ("libc.so.6", "ld-linux-x86-64.so.2"):
                with open(f"{self.tmp}/snap/core24/{rev}/usr/lib/{n}", "w") as f:
                    f.write(rev)
        os.symlink("2322", f"{self.tmp}/snap/core24/current")
        os.makedirs(f"{self.tmp}/tmp")
        with open(f"{self.tmp}/tmp/libc.so.6", "w") as f:
            f.write("other")
        self.root = Root.__new__(Root)
        self.root.pid, self.root.base, self.root.reachable, self.root.is_host = os.getpid(), self.tmp, True, False
        self.root._load_root, self.root._fstypes = None, {}

    def key(self, p):
        st = os.stat(self.tmp + p)
        return st.st_ino, f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}"

    def test_old_revision(self):
        old = "/snap/core24/2307/usr/lib/libc.so.6"
        ino, dev = self.key(old)
        st = self.root.stat_loaded("/snap/core24/current/lib/libc.so.6", ino, dev)
        self.assertTrue(self.root.same_file(st, dev, ino))
        ino2, dev2 = self.key("/snap/core24/2322/usr/lib/libc.so.6")       # the current revision itself
        st = self.root.stat_loaded("/snap/core24/current/lib/libc.so.6", ino2, dev2)
        self.assertTrue(self.root.same_file(st, dev2, ino2))

    def test_not_another_file(self):
        """Only a revision's file with the same path counts: not a file elsewhere, not one in a folder
        that is no revision, not another file of the old revision."""
        for p in ("/tmp/libc.so.6", "/snap/core24/notarev/usr/lib/libc.so.6"):
            ino, dev = self.key(p)
            with self.subTest(p=p):
                st = self.root.stat_loaded("/snap/core24/current/lib/libc.so.6", ino, dev)
                self.assertFalse(self.root.same_file(st, dev, ino))
        ino, dev = self.key("/snap/core24/2307/usr/lib/libc.so.6")
        st = self.root.stat_loaded("/snap/core24/current/lib/ld-linux-x86-64.so.2", ino, dev)
        self.assertFalse(self.root.same_file(st, dev, ino))

    def test_loader_of_the_old_revision(self):
        """PT_INTERP through `current` still names the old revision's loader (M5, and M6's loader rule)."""
        path = "/snap/core24/2307/usr/lib/ld-linux-x86-64.so.2"
        ino, dev = self.key(path)
        o = types.SimpleNamespace(path=path, deleted=False, dev=dev, ino=ino, name="ld-linux-x86-64.so.2",
                                  label="ld-linux-x86-64.so.2")
        proc = types.SimpleNamespace(root=self.root)
        self.assertTrue(O._interp_test(proc, "/snap/core24/current/lib/ld-linux-x86-64.so.2")(o))


class RelativeInterp(unittest.TestCase):
    """A relative PT_INTERP (VS Code's cpptools: ./libc.so, musl's loader) was taken from the directory
    the program started in: the loader is the object whose path ends in it, not "AT_BASE rewritten"."""

    def test_suffix(self):
        def obj(path):
            return types.SimpleNamespace(path=path, deleted=False, dev="08:01", ino=7, name=os.path.basename(path),
                                         label=os.path.basename(path))
        proc = types.SimpleNamespace(root=None)
        for interp, path, ok in (("./libc.so", "/home/u/ext/bin/libc.so", True),
                                 ("lib/ld.so", "/opt/x/lib/ld.so", True),
                                 ("./libc.so", "/home/u/ext/bin/libcrypto.so", False),
                                 ("./libc.so", "/usr/lib/x86_64-linux-gnu/xlibc.so", False),
                                 ("../libc.so", "/home/u/libc.so", False)):
            with self.subTest(interp=interp, path=path):
                self.assertEqual(O._interp_test(proc, interp)(obj(path)), ok)


class FakeRoot:
    """Root.open_mapped() by the VMA's path (a host file)."""

    def __init__(self):
        self.opened = []

    def open_mapped(self, vma, exe_key=None):
        self.opened.append(vma.path)
        try:
            return open(vma.path, "rb")
        except OSError:
            return None


LOW_NOFILE = """
import os, resource, subprocess, sys
here, d, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
sys.path[:0] = [os.path.join(here, "..", "lib"), here]
from pmscan import kernel as K, objects as O
from pmscan.process import Process
import emu
resource.setrlimit(resource.RLIMIT_NOFILE, (64, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
child = (
    "import mmap, resource, sys\\n"
    "hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]\\n"
    "resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))\\n"     # its mmaps keep descriptors
    "keep = []\\n"
    "for i in range(int(sys.argv[2])):\\n"
    "    with open(sys.argv[1] + '/f%d.so' % i, 'rb') as f:\\n"
    "        keep.append(mmap.mmap(f.fileno(), 4096, prot=mmap.PROT_READ | mmap.PROT_EXEC, flags=mmap.MAP_PRIVATE))\\n"
    "print('ready', flush=True)\\n"
    "sys.stdin.read()\\n")
c = subprocess.Popen([sys.executable, "-I", "-c", child, d, str(n)], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
try:
    c.stdout.readline()
    proc = Process(K.Kernel(emu.EmuTransport()), c.pid)
    try:
        mine = [o for o in O.find_objects(proc) if o.path.startswith(d)]
        print(len(mine), sum(o.src == "file" for o in mine), len(proc._files))
    finally:
        proc.close()
finally:
    c.kill()
    c.wait()
"""


class OpenFiles(unittest.TestCase):
    """r6 core-py 2: pmscan keeps at most OPEN_FILES mapped files open, whatever the process maps."""

    def proc(self):
        p = Process.__new__(Process)
        p.root, p.info = FakeRoot(), types.SimpleNamespace(exe={})
        p._files, p._file_ids = P.OrderedDict(), {}
        return p

    def test_lru(self):
        with tempfile.TemporaryDirectory() as d:
            vs = []
            for i in range(P.OPEN_FILES + 8):
                with open(f"{d}/f{i}", "wb") as f:
                    f.write(b"%d" % i)
                vs.append(K.Vma(0x1000 * (i + 1), 0x1000 * (i + 2), "r--p", 0, "08:01", os.stat(f"{d}/f{i}").st_ino,
                                f"{d}/f{i}"))
            p = self.proc()
            got = [p.mapped_file(v) for v in vs]
            self.assertEqual(len(p._files), P.OPEN_FILES)
            self.assertTrue(got[0].closed and not got[-1].closed)
            self.assertIs(p.mapped_file(vs[-1]), got[-1])                 # kept: not opened again
            f0 = p.mapped_file(vs[0])                                     # opened again, the same file
            self.assertEqual(f0.read(), b"0")
            self.assertEqual(p.root.opened.count(vs[0].path), 2)
            p.close_files()
            self.assertTrue(f0.closed and not p._files)
            os.rename(f"{d}/f2", f"{d}/f1")                               # another file at its path now
            self.assertIsNone(p.mapped_file(vs[1]))
            missing = K.Vma(0x900000, 0x901000, "r--p", 0, "08:01", 1, f"{d}/none")
            self.assertIsNone(p.mapped_file(missing))
            self.assertIsNone(p.mapped_file(missing))
            self.assertEqual(p.root.opened.count(missing.path), 1)        # not tried again

    def test_low_descriptor_limit(self):
        """A process mapping 150 files of its own is read whole with RLIMIT_NOFILE at 64 (in a child
        of ours, the target its child: Yama)."""
        n = 150
        with tempfile.TemporaryDirectory() as d:
            d = os.path.realpath(d)     # maps names files by their real path (TMPDIR may be a symlink)
            body = elf64([(0, 0, 0x1000, 0x1000, 5)])
            for i in range(n):
                with open(f"{d}/f{i}.so", "wb") as f:
                    f.write(body)
            r = subprocess.run([sys.executable, "-I", "-c", LOW_NOFILE, HERE, d, str(n)], capture_output=True,
                               text=True, timeout=120)
            self.assertEqual(r.returncode, 0, r.stderr[-2000:])
            mine, read, kept = (int(x) for x in r.stdout.split())
            self.assertEqual((mine, read), (n, n))
            self.assertLessEqual(kept, P.OPEN_FILES)


def holes_reported():
    """Does TMPDIR's filesystem report holes (SEEK_HOLE inside a sparse file)? Not on NFSv3, 9p and some
    FUSE mounts: there every byte is data."""
    with tempfile.TemporaryFile() as f:
        f.seek(1 << 20)
        f.write(b"x")
        f.flush()
        try:
            return os.lseek(f.fileno(), 0, os.SEEK_HOLE) < 1 << 20
        except OSError:
            return False


class CopyPlan(unittest.TestCase):
    """r6 core-py 4, 8, 9 and libs 10: the copy plan."""

    def test_planned_with_the_full_extent(self):
        """A decoy whose program headers name one page and whose section table ends a large file costs
        that file: it is not taken first and cannot use up the budget before the library."""
        with tempfile.TemporaryDirectory() as d:
            big, n = 2 << 20, 256 << 10
            with open(d + "/decoy.so", "wb") as f:
                f.write(elf64([(0, 0, 0x1000, 0x1000, 5)], shoff=big - 8 * 64, shnum=8))
                f.write(b"\x01" * (big - K.PAGE))
            CopyBudget.write(None, d + "/lib.so", elf64([(0, 0, n, n, 5)]), n)
            vs = [vma(0x400000, 0x401000, "r-xp", ino=1), vma(0x800000, 0x801000, "r-xp", ino=2)]
            with open(d + "/decoy.so", "rb") as fd, open(d + "/lib.so", "rb") as fl, \
                    mock.patch.object(O, "MAX_COPIED", big + K.PAGE), \
                    mock.patch.object(O, "_extent", wraps=O._extent) as ext:
                objs = O.find_objects(FakeProc(vs, files={vs[0].start: fd, vs[1].start: fl},
                                               memory={0x400000: elf64([(0, 0, 0x1000, 0x1000, 5)])}))
            by = {o.ino: o for o in objs}
            self.assertEqual((by[2].src, by[2].not_read), ("file", None))
            self.assertEqual(by[1].src, "memory")
            self.assertIn("copy budget", by[1].not_read)
            self.assertEqual(ext.call_count, 2)          # r6 core-py 9: once per file, not again to copy it

    def test_not_opened(self):
        """libs 10: an object whose file could not be opened says so (Obj.not_read)."""
        v = vma(0x400000, 0x402000, "r-xp")
        o, = O.find_objects(FakeProc([v], memory={0x400000: elf64([(0, 0, 0x1800, 0x1800, 5)])})).all
        self.assertEqual((o.src, o.not_read), ("memory", O.NOT_OPENED))

    def test_vma_end(self):
        """r6 core-py 8: the end of an object's VMAs is kept as they join (find_objects stays linear)."""
        vs = [vma(0x400000 + i * K.PAGE, 0x401000 + i * K.PAGE, "r--p", off=i * K.PAGE) for i in range(64)]
        with tempfile.TemporaryFile() as f:
            f.write(b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 64, 0, 0, 64,
                                                                        56, 0, 64, 0, 0))     # no PT_LOAD: span 0
            f.write(bytes(64 * K.PAGE))
            f.flush()
            objs = O.find_objects(FakeProc(vs, files={vs[0].start: f}))
        o, = objs.all
        self.assertEqual((o.span, len(o.vmas), o.vma_end), (0, 64, 0x440000))
        o.vmas.append(vma(0x500000, 0x501000, "r--p"))
        self.assertEqual(o.vma_end, 0x501000)


class VforkMm(unittest.TestCase):
    """r6 core-py 6: an exited process whose mm a vfork child still uses reads as exited (ESRCH), as the
    module's ms_process_uses_mm(): the mm is the child's now."""

    CHILD = ("import ctypes, sys\nlibc = ctypes.CDLL(None, use_errno=True)\nprint('ready', flush=True)\n"
             "sys.stdin.readline()\nif libc.vfork() == 0:\n    while True:\n        libc.pause()\n")

    def test_vfork_child_holds_the_mm(self):
        p = subprocess.Popen([sys.executable, "-I", "-c", self.CHILD], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        kids = []
        try:
            self.assertEqual(p.stdout.readline(), b"ready\n")
            m = emu.EmuTransport().mem(f"pid={p.pid}")
            p.stdin.write(b"go\n")
            p.stdin.flush()
            for _ in range(500):
                try:
                    with open(f"/proc/{p.pid}/task/{p.pid}/children") as f:
                        kids = [int(x) for x in f.read().split()]
                except OSError:
                    pass
                if kids:
                    break
                time.sleep(0.01)
            self.assertTrue(kids, "no vfork child")
            os.kill(p.pid, 9)
            for _ in range(500):
                if emu.stat_fields(p.pid)[3] == "Z":
                    break
                time.sleep(0.01)
            # the exec check reads the zombie's auxv, which fails by itself: keep it out of the way
            with mock.patch.object(emu, "exec_id", lambda pid: m.ex):
                with self.assertRaises(OSError) as cm:
                    m.pread(emu.PAGE + 64, 0)
                self.assertEqual(cm.exception.errno, errno.ESRCH)
                with mock.patch.object(emu, "_uses_mm", lambda pid: True):     # the test can fail
                    m.pread(emu.PAGE + 64, 0)
            m.close()
        finally:
            for k in kids:
                with contextlib.suppress(OSError):
                    os.kill(k, 9)
            p.kill()
            p.wait()
            p.stdin.close()
            p.stdout.close()


if __name__ == "__main__":
    unittest.main()
