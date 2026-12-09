# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Yiping Tan
"""elf.py against readelf, and against hostile input."""
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from pmscan import elf as E  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
BUILD = os.path.abspath(os.environ.get("PMSCAN_TEST_BUILD") or os.path.join(HERE, "build"))   # as test_formats
SAMPLES = [p for p in ("/usr/lib/x86_64-linux-gnu/libc.so.6", "/usr/lib/x86_64-linux-gnu/libz.so.1",
                       "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", "/usr/bin/bash", "/usr/bin/python3",
                       os.path.join(BUILD, "victim"),
                       os.path.join(BUILD, "victim-nopie"),
                       os.path.join(BUILD, "victim-static-pie"))
           if os.path.exists(p)]


def readelf(*args):
    return subprocess.run(["readelf", "-W", *args], capture_output=True, text=True, check=True).stdout


def load(path):
    with open(path, "rb") as f:
        return E.Elf(f.read(), os.path.basename(path))


@unittest.skipUnless(shutil.which("readelf") and SAMPLES, "readelf or sample binaries missing")
class AgainstReadelf(unittest.TestCase):
    def test_header_and_program_headers(self):
        for path in SAMPLES:
            with self.subTest(path=path):
                e = load(path)
                self.assertTrue(e.ok, e.error)
                out = readelf("-hl", path)
                entry = int(re.search(r"Entry point address:\s+(0x[0-9a-f]+)", out).group(1), 16)
                self.assertEqual(e.entry, entry)
                self.assertEqual(e.phnum, int(re.search(r"Number of program headers:\s+(\d+)", out).group(1)))
                self.assertEqual(e.shnum, int(re.search(r"Number of section headers:\s+(\d+)", out).group(1)))
                loads = re.findall(r"^\s+LOAD\s+(0x\w+) (0x\w+) 0x\w+ (0x\w+) (0x\w+)", out, re.M)
                self.assertEqual([(p.offset, p.vaddr, p.filesz, p.memsz) for p in e.loads],
                                 [tuple(int(x, 16) for x in t) for t in loads])

    def test_dynamic(self):
        for path in SAMPLES:
            with self.subTest(path=path):
                e = load(path)
                out = readelf("-d", path)
                self.assertEqual(e.needed, re.findall(r"\(NEEDED\)\s+Shared library: \[(.*)\]", out))
                son = re.search(r"\(SONAME\)\s+Library soname: \[(.*)\]", out)
                self.assertEqual(e.soname, son.group(1) if son else None)
                self.assertEqual(e.bind_now, "BIND_NOW" in out or re.search(r"Flags:.* NOW", out) is not None)

    def test_dynsym_and_sections(self):
        for path in SAMPLES:
            with self.subTest(path=path):
                e = load(path)
                out = readelf("--dyn-syms", path)
                m = re.search(r"Symbol table '\.dynsym' contains (\d+) entries", out)
                if m:
                    self.assertEqual(len(e.dynsyms), int(m.group(1)))
                else:                           # no .dynsym section: at most the null symbol
                    self.assertLessEqual(len(e.dynsyms), 1)
                rows = re.findall(r"^\s+\[\s*(\d+)\] (.*)$", readelf("-S", path), re.M)
                names = ["" if n == "0" else rest.split()[0] for n, rest in rows]
                self.assertEqual([s.name for s in e.sections], names)

    def test_relocations(self):
        """Every RELA/REL entry, and DT_RELR expanded to one entry per relocated word."""
        for path in SAMPLES:
            with self.subTest(path=path):
                e = load(path)
                out = readelf("-r", path)
                n = sum(int(c) for c in re.findall(r"at offset 0x\w+ contains (\d+) entr", out))
                relr = re.search(r"Relocation section '\.relr\.dyn' at offset 0x\w+ contains (\d+) entr", out)
                if relr:                        # readelf counts RELR words, not relocations
                    n -= int(relr.group(1))
                    n += sum(1 for r in e.relocs if r.table == "relr")
                self.assertEqual(len(e.relocs), n)

    def test_build_id(self):
        for path in SAMPLES:
            with self.subTest(path=path):
                m = re.search(r"Build ID: ([0-9a-f]+)", readelf("-n", path))
                self.assertEqual(load(path).build_id, m.group(1) if m else None)


class Hostile(unittest.TestCase):
    """10,000 mutated files: the parser may refuse them, never raise."""

    def exercise(self, e):
        if not e.ok:
            return
        e.loads, e.interp, e.relro, e.span, e.dynamic, e.needed, e.soname, e.runpath
        e.bind_now, e.textrel, e.notes, e.build_id, e.sections, e.symtab
        list(e.dynsyms), e.dynsym_defs, e.relocs
        e.symbolize(e.entry), e.section_at(e.entry), e.vaddr_to_off(e.entry), e.read_va(e.entry, 16)
        for bias in (0x7f0000000000, -0x1000, 1 << 63, -(1 << 63)):      # as _elf_from_memory calls it
            E.unrelocate_dynamic(bytearray(e.data), e, bias, clear_debug=True)

    def test_mutations(self):
        base = next((p for p in SAMPLES if os.path.getsize(p) < 64 << 10), None)
        if base is None:
            self.skipTest("no small ELF sample (make -C tests first)")
        with open(base, "rb") as f:
            data = f.read()
        rnd = random.Random(1)
        hot = list(range(0, 0x40)) + list(range(0x40, 0x40 + 14 * 56))      # header and program headers
        for i in range(10_000):
            b = bytearray(data)
            for _ in range(rnd.randint(1, 8)):
                at = rnd.choice(hot) if rnd.random() < 0.7 else rnd.randrange(len(b))
                b[at] = rnd.randrange(256)
            if rnd.random() < 0.1:
                b = b[:rnd.randrange(len(b))]
            try:
                self.exercise(E.Elf(bytes(b), "mutant"))
            except Exception as ex:             # noqa: BLE001 -- the point of the test
                self.fail(f"mutation {i}: {type(ex).__name__}: {ex}")

    def test_garbage(self):
        for blob in (b"", b"\x7fELF", b"\x7fELF" + b"\xff" * 60, bytes(4096), b"\x7fELF\x02\x01" + bytes(58)):
            self.exercise(E.Elf(blob))


class VdsoReference(unittest.TestCase):
    """libs.ref_vdso: the M1 reference image for each word size (the 32-bit one from a helper)."""

    def test_helper_parses(self):
        from pmscan import libs
        h = E.Elf(libs._i386_pause())
        self.assertTrue(h.ok, h.error)
        self.assertEqual((h.cls, h.machine, len(h.loads)), (32, E.EM_386, 1))

    def test_ref_vdso(self):
        from pmscan import libs
        for cls, machine in ((64, E.EM_X86_64), (32, E.EM_386)):
            data, why = libs.ref_vdso(cls, machine)
            if data is None:            # no ia32 emulation on this kernel: a reason, never a crash
                self.assertTrue(why)
                continue
            v = E.Elf(data, "[vdso]")
            self.assertEqual((v.cls, v.machine), (cls, machine))
        self.assertIsNone(libs.ref_vdso(32, E.EM_X86_64)[0])     # x32: no reference


def mkelf(dyn, size, at=None, dyn_filesz=None, extra=(), vaddr=0, memsz=None):
    """An ELF64 file of @size bytes: one PT_LOAD over all of it at @vaddr (p_memsz @memsz), PT_DYNAMIC
    at 0x100 with @dyn [(tag, value)], @at {offset: bytes}, @extra program headers (type, offset,
    filesz, align)."""
    phdrs = [(E.PT_LOAD, 0, size, 0x1000), (E.PT_DYNAMIC, 0x100, dyn_filesz or 16 * (len(dyn) + 1), 8)]
    phdrs += list(extra)
    b = bytearray(size)
    b[:64] = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 64, 0, 0, 64, 56,
                                                                len(phdrs), 64, 0, 0)
    for i, (t, off, fs, al) in enumerate(phdrs):
        ms = memsz if i == 0 and memsz is not None else fs
        struct.pack_into("<IIQQQQQQ", b, 64 + 56 * i, t, 4, off, vaddr + off, vaddr + off, fs, ms, al)
    for i, (t, v) in enumerate(dyn):
        struct.pack_into("<qQ", b, 0x100 + 16 * i, t, v)
    for off, data in (at or {}).items():
        b[off:off + len(data)] = data
    return b


class Bounds(unittest.TestCase):
    """Round 2: hostile sizes cost little, and what is there is still read."""

    def test_cstr_keeps_bytes(self):
        """A name that is not UTF-8 encodes back to its own bytes (as the module's names do)."""
        s = E.Elf(b"/lib/a\xffb.so\0").cstr(0)
        self.assertEqual(os.fsencode(s), b"/lib/a\xffb.so")

    def test_dynamic_past_the_end(self):
        """p_filesz beyond the image: the entries that are there are kept."""
        e = E.Elf(mkelf([(E.DT_FLAGS, 8), (E.DT_DEBUG, 0)], 0x200, dyn_filesz=0x100000))
        self.assertEqual(e.dynamic, [(E.DT_FLAGS, 8), (E.DT_DEBUG, 0)])
        self.assertTrue(e.bind_now)

    def test_zero_symbols_share_one_object(self):
        n = 100000
        e = E.Elf(mkelf([(E.DT_HASH, 0x1000), (E.DT_SYMTAB, 0x2000), (E.DT_STRTAB, 0x1800), (E.DT_STRSZ, 16)],
                        0x2000 + n * 24, at={0x1000: struct.pack("<II", 1, n), 0x1800: b"\0f\0",
                                             0x2000 + 7 * 24: struct.pack("<IBBHQQ", 1, 0x12, 0, 1, 0x10, 4)}))
        syms = e.dynsyms
        self.assertEqual(len(syms), n)
        self.assertEqual(len({id(s) for s in syms}), 2)
        self.assertEqual((syms[7].name, syms[7].value, syms[7].defined), ("f", 0x10, True))
        self.assertEqual(list(e.dynsym_defs), ["f"])

    def test_link_defs(self):
        """r6 core-py 3: the link-time definitions per Elf (shared by every mapping of one file)."""
        sym = struct.Struct("<IBBHQQ")
        e = E.Elf(mkelf([(E.DT_HASH, 0x1000), (E.DT_SYMTAB, 0x2000), (E.DT_STRTAB, 0x1800), (E.DT_STRSZ, 16)],
                        0x2000 + 5 * 24, at={0x1000: struct.pack("<II", 1, 5), 0x1800: b"\0f\0g\0u\0",
                                             0x2000 + 24: sym.pack(1, 0x12, 0, 1, 0x10, 4),
                                             0x2000 + 48: sym.pack(3, 0x1a, 0, 1, 0x20, 4),     # g: IFUNC
                                             0x2000 + 72: sym.pack(3, 0x22, 0, 1, 0x30, 4),     # g again
                                             0x2000 + 96: sym.pack(5, 0x12, 0, 0, 0, 0)}))      # u: undefined
        values, ifunc = e.link_defs
        self.assertEqual(values, {"f": 0x10, "g": frozenset({0x20, 0x30})})
        self.assertEqual(ifunc, frozenset({"g"}))
        self.assertIs(e.link_defs, e.link_defs)

    def test_zero_relocations_skipped(self):
        e = E.Elf(mkelf([(E.DT_RELA, 0x1000), (E.DT_RELASZ, 24 * 1000), (E.DT_RELR, 0x8000), (E.DT_RELRSZ, 8 * 100)],
                        0x9000, at={0x1000 + 5 * 24: struct.pack("<QQq", 0x2000, 8, 0x40),
                                    0x8000 + 3 * 8: struct.pack("<Q", 0x3000)}))
        self.assertEqual([(r.offset, r.type, r.table) for r in e.relocs], [(0x2000, 8, "rela"), (0x3000, 8, "relr")])

    def relocs_elf(self, relr=None):
        """RELA (2), REL (1), JMPREL as REL (1) and, when given, DT_RELR words @relr."""
        dyn = [(E.DT_RELA, 0x1000), (E.DT_RELASZ, 48), (E.DT_REL, 0x1100), (E.DT_RELSZ, 16),
               (E.DT_JMPREL, 0x1200), (E.DT_PLTRELSZ, 16), (E.DT_PLTREL, E.DT_REL)]
        at = {0x1000: struct.pack("<QQqQQq", 0x2000, 8, 0x40, 0x2008, (3 << 32) | 6, -8),
              0x1100: struct.pack("<QQ", 0x2010, (4 << 32) | 1), 0x1200: struct.pack("<QQ", 0x2018, (5 << 32) | 7)}
        if relr:
            dyn += [(E.DT_RELR, 0x1300), (E.DT_RELRSZ, 8 * len(relr))]
            at[0x1300] = struct.pack(f"<{len(relr)}Q", *relr)
        return E.Elf(mkelf(dyn, 0x2000, at=at))

    def test_relocs_sequence(self):
        """r5 core-py 10: Relocs indexes across its tables; REL addends are None; drop_relocs()."""
        e = self.relocs_elf()
        rs = e.relocs
        self.assertEqual([(r.offset, r.type, r.sym, r.addend, r.table) for r in rs],
                         [(0x2000, 8, 0, 0x40, "rela"), (0x2008, 6, 3, -8, "rela"), (0x2010, 1, 4, None, "rel"),
                          (0x2018, 7, 5, None, "jmprel")])
        self.assertEqual((len(rs), rs[1].addend, rs[2].table, rs[-1].table, rs[-4].offset),
                         (4, -8, "rel", "jmprel", 0x2000))
        for i in (4, -5, 100):
            with self.assertRaises(IndexError):
                rs[i]
        self.assertIs(e.relocs, rs)
        e.drop_relocs()
        self.assertIsNot(e.relocs, rs)
        self.assertEqual([(r.offset, r.addend) for r in e.relocs], [(r.offset, r.addend) for r in rs])

    def test_relr_packed(self):
        """r5 core-py 3: DT_RELR stays packed (expanded when read), and is counted and indexed in order."""
        # an address word, then a bitmap word (bits 0 and 2 of the 63 words after it), then one more address
        e = self.relocs_elf([0x3000, (0b101 << 1) | 1, 0x5000])
        rs = e.relocs
        self.assertEqual(len(rs.off), 4)                    # nothing expanded into the arrays
        want = [0x3000, 0x3008, 0x3018, 0x5000]
        self.assertEqual([(r.offset, r.type, r.addend, r.table) for r in rs if r.table == "relr"],
                         [(o, 8, None, "relr") for o in want])
        self.assertEqual((len(rs), rs[5].offset, rs[-1].offset), (8, 0x3008, 0x5000))
        self.assertEqual([r.offset for r in rs.select(lo=0x3008, hi=0x5000)], [0x3008, 0x3018])
        self.assertEqual([r.offset for r in rs.select(types={6, 7})], [0x2008, 0x2018])

    def test_relr_bounded(self):
        """A 1 MiB table of all-ones bitmap words (8M relocations) costs no memory and stops at MAX_RELOCS."""
        words = [0x10000] + [(1 << 64) - 1] * ((1 << 17) - 1)
        e = self.relocs_elf(words)
        self.assertEqual(len(e.relocs), E.MAX_RELOCS)
        self.assertEqual(len(e.relocs.off), 4)
        old = E.MAX_RELOCS
        E.MAX_RELOCS = 100
        try:
            e = self.relocs_elf(words)
            self.assertEqual((len(e.relocs), sum(1 for _ in e.relocs)), (100, 100))
        finally:
            E.MAX_RELOCS = old

    def test_gnu_hash_chain_bounded(self):
        """A GNU_HASH chain that never ends (zeros) is not followed to the end of a huge file."""
        hdr = struct.pack("<IIIIQI", 1, 1, 1, 0, 0, 1)          # 1 bucket -> symbol 1, chains of zeros
        e = E.Elf(mkelf([(E.DT_GNU_HASH, 0x1000)], 0x1000 + (1 << 20), at={0x1000: hdr}))
        self.assertLessEqual(e.nsyms, E.MAX_CHAIN + 2)

    def test_notes_aligned_to_8(self):
        """In a PT_NOTE with p_align 8, a desc of 12 bytes is padded to 16 before the next note."""
        prop = struct.pack("<III", 4, 12, 5) + b"GNU\0" + bytes(12) + bytes(4)
        bid = struct.pack("<III", 4, 20, E.NT_GNU_BUILD_ID) + b"GNU\0" + bytes(range(20))
        e = E.Elf(mkelf([], 0x1000, at={0x800: prop + bid}, extra=[(E.PT_NOTE, 0x800, len(prop + bid), 8)]))
        self.assertEqual(e.build_id, bytes(range(20)).hex())
        self.assertEqual([t for _, t, _ in e.notes], [5, E.NT_GNU_BUILD_ID])

    def test_unrelocate_past_the_word_size(self):
        """A PT_LOAD that ends past 2^64 (round 2): the values that would wrap stay as they are,
        and _elf_from_memory refuses such a header before it gets there."""
        from pmscan import objects
        top = 1 << 64
        base = 0x7f0000000000
        # in memory (the reviewer's case): DT_STRTAB at base + 0x1800, in the part past 2^64
        img = mkelf([(E.DT_STRTAB, base + 0x1800), (E.DT_SYMTAB, base + 0x900)], 0x1000,
                    vaddr=top - 0x1000, memsz=0x2000)
        e = E.Elf(bytes(img))
        self.assertEqual(e.span, 0x2000)
        lines = E.unrelocate_dynamic(img, e, base - e.min_vaddr)
        self.assertEqual(len(lines), 1)             # DT_SYMTAB only: DT_STRTAB - bias is past 2^64
        self.assertEqual(E.Elf(bytes(img)).dynamic[:2], [(E.DT_STRTAB, base + 0x1800), (E.DT_SYMTAB, top - 0x700)])
        self.assertFalse(objects._sane_header(e))
        self.assertTrue(objects._sane_header(E.Elf(bytes(mkelf([], 0x1000, vaddr=0x400000)))))


if __name__ == "__main__":
    unittest.main()
