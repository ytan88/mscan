# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Yiping Tan
"""The ELF parser: ELF32 and ELF64, either byte order, safe on hostile input."""
import bisect
import struct
from array import array
from functools import cached_property

# e_type
ET_EXEC, ET_DYN = 2, 3
# p_type
PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_NOTE, PT_PHDR, PT_TLS = 1, 2, 3, 4, 6, 7
PT_GNU_EH_FRAME, PT_GNU_STACK, PT_GNU_RELRO, PT_GNU_PROPERTY = (
    0x6474E550, 0x6474E551, 0x6474E552, 0x6474E553)
PF_X, PF_W, PF_R = 1, 2, 4
# d_tag
DT_NULL, DT_NEEDED, DT_PLTRELSZ, DT_PLTGOT, DT_HASH, DT_STRTAB, DT_SYMTAB = 0, 1, 2, 3, 4, 5, 6
DT_RELA, DT_RELASZ, DT_RELAENT, DT_STRSZ, DT_SYMENT, DT_INIT, DT_FINI = 7, 8, 9, 10, 11, 12, 13
DT_SONAME, DT_RPATH, DT_SYMBOLIC, DT_REL, DT_RELSZ, DT_RELENT, DT_PLTREL = 14, 15, 16, 17, 18, 19, 20
DT_DEBUG, DT_TEXTREL, DT_JMPREL, DT_BIND_NOW = 21, 22, 23, 24
DT_INIT_ARRAY, DT_FINI_ARRAY, DT_INIT_ARRAYSZ, DT_FINI_ARRAYSZ = 25, 26, 27, 28
DT_RUNPATH, DT_FLAGS, DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ = 29, 30, 32, 33
DT_RELRSZ, DT_RELR, DT_RELRENT = 35, 36, 37
DT_GNU_HASH, DT_VERSYM, DT_FLAGS_1, DT_VERDEF, DT_VERNEED = (
    0x6FFFFEF5, 0x6FFFFFF0, 0x6FFFFFFB, 0x6FFFFFFC, 0x6FFFFFFE)
DT_AUXILIARY, DT_FILTER = 0x7FFFFFFD, 0x7FFFFFFF
DT_AUDIT, DT_DEPAUDIT = 0x6FFFFEFC, 0x6FFFFEFB
DF_BIND_NOW, DF_TEXTREL, DF_1_NOW, DF_1_PIE = 0x8, 0x4, 0x1, 0x08000000
# Tags whose value is an address. glibc adds the load bias in memory to HASH, PLTGOT, STRTAB,
# SYMTAB, RELA, REL, JMPREL, VERSYM, GNU_HASH and RELR (get-dynamic-info.h), not to the others
# (musl changes none); unrelocate_dynamic() only changes a value that lies inside the object.
DT_PTR_TAGS = frozenset({
    DT_PLTGOT, DT_HASH, DT_STRTAB, DT_SYMTAB, DT_RELA, DT_INIT, DT_FINI, DT_REL,
    DT_DEBUG, DT_JMPREL, DT_INIT_ARRAY, DT_FINI_ARRAY, DT_PREINIT_ARRAY, DT_RELR,
    DT_GNU_HASH, DT_VERSYM, DT_VERDEF, DT_VERNEED})
# st_info
STT_NOTYPE, STT_OBJECT, STT_FUNC, STT_SECTION, STT_FILE, STT_TLS, STT_GNU_IFUNC = 0, 1, 2, 3, 4, 6, 10
STB_LOCAL, STB_GLOBAL, STB_WEAK = 0, 1, 2
SHN_UNDEF = 0
SHT_NOBITS, SHT_SYMTAB, SHT_STRTAB, SHT_DYNSYM = 8, 2, 3, 11
NT_GNU_BUILD_ID = 3
# x86 relocation types
EM_386, EM_X86_64 = 3, 62
R_X86_64 = dict(R_64=1, COPY=5, GLOB_DAT=6, JUMP_SLOT=7, RELATIVE=8, IRELATIVE=37)
R_386 = dict(R_32=1, COPY=5, GLOB_DAT=6, JUMP_SLOT=7, RELATIVE=8, IRELATIVE=42)

MAX_PHDRS = 4096
MAX_DYN = 65536
MAX_SYMS = 4_000_000
MAX_RELOCS = 8_000_000
MAX_SECTIONS = 65536
MAX_STR = 4096
MAX_CHAIN = 1 << 16                     # GNU_HASH: no real hash chain is this long


class Phdr:
    __slots__ = ("type", "flags", "offset", "vaddr", "filesz", "memsz", "align", "index")

    def __init__(self, index, type, flags, offset, vaddr, filesz, memsz, align):
        self.index, self.type, self.flags = index, type, flags
        self.offset, self.vaddr, self.filesz, self.memsz, self.align = offset, vaddr, filesz, memsz, align

    def perms(self):
        return "".join(c if self.flags & b else "-" for c, b in (("R", PF_R), ("W", PF_W), ("X", PF_X)))

    def __repr__(self):
        return f"Phdr({self.type:#x} {self.perms()} off={self.offset:#x} va={self.vaddr:#x} filesz={self.filesz:#x})"


class Sym:
    __slots__ = ("index", "name", "value", "size", "type", "bind", "shndx")

    def __init__(self, index, name, value, size, info, shndx):
        self.index, self.name, self.value, self.size, self.shndx = index, name, value, size, shndx
        self.type, self.bind = info & 15, info >> 4

    @property
    def defined(self):
        return self.shndx != SHN_UNDEF

    def __repr__(self):
        return f"Sym({self.name!r} {self.value:#x} type={self.type} {'def' if self.defined else 'undef'})"


class Reloc:
    __slots__ = ("offset", "type", "sym", "addend", "table")

    def __init__(self, offset, type, sym, addend, table):
        self.offset, self.type, self.sym, self.addend, self.table = offset, type, sym, addend, table


class Relocs:
    """A sequence of Reloc, stored as arrays (24 bytes a relocation, not a Python object each: a
    large library has millions). A Reloc is made when it is read; changing it changes nothing.
    DT_RELR stays packed (a reference to its words in the image): a word can stand for 63
    relocations, so a 1 MiB table expands to 8 million, and is expanded only while it is read.
    At most MAX_RELOCS in all."""
    __slots__ = ("off", "typ", "sym", "add", "parts", "relr", "_nrelr")

    def __init__(self):
        self.off, self.typ, self.sym, self.add = array("Q"), array("I"), array("I"), array("q")
        self.parts = []                 # [(end index, table name, has addends)], in order
        self.relr = None                # (data, offset, words, format, word size, type): last of all
        self._nrelr = None

    def append(self, offset, typ, sym, addend):
        self.off.append(offset & 0xFFFFFFFFFFFFFFFF)
        self.typ.append(typ)
        self.sym.append(sym)
        self.add.append(addend or 0)

    def end_table(self, table, rela):
        """The relocations appended since the last call are table @table's."""
        if len(self.off) > (self.parts[-1][0] if self.parts else 0):
            self.parts.append((len(self.off), table, rela))

    def set_relr(self, data, off, n, fmt, w, typ):
        """DT_RELR: @n words of format @fmt at @off of @data, each relocation of type @typ."""
        self.relr, self._nrelr = (data, off, n, fmt, w, typ), None

    def _relr_offsets(self):
        """The offsets DT_RELR relocates, in order (address + bitmap words)."""
        if self.relr is None:
            return
        data, off, n, fmt, w, _ = self.relr
        left = MAX_RELOCS - len(self.off)
        base, mask = 0, 0xFFFFFFFFFFFFFFFF
        view = memoryview(data)
        try:
            for (v,) in struct.iter_unpack(fmt, view[off:off + n * w]):
                if left <= 0:
                    return
                if not v:
                    continue            # not a RELR word (an address entry is never 0)
                if not v & 1:
                    yield v
                    left -= 1
                    base = v + w
                    continue
                bits, a = v >> 1, base
                while bits and left > 0:
                    if bits & 1:
                        yield a & mask
                        left -= 1
                    bits >>= 1
                    a += w
                base += (8 * w - 1) * w
        finally:
            view.release()

    def _relr_count(self):
        if self._nrelr is None:
            self._nrelr = 0
            if self.relr is not None:
                left, n = MAX_RELOCS - len(self.off), 0
                data, off, k, fmt, w, _ = self.relr
                view = memoryview(data)
                try:
                    for (v,) in struct.iter_unpack(fmt, view[off:off + k * w]):
                        if v:
                            n += 1 if not v & 1 else bin(v >> 1).count("1")
                        if n >= left:
                            break
                finally:
                    view.release()
                self._nrelr = min(n, left)
        return self._nrelr

    def __len__(self):
        return len(self.off) + self._relr_count()

    def __iter__(self):
        return self.select()

    def select(self, types=None, lo=None, hi=None):
        """The relocations of a type in @types (any when None) whose offset lies in [lo, hi) (any
        when None), in order: no Reloc is made for the others (DT_RELR's relative relocations are
        not expanded when @types leaves their type out)."""
        start = 0
        off, typ, sym, add = self.off, self.typ, self.sym, self.add
        for end, table, rela in self.parts:
            for i in range(start, end):
                if ((types is None or typ[i] in types) and (lo is None or off[i] >= lo) and
                        (hi is None or off[i] < hi)):
                    yield Reloc(off[i], typ[i], sym[i], add[i] if rela else None, table)
            start = end
        if self.relr is not None and (types is None or self.relr[5] in types):
            rel = self.relr[5]
            for a in self._relr_offsets():
                if (lo is None or a >= lo) and (hi is None or a < hi):
                    yield Reloc(a, rel, 0, None, "relr")

    def __getitem__(self, i):
        n = len(self)
        if i < 0:
            i += n
        if not 0 <= i < n:
            raise IndexError("relocation index out of range")
        if i >= len(self.off):          # packed DT_RELR: expanded up to it
            for k, a in enumerate(self._relr_offsets()):
                if k == i - len(self.off):
                    return Reloc(a, self.relr[5], 0, None, "relr")
        k = bisect.bisect_right([p[0] for p in self.parts], i)
        _, table, rela = self.parts[k]
        return Reloc(self.off[i], self.typ[i], self.sym[i], self.add[i] if rela else None, table)


class Section:
    __slots__ = ("index", "name", "type", "flags", "addr", "offset", "size", "link", "info", "entsize")

    def __init__(self, index, name, type, flags, addr, offset, size, link, info, entsize):
        self.index, self.name, self.type, self.flags, self.addr = index, name, type, flags, addr
        self.offset, self.size, self.link, self.info, self.entsize = offset, size, link, info, entsize


class Elf:
    """Parse @data (bytes-like, laid out by file offset). Never raises on content.

    @data is a file, a memory image rebuilt by `extract`, or a vDSO read from
    memory. Every read is bounds-checked and every count capped, so a hostile or
    truncated image never raises: what cannot be read is absent, and `error`
    says why the header itself was refused. Addresses in the dynamic section
    (DT_STRTAB, DT_SYMTAB, ...) are translated to file offsets through the
    PT_LOAD segments.
    """

    def __init__(self, data, name=""):
        self.data = data
        self.size = len(data)
        self.name = name
        self.error = None
        self.e = "<"
        self.flags = 0
        self.cls = self.type = self.machine = 0
        self.entry = self.phoff = self.shoff = 0
        self.phnum = self.shnum = self.phentsize = self.shentsize = self.shstrndx = 0
        self.phdrs = []
        try:
            self._parse_header()
        except (struct.error, ValueError, IndexError, OverflowError) as e:
            self.error = f"bad ELF header ({e})"

    # ------------------------------------------------------------ raw reads
    def read(self, off, n):
        """Bytes [off, off + n) or None when outside the image."""
        if off is None or n < 0 or off < 0 or off + n > self.size:
            return None
        return bytes(self.data[off:off + n])

    def _u(self, fmt, off):
        if off is None or off < 0 or off + struct.calcsize(fmt) > self.size:
            return None
        return struct.unpack_from(self.e + fmt, self.data, off)

    def cstr(self, off, limit=MAX_STR):
        """NUL-terminated string at file offset @off (None if unreadable). Bytes that are not UTF-8
        stay as surrogates (surrogateescape): a path (DT_NEEDED, DT_RUNPATH, PT_INTERP) encodes
        back to its own bytes, as the names from the module do."""
        if off is None or off < 0 or off >= self.size:
            return None
        end = min(self.size, off + limit)
        chunk = bytes(self.data[off:end])
        i = chunk.find(b"\0")
        return (chunk if i < 0 else chunk[:i]).decode("utf-8", "surrogateescape")

    # ------------------------------------------------------------ header
    @property
    def ok(self):
        return self.error is None

    @property
    def is64(self):
        return self.cls == 64

    @property
    def word(self):
        return 8 if self.is64 else 4

    def _parse_header(self):
        if self.size < 16 or bytes(self.data[:4]) != b"\x7fELF":
            self.error = "no ELF magic"
            return
        cls, order = self.data[4], self.data[5]
        if cls not in (1, 2) or order not in (1, 2):
            self.error = f"unknown ELF class {cls} or byte order {order}"
            return
        self.cls = 64 if cls == 2 else 32
        self.e = "<" if order == 1 else ">"
        h = self._u("HHIQQQIHHHHHH" if self.is64 else "HHIIIIIHHHHHH", 16)
        if h is None:
            self.error = "truncated ELF header"
            return
        (self.type, self.machine, _, self.entry, self.phoff, self.shoff, self.flags,
         _, self.phentsize, self.phnum, self.shentsize, self.shnum, self.shstrndx) = h
        want = 56 if self.is64 else 32
        if self.phnum and self.phentsize < want:
            self.error = f"bad e_phentsize {self.phentsize}"
            return
        fmt = "IIQQQQQQ" if self.is64 else "IIIIIIII"
        for i in range(min(self.phnum, MAX_PHDRS)):
            p = self._u(fmt, self.phoff + i * self.phentsize)
            if p is None:
                break
            if self.is64:
                t, fl, off, va, _, fs, ms, al = p
            else:
                t, off, va, _, fs, ms, fl, al = p
            self.phdrs.append(Phdr(i, t, fl, off, va, fs, ms, al))

    @property
    def phdrs_complete(self):
        return len(self.phdrs) == self.phnum

    @property
    def phdr_end(self):
        """End offset of the program header table."""
        return self.phoff + self.phnum * self.phentsize

    @cached_property
    def loads(self):
        return [p for p in self.phdrs if p.type == PT_LOAD]

    def phdr(self, ptype):
        return next((p for p in self.phdrs if p.type == ptype), None)

    @cached_property
    def interp(self):
        p = self.phdr(PT_INTERP)
        return self.cstr(p.offset, min(p.filesz, MAX_STR)) if p else None

    @cached_property
    def relro(self):
        """(vaddr, memsz) of PT_GNU_RELRO, or None."""
        p = self.phdr(PT_GNU_RELRO)
        return (p.vaddr, p.memsz) if p else None

    @cached_property
    def min_vaddr(self):
        """Page-aligned lowest p_vaddr of the PT_LOADs: load bias = base - min_vaddr."""
        return min((p.vaddr for p in self.loads), default=0) & ~0xFFF

    @cached_property
    def span(self):
        """Bytes from min_vaddr to the end of the last PT_LOAD, page aligned."""
        if not self.loads:
            return 0
        hi = max(p.vaddr + p.memsz for p in self.loads)
        return ((hi + 0xFFF) & ~0xFFF) - self.min_vaddr

    def vaddr_to_off(self, va, n=1):
        """File offset of [va, va + n) if one PT_LOAD holds it in its file bytes."""
        for p in self.loads:
            if p.vaddr <= va and va + n <= p.vaddr + p.filesz:
                return p.offset + (va - p.vaddr)
        return None

    def read_va(self, va, n):
        return self.read(self.vaddr_to_off(va, n), n)

    def word_at_va(self, va):
        v = self._u("Q" if self.is64 else "I", self.vaddr_to_off(va, self.word))
        return v[0] if v else None

    # ------------------------------------------------------------ dynamic section
    @cached_property
    def dynamic(self):
        """[(tag, value)] of PT_DYNAMIC as in the file, up to DT_NULL (or the end of the image: a
        p_filesz past it loses only the entries that are not there)."""
        p = self.phdr(PT_DYNAMIC)
        if not p:
            return []
        n = min(p.filesz, MAX_DYN * 16, max(0, self.size - p.offset))
        return parse_dynamic(self.read(p.offset, n) or b"", self.is64, self.e)

    def dyn(self, tag, default=None):
        return next((v for t, v in self.dynamic if t == tag), default)

    def dyn_all(self, tag):
        return [v for t, v in self.dynamic if t == tag]

    @cached_property
    def _strtab(self):
        a, n = self.dyn(DT_STRTAB), self.dyn(DT_STRSZ)
        off = self.vaddr_to_off(a) if a is not None else None
        return (off, n) if off is not None and n is not None else None

    def dynstr(self, off):
        """String at offset @off of DT_STRTAB, bounded by DT_STRSZ (None if unreadable)."""
        if self._strtab is None or off is None or off < 0 or off >= self._strtab[1]:
            return None
        start, size = self._strtab
        return self.cstr(start + off, min(MAX_STR, size - off))

    @cached_property
    def soname(self):
        v = self.dyn(DT_SONAME)
        return self.dynstr(v) if v is not None else None

    @cached_property
    def needed(self):
        return [self.dynstr(v) for v in self.dyn_all(DT_NEEDED)]

    @cached_property
    def runpath(self):
        v = self.dyn(DT_RUNPATH)
        return self.dynstr(v) if v is not None else None

    @cached_property
    def rpath(self):
        v = self.dyn(DT_RPATH)
        return self.dynstr(v) if v is not None else None

    @property
    def bind_now(self):
        return (self.dyn(DT_BIND_NOW) is not None or bool((self.dyn(DT_FLAGS) or 0) & DF_BIND_NOW)
                or bool((self.dyn(DT_FLAGS_1) or 0) & DF_1_NOW))

    @property
    def textrel(self):
        return self.dyn(DT_TEXTREL) is not None or bool((self.dyn(DT_FLAGS) or 0) & DF_TEXTREL)

    # ------------------------------------------------------------ dynamic symbols
    @cached_property
    def nsyms(self):
        """Number of .dynsym entries, from DT_HASH or DT_GNU_HASH."""
        h = self.dyn(DT_HASH)
        if h is not None:
            v = self._u("II", self.vaddr_to_off(h, 8))
            if v:
                return min(v[1], MAX_SYMS)
        g = self.dyn(DT_GNU_HASH)
        if g is None:
            return 0
        off = self.vaddr_to_off(g, 16)
        hdr = self._u("IIII", off)
        if not hdr:
            return 0
        nbuckets, symoffset, bloom, _ = hdr
        if nbuckets > MAX_SYMS or bloom > MAX_SYMS:
            return 0
        boff = off + 16 + bloom * self.word
        buckets = self._u(f"{nbuckets}I", boff)
        if not buckets:
            return 0
        last = max(buckets, default=0)
        if last < symoffset:
            return symoffset
        chains = boff + nbuckets * 4
        end = min(last + MAX_CHAIN, MAX_SYMS)       # the last chain ends with an odd value
        while last < end:
            c = self._u("I", chains + (last - symoffset) * 4)
            if c is None or c[0] & 1:
                break
            last += 1
        return min(last + 1, MAX_SYMS)

    @cached_property
    def dynsyms(self):
        a = self.dyn(DT_SYMTAB)
        if a is None:
            return []
        return self._syms(self.vaddr_to_off(a), self.nsyms, self.dynstr)

    def _syms(self, off, n, strfn):
        """Symbols [0, n) at @off. Every all-zero entry is the same Sym (the first one's index): a
        sparse file full of them costs a list slot each, not an object."""
        if off is None:
            return []
        ent = 24 if self.is64 else 16
        n = max(0, min(n, (self.size - off) // ent, MAX_SYMS))
        fmt = self.e + ("IBBHQQ" if self.is64 else "IIIBBH")
        out, null = [], None
        for i, t in enumerate(struct.iter_unpack(fmt, self.data[off:off + n * ent])):
            if not any(t):
                if null is None:
                    null = Sym(i, "", 0, 0, 0, SHN_UNDEF)
                out.append(null)
                continue
            if self.is64:
                name, info, _, shndx, value, size = t
            else:
                name, value, size, info, _, shndx = t
            out.append(Sym(i, strfn(name) if name else "", value, size, info, shndx))
        return out

    @cached_property
    def dynsym_defs(self):
        """{name: [Sym, ...]} of defined dynamic symbols."""
        out = {}
        for s in self.dynsyms:
            if s.defined and s.name:
                out.setdefault(s.name, []).append(s)
        return out

    @cached_property
    def link_defs(self):
        """(values, ifunc) of the defined dynamic symbols, at link time: values {name: address, or
        a frozenset of addresses for a name defined more than once}, ifunc the frozenset of names
        with an STT_GNU_IFUNC definition. Built once per Elf: every object (mapping) of one file
        shares it, adding its own bias when it looks an address up."""
        values, ifunc = {}, set()
        for name, syms in self.dynsym_defs.items():
            vals = {s.value for s in syms}
            values[name] = next(iter(vals)) if len(vals) == 1 else frozenset(vals)
            if any(s.type == STT_GNU_IFUNC for s in syms):
                ifunc.add(name)
        return values, frozenset(ifunc)

    # ------------------------------------------------------------ relocations
    @cached_property
    def relocs(self):
        """Every dynamic relocation: DT_RELA, DT_REL, DT_JMPREL, DT_RELR (a Relocs sequence).
        drop_relocs() lets them go when a caller is done with them (they are parsed again if asked)."""
        out = Relocs()
        for tab, ent_tag in ((DT_RELA, DT_RELASZ), (DT_REL, DT_RELSZ)):
            a, n = self.dyn(tab), self.dyn(ent_tag)
            if a is not None and n:
                self._rel(out, self.vaddr_to_off(a), n, tab == DT_RELA, "rela" if tab == DT_RELA else "rel")
        a, n = self.dyn(DT_JMPREL), self.dyn(DT_PLTRELSZ)
        if a is not None and n:
            self._rel(out, self.vaddr_to_off(a), n, self.dyn(DT_PLTREL, DT_RELA) == DT_RELA, "jmprel")
        a, n = self.dyn(DT_RELR), self.dyn(DT_RELRSZ)
        if a is not None and n:
            self._relr(out, self.vaddr_to_off(a), n)
        return out

    def drop_relocs(self):
        """Release the parsed relocations (an Elf can be shared by several objects of one file)."""
        self.__dict__.pop("relocs", None)

    def _rel(self, out, off, size, rela, table):
        if off is None:
            return
        if self.is64:
            ent, fmt = (24, "QQq") if rela else (16, "QQ")
        else:
            ent, fmt = (12, "IIi") if rela else (8, "II")
        n = max(0, min(size // ent, (self.size - off) // ent, MAX_RELOCS - len(out)))
        for t in struct.iter_unpack(self.e + fmt, self.data[off:off + n * ent]):
            if not any(t):
                continue                # R_*_NONE at 0: does nothing (and costs nothing in a sparse file)
            info = t[1]
            typ, sym = (info & 0xFFFFFFFF, info >> 32) if self.is64 else (info & 0xFF, info >> 8)
            out.append(t[0], typ, sym, t[2] if rela else 0)
        out.end_table(table, rela)

    def _relr(self, out, off, size):
        """DT_RELR: relative relocations packed as address + bitmap words (kept packed: Relocs)."""
        if off is None:
            return
        w = self.word
        n = max(0, min(size // w, (self.size - off) // w, MAX_RELOCS))
        rel = R_X86_64["RELATIVE"] if self.machine == EM_X86_64 else R_386["RELATIVE"]
        if n:
            out.set_relr(self.data, off, n, self.e + ("Q" if self.is64 else "I"), w, rel)

    def reloc_name(self, typ):
        table = R_X86_64 if self.machine == EM_X86_64 else R_386
        return next((k for k, v in table.items() if v == typ), str(typ))

    def rtype(self, name):
        return (R_X86_64 if self.machine == EM_X86_64 else R_386).get(name)

    # ------------------------------------------------------------ notes, sections, symbols
    @cached_property
    def notes(self):
        """[(name, type, desc)] of every PT_NOTE."""
        out = []
        for p in self.phdrs:
            if p.type != PT_NOTE:
                continue
            d = self.read(p.offset, min(p.filesz, 1 << 20)) or b""
            a = 8 if p.align == 8 else 4    # notes in an 8-aligned PT_NOTE are padded to 8 (gABI)
            i = 0
            while i + 12 <= len(d) and len(out) < 1024:
                nsz, dsz, typ = struct.unpack_from(self.e + "III", d, i)
                name = d[i + 12:i + 12 + nsz].rstrip(b"\0").decode("ascii", "replace")
                at = i + (12 + nsz + a - 1) // a * a                # desc, from the note's start
                desc = d[at:at + dsz]
                i += (at - i + dsz + a - 1) // a * a
                out.append((name, typ, desc))
        return out

    @cached_property
    def build_id(self):
        return next((desc.hex() for n, t, desc in self.notes if n == "GNU" and t == NT_GNU_BUILD_ID), None)

    @cached_property
    def sections(self):
        """Section headers (empty when the table is not in the image)."""
        if not self.shoff or not self.shnum or self.shentsize < (64 if self.is64 else 40):
            return []
        fmt = "IIQQQQIIQQ" if self.is64 else "IIIIIIIIII"
        raw = []
        for i in range(min(self.shnum, MAX_SECTIONS)):
            s = self._u(fmt, self.shoff + i * self.shentsize)
            if s is None:
                return []
            raw.append(s)
        strsec = raw[self.shstrndx] if self.shstrndx < len(raw) else None
        out = []
        for i, (nm, typ, fl, addr, off, size, link, info, _, ent) in enumerate(raw):
            name = self.cstr(strsec[4] + nm, 256) if strsec and nm < strsec[5] else ""
            out.append(Section(i, name or "", typ, fl, addr, off, size, link, info, ent))
        return out

    @property
    def sections_complete(self):
        """The section header table and its string table are in the image (not zeros)."""
        secs = self.sections
        return bool(secs) and any(s.name for s in secs)

    def section(self, name):
        return next((s for s in self.sections if s.name == name), None)

    def sections_in(self, va, n):
        """Names of allocated sections overlapping [va, va + n)."""
        return [s.name for s in self.sections
                if s.addr and s.size and s.flags & 2 and s.addr < va + n and va < s.addr + s.size]

    def section_at(self, va):
        return next((s for s in self.sections
                     if s.addr and s.flags & 2 and s.addr <= va < s.addr + max(s.size, 1)), None)

    @cached_property
    def symtab(self):
        """.symtab symbols (static symbols; empty when stripped or not in the image)."""
        st = next((s for s in self.sections if s.type == SHT_SYMTAB), None)
        if not st or st.link >= len(self.sections):
            return []
        strs = self.sections[st.link]

        def name(o):
            return self.cstr(strs.offset + o, 512) if o < strs.size else None
        return self._syms(st.offset, st.size // (24 if self.is64 else 16), name)

    @cached_property
    def _func_index(self):
        """Sorted [(value, size, name)] of defined functions and objects, for symbolize()."""
        seen, out = set(), []
        for s in list(self.dynsyms) + list(self.symtab):
            if s.defined and s.name and s.value and s.type in (STT_FUNC, STT_OBJECT, STT_GNU_IFUNC, STT_NOTYPE):
                k = (s.value, s.name)
                if k not in seen:
                    seen.add(k)
                    out.append((s.value, s.size, s.name))
        out.sort()
        return out

    def symbolize(self, va):
        """'name+0xoff' of the symbol at unrelocated address @va, or None."""
        idx = self._func_index
        i = bisect.bisect_right(idx, (va, float("inf"), "")) - 1
        while i >= 0:
            v, size, name = idx[i]
            if v <= va and (va < v + size or (size == 0 and va - v < 0x1000)):
                return f"{name}+{va - v:#x}" if va != v else name
            if va - v > 0x100000:
                break
            i -= 1
        return None


def parse_dynamic(raw, is64, e="<"):
    """[(tag, value)] from raw .dynamic bytes, up to DT_NULL."""
    fmt = e + ("qQ" if is64 else "iI")
    ent = 16 if is64 else 8
    out = []
    for tag, val in struct.iter_unpack(fmt, raw[:len(raw) // ent * ent]):
        if tag == DT_NULL or len(out) >= MAX_DYN:
            break
        out.append((tag, val))
    return out


def unrelocate_dynamic(img, hdr, bias, clear_debug=False):
    """Undo ld.so's in-memory relocation of .dynamic in @img (a bytearray laid out by file offset).

    glibc adds the load bias to some pointer tags (DT_STRTAB, DT_SYMTAB, ...; see DT_PTR_TAGS) of
    every object it relocates, so a memory image names its own tables by run-time address. Each
    pointer tag whose value lies inside the object at run time gets its file value back (a tag the
    loader left alone holds a link-time value, normally outside that range); @hdr (an Elf) gives
    the program headers.
    With @clear_debug, DT_DEBUG (the loader's r_debug address) is set to 0.
    Returns one line per changed entry."""
    dyn = hdr.phdr(PT_DYNAMIC) if hdr.ok else None
    if dyn is None:
        return []
    w = hdr.word
    fmt = hdr.e + ("qQ" if hdr.is64 else "iI")
    lo, hi = bias + hdr.min_vaddr, bias + hdr.min_vaddr + hdr.span
    out = []
    for i in range(min(dyn.filesz // (2 * w), MAX_DYN)):
        at = dyn.offset + i * 2 * w
        if at < 0 or at + 2 * w > len(img):
            break
        tag, val = struct.unpack_from(fmt, img, at)
        if tag == DT_NULL:
            break
        if tag not in DT_PTR_TAGS:
            continue
        if tag == DT_DEBUG:
            if not (clear_debug and val):
                continue
            new = 0
        elif bias and lo <= val < hi and 0 <= val - bias < 1 << (8 * w):
            new = val - bias        # (a hostile header can put the range past the word size)
        else:
            continue
        struct.pack_into(fmt, img, at, tag, new)
        out.append(f".dynamic[{i}] tag {tag:#x} at {at + w:#x}: {val:#x} -> {new:#x}")
    return out


def dynamic_complete(raw, is64, e="<"):
    """True when raw .dynamic bytes contain a DT_NULL."""
    fmt = e + ("qQ" if is64 else "iI")
    ent = 16 if is64 else 8
    return any(tag == DT_NULL for tag, _ in struct.iter_unpack(fmt, raw[:len(raw) // ent * ent]))
