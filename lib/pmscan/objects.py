# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Yiping Tan
"""Loaded ELF objects: which VMAs form each one, their bytes, and the loader's
view (link_map).
"""
import bisect
import errno
import mmap
import os
import re
import struct
from collections import Counter, namedtuple

from . import elf as E
from .kernel import DATA_KINDS, MEM_BATCH, PAGE, Gone, KernelError, Stale
from .process import mount_fstypes, page_down, page_up

LOADER_NAMES = ("ld-linux", "ld64.so", "ld-musl", "ld.so")
MAX_MEMORY_IMAGE = 1 << 30              # an image rebuilt from memory (its header says how large)
SECTION_SLACK = 1 << 24                 # file bytes past the last mapped page an image may still cover
MAX_PHDR_TABLE = 1 << 20                # no real program has more program headers (extract.py: the same)
MAX_SPAN = 1 << 57                      # no user address space is larger (5-level paging: 2**56)
# bytes of object files (their data: holes are not copied) and memory images find_objects() copies
# into anonymous memory for one process (a file mapped by several objects is copied once): what a
# hostile process can make us hold.
MAX_COPIED = 1 << 31
MAX_FILE_COPY = 1 << 31                 # bytes of one file copy, holes included: a larger one is not read
MAX_SHDR_TABLE = 1 << 24                # section header table read to find the sections the parser uses
MAX_SHDR_SCAN = 1 << 22                 # section headers scanned for one process (about a second)


class Obj:
    """One loaded ELF object: the VMAs that map one file (or the vDSO) as a unit."""

    def __init__(self, vma, elf, src, size=None):
        self.vmas = [vma]
        self._vend = (1, vma.end)       # (VMAs counted, their highest end): vma_end, kept as VMAs join
        self.dev, self.ino = vma.dev, vma.ino
        self.path = vma.path or vma.name
        self.name = os.path.basename(self.path) if self.path.startswith("/") else vma.name
        self.base = vma.start
        self.elf = elf                  # elf.Elf, or None when the header is unknown
        self.src = src                  # "file" | "memory" | None
        # bytes of its image: the file size; from memory, what the header gives, bounded by what is mapped
        self.size = size
        self.bias = vma.start - elf.min_vaddr if elf and elf.ok else vma.start
        self.kind, self.via = None, ""  # set by libs (L1)
        self.lm = None                  # its link_map entry, if any
        self.from_kernel = False        # the program, its loader or the vDSO (identify())
        self.partial = False            # header from memory with holes: its metadata is incomplete
        self.skipped = None             # why only its header was read (the run's copy budget), or None
        # why its file was not read (the copy budget, --passive, a read error, a file that could not
        # be opened: NOT_OPENED), or None
        self.not_read = None

    # ---- extent
    @property
    def span(self):
        return self.elf.span if self.elf and self.elf.ok else 0

    @property
    def vma_end(self):
        """The highest end of its VMAs (find_objects() only appends to them: kept as they come)."""
        n, end = self._vend
        if n < len(self.vmas):          # VMAs appended since
            end = max(end, max(v.end for v in self.vmas[n:]))
        elif n > len(self.vmas):
            end = max(v.end for v in self.vmas)
        self._vend = (len(self.vmas), end)
        return end

    @property
    def image_end(self):
        """End of the image its headers describe (base + span), or of its VMAs."""
        return self.base + self.span if self.span else self.vma_end

    @property
    def end(self):
        """End of the object. The headers' span only when a loader laid it out from them (it is in
        link_map, or the kernel mapped it): a file mapped by hand or only to be read covers its
        own VMAs, and whatever lies in the rest of its span is not part of it."""
        if self.lm is not None or self.from_kernel or self.is_vdso:
            return self.image_end
        return self.vma_end

    @property
    def exec(self):
        return any(v.x for v in self.vmas)

    @property
    def is_vdso(self):
        return self.vmas[0].name == "[vdso]"

    @property
    def deleted(self):
        return any(v.deleted for v in self.vmas)

    @property
    def memfd(self):
        return any(v.memfd for v in self.vmas)

    @property
    def label(self):
        return (self.elf.soname if self.elf and self.elf.ok and self.elf.soname else None) or self.name

    def contains(self, va):
        return any(v.contains(va) for v in self.vmas)

    def accepts(self, vma):
        """Does @vma (same file) belong to this object?"""
        if (vma.dev, vma.ino) != (self.dev, self.ino):
            return False
        if self.span:
            return self.base <= vma.start < self.base + self.span
        return self.base <= vma.start <= self.vma_end

    # ---- layout at run time
    def rt(self, vaddr):
        """Run-time address of link-time address @vaddr."""
        return self.bias + vaddr

    def link(self, va):
        return va - self.bias

    def file_mapped(self, va, n, cap=1 << 24):
        """[va, va + n) lies in this object's own VMAs, at the file offsets its PT_LOADs give.

        Read memory at a link-time address only when this holds: an object the loader did not lay
        out (a file mapped by hand or only to be read) has other things at those addresses.
        """
        if not (self.elf and self.elf.ok) or not 0 < n <= cap:
            return False
        lv = self.link(va)
        ph = next((p for p in self.elf.loads if p.vaddr <= lv and lv + n <= p.vaddr + p.filesz), None)
        if ph is None:
            return False
        for a in range(page_down(va), page_up(va + n), PAGE):
            v = next((v for v in self.vmas if v.contains(a)), None)
            if v is None or v.file_off(a) != ph.offset + (self.link(a) - ph.vaddr):
                return False
        return True

    @property
    def dyn_va(self):
        p = self.elf.phdr(E.PT_DYNAMIC) if self.elf and self.elf.ok else None
        return self.rt(p.vaddr) if p else None

    def load_ranges(self, flags_any=0, flags_none=0):
        """[(phdr, lo, hi)]: run-time page range of each PT_LOAD with the given flags."""
        out = []
        if not (self.elf and self.elf.ok):
            return out
        for p in self.elf.loads:
            if flags_any and not p.flags & flags_any or p.flags & flags_none:
                continue
            out.append((p, page_down(self.rt(p.vaddr)), page_up(self.rt(p.vaddr + p.memsz))))
        return out

    def in_code(self, va):
        """@va is inside an executable PT_LOAD of this object."""
        return any(lo <= va < hi for _, lo, hi in self.load_ranges(E.PF_X))

    def segment_of(self, va):
        """'LOAD2 R-X' for run-time address @va, or None."""
        if not (self.elf and self.elf.ok):
            return None
        for i, p in enumerate(self.elf.loads):
            if page_down(self.rt(p.vaddr)) <= va < page_up(self.rt(p.vaddr + p.memsz)):
                return f"LOAD{i} {p.perms()}"
        return None

    def symbolize(self, va):
        if not (self.elf and self.elf.ok):
            return None
        return self.elf.symbolize(self.link(va))

    def where(self, va):
        """'libc.so.6 .text fopen+0x10' for a run-time address."""
        parts = [self.label]
        if self.elf and self.elf.ok:
            s = self.elf.section_at(self.link(va))
            if s:
                parts.append(s.name)
            sym = self.symbolize(va)
            parts.append(sym if sym else f"+{self.link(va):#x}")
        return " ".join(parts)

    def __repr__(self):
        return f"Obj({self.name} {self.base:x}-{self.end:x} {self.src})"


class Objects:
    """Every object of a process, plus the executable code outside them."""

    def __init__(self, objs, orphans, anonx):
        self.all = objs                 # [Obj], in address order
        self.orphans = orphans          # executable file VMAs outside any object (C2)
        self.anonx = anonx              # executable non-file VMAs (C1)
        self.auxv_doubt = None          # why identify() did not take the auxv's word (AT_BASE), or None

    @property
    def skipped(self):
        """The objects of which only the header was read (Obj.skipped says why)."""
        return [o for o in self.all if o.skipped]

    @property
    def not_read(self):
        """The objects whose file was not read (Obj.not_read says why): their bytes come from memory
        (or only their header, Obj.skipped)."""
        return [o for o in self.all if o.not_read]

    def __iter__(self):
        return iter(self.all)

    def __len__(self):
        return len(self.all)

    def _index(self):
        """Sorted VMA starts with (end, object): built once (objects' VMAs are fixed after find_objects)."""
        if getattr(self, "_idx", None) is None:
            rows = sorted((v.start, v.end, o) for o in self.all for v in o.vmas)
            self._idx = ([r[0] for r in rows], rows)
        return self._idx

    def at(self, va):
        """The object with a VMA holding @va."""
        starts, rows = self._index()
        i = bisect.bisect_right(starts, va) - 1
        return rows[i][2] if i >= 0 and va < rows[i][1] else None

    def by_base(self, base):
        return next((o for o in self.all if o.base == base), None)

    def of_file(self, dev, ino):
        return [o for o in self.all if (o.dev, o.ino) == (dev, ino)]

    def by_dynamic(self, va):
        if getattr(self, "_dyn", None) is None:
            self._dyn = {}
            for o in self.all:
                if o.dyn_va is not None:
                    self._dyn.setdefault(o.dyn_va, o)
        return self._dyn.get(va)

    def find(self, spec):
        """An object by file name, soname, path, or any address inside it (0x... or 8+ hex digits)."""
        try:
            va = int(spec, 16) if spec.lower().startswith("0x") or len(spec) >= 8 else None
        except ValueError:
            va = None
        if va is not None:
            o = self.at(va) or next((o for o in self.all if o.base <= va < o.image_end), None)
            if o:
                return o
        return next((o for o in self.all if spec in (o.name, o.path, o.label)), None)


# ---------------------------------------------------------------- discovery
# filesystems whose server says what a file's owner and size are: their files are never mapped
REMOTE_FS = ("fuse", "nfs", "cifs", "smb", "9p", "ceph", "afs", "gluster", "virtiofs", "lustre", "sshfs")


def remote_devs(pid=None):
    """{(major, minor)} of the FUSE and network mounts in our mount namespace and in @pid's."""
    return {d for d, fs in (mount_fstypes(pid) or {}).items() if fs.startswith(REMOTE_FS)}


class _Budget:
    """What find_objects() may still copy for one process: MAX_COPIED bytes of data in all (the
    holes of a sparse file are not copied and not charged), and MAX_SHDR_SCAN section headers
    scanned to find what to copy."""

    def __init__(self, n=None):
        self.left = MAX_COPIED if n is None else n
        self.scan = MAX_SHDR_SCAN
        self.over = False               # _elf_from_memory() was refused an image

    def take(self, n):
        if n > self.left:
            return False
        self.left -= n
        return True

    def give(self, n):
        self.left += n

    def text(self):
        """Why the budget did not cover an object (Obj.not_read)."""
        return (f"the copy budget was used up (pmscan copies at most {MAX_COPIED >> 20} MiB per process from "
                f"object files and memory images; {self.left >> 20} MiB were left)")


class _OverBudget(Exception):
    pass


class _TooLarge(_OverBudget):
    """One file larger than MAX_FILE_COPY: refused whatever the budget."""


SKIPPED = ("not read: the copy budget was used up (pmscan copies at most {} MiB per process from object files and "
           "memory images); only its header is known")
NOT_READ_PASSIVE = "part of the shared-memory file is not in RAM, and --passive does not read it back in"
NOT_OPENED = "the mapped file could not be opened"
TOO_LARGE = "the file is larger than pmscan copies (at most {} MiB of one file)"


def _read_error(e):
    return f"reading the file failed ({getattr(e, 'strerror', None) or e})"


def _extent(read, size, mapped=0, budget=None, sections=True):
    """End offset of the bytes of an ELF file of @size bytes that the parser uses: the program header
    table, every segment, what the process maps (@mapped), and with @sections the section header
    table and the sections that are loaded or hold symbols and names. In an ordinary file the
    section header table comes last, so this is the whole file, debugging data included: it is
    less only for a file whose table is missing or not at its end. Only the header when it is not
    a valid ELF header (nothing else of it is used). @budget (_Budget): its `scan` bounds the
    section headers scanned for one process; past it, the table is taken as a whole, without
    looking at what its entries name. @read(off, n): bytes, or None when they cannot be read;
    None if the header cannot."""
    head = read(0, min(size, PAGE))
    if head is None:
        return None
    e = E.Elf(head)
    if e.ok and PAGE < e.phdr_end <= min(size, MAX_PHDR_TABLE):
        head = read(0, e.phdr_end)
        if head is None:
            return None
        e = E.Elf(head)
    if not e.ok:
        return min(len(head), size)
    ends = [len(head), mapped, e.phdr_end]
    ends += [p.offset + p.filesz for p in e.phdrs if p.filesz]
    ent = 64 if e.is64 else 40
    nsec = min(e.shnum, E.MAX_SECTIONS)
    tbl = nsec * e.shentsize
    if sections and e.shoff and nsec and e.shentsize >= ent and tbl <= MAX_SHDR_TABLE and e.shoff + tbl <= size:
        if budget is not None and budget.scan < nsec:
            ends.append(e.shoff + tbl)
        else:
            if budget is not None:
                budget.scan -= nsec
            raw = read(e.shoff, tbl)
            if raw is not None and len(raw) == tbl:
                ends.append(e.shoff + tbl)
                fmt = e.e + ("IIQQQQ" if e.is64 else "IIIIII")
                for i in range(nsec):
                    _, typ, flags, _, off, n = struct.unpack_from(fmt, raw, i * e.shentsize)
                    if typ != E.SHT_NOBITS and off + n <= size and (
                            flags & 2 or i == e.shstrndx or typ in (E.SHT_SYMTAB, E.SHT_STRTAB, E.SHT_DYNSYM, 6, 7)):
                        ends.append(off + n)     # 6: SHT_DYNAMIC, 7: SHT_NOTE (past the end: not there)
    return min(max(ends), size)


def _pread(fd):
    def read(off, n):
        try:
            b = os.pread(fd, n, off)
        except (OSError, OverflowError):
            return None
        return b
    return read


class _Copy:
    """An object file still to be copied. @cost: the data bytes it needs (for a shmem file read
    from its page cache, at least: what the process maps of it); run(budget, f) -> (Elf | None,
    size), or None when part of it is not in RAM (--passive), with @f the file object (opened
    again: _read_files() does not keep every file open); _OverBudget when @budget does not
    cover it."""
    __slots__ = ("cost", "run")

    def __init__(self, cost, run):
        self.cost, self.run = cost, run


def _map_file(fd):
    """A read-only mmap of file @fd. It keeps no descriptor of its own where Python can say so
    (3.13: trackfd): a process can map more files than we may hold descriptors."""
    try:
        return mmap.mmap(fd, 0, access=mmap.ACCESS_READ, trackfd=False)
    except TypeError:
        return mmap.mmap(fd, 0, access=mmap.ACCESS_READ)


def _plan_file(f, name, remote=frozenset(), mapped=0, budget=None):
    """(Elf | None, size) of file object @f when nothing has to be copied: a file only root can change
    is mapped, unless it is on a FUSE or network filesystem (@remote: remote_devs()), where a server
    says who owns it; (None, size) when it is not ELF. A _Copy otherwise: its owner, or whoever holds
    a memfd, could truncate a mapped file under us, and touching a page past the new end kills pmscan
    with SIGBUS. Only the part the parser uses is copied (_extent(), with @budget's section-header
    scan; @mapped: the highest file offset the process maps), and only its data (_copy_file()): the
    _Copy's cost is what it will copy. _TooLarge when that part is larger than MAX_FILE_COPY;
    OSError when the file cannot be read."""
    fd = f.fileno()
    st = os.fstat(fd)
    size = st.st_size
    if size < 16 or os.pread(fd, 4, 0) != b"\x7fELF":
        return None, size
    if (st.st_uid == 0 and not st.st_mode & 0o022 and st.st_nlink and
            (os.major(st.st_dev), os.minor(st.st_dev)) not in remote):
        return E.Elf(_map_file(fd), name), size
    n = _extent(_pread(fd), size, mapped, budget)
    if n is None:
        return None, size
    if n > MAX_FILE_COPY:
        raise _TooLarge()

    def run(budget, f):
        return E.Elf(_copy_file(f.fileno(), n, budget), name), size
    return _Copy(sum(b - a for a, b in _data_runs(fd, n)), run)


def _elf_from_file(f, name, remote=frozenset(), budget=None, mapped=0):
    """(Elf, size) of file object @f, or (None, size) when it is not ELF (_plan_file()). _OverBudget
    when @budget (_Budget) does not cover the copy."""
    got = _plan_file(f, name, remote, mapped, budget)
    return got.run(budget, f) if isinstance(got, _Copy) else got


def _elf_from_cache(proc, v, size, budget=None, mapped=0):
    """(Elf, size) of the shmem file (a memfd, tmpfs or /dev/shm file) @v maps, from its page cache
    through the module (`mem file_at=`); (None, size) when it is not ELF; None when part of what the
    parser uses is not in RAM (swapped out). Reading the file itself would swap its pages back in,
    which --passive must not do. _OverBudget when @budget (_Budget) does not cover it."""
    def read(off, n):
        b, complete = read_file_cache(proc, v.start, off, off + n, (v.dev, v.ino))
        return b if complete else None
    if size < 16:
        return None, size
    magic = read(0, 4)
    if magic is None:
        return None
    if magic != b"\x7fELF":
        return None, size
    n = _extent(read, size, mapped, budget)
    if n is None:
        return None
    if n > MAX_FILE_COPY:
        raise _TooLarge()
    if budget is not None and not budget.take(n):
        raise _OverBudget()
    buf = mmap.mmap(-1, n)
    for off, k, pg in _cached(proc, v.start, 0, n, (v.dev, v.ino)):
        if pg is None:
            buf.close()
            if budget is not None:
                budget.give(n)
            return None
        buf[off:off + k] = pg.data[off % PAGE:off % PAGE + k]
    return E.Elf(buf, v.name), size


def _plan_cache(proc, v, size, mapped=0):
    """_elf_from_cache() as a _Copy (its cost: what the process maps of it, at least)."""
    if size < 16:
        return None, size
    return _Copy(min(mapped, size), lambda budget, f: _elf_from_cache(proc, v, size, budget, mapped))


def _data_runs(fd, n):
    """[start, end) runs of the first @n bytes of file @fd that hold data: the holes of a sparse file
    are left out (everything is data where the filesystem cannot tell)."""
    off = 0
    while off < n:
        try:
            start = os.lseek(fd, off, os.SEEK_DATA)
        except OSError as e:
            if e.errno != errno.ENXIO:      # ENXIO: no data past @off; else no SEEK_DATA here
                yield off, n
            return
        if start >= n:
            return
        try:
            end = os.lseek(fd, start, os.SEEK_HOLE)
        except OSError:
            end = n
        end = min(end if end > start else start + PAGE, n)
        yield start, end
        off = end


def _copy_file(fd, n, budget=None):
    """The first @n bytes of file @fd (fewer if it shrinks meanwhile), in anonymous memory. Only
    the file's data is copied, and only it is charged to @budget (_Budget): a hole (a sparse file)
    stays an untouched page that costs no RAM. _OverBudget when @budget runs out (nothing is kept
    then)."""
    buf = mmap.mmap(-1, n)
    view = memoryview(buf)
    taken = 0
    try:
        try:
            for lo, hi in _data_runs(fd, n):
                off = lo
                while off < hi:
                    k = min(hi - off, 1 << 24)
                    if budget is not None:
                        if not budget.take(k):
                            raise _OverBudget()
                        taken += k
                    got = os.preadv(fd, [view[off:off + k]], off)
                    if budget is not None:
                        budget.give(k - got)
                        taken -= k - got
                    if not got:
                        break           # the end of the file: it shrank
                    off += got
                if off < hi:
                    break
        finally:
            view.release()
    except BaseException:
        buf.close()
        if budget is not None:
            budget.give(taken)
        raise
    try:
        now = os.fstat(fd).st_size
    except OSError:
        now = n
    if now >= n:
        return buf
    if now <= 0:
        buf.close()
        return b""
    try:                                # it shrank: what is past its end is not part of it
        buf.resize(now)                 # (in place: the holes stay untouched pages)
        return buf
    except (OSError, ValueError, SystemError, TypeError):
        return buf[:now]


def _file_vmas(proc):
    """{(dev, ino): ([start], [file end])} of the file VMAs, in address order (for _mapped_end())."""
    out = {}
    for v in proc.vmas:
        if v.is_file:
            starts, ends = out.setdefault((v.dev, v.ino), ([], []))
            starts.append(v.start)
            ends.append(v.offset + v.size)
    return out


def _mapped_end(proc, vma, span, index=None):
    """Highest file offset mapped by @vma's file in [vma.start, vma.start + span): what memory can hold.
    @index: _file_vmas(proc), built once for many calls."""
    starts, ends = (index or _file_vmas(proc)).get((vma.dev, vma.ino), ([], []))
    lo, hi = bisect.bisect_left(starts, vma.start), bisect.bisect_left(starts, vma.start + span)
    return max(ends[lo:hi], default=vma.offset + vma.size)


def _sane_header(head):
    """A header a loader could have laid out: PT_LOADs with p_filesz <= p_memsz, in a span that fits
    an address space, each one's addresses and file bytes within the word size (a header written to
    fool us could give any size, or wrap around)."""
    top = 1 << (8 * head.word)
    return (bool(head.loads) and 0 < head.span <= MAX_SPAN and
            all(p.filesz <= p.memsz and p.vaddr + p.memsz <= top and p.offset + p.filesz <= top
                for p in head.loads))


def _memory_header(proc, vma, index=None):
    """(header, Layout, size) of the object whose first VMA is @vma, from memory: the header (an Elf
    of the header bytes alone), where its image lies, and the image size its header gives, bounded
    by what the object maps (the header is the process's: a hostile one could ask for any size).
    (None, None, None) when the header is not readable; (False, None, None) when it is not an ELF
    header, or not one a loader could have used."""
    hdr = proc.read(vma.start, PAGE, "ELF header")
    if hdr is None or hdr[:4] != b"\x7fELF":
        return (None if hdr is None else False), None, None
    head = E.Elf(hdr, vma.name)
    if head.ok and PAGE < head.phdr_end <= MAX_PHDR_TABLE:     # program headers past the first page
        hdr = proc.read(vma.start, head.phdr_end, "ELF header")
        if hdr is None:
            return None, None, None
        head = E.Elf(hdr, vma.name)
    if not head.ok or not head.phdrs_complete or not _sane_header(head):
        return False, None, None
    bias = vma.start - head.min_vaddr
    mapped = _mapped_end(proc, vma, head.span, index)
    size = min(Layout.from_elf(head, bias, None).size, mapped + SECTION_SLACK, MAX_MEMORY_IMAGE)
    layout = Layout.from_elf(head, bias, None, cap=min(mapped, size))     # beyond `mapped`: not in memory
    return head, layout, size


def _memory_image(proc, vma, head, layout):
    """(Elf, partial) of the image @layout (_memory_header()) rebuilt from memory. partial: some bytes
    of the segments were not readable (zeros in the image)."""
    bias = vma.start - head.min_vaddr
    img = build_image(proc, layout, vma.dev, vma.ino, swapin=not proc.passive)
    partial = any(img.missing(s.off, s.off + s.filesz) for s in layout.segs)
    # ld.so added the bias to .dynamic's pointers in memory: without their file values
    # the string and symbol tables cannot be found (names and symbols would look absent)
    E.unrelocate_dynamic(img.data, E.Elf(img.data), bias)
    return E.Elf(bytes(img.data), vma.name), partial


def _elf_from_memory(proc, vma, budget=None):
    """(Elf, partial, size) rebuilt from memory when the file is not read; (None|False, _, _)
    otherwise (_memory_header(), _memory_image()). When @budget (_Budget) does not cover the
    image, the Elf holds only the header (partial) and _OverBudget is not raised: the caller sees
    budget.over."""
    head, layout, size = _memory_header(proc, vma)
    if not head:
        return head, False, None
    if budget is not None and not budget.take(layout.size):
        budget.over = True
        return head, True, size
    e, partial = _memory_image(proc, vma, head, layout)
    return e, partial, size


def _priority(key, exe, code):
    """Copy order: the program, then the files the process executes, then the others."""
    return 0 if key == exe else 1 if key in code else 2


def find_objects(proc):
    """Group VMAs into objects.

    An object starts at a file VMA at offset 0 whose file is ELF; later VMAs of
    the same inode inside its span join it. Read-only ELF metadata comes from
    the mapped file (same inode, in the process's root), else from memory. The
    objects of one file share one Elf (a process can map one file many times).
    At most MAX_COPIED bytes are copied, the program's and the executed files'
    first (_read_files()); an object whose file was not read (the budget did not
    cover it, or it could not be opened) is rebuilt from memory (Obj.not_read
    says why), and past the budget only its header is read (Obj.skipped,
    Objects.skipped).
    """
    objs, orphans, anonx = [], [], []
    remote = remote_devs(getattr(proc, "pid", None))
    code_files = {(v.dev, v.ino) for v in proc.vmas if v.x and v.is_file}
    budget = _Budget()
    files, why = _read_files(proc, remote, budget, code_files)
    index = _file_vmas(proc)
    last = {}                           # (dev, ino) -> its latest object: VMAs come in address
    pending = []                        # order, so no earlier one can take a later VMA
    for v in proc.vmas:
        if v.name == "[vdso]":
            data = proc.read(v.start, v.size, "vDSO")
            objs.append(Obj(v, E.Elf(data, "[vdso]") if data is not None else None,
                            "memory" if data is not None else None, v.size))
            continue
        if not v.is_file:
            if v.x and v.name != "[vsyscall]":
                anonx.append(v)
            continue
        key = (v.dev, v.ino)
        owner = last.get(key)
        if owner is not None and owner.accepts(v):
            owner.vmas.append(v)
            continue
        if v.offset == 0 and "noread" not in v.flags:
            got = files.get(key)
            if got is not None:
                e, size = got
                if e is not None and e.ok:
                    objs.append(Obj(v, e, "file", size))
                    last[key] = objs[-1]
                    continue
                if v.x:                 # not ELF, or ELF magic with a broken header: code outside objects
                    orphans.append(v)
                continue
            head, layout, size = _memory_header(proc, v, index)
            if head or head is None and key in code_files:  # header unknown, but it maps code: span 0
                objs.append(Obj(v, head, "memory" if head else None, size))
                objs[-1].not_read = why.get(key)
                last[key] = objs[-1]
                if head:
                    pending.append((objs[-1], layout))
                continue
        if v.x:
            orphans.append(v)
    exe = getattr(proc, "exe_key", None)
    for o, layout in sorted(pending, key=lambda t: (_priority((t[0].dev, t[0].ino), exe, code_files),
                                                    t[1].size, t[0].base)):
        if budget.take(layout.size):
            o.elf, o.partial = _memory_image(proc, o.vmas[0], o.elf, layout)
        else:
            o.partial = True
            o.skipped = SKIPPED.format(MAX_COPIED >> 20)
    objs.sort(key=lambda o: o.base)
    return Objects(objs, orphans, anonx)


def _read_files(proc, remote, budget, code):
    """Read the object files of @proc through the files: ({(dev, ino): (Elf | None, size)} of those
    read, {(dev, ino): why} of those not read (the copy budget, --passive, a read error, a file
    that could not be opened): those are rebuilt from memory.

    Files that must be copied (_plan_file()) are copied in order: the program, then the files the
    process executes (@code), then the others; in each, the cheapest first. A file costs the data
    it copies: a decoy cannot use up the budget with holes, nor with files the process only reads
    (a link_map entry is not known yet; a file it names without mapping code has no code to
    compare). Files are planned in that order too (the section headers scanned for one process
    are bounded: _extent()), and are not kept open: each is opened again when it is copied
    (Process.mapped_file())."""
    firsts, mapped = {}, {}
    for v in proc.vmas:
        if not v.is_file:
            continue
        k = (v.dev, v.ino)
        mapped[k] = max(mapped.get(k, 0), v.offset + v.size)
        if v.offset == 0 and "noread" not in v.flags:
            firsts.setdefault(k, v)
    exe = getattr(proc, "exe_key", None)
    passive = getattr(proc, "passive", False)
    close = getattr(proc, "close_files", None)
    files, why, todo = {}, {}, []
    for k, v in sorted(firsts.items(), key=lambda kv: (_priority(kv[0], exe, code), kv[1].start)):
        f = proc.mapped_file(v)
        if f is None:
            why[k] = NOT_OPENED
            continue
        try:
            if passive and v.shmem:
                got = _plan_cache(proc, v, os.fstat(f.fileno()).st_size, mapped[k])
            else:
                got = _plan_file(f, v.name, remote, mapped[k], budget)
        except _TooLarge:
            why[k] = TOO_LARGE.format(MAX_FILE_COPY >> 20)
            continue
        except (OSError, ValueError) as e:
            why[k] = _read_error(e)
            continue
        if isinstance(got, _Copy):
            todo.append((_priority(k, exe, code), got.cost, v.start, k, got, v))
        else:
            files[k] = got
    if close is not None:
        close()
    for _, cost, _, k, c, v in sorted(todo, key=lambda t: t[:3]):
        if cost > budget.left:
            why[k] = budget.text()
            continue
        f = proc.mapped_file(v)
        if f is None:
            why[k] = NOT_OPENED
            continue
        try:
            got = c.run(budget, f)
        except _TooLarge:
            why[k] = TOO_LARGE.format(MAX_FILE_COPY >> 20)
            continue
        except _OverBudget:
            why[k] = budget.text()
            continue
        except (OSError, ValueError) as e:
            why[k] = _read_error(e)
            continue
        if got is None:
            why[k] = NOT_READ_PASSIVE
            continue
        files[k] = got
    if close is not None:
        close()
    return files, why


# ---------------------------------------------------------------- images
Seg = namedtuple("Seg", "index phdr off filesz va flags")


class Layout:
    """Where each file byte of an object lives in the address space."""

    def __init__(self, segs, size, how):
        self.segs = segs                # [Seg], in program-header order
        self.size = size                # bytes of the image (the file size)
        self.how = how                  # "header" or "vmas"

    @classmethod
    def from_elf(cls, elf, bias, size, cap=None):
        """Segments of @elf's PT_LOADs. Without @size, the size the header gives (segments and the
        section header table), at most @cap (default MAX_MEMORY_IMAGE); segments are cut to it."""
        segs = [Seg(i, p.index, p.offset, p.filesz, bias + p.vaddr, p.flags)
                for i, p in enumerate(elf.loads) if p.filesz]
        if size is None:
            ends = [s.off + s.filesz for s in segs]
            if elf.shoff and elf.shnum:
                ends.append(elf.shoff + elf.shnum * elf.shentsize)
            size = min(max(ends, default=0), MAX_MEMORY_IMAGE if cap is None else cap)
            segs = [s._replace(filesz=min(s.filesz, size - s.off)) for s in segs if s.off < size]
        return cls(segs, size, "header")

    @classmethod
    def from_vmas(cls, vmas, size):
        """Layout without a header: file offset = vm_pgoff + position in the VMA."""
        segs = []
        for i, v in enumerate(sorted(vmas, key=lambda v: v.start)):
            n = min(v.size, max(0, size - v.offset))
            if n:
                fl = (E.PF_R if v.r else 0) | (E.PF_W if v.w else 0) | (E.PF_X if v.x else 0)
                segs.append(Seg(i, None, v.offset, n, v.start, fl))
        return cls(segs, size, "vmas")


class Image:
    """An object's bytes at their file offsets, with provenance runs (the .map format)."""

    def __init__(self, size):
        self.data = bytearray(size)
        self.runs = []                  # [(off, end, kind, seg, va, pa)]
        self.swapped_in = 0             # pages read back through /proc/PID/mem

    def add(self, off, end, kind, seg, va, pa):
        if end <= off:
            return
        if self.runs:
            o, e, k, s, v, p = self.runs[-1]
            if (e == off and k == kind and s == seg and
                    (v is None) == (va is None) and (v is None or v + (e - o) == va) and
                    (p is None) == (pa is None) and (p is None or p + (e - o) == pa)):
                self.runs[-1] = (o, end, k, s, v, p)
                return
        self.runs.append((off, end, kind, seg, va, pa))

    def bytes_by_kind(self):
        c = Counter()
        for o, e, k, *_ in self.runs:
            c[k] += e - o
        return c

    def missing(self, lo, hi, kinds=DATA_KINDS + ("replaced",)):
        """[(off, end, kind)] of [lo, hi) whose bytes did not come from RAM."""
        return [(max(o, lo), min(e, hi), k) for o, e, k, *_ in self.runs
                if k not in kinds and o < hi and lo < e]


def build_image(proc, layout, dev, ino, file_at=None, swapin=False, special=None):
    """Fill @layout from memory.

    Per page, in order: the process's frame (file/anon/zero),
    the page cache for a page with no PTE (cache), bytes of whatever else is mapped
    there (replaced), otherwise a hole (zeros) with its kind. Bytes no segment loads
    are read by file offset from the page cache through `file_at` (cache or gap).
    @special names a kernel-mapped object with no file ("[vdso]"): its own VMAs are
    the ones with that name.
    """
    img = Image(layout.size)
    done = []                           # file ranges already filled (first segment wins)
    for seg in layout.segs:
        lo, hi = seg.off, min(seg.off + seg.filesz, layout.size)
        for a, b in _subtract([(lo, hi)], done):
            _fill(proc, img, seg, a, b, dev, ino, swapin, special)
        done = _merge(done + [(lo, hi)])
    gaps = _subtract([(0, layout.size)], done)
    for a, b in gaps:
        _fill_gap(proc, img, a, b, file_at, None if special is not None else (dev, ino))
    img.runs.sort()
    return img


def _fill(proc, img, seg, lo, hi, dev, ino, swapin, special=None):
    last = page_up(seg.va + (hi - seg.off))
    first, pages = 0, []                # records of [first, first + len(pages) pages), MEM_BATCH at a time
    off = lo
    while off < hi:
        va = seg.va + (off - seg.off)
        n = min(hi - off, PAGE - va % PAGE)
        if not first <= page_down(va) < first + len(pages) * PAGE:
            first = page_down(va)
            pages = proc.pages(first, min(MEM_BATCH, (last - first) // PAGE), cache=False)
        p = pages[(page_down(va) - first) // PAGE]
        kind, data, back = _source(proc, p, va, off, dev, ino, swapin, special)
        if data is not None:
            o = va % PAGE
            img.data[off:off + n] = data[o:o + n]
            img.swapped_in += back
        pa = p.pa + va % PAGE if p is not None and p.pa is not None and kind in DATA_KINDS + ("replaced",) else None
        img.add(off, off + n, kind, seg.index, va, pa)
        off += n


def _source(proc, p, va, off, dev, ino, swapin, special=None):
    """(kind, page bytes or None, 1 if read back through /proc/PID/mem else 0) for the page
    record @p of image byte @off."""
    if p is None:
        return "novma", None, 0
    vma = proc.vma_at(va)
    if vma is None:
        return "novma", None, 0
    if special is not None:
        same = vma.name == special
    else:
        same = vma.is_file and (vma.dev, vma.ino) == (dev, ino) and p.pgoff == off // PAGE
    if not same:                        # something else is mapped over the object's range
        if p.has_data:
            return "replaced", p.data, 0
        if p.kind == "nopte" and vma.private_anon:
            return "replaced", bytes(PAGE), 0
        return p.kind, None, 0
    if p.kind == "busy":                # one more try, through the run's own `mem` file
        p2 = proc._memfile().pages(page_down(va), 1)
        p = p2[0] if p2 else p
    if p.has_data:
        return p.kind, p.data, 0
    if swapin and p.kind in ("swap", "nopte"):
        data = proc._proc_mem(page_down(va))
        if data is not None:
            proc.swapped_in.setdefault(page_down(va), "--swapin")
            return ("anon" if p.kind == "swap" else "file"), data, 1
    return p.kind, None, 0


def _dev_number(dev):
    """The device number a `mem` record gives (new_encode_dev()) for pmap's 'MAJ:MIN', or None."""
    try:
        maj, mnr = (int(x, 16) for x in dev.split(":"))
        return os.makedev(maj, mnr)
    except (AttributeError, ValueError, OverflowError):
        return None


def _cached(proc, file_at, lo, hi, key=None):
    """Yield (off, n, page) over file range [lo, hi): the page-cache page holding it, or None.

    `file_at=` reads whatever is mapped at @file_at when the request is opened: a record of
    another file than the one meant (@key, its (dev, ino); default: the VMA pmap gave at
    @file_at) is not used (the address was remapped since)."""
    if key is None:
        v = proc.vma_at(file_at) if hasattr(proc, "vma_at") else None
        key = (v.dev, v.ino) if v is not None and v.is_file else None
    want = (_dev_number(key[0]), key[1]) if key is not None else None
    try:
        m = proc.k.mem(proc.ident, file_at=file_at)
    except (Gone, Stale):               # it exited or exec'd: the run must stop, not guess
        raise
    except KernelError:                 # the file cannot be read by offset: every byte unknown
        m = None
    try:
        first, want_n, pages = 0, 0, []     # MEM_BATCH records at a time: [first, first + want_n pages)
        off = lo
        while off < hi:
            n = min(hi - off, PAGE - off % PAGE)
            if m is not None and not first <= page_down(off) < first + want_n * PAGE:
                first = page_down(off)
                want_n = min(MEM_BATCH, (page_up(hi) - first) // PAGE)
                try:
                    pages = m.pages(first, want_n)
                except (Gone, Stale):
                    raise
                except KernelError:
                    m.close()
                    m, pages = None, []
            i = (page_down(off) - first) // PAGE
            p = pages[i] if 0 <= i < len(pages) else None
            ok = p is not None and p.kind == "cache" and (
                want is None or want[0] is None or (p.dev, p.ino) == want)
            yield off, n, (p if ok else None)
            off += n
    finally:
        if m is not None:
            m.close()


def _fill_gap(proc, img, lo, hi, file_at, key=None):
    """Bytes no segment loads: from the file's page cache by offset (no I/O). @key: the file's
    (dev, ino) (_cached())."""
    if file_at is None:
        img.add(lo, hi, "gap", -1, None, None)
        return
    for off, n, p in _cached(proc, file_at, lo, hi, key):
        if p is not None:
            img.data[off:off + n] = p.data[off % PAGE:off % PAGE + n]
        img.add(off, off + n, "cache" if p is not None else "gap", -1, None, None)


def read_file_cache(proc, file_at, lo, hi, key=None):
    """(bytes, complete) of file range [lo, hi) from its page cache, by file offset (@key: _cached())."""
    out = bytearray(hi - lo)
    complete = True
    for off, n, p in _cached(proc, file_at, lo, hi, key):
        if p is not None:
            out[off - lo:off - lo + n] = p.data[off % PAGE:off % PAGE + n]
        else:
            complete = False
    return bytes(out), complete


def _merge(rs):
    out = []
    for a, b in sorted(rs):
        if out and a <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


def _subtract(rs, cut):
    out = []
    for a, b in rs:
        cur = a
        for c, d in cut:
            if d <= cur or c >= b:
                continue
            if c > cur:
                out.append((cur, c))
            cur = max(cur, d)
        if cur < b:
            out.append((cur, b))
    return out


# ---------------------------------------------------------------- loader view
LmEntry = namedtuple("LmEntry", "addr l_addr l_name name l_ld ns")


class LinkMaps:
    """glibc's view of what is loaded: one list per namespace."""

    def __init__(self):
        self.namespaces = []            # [[LmEntry]]
        self.r_debug = {}               # route -> r_debug address ("DT_DEBUG", "_r_debug")
        self.error = None               # why the lists could not be read
        self.unread = None              # why a list was not read to its end (loader data not readable)
        self.cut = None                 # why a walk stopped early (a loop, or a limit), or None

    @property
    def entries(self):
        return [e for ns in self.namespaces for e in ns]

    @property
    def unread_names(self):
        """The entries whose l_name could not be read (name None): their list goes on past them."""
        return [e for e in self.entries if e.name is None]

    @property
    def ok(self):
        return self.error is None


def find_r_debug(proc, objs, exe, loader):
    """{route: address} of r_debug: the program's DT_DEBUG slot, and ld.so's _r_debug."""
    out = {}
    if exe is not None and exe.elf and exe.elf.ok and exe.dyn_va is not None:
        ent = 16 if exe.elf.is64 else 8
        for i, (t, _) in enumerate(exe.elf.dynamic):
            if t == E.DT_DEBUG:
                v = proc.word(exe.dyn_va + i * ent + ent // 2, exe.elf.word, "loader data (.dynamic)")
                if v is None:
                    out["DT_DEBUG"] = None
                elif v:
                    out["DT_DEBUG"] = v
                break
    if loader is not None and loader.elf and loader.elf.ok:
        for name in ("_r_debug_extended", "_r_debug"):
            s = loader.elf.dynsym_defs.get(name)
            if s:
                out["_r_debug"] = loader.rt(s[0].value)
                break
    return out


def read_link_maps(proc, objs, exe, loader, max_entries=4096, max_ns=64):
    """glibc's r_debug / link_map lists, every namespace, via DT_DEBUG and _r_debug."""
    lm = LinkMaps()
    if any(o is not None and o.elf and o.elf.ok and not o.elf.is64 for o in (exe, loader)):
        lm.error = "32-bit process: its link_map is not read (R9)"
        return lm
    lm.r_debug = find_r_debug(proc, objs, exe, loader)
    start = lm.r_debug.get("_r_debug") or lm.r_debug.get("DT_DEBUG")
    if not start:
        if lm.r_debug.get("DT_DEBUG", 0) is None:
            dyn = exe.dyn_va
            lm.error = lm.unread = f"the program's .dynamic is not readable ({proc.unread_reason(dyn, dyn + PAGE)})"
        elif exe is not None and exe.elf and exe.elf.ok and not exe.elf.interp:
            lm.error = "no dynamic loader (static program)"
        else:                           # a PT_INTERP (or no readable program header): there is a loader
            if exe is None or not exe.elf or not exe.elf.ok:
                prog = "the program's header is not known"
            elif exe.dyn_va is not None and any(t == E.DT_DEBUG for t, _ in exe.elf.dynamic):
                prog = "the program's DT_DEBUG is 0"
            else:
                prog = "the program has no DT_DEBUG entry"
            lm.error = (f"r_debug not found ({prog}, and " +
                        ("the loader was not identified)" if loader is None else "ld.so exports no _r_debug)"))
        return lm
    seen_ns, r = set(), start
    while r:
        if r in seen_ns:
            lm.cut = lm.cut or f"the r_debug list loops back to {r:#x}"
            break
        if len(seen_ns) >= max_ns:
            lm.cut = lm.cut or f"more than {max_ns} namespaces (only the first {max_ns} are read)"
            break
        seen_ns.add(r)
        hdr = proc.read(r, 48, "loader data (r_debug)")
        if hdr is None:                 # a later namespace's: the lists before it stand (unread, not error)
            why = proc.unread_reason(r, r + 48)
            if r == start:
                lm.error = lm.unread = f"r_debug is not readable ({why})"
            else:
                lm.unread = lm.unread or (f"the r_debug of namespace {len(lm.namespaces)} at {r:#x} is not "
                                          f"readable ({why})")
            break
        version = int.from_bytes(hdr[0:4], "little", signed=True)
        node = int.from_bytes(hdr[8:16], "little")
        ns, seen = [], set()
        while node:
            if node in seen:
                lm.cut = lm.cut or (f"the link_map list of namespace {len(lm.namespaces)} loops back to "
                                    f"{node:#x}")
                break
            if len(seen) >= max_entries:
                lm.cut = lm.cut or (f"the link_map list of namespace {len(lm.namespaces)} has more than "
                                    f"{max_entries} entries (only the first {max_entries} are read)")
                break
            seen.add(node)
            raw = proc.read(node, 40, "loader data (link_map)")
            if raw is None:
                lm.unread = lm.unread or (f"the link_map at {node:#x} (namespace {len(lm.namespaces)}) is not "
                                          f"readable ({proc.unread_reason(node, node + 40)})")
                break
            l_addr, l_name, l_ld, l_next = (int.from_bytes(raw[i:i + 8], "little") for i in (0, 8, 16, 24))
            name = proc.cstr(l_name, 4096, "loader data (l_name)") if l_name else ""
            ns.append(LmEntry(node, l_addr, l_name, name, l_ld, len(lm.namespaces)))
            node = l_next
        lm.namespaces.append(ns)
        r = int.from_bytes(hdr[40:48], "little") if version >= 2 else 0
    for e in lm.entries:
        o = objs.by_dynamic(e.l_ld)
        if o is not None and o.lm is None:
            o.lm = e
    return lm


def identify(proc, objs):
    """(exe, loader, vdso): the objects the kernel itself mapped, from auxv and the exe inode.

    The auxv is the process's word: any process can rewrite its own (prctl PR_SET_MM_MAP needs no
    capability for it). AT_BASE is taken only for the file the program's PT_INTERP names (or, when
    that cannot be told, a file named like a loader); otherwise that file is looked for among the
    objects, and objs.auxv_doubt says what AT_BASE claimed. AT_PHDR only picks among the mappings
    of the program's own file (M5 compares it with that file's program headers)."""
    aux = proc.info.auxv
    exe_dev, exe_ino = proc.exe_key
    cands = [o for o in objs if (o.dev, o.ino) == (exe_dev, exe_ino) and not o.is_vdso]
    phdr = aux.get("AT_PHDR")
    exe = next((o for o in cands if phdr is not None and o.base <= phdr < o.image_end), None) or \
        (cands[0] if cands else None)
    interp = exe.elf.interp if exe is not None and exe.elf and exe.elf.ok else None
    is_interp = _interp_test(proc, interp)
    base = aux.get("AT_BASE")
    loader = objs.by_base(base) if base else None
    if loader is not None and (loader is exe or not is_interp(loader)):
        objs.auxv_doubt = (f"AT_BASE {base:#x} is the base of {loader.label}, not of the program's loader" +
                           (f" ({interp})" if interp else ""))
        loader = None
    if loader is None and interp:       # AT_BASE missing or not the loader: the file PT_INTERP names
        loader = next((o for o in objs if o is not exe and not o.is_vdso and o.vmas[0].offset == 0 and
                       is_interp(o)), None)
    if loader is None:                  # ld.so PROGRAM: the kernel ran the loader as the program
        if exe is not None and exe.elf and exe.elf.ok and not exe.elf.interp and is_loader(exe):
            loader = exe
    vdso = next((o for o in objs if o.is_vdso), None)
    for o in (exe, loader, vdso):       # laid out by the kernel from their headers
        if o is not None:
            o.from_kernel = True
    return exe, loader, vdso


def _interp_test(proc, interp):
    """A test: is an object the file @interp (the program's PT_INTERP) names? By path, else by
    device and inode in the process's root, or in the root it loaded from (stat_loaded()); without
    a PT_INTERP, or when that path cannot be looked up, a file named like a loader passes.

    A relative PT_INTERP names the object whose path ends in it.

    PT_INTERP is usually a symlink (/lib64/ld-linux-x86-64.so.2), and after a glibc update the
    process still maps the old loader, deleted (dpkg and rpm rename the new file into place): so
    a deleted object is the loader too when its path is PT_INTERP's target, its symlinks resolved
    in the process's root (or in the root it loaded from), or, for a versioned loader file such as
    ld-2.31.so that a release upgrade removed, when it is named like a loader and lies in that
    target's directory. Its inode cannot be compared any more. VMA paths are printed from our root:
    a resolved path is also taken with the root's own place (Root.prefix) in front of it."""
    if not interp:
        return is_loader
    root = getattr(proc, "root", None)
    stats, real = {}, []

    def stat_of(o):                     # per file: the process's root may hold another file there
        k = (o.dev, o.ino)
        if k not in stats:
            stats[k] = root.stat_loaded(interp, o.ino, o.dev) if root is not None else None
        return stats[k]

    def resolved():                     # only for a deleted object: load_root may scan /proc
        if not real:
            out = set()
            if root is not None:
                for r in (root, root.load_root):
                    if r is None or not r.reachable:
                        continue
                    p = r.resolve(interp)
                    if p:
                        out.update({p, getattr(r, "prefix", "") + p})
            real.append(out)
        return real[0]

    rel = None
    if not interp.startswith("/"):
        # a relative PT_INTERP (./libc.so, as VS Code's cpptools ships with musl) was taken from the
        # directory the program was started in, which is not known now: the loader is the object
        # whose path ends in it
        n = os.path.normpath(interp)
        rel = "/" + n if n not in (".", "..") and not n.startswith("../") else None

    def test(o):
        if o.path == interp:
            return True
        if rel is not None:
            return o.path.endswith(rel)
        if o.deleted:
            if o.path in resolved():
                return True
            if is_loader(o) and os.path.dirname(o.path) in {os.path.dirname(p) for p in resolved()}:
                return True
        st = stat_of(o)
        if st is not None:
            return root.same_file(st, o.dev, o.ino)
        return is_loader(o)
    return test


VERSIONED_LOADER = re.compile(r"ld-\d[\d.]*\.so")    # glibc < 2.34: ld-2.31.so


def is_loader(o):
    names = [o.name, o.label]
    return any(n and (n.startswith(LOADER_NAMES) or VERSIONED_LOADER.fullmatch(n)) for n in names)
