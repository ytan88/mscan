# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Yiping Tan
"""`pmscan map`: one address space in detail (VMAs, physical extents, ELF view,
one address). Never brings a page into the process: it reads passively
(nothing through /proc/PID/mem, no shmem file).
"""
import re
from collections import Counter

from . import elf as E
from .kernel import PAGE, parse_extent, pmap_incomplete
from .objects import NOT_OPENED, find_objects, identify
from .process import Process, page_down, page_up
from .report import EXIT_INCOMPLETE, EXIT_OK, dump_json, envelope, safe, size, table

SPECIAL = {
    "[vvar]": "(kernel data, not RAM pages)",
    "[vvar_vclock]": "(kernel data, not RAM pages)",
    "[vdso]": "(kernel ELF object)",
    "[uprobes]": "(uprobe breakpoint slots, kernel-owned)",
}
DT_NAMES = {v: k[3:] for k, v in vars(E).items() if k.startswith("DT_") and isinstance(v, int)}
DT_NAMES.update({0x6FFFFFF9: "RELACOUNT", 0x6FFFFFFA: "RELCOUNT", 0x6FFFFFFD: "VERDEFNUM",
                 0x6FFFFFFF: "VERNEEDNUM", 0x70000000: "X86_64_PLT", 0x70000001: "X86_64_PLTSZ",
                 0x70000003: "X86_64_PLTENT"})
PT_NAMES = {v: k[3:] for k, v in vars(E).items() if k.startswith("PT_") and isinstance(v, int)}
SHT_NAMES = {0: "NULL", 1: "PROGBITS", 2: "SYMTAB", 3: "STRTAB", 4: "RELA", 5: "HASH", 6: "DYNAMIC",
             7: "NOTE", 8: "NOBITS", 9: "REL", 11: "DYNSYM", 14: "INIT_ARRAY", 15: "FINI_ARRAY",
             16: "PREINIT_ARRAY", 17: "GROUP", 18: "SYMTAB_SHNDX", 19: "RELR", 0x6FFFFFF5: "GNU_ATTRIBUTES",
             0x6FFFFFF6: "GNU_HASH", 0x6FFFFFFD: "VERDEF", 0x6FFFFFFE: "VERNEED", 0x6FFFFFFF: "VERSYM",
             0x70000001: "X86_64_UNWIND"}
SHF = ((1, "W"), (2, "A"), (4, "X"), (0x10, "M"), (0x20, "S"), (0x40, "I"), (0x80, "L"), (0x200, "G"),
       (0x400, "T"))
DF_NAMES = {0x1: "ORIGIN", 0x2: "SYMBOLIC", 0x4: "TEXTREL", 0x8: "BIND_NOW", 0x10: "STATIC_TLS"}
DF_1_NAMES = {0x1: "NOW", 0x2: "GLOBAL", 0x8: "NODELETE", 0x20: "INITFIRST", 0x80: "ORIGIN",
              0x800: "NODEFLIB", 0x08000000: "PIE"}
STRING_TAGS = {E.DT_NEEDED, E.DT_SONAME, E.DT_RUNPATH, E.DT_RPATH, E.DT_AUXILIARY, E.DT_FILTER,
               E.DT_AUDIT, E.DT_DEPAUDIT}
GNU_PROPERTY_X86_FEATURE_1_AND, NT_GNU_PROPERTY_TYPE_0 = 0xC0000002, 5
MACHINES = {E.EM_X86_64: "x86-64", E.EM_386: "i386", 40: "ARM", 183: "AArch64", 243: "RISC-V"}
PRESENT_KINDS = ("pte", "pmd", "pud", "devp")


def _fields(o):
    """The attributes of a __slots__ record (Phdr, Section, Vma), for JSON."""
    return {k: getattr(o, k) for k in o.__slots__}


def parse_addr(text):
    """A user address in hexadecimal, '0x' optional (no sign, no '_')."""
    if not re.fullmatch(r"(0[xX])?[0-9a-fA-F]+", text.strip()):
        raise ValueError(f"ADDR {text!r} is not an address: give it in hexadecimal, such as 7f12a4c01000")
    return int(text, 16)


def incomplete(proc, full=None):
    """Why the map is incomplete (the module cut its pmap response), or None; @full: a pmap
    (Ident, [Vma], totals) read without summary=1."""
    if proc.truncated:
        return proc.truncated
    if full is not None:
        why = pmap_incomplete(full[1], full[2])
        return f"extents: {why}" if why else None
    return None


def _status(why):
    if why:
        print(f"\nincomplete: {why}")
    return EXIT_INCOMPLETE if why else EXIT_OK


def _pages(n):
    return "?" if n is None else size(n * PAGE) if n else "-"


def paging_text(k):
    p = k.anchors().get("paging", {})
    pti = {"1": "PTI on", "0": "PTI off"}.get(p.get("pti"), "PTI ?")
    return f"{p.get('levels', '?')}-level paging, {pti}", p


def collapse(names):
    """'.note.gnu.build-id .note.ABI-tag' -> '.note.*': names of 3+ parts sharing their first two."""
    def pre(n):
        return "." + n.split(".")[1] if n.startswith(".") and n.count(".") >= 2 else None
    counts = Counter(pre(n) for n in names)
    out = []
    for n in names:
        p = pre(n)
        if p and counts[p] > 1:
            if p + ".*" not in out:
                out.append(p + ".*")
        else:
            out.append(n)
    return out


# ---------------------------------------------------------------- what lives in a VMA
class Layout:
    """VMA -> (object, segment, sections), for one process."""

    def __init__(self, proc, objs):
        self.proc, self.objs = proc, objs
        self.owner = {id(v): o for o in objs for v in o.vmas}
        self.orphans = {id(v) for v in objs.orphans}
        self.anonx = {id(v) for v in objs.anonx}

    def describe(self, v, verbose=False):
        """(OBJECT, SEGMENT, SECTIONS) of VMA @v."""
        o = self.owner.get(id(v))
        if v.name in SPECIAL and (o is None or o.is_vdso):
            return v.name, SPECIAL[v.name], ""
        if o is not None:
            if not (o.elf and o.elf.ok):
                return safe(o.name), "(header not readable)", ""
            return safe(o.label), self.segments(o, v.start, v.end), self.sections(o, v.start, v.end, verbose)
        name = safe(v.name)
        if v.is_file:
            name = name.rsplit("/", 1)[-1]
        if id(v) in self.orphans:
            return name, "(executable, outside any object)", ""
        if "anon_shared" in v.flags:
            return name, "(shared anonymous)" + (", executable" if v.x else ""), ""
        if id(v) in self.anonx:
            return name, "(executable anonymous)", ""
        return name, "", ""

    @staticmethod
    def segments(o, lo, hi):
        e, out = o.elf, []
        for i, p in enumerate(e.loads):
            a, b = page_down(o.rt(p.vaddr)), page_up(o.rt(p.vaddr + p.memsz))
            if a < hi and lo < b:
                out.append(f"LOAD{i} {p.perms()}")
        r = e.phdr(E.PT_GNU_RELRO)
        relro = r is not None and o.rt(r.vaddr) < hi and lo < page_down(o.rt(r.vaddr + r.memsz))
        return ", ".join(out) + (" (RELRO)" if relro else "") if out else "(between segments)"

    @staticmethod
    def sections(o, lo, hi, verbose):
        e = o.elf
        if not e.sections_complete:
            return "(no section headers " + ("in the file)" if o.src == "file" else "in memory)")
        names = e.sections_in(o.link(lo), hi - lo)
        return " ".join(names if verbose else collapse(names))


# ---------------------------------------------------------------- map PID [--phys]
def vma_view(k, proc, objs, args):
    lay = Layout(proc, objs)
    extents, why = {}, incomplete(proc)
    if args.phys:
        full = k.pmap(proc.ident, summary=False)
        extents = {v.start: v for v in full[1]}
        why = why or incomplete(proc, full)
    rows, js = [], []
    for v in proc.vmas:
        obj, seg, secs = lay.describe(v, args.verbose)
        priv = v.private if v.is_file else 0
        rows.append([f"{v.start:012x}", f"{v.end:012x}", v.perms, size(v.size), _pages(v.present),
                     _pages(v.swap), _pages(priv), obj, seg, secs])
        d = {"start": v.start, "end": v.end, "perms": v.perms, "offset": v.offset, "dev": v.dev, "ino": v.ino,
             "name": v.name, "flags": sorted(v.flags), "present": v.present, "private": v.private,
             "swap": v.swap, "object": obj, "segment": seg, "sections": secs}
        if args.phys and v.start in extents:
            d["extents"] = [extent_row(v, x)[1] for x in extents[v.start].extents]
        js.append(d)
    if args.json:
        dump_json(envelope("map", k.version(), proc, vmas=js, totals=totals(proc), incomplete=why))
        return EXIT_INCOMPLETE if why else EXIT_OK
    print("\n".join(header(k, proc)))
    print()
    head = ["START", "END", "PERM", "SIZE", "RSS", "SWAP", "PRIV", "OBJECT", "SEGMENT",
            "SECTIONS (from the file)"]
    lines = table(rows, head, right={3, 4, 5, 6})
    print(lines[0])
    if args.phys:
        print("    " + EXTENT_HEAD)
    for v, line in zip(proc.vmas, lines[1:]):
        print(line)
        if args.phys:
            full = extents.get(v.start)
            if v.hugetlb or (full is not None and full.hugetlb):
                print("    (hugetlb VMA: not walked)")
            for x in (full.extents if full is not None else []):
                print("    " + extent_row(v, x)[0])
    return _status(why)


def header(k, proc):
    paging, _ = paging_text(k)
    mm = proc.info.mm
    t = totals(proc)
    return [f"process {proc.pid} {safe(proc.comm)}  {safe(proc.exe_path)}   mm {mm.get('addr', '?')}  "
            f"pgd pa {mm.get('pgd_pa', '?')}   {paging}",
            f"{t['vmas']} VMAs · {_mib(t['virtual'])} virtual · {_mib(t['resident'])} resident "
            f"(file {_mib(t['file'], False)}, anon {_mib(t['anon'], False)}, private copies "
            f"{_mib(t['private_copies'], False)}) · {_mib(t['swap'])} swapped"]


def _mib(n, unit=True):
    return f"{n / (1 << 20):.1f}" + (" MiB" if unit else "")


def totals(proc):
    """Bytes: virtual, resident (file / anon / private copies in file mappings), swap."""
    t = Counter(vmas=len(proc.vmas))
    for v in proc.vmas:
        pres, priv = (v.present or 0) * PAGE, (v.private or 0) * PAGE
        t["virtual"] += v.size
        t["resident"] += pres
        t["swap"] += (v.swap or 0) * PAGE
        if v.is_file:
            t["file"] += pres - priv
            t["private_copies"] += priv
        else:
            t["anon"] += pres
    return dict(t)


def extent_row(v, text):
    """(line, dict) of one extent: where it lives, its size, kind, flags and source."""
    x = parse_extent(text)
    if x["zero"]:
        src = "zero"
    elif not v.is_file:
        src = "anon"
    elif x["kind"] == "swap":
        src = "anon"                    # only private copies of file pages go to swap
    elif not v.private:
        src = "file"
    elif v.private == v.present:
        src = "anon"
    else:
        src = "file+anon"               # this VMA has both; the extent does not say which
    where = f"pa {x['target']}" if "pa" in x else x["target"]
    line = (f"{x['start']:012x}-{x['end']:012x} -> {where:29s} {x['count']:6d} x {x['size']:3s} "
            f"{x['kind']:5s} {x['bits']:10s} {src}")
    return line, dict(x, source=src)


# the header of the extent rows, in the columns of extent_row()
EXTENT_HEAD = f"{'EXTENT (virtual)':25s} -> {'BACKED BY':29s} {'COUNT x SIZE':12s} {'KIND':5s} {'FLAGS':10s} SOURCE"


# ---------------------------------------------------------------- map PID --elf [OBJ]
def elf_view(k, proc, objs, args):
    exe = identify(proc, objs)[0]
    o = objs.find(args.elf) if args.elf else exe
    if o is None:
        raise ValueError(f"no loaded object {safe(args.elf)!r} in process {proc.pid}: give a file name, "
                         "soname, path or an address inside it" if args.elf else "the program is not found")
    if not (o.elf and o.elf.ok):
        raise ValueError(f"{safe(o.name)}: its ELF header is not readable")
    e = o.elf
    full = k.pmap(proc.ident, summary=False)
    why = incomplete(proc, full)
    present = present_ranges(full[1])
    dyn, dyn_why = memory_dynamic(proc, o)
    hard = hardening(o)
    secs = e.sections if e.sections_complete else []
    if args.json:
        dump_json(envelope("map", k.version(), proc, elf={
            "object": o.label, "path": o.path, "source": o.src, "skipped": o.skipped, "not_read": o.not_read,
            "bias": o.bias, "type": e.type,
            "machine": e.machine, "entry": e.entry, "hardening": hard,
            "program_headers": [dict(_fields(p), runtime=o.rt(p.vaddr)) for p in e.phdrs],
            "sections": [dict(_fields(s), runtime=o.rt(s.addr) if s.addr else None,
                              resident=_resident(present, o, s)) for s in secs],
            "dynamic": [{"tag": DT_NAMES.get(t, hex(t)), "value": v} for t, v in (dyn or [])]}, incomplete=why))
        return EXIT_INCOMPLETE if why else EXIT_OK
    src = ("the file" if o.src == "file" else "memory" if o.is_vdso else
           "memory (the file could not be opened)" if o.not_read in (None, NOT_OPENED) else
           f"memory (the file was not read: {o.not_read})")
    print(f"ELF view of {safe(o.label)}   {safe(o.path)}   (headers from {src}; .dynamic from memory)")
    if o.skipped:
        print(f"note      {o.skipped}")
    kind = {E.ET_EXEC: "EXEC (executable)", E.ET_DYN: "DYN (PIE or shared object)"}.get(e.type, f"type {e.type}")
    machine = MACHINES.get(e.machine, f"machine {e.machine}")
    print(f"header    ELF{e.cls} {'LSB' if e.e == '<' else 'MSB'}  {kind}  {machine}  "
          f"entry {e.entry:#x} (run time {o.rt(e.entry):x})  load bias {o.bias:#x}")
    print(f"          {e.phnum} program headers at {e.phoff:#x} · {e.shnum} section headers at {e.shoff:#x}"
          f"{'' if secs else ' (not available)'} · build id {e.build_id or '-'}")
    print("hardening " + " · ".join(f"{k_} {v}" if k_ != "NX" else v for k_, v in hard.items()))

    print("\nProgram headers")
    rows = []
    for p in e.phdrs:
        lo, hi = o.rt(p.vaddr), o.rt(p.vaddr + p.memsz)
        maps = [f"{v.start:x}-{v.end:x} {v.perms}" for v in proc.vmas
                if p.type == E.PT_LOAD and v.start < page_up(hi) and page_down(lo) < v.end]
        rows.append([p.index, PT_NAMES.get(p.type, f"{p.type:#x}"), f"{p.offset:#x}", f"{p.vaddr:#x}",
                     f"{lo:x}", f"{p.filesz:#x}", f"{p.memsz:#x}", p.perms(), f"{p.align:#x}",
                     ", ".join(maps[:3]) + (f" +{len(maps) - 3}" if len(maps) > 3 else "")])
    print("\n".join(table(rows, ["NR", "TYPE", "OFFSET", "VADDR", "RUN TIME", "FILESZ", "MEMSZ", "FLAGS",
                                 "ALIGN", "VMAS"], right={0}, indent="  ")))

    if secs:
        print("\nSection to segment mapping")
        print(f"  {'NR':>2s} {'TYPE':12s} SECTIONS")
        for p in e.phdrs:
            inside = [s.name for s in secs if s.name and s.flags & 2 and p.memsz and
                      p.vaddr <= s.addr < p.vaddr + p.memsz]
            if inside:
                print(f"  {p.index:2d} {PT_NAMES.get(p.type, hex(p.type)):12s} {' '.join(inside)}")
        print(f"\nSection headers (from {'the file' if o.src == 'file' else 'memory'})")
        rows = [[s.index, s.name, SHT_NAMES.get(s.type, f"{s.type:#x}"), f"{o.rt(s.addr):x}" if s.addr else "-",
                 f"{s.offset:#x}", f"{s.size:#x}", "".join(c for b, c in SHF if s.flags & b),
                 _resident(present, o, s) if s.addr and s.flags & 2 else ""]
                for s in secs[1:]]
        print("\n".join(table(rows, ["NR", "NAME", "TYPE", "RUN TIME", "OFFSET", "SIZE", "FLAGS", "RESIDENT"],
                              right={0}, indent="  ")))

    print("\nDynamic section (from memory)")
    if dyn is None:
        print(f"  {dyn_why}" if e.phdr(E.PT_DYNAMIC) else "  none")
    else:
        main_tags = STRING_TAGS | {E.DT_FLAGS, E.DT_FLAGS_1, E.DT_BIND_NOW, E.DT_TEXTREL}
        shown = [(t, v) for t, v in dyn if args.verbose or t in main_tags]
        if shown:
            print(f"  {'TAG':16s} VALUE")
        for t, v in shown:
            print(f"  {DT_NAMES.get(t, f'{t:#x}'):16s} {dyn_value(e, t, v)}")
        if len(shown) < len(dyn):
            print(f"  ({len(dyn) - len(shown)} more entries with -v)")
    return _status(why)


def memory_dynamic(proc, o):
    """([(tag, value)] of .dynamic as it is in memory, None); (None, why) when it cannot be read."""
    p = o.elf.phdr(E.PT_DYNAMIC)
    if p is None:
        return None, "none"
    va, n = o.rt(p.vaddr), min(p.filesz, 1 << 16)
    if not n:
        return [], None
    if not o.file_mapped(va, n):
        return None, "not mapped as the headers lay it out (an object the loader did not lay out)"
    raw = proc.read(va, n, "dynamic")
    if raw is None:
        return None, f"not readable ({proc.unread_reason(va, va + n)}; map does not read it back)"
    return E.parse_dynamic(raw, o.elf.is64, o.elf.e), None


def dyn_value(e, tag, v):
    if tag in STRING_TAGS:
        return e.dynstr(v) or f"(string at {v:#x})"
    if tag == E.DT_FLAGS:
        return " ".join(n for b, n in DF_NAMES.items() if v & b) or hex(v)
    if tag == E.DT_FLAGS_1:
        return " ".join(n for b, n in DF_1_NAMES.items() if v & b) or hex(v)
    return f"{v:#x}"


def present_ranges(vmas):
    """[(lo, hi)] of resident memory, from the extents of pmap (summary=0)."""
    out = []
    for v in vmas:
        for t in v.extents:
            x = parse_extent(t)
            if x["kind"] in PRESENT_KINDS:
                out.append((x["start"], x["end"]))
    return out


def _resident(present, o, s):
    if not s.size:
        return "-"
    lo, hi = page_down(o.rt(s.addr)), page_up(o.rt(s.addr + s.size))
    have = sum(max(0, min(b, hi) - max(a, lo)) for a, b in present)
    return f"{100 * have // (hi - lo)}%"


def hardening(o):
    """checksec's line: {name: value}."""
    e = o.elf
    pie_flag = (e.dyn(E.DT_FLAGS_1) or 0) & E.DF_1_PIE
    pie = ("no" if e.type == E.ET_EXEC else "yes" if e.interp or pie_flag else
           "DSO" if e.type == E.ET_DYN else "?")
    stack = e.phdr(E.PT_GNU_STACK)
    names = {s.name for s in e.dynsyms} | {s.name for s in e.symtab}
    names.discard(None)
    cet = 0
    for n, t, desc in e.notes:
        if n == "GNU" and t == NT_GNU_PROPERTY_TYPE_0:
            i, align = 0, 8 if e.is64 else 4
            while i + 8 <= len(desc):
                typ, sz = int.from_bytes(desc[i:i + 4], "little"), int.from_bytes(desc[i + 4:i + 8], "little")
                if typ == GNU_PROPERTY_X86_FEATURE_1_AND and sz >= 4:
                    cet |= int.from_bytes(desc[i + 8:i + 12], "little")
                i += 8 + (sz + align - 1) // align * align
    return {
        "PIE": pie,
        "RELRO": "full" if e.relro and e.bind_now else "partial" if e.relro else "no",
        "BIND_NOW": "yes" if e.bind_now else "no",
        "NX": "stack ?" if stack is None else "exec stack" if stack.flags & E.PF_X else "NX stack",
        "canary": ("yes" if names & {"__stack_chk_fail", "__stack_chk_guard"} else "no") if names else "?",
        "FORTIFY": ("yes" if any(n.endswith("_chk") and n != "__stack_chk_fail" for n in names) else "no")
        if names else "?",
        "CET": "+".join(n for b, n in ((1, "IBT"), (2, "SHSTK")) if cet & b) or "no",
    }


# ---------------------------------------------------------------- map PID ADDR
def explain(k, proc, objs, addr, args):
    paging, p = paging_text(k)
    limit = int(p.get("task_size_max", "0x800000000000"), 16)
    if addr >= limit:
        raise ValueError(f"{addr:#x} is a kernel address: map explains user addresses (below {limit:#x})")
    w = k.vtop(proc.ident, addr)
    if args.json:
        w = dict(w, vma=_fields(w["vma"]) if w["vma"] else None, ident=None)
        dump_json(envelope("map", k.version(), proc, address=addr, walk=w,
                           object=objs.at(addr).where(addr) if objs.at(addr) else None))
        return EXIT_OK
    v = w["vma"]
    if v is None:
        g = w["gap"] or {}
        lo = g.get("prev_end", 0)
        hi = g.get("next_start", 0) or max(proc.task_size, addr + 1)     # 0: no VMA follows
        print(f"address   {addr:x}  is in no VMA: the gap {lo:x}-{hi:x} "
              f"({_vma_name(proc, lo - 1) or 'start of the address space'} ... "
              f"{_vma_name(proc, hi) or 'end of the address space'})")
        return EXIT_OK
    pv = proc.vma_at(addr)              # pmap's VMA has the module's flags (vtop's has none)
    d = pv if pv is not None and (pv.start, pv.end, pv.ino) == (v.start, v.end, v.ino) else v
    where = (f"{safe(d.path)} + file offset {d.file_off(addr):#x}" if d.is_file else
             f"{safe(d.name) or 'anonymous'} + {addr - d.start:#x}"
             + (" (shared anonymous memory)" if "anon_shared" in d.flags else ""))
    print(f"address   {addr:x}  in VMA {v.start:x}-{v.end:x} {v.perms}  {where}")
    o = objs.at(addr)
    if o is not None and o.elf and o.elf.ok:
        s = o.elf.section_at(o.link(addr)) if o.elf.sections_complete else None
        sym = o.symbolize(addr)
        table_name = ""
        if sym:
            base = sym.split("+")[0]
            table_name = " (.dynsym)" if any(x.name == base for x in o.elf.dynsyms) else " (.symtab)"
        print(f"object    {safe(o.label)}  {o.segment_of(addr) or '(between segments)'}  "
              + (f"section {s.name} + {o.link(addr) - s.addr:#x}   " if s else "")
              + (f"symbol {sym}{table_name}" if sym else f"no symbol (+{o.link(addr):#x} in the file's addresses)"))
    if w["refused"]:
        print(f"walk      not done: {w['refused']} VMA (the module does not walk it)")
        return EXIT_OK
    print_walk(w, paging)
    print_bytes(proc, addr)
    return EXIT_OK


def _vma_name(proc, va):
    v = proc.vma_at(va)
    return f"{safe(v.name) or 'anonymous'} {v.start:x}-{v.end:x}" if v else None


LEVEL_CHILD = {"PGD": "P4D", "P4D": "PUD", "PUD": "PMD", "PMD": "PTE"}


def print_walk(w, paging):
    g = w["paging"]
    pti = w["pti"]
    print(f"walk      mm->pgd pa {g.get('pgd_pa', '?')}, {g.get('levels', '?')} levels"
          + (f", PTI: user copy of the PGD at pa {pti.get('user_pgd_pa')}" if pti else ""))
    names = [n for n, _ in w["levels"]]
    rows = []
    for name, d in w["levels"]:
        flags = d.get("flags", "-").split(",")
        nxt = d.get("next_pa")
        if nxt:
            child = LEVEL_CHILD.get(name, "?")
            if child == "P4D" and "P4D" not in names:
                child = "PUD"
            target = f"{child} at pa {nxt}"
        else:
            target = "-"
        extra = ""
        if name == "PGD" and pti and "NX" in flags and not int(pti.get("val", "0"), 16) >> 63:
            extra = " (NX: kernel copy only)"
        leaf_level = name == names[-1] and not nxt
        if leaf_level and "P" in flags:
            extra += ", executable" if "NX" not in flags else ", not executable"
        rows.append([f"{name}[{int(d.get('idx', '0'), 16):#05x}]", f"pa {d.get('entry_pa') or '?'}", d.get("val") or "?", target,
                     (" ".join(f for f in flags if f != "-") or "(empty)") + extra])
    if rows:
        print("\n".join(table(rows, ["LEVEL[INDEX]", "ENTRY AT", "VALUE", "NEXT TABLE", "FLAGS"], indent="  ")))
    leaf, fr = w["leaf"] or {}, w["frame"]
    kind = leaf.get("kind")
    if kind == "none":
        print(f"leaf      no entry at the {leaf.get('level')} level: the page was never touched, or the kernel "
              "dropped it (a file page is read back from the file on access)")
    elif kind == "swap":
        print(f"leaf      swapped out: swap type {leaf.get('type')} offset {leaf.get('offset')}")
    elif kind in ("huge2m", "huge1g"):
        print(f"leaf      {'2 MiB' if kind == 'huge2m' else '1 GiB'} page mapped at the {leaf.get('level')} level, "
              f"pa {leaf.get('pa')}")
    elif kind and kind != "present":
        print(f"leaf      {kind} entry at the {leaf.get('level')} level")
    if fr:
        fk = fr.get("kind")
        if fk == "file":
            whose = "the VMA's file" if fr.get("same_file") == "1" else "ANOTHER file than the VMA maps"
            what = f"page-cache page {fr.get('index')} of {whose}"
        elif fk == "anon":
            what = "anonymous page (private to the process, or a private copy of a file page)"
        else:
            what = {"zero": "the shared zero page", "special": "a special mapping (no page struct)",
                    "kernel": "a kernel page (the vDSO, or one a driver inserted: an io_uring or packet ring), "
                              "not a file page",
                    "nopage": "not RAM the kernel manages", "busy": "it changed while it was read: try again"
                    }.get(fk, fk)
        counts = (f" · mapcount {fr.get('mapcount')} · refcount {fr.get('refcount')} (pmscan's pin not counted)"
                  if "mapcount" in fr else "")
        print(f"frame     pa {fr.get('pa')} · {what}{counts}")


def print_bytes(proc, addr):
    n = min(16, page_up(addr + 1) - addr)
    pg = proc.page(addr)
    v = proc.vma_at(addr)
    if pg is None or v is None:
        print("bytes     ? (not readable)")
        return
    if pg.kind in ("swap", "busy", "noread", "novma", "other"):
        print(f"bytes     ? ({pg.kind}: map does not read pages back)")
        return
    data = proc.read(addr, n, "map ADDR")
    if data is None:
        print("bytes     ? (not in RAM: map does not read pages back)")
        return
    src = {"nopte": " (never touched: zeros)" if v.private_anon else " (not in RAM: from the file)",
           "zero": " (the zero page)", "cache": " (page cache)"}.get(pg.kind, "")
    print(f"bytes     {addr:x}: {' '.join(f'{b:02x}' for b in data)}{src}")


# ---------------------------------------------------------------- entry point
def main(k, args):
    proc = Process(k, args.pid, passive=True)
    try:
        objs = find_objects(proc)
        if args.addr is not None:
            return explain(k, proc, objs, parse_addr(args.addr), args)
        if args.elf is not None:
            return elf_view(k, proc, objs, args)
        return vma_view(k, proc, objs, args)
    finally:
        proc.close()
