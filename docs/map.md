# `pmscan map`: one address space in detail

`pmscan map PID` shows every mapping (VMA) of one process. Each row names the ELF object, segment
and sections that live there. It combines `pmap -X`, a debugger's `vmmap` and `readelf` in one
view. Options add the physical memory behind each mapping (`--phys`), the ELF structure of an
object (`--elf`), or a full explanation of a single address (`map PID ADDR`). The words used here
(page, mapping, segment, section, page table) are explained in
[commands.md](commands.md#words-used-in-the-documentation).

- [Usage](#usage)
- [The VMA table (`map PID`)](#the-vma-table-map-pid)
- [Physical extents (`--phys`)](#physical-extents---phys)
- [The ELF view (`--elf [OBJ]`)](#the-elf-view---elf-obj)
- [One address (`map PID ADDR`)](#one-address-map-pid-addr)

## Usage

```
sudo ./pmscan map PID [ADDR] [--phys] [--elf [OBJ]] [-v] [--json]
```

| Argument / option | Effect |
|---|---|
| `PID` | the process to show. On its own, `map PID` prints one line per VMA |
| `ADDR` | explain this one address instead: its VMA, object, section and symbol, the page-table walk level by level, the physical frame and the bytes there. `--phys` and `--elf` are then ignored |
| `--phys` | add the physical memory behind each VMA: runs of physical pages, with page size and flags |
| `--elf` | show the program's ELF structure instead of the VMA table: program and section headers, dynamic entries and hardening (`readelf -lSdW` plus checksec), with run-time addresses |
| `--elf OBJ` | the same for the loaded object `OBJ`. Put `--elf` after the PID |
| `-v` | every section name, every dynamic entry |
| `--json` | one JSON object instead of text |

```sh
sudo ./pmscan map 1772 --phys | less
sudo ./pmscan map 1772 --elf libc.so.6
sudo ./pmscan map 1772 0x7f3a40a29234
```

`map` never brings a page into the process. Pages that are not in RAM are reported as such. It
may read the mapped files for their section headers and symbols, and for the bytes of a file page
that is not in RAM. That can bring those files into the page cache. Kernel addresses are refused.

`map` exits with 0 when it printed its view, and with 2 on an error. When the module had to cut
its response short, the view ends with `incomplete: <why>` and the exit status is 3. Ctrl-C exits
with 130 (129 for `SIGHUP`, 143 for `SIGTERM`). A reader that closes the output early (`| head`)
gives 141.

## The VMA table (`map PID`)

The complete view of `cron`:
```
$ sudo ./pmscan map 5632
process 5632 cron  /usr/sbin/cron   mm ffff88cf0802e200  pgd pa 0x0000000127e0c000   4-level paging, PTI on
54 VMAs · 9.4 MiB virtual · 3.3 MiB resident (file 3.1, anon 0.2, private copies 0.1) · 0.0 MiB swapped

START         END           PERM  SIZE   RSS  SWAP  PRIV  OBJECT                SEGMENT                       SECTIONS (from the file)
5be4574bd000  5be4574c0000  r--p   12K   12K     -     -  cron                  LOAD0 R--                     .note.* .interp .gnu.* .dynsym .dynstr .rela.*
5be4574c0000  5be4574c8000  r-xp   32K   32K     -     -  cron                  LOAD1 R-X                     .init .plt .plt.* .text .fini
5be4574c8000  5be4574ca000  r--p    8K    8K     -     -  cron                  LOAD2 R--                     .rodata .eh_frame_hdr .eh_frame .note.*
5be4574ca000  5be4574cb000  r--p    4K    4K     -    4K  cron                  LOAD3 RW- (RELRO)             .init_array .fini_array .data.rel.ro .dynamic .got
5be4574cb000  5be4574cc000  rw-p    4K    4K     -    4K  cron                  LOAD3 RW-                     .data .bss
5be45862f000  5be458650000  rw-p  132K   76K     -     -  [heap]
73228c200000  73228c777000  r--p  5.5M  412K     -     -  locale-archive
73228c954000  73228c957000  r--p   12K   12K     -     -  libpcre2-8.so.0       LOAD0 R--                     .note.gnu.build-id .gnu.* .dynsym .dynstr .rela.*
73228c957000  73228c9d3000  r-xp  496K   64K     -     -  libpcre2-8.so.0       LOAD1 R-X                     .init .plt .plt.* .text .fini
73228c9d3000  73228c9fe000  r--p  172K   56K     -     -  libpcre2-8.so.0       LOAD2 R--                     .rodata .eh_frame_hdr .eh_frame .note.*
73228c9fe000  73228c9ff000  r--p    4K    4K     -    4K  libpcre2-8.so.0       LOAD3 RW- (RELRO)             .init_array .fini_array .data.rel.ro .dynamic .got .got.plt
73228c9ff000  73228ca00000  rw-p    4K    4K     -    4K  libpcre2-8.so.0       LOAD3 RW-                     .got.plt .data .bss
73228ca00000  73228ca28000  r--p  160K  160K     -     -  libc.so.6             LOAD0 R--                     .note.gnu.build-id .hash .gnu.* .dynsym .dynstr .rela.* .relr.dyn
73228ca28000  73228cbc0000  r-xp  1.6M  1.5M     -     -  libc.so.6             LOAD1 R-X                     .plt .plt.* .text
73228cbc0000  73228cc0e000  r--p  312K  248K     -     -  libc.so.6             LOAD2 R--                     .rodata .stapsdt.base rodata.cst32 .interp .eh_frame_hdr .eh_frame .gcc_except_table .note.*
73228cc0e000  73228cc12000  r--p   16K   16K     -   16K  libc.so.6             LOAD3 RW- (RELRO)             .tdata .tbss .init_array .data.rel.ro .dynamic .got
73228cc12000  73228cc14000  rw-p    8K    8K     -    8K  libc.so.6             LOAD3 RW-                     .data .bss
73228cc14000  73228cc21000  rw-p   52K   24K     -     -
73228cca7000  73228ccaa000  rw-p   12K    8K     -     -
73228ccaa000  73228ccac000  r--p    8K    8K     -     -  libcap-ng.so.0        LOAD0 R--                     .note.gnu.build-id .gnu.* .dynsym .dynstr .rela.*
73228ccac000  73228ccaf000  r-xp   12K   12K     -     -  libcap-ng.so.0        LOAD1 R-X                     .init .plt .plt.* .text .fini
73228ccaf000  73228ccb0000  r--p    4K    4K     -     -  libcap-ng.so.0        LOAD2 R--                     .rodata .eh_frame_hdr .eh_frame .note.*
73228ccb0000  73228ccb1000  r--p    4K    4K     -    4K  libcap-ng.so.0        LOAD3 RW- (RELRO)             .tdata .init_array .fini_array .dynamic .got
73228ccb1000  73228ccb2000  rw-p    4K    4K     -    4K  libcap-ng.so.0        LOAD3 RW-                     .data .bss
73228ccb2000  73228ccb4000  rw-p    8K    8K     -     -
73228ccb4000  73228ccb7000  r--p   12K   12K     -     -  libaudit.so.1         LOAD0 R--                     .note.gnu.build-id .gnu.* .dynsym .dynstr .rela.*
73228ccb7000  73228ccc4000  r-xp   52K   52K     -     -  libaudit.so.1         LOAD1 R-X                     .init .plt .plt.* .text .fini
73228ccc4000  73228ccde000  r--p  104K   56K     -     -  libaudit.so.1         LOAD2 R--                     .rodata .eh_frame_hdr .eh_frame .note.*
73228ccde000  73228ccdf000  r--p    4K    4K     -    4K  libaudit.so.1         LOAD3 RW- (RELRO)             .init_array .fini_array .data.rel.ro .dynamic .got
73228ccdf000  73228cce0000  rw-p    4K    4K     -    4K  libaudit.so.1         LOAD3 RW-                     .data .bss
73228cce0000  73228ccec000  rw-p   48K     -     -     -
73228ccec000  73228ccf3000  r--p   28K   28K     -     -  libselinux.so.1       LOAD0 R--                     .note.gnu.build-id .gnu.* .dynsym .dynstr .rela.*
73228ccf3000  73228cd14000  r-xp  132K   64K     -     -  libselinux.so.1       LOAD1 R-X                     .init .plt .plt.* .text .fini
73228cd14000  73228cd1b000  r--p   28K   28K     -     -  libselinux.so.1       LOAD2 R--                     .rodata .eh_frame_hdr .eh_frame .note.*
73228cd1b000  73228cd1c000  r--p    4K    4K     -    4K  libselinux.so.1       LOAD3 RW- (RELRO)             .tdata .tbss .init_array .fini_array .data.rel.ro .dynamic .got
73228cd1c000  73228cd1d000  rw-p    4K    4K     -    4K  libselinux.so.1       LOAD3 RW-                     .data .bss
73228cd1d000  73228cd1f000  rw-p    8K     -     -     -
73228cd1f000  73228cd22000  r--p   12K   12K     -     -  libpam.so.0           LOAD0 R--                     .note.gnu.build-id .gnu.* .dynsym .dynstr .rela.*
73228cd22000  73228cd2c000  r-xp   40K   40K     -     -  libpam.so.0           LOAD1 R-X                     .init .plt .plt.* .text .fini
73228cd2c000  73228cd2f000  r--p   12K   12K     -     -  libpam.so.0           LOAD2 R--                     .rodata .eh_frame_hdr .eh_frame .note.*
73228cd2f000  73228cd30000  r--p    4K    4K     -    4K  libpam.so.0           LOAD3 RW- (RELRO)             .init_array .fini_array .data.rel.ro .dynamic .got
73228cd30000  73228cd31000  rw-p    4K    4K     -    4K  libpam.so.0           LOAD3 RW-                     .data .bss
73228cd44000  73228cd4b000  r--s   28K   28K     -     -  gconv-modules.cache
73228cd4b000  73228cd4d000  rw-p    8K    8K     -     -
73228cd4d000  73228cd51000  r--p   16K     -     -     -  [vvar]                (kernel data, not RAM pages)
73228cd51000  73228cd53000  r--p    8K     -     -     -  [vvar_vclock]         (kernel data, not RAM pages)
73228cd53000  73228cd55000  r-xp    8K    8K     -     -  [vdso]                (kernel ELF object)
73228cd55000  73228cd56000  r--p    4K    4K     -     -  ld-linux-x86-64.so.2  LOAD0 R--                     .note.gnu.build-id .hash .gnu.* .dynsym .dynstr .rela.dyn .relr.dyn
73228cd56000  73228cd85000  r-xp  188K  188K     -     -  ld-linux-x86-64.so.2  LOAD1 R-X                     .text
73228cd85000  73228cd90000  r--p   44K   44K     -     -  ld-linux-x86-64.so.2  LOAD2 R--                     .rodata .stapsdt.base .eh_frame_hdr .eh_frame .note.gnu.property
73228cd90000  73228cd92000  r--p    8K    8K     -    8K  ld-linux-x86-64.so.2  LOAD3 RW- (RELRO)             .data.rel.ro .dynamic .got
73228cd92000  73228cd93000  rw-p    4K    4K     -    4K  ld-linux-x86-64.so.2  LOAD3 RW-                     .data .bss
73228cd93000  73228cd94000  rw-p    4K    4K     -     -
7ffdce8aa000  7ffdce8cb000  rw-p  132K   40K     -     -  [stack]
```

### Header rows

| Row | Meaning |
|---|---|
| `process` | the PID, `comm` and executable; `mm`: the kernel address of the process's `mm_struct`; `pgd pa`: the physical address of its top-level page table; the paging mode |
| totals | the number of VMAs; `virtual`: the size of everything mapped; `resident`: what is in RAM, split into `file` (file pages still identical to the file), `anon` (anonymous memory) and `private copies` (file pages the process wrote to); `swapped`: what is in swap |

### Columns

The table has one row per VMA, in address order, as in `/proc/PID/maps`.

| Column | Meaning |
|---|---|
| `START` `END` | the VMA's virtual address range (`END` is the first address after it) |
| `PERM` | `r` read, `w` write, `x` execute, then `p` private or `s` shared, as in `/proc/PID/maps` |
| `SIZE` | the virtual size of the VMA |
| `RSS` | how much of it is in RAM, counted from the page tables (`-`: none) |
| `SWAP` | how much of it is in swap |
| `PRIV` | *private copies*: pages of a **file** mapping that the process wrote to, so they no longer match the file. This is normal in data segments, because the loader writes addresses there. In code it means the code was changed. Always `-` for anonymous memory, which is private anyway |
| `OBJECT` | the ELF object the VMA belongs to (its `DT_SONAME` or file name); the file name for other files; the kernel's names `[heap]`, `[stack]`, `[vdso]`, `[vvar]`; empty for unnamed anonymous memory |
| `SEGMENT` | the object's `PT_LOAD` segments in this VMA. `LOAD1 R-X` is the second loadable segment, readable and executable. `(RELRO)` marks the part the loader makes read-only after start-up, which is why a `RW-` segment can show `r--p`. Other values describe what is there: `(kernel data, not RAM pages)`, `(kernel ELF object)`, `(uprobe breakpoint slots, kernel-owned)` for `[uprobes]`, `(executable anonymous)`, `(shared anonymous)` or `(shared anonymous), executable`, `(executable, outside any object)`, `(between segments)`, `(header not readable)` |
| `SECTIONS` | the object's sections that lie in this VMA, from the file's section headers (the kernel never loads those). Similar names are grouped (`.note.*`, `.rela.*`); `-v` lists them all. `(no section headers in the file)`, or `(no section headers in memory)` when the headers were read from memory |

### What to look for

- **`PRIV` on an `R-X` row:** something wrote to code. `pmscan libs` (check M1) compares those pages
  with the file and shows the difference.
- **`(executable anonymous)`:** code that comes from no file. It is either from a JIT compiler or
  injected. `pmscan libs` (checks C1 and C4) tells the two apart; see
  [code-outside-libraries.md](code-outside-libraries.md).
- **`(executable, outside any object)`:** an executable mapping of a file that is not a loaded
  library (check C2).
- **`rwxp`:** memory that is writable and executable at once.

## Physical extents (`--phys`)

`--phys` adds the virtual-to-physical *extents* under each VMA. An extent is a run of pages that
are next to each other both in virtual and in physical memory, and share the same attributes.
Pages the process never touched have no page-table entry and are not listed. A hugetlb VMA prints
`(hugetlb VMA: not walked)`. The extents have a header row of their own, printed once, under the
header row of the VMAs.

Even for `sleep` the view is long (1,321 lines: one or more extent rows for each run of
physical pages), so here are its first 14 lines:
```
$ sudo ./pmscan map 20991 --phys | head -n 14
process 20991 sleep  /usr/lib/cargo/bin/coreutils/sleep   mm ffff88cf0e90c600  pgd pa 0x00000002ff6ec000   4-level paging, PTI on
55 VMAs · 17.2 MiB virtual · 7.8 MiB resident (file 6.6, anon 0.2, private copies 1.1) · 0.0 MiB swapped

START         END           PERM  SIZE   RSS  SWAP  PRIV  OBJECT                SEGMENT                       SECTIONS (from the file)
    EXTENT (virtual)          -> BACKED BY                     COUNT x SIZE KIND  FLAGS      SOURCE
6407a4cb9000  6407a4dad000  r--p  976K  976K     -     -  sleep                 LOAD0 R--                     .note.gnu.build-id .interp .gnu.* .dynsym .dynstr .rela.*
    6407a4cb9000-6407a4cba000 -> pa 000114801000-000114802000       1 x 4K  pte   -A-------  file
    6407a4cba000-6407a4cbb000 -> pa 0001103ce000-0001103cf000       1 x 4K  pte   -A-------  file
    6407a4cbb000-6407a4cbc000 -> pa 00042e3d7000-00042e3d8000       1 x 4K  pte   -A-------  file
    6407a4cbc000-6407a4cbd000 -> pa 0001147ed000-0001147ee000       1 x 4K  pte   -A-------  file
    6407a4cbd000-6407a4cd1000 -> pa 000119f64000-000119f78000      20 x 4K  pte   -A-------  file
    6407a4cd1000-6407a4cd2000 -> pa 000117a87000-000117a88000       1 x 4K  pte   -A-------  file
    6407a4cd2000-6407a4cd3000 -> pa 00011210a000-00011210b000       1 x 4K  pte   -A-------  file
    6407a4cd3000-6407a4cd5000 -> pa 000119fa0000-000119fa2000       2 x 4K  pte   -A-------  file
```

| Column | Meaning |
|---|---|
| `EXTENT (virtual)` | the virtual range of the extent |
| `-> BACKED BY` | the physical range behind it (`pa START-END`); `swap:TYPE:OFFSET` instead for swapped pages; `-` when there is no frame (a guard marker or another entry with no page) |
| `COUNT x SIZE` | the number of page-table entries and what each maps: `4K`, or `2M` or `1G` for a huge-page entry, present or not (a huge page being moved is `1 x 2M migr`). A huge-page entry only partly inside the VMA (left across a split of the VMA) counts as one, and the range shows only the part inside. A bad upper-level entry is counted in 4K pages |
| `KIND` | `pte` normal page · `pmd` 2 MiB huge page · `pud` 1 GiB huge page · `swap` swapped out · `migr` being moved by the kernel · `devp` device memory · `hwpoison` a memory error · `marker`, `other` |
| `FLAGS` | nine positions, `-` when off: `W` writable · `A` accessed · `D` dirty (written since loaded) · `X` executable · `S` special (no normal page behind it) · `Z` the shared zero page (or the huge zero page, also behind a DAX file hole) · `s` soft-dirty · `n` NUMA hint (temporarily inaccessible) · `i` I/O or raw-PFN mapping |
| `SOURCE` | `file` the file's page-cache page · `anon` a private page · `zero` the shared zero page · `file+anon` the VMA has both, and the extent does not say which |

## The ELF view (`--elf [OBJ]`)

`--elf` shows the program's ELF structure with run-time addresses: `readelf -lSdW` plus checksec.
`--elf OBJ` does the same for a loaded library. Name it by its file name (`libc.so.6`), soname or
path, or by any address inside it ([`OBJ`](commands.md#values)).

The complete ELF view of `cron`:
```
$ sudo ./pmscan map 5632 --elf
ELF view of cron   /usr/sbin/cron   (headers from the file; .dynamic from memory)
header    ELF64 LSB  DYN (PIE or shared object)  x86-64  entry 0x4d40 (run time 5be4574c1d40)  load bias 0x5be4574bd000
          14 program headers at 0x40 · 32 section headers at 0xe300 · build id cd3b531606cb5dc3e79f2ffc43fa017c81131d94
hardening PIE yes · RELRO full · BIND_NOW yes · NX stack · canary yes · FORTIFY yes · CET IBT+SHSTK

Program headers
  NR  TYPE          OFFSET  VADDR   RUN TIME      FILESZ  MEMSZ   FLAGS  ALIGN   VMAS
   0  PHDR          0x40    0x40    5be4574bd040  0x310   0x310   R--    0x8
   1  INTERP        0x3a4   0x3a4   5be4574bd3a4  0x1c    0x1c    R--    0x1
   2  LOAD          0x0     0x0     5be4574bd000  0x2888  0x2888  R--    0x1000  5be4574bd000-5be4574c0000 r--p
   3  LOAD          0x3000  0x3000  5be4574c0000  0x7885  0x7885  R-X    0x1000  5be4574c0000-5be4574c8000 r-xp
   4  LOAD          0xb000  0xb000  5be4574c8000  0x1d3c  0x1d3c  R--    0x1000  5be4574c8000-5be4574ca000 r--p
   5  LOAD          0xd950  0xd950  5be4574ca950  0x7f8   0x15e8  RW-    0x1000  5be4574ca000-5be4574cb000 r--p, 5be4574cb000-5be4574cc000 rw-p
   6  DYNAMIC       0xd9b0  0xd9b0  5be4574ca9b0  0x210   0x210   RW-    0x8
   7  NOTE          0x350   0x350   5be4574bd350  0x30    0x30    R--    0x8
   8  NOTE          0x380   0x380   5be4574bd380  0x24    0x24    R--    0x4
   9  NOTE          0xccac  0xccac  5be4574c9cac  0x90    0x90    R--    0x4
  10  GNU_PROPERTY  0x350   0x350   5be4574bd350  0x30    0x30    R--    0x8
  11  GNU_EH_FRAME  0xc594  0xc594  5be4574c9594  0x124   0x124   R--    0x4
  12  GNU_STACK     0x0     0x0     5be4574bd000  0x0     0x0     RW-    0x10
  13  GNU_RELRO     0xd950  0xd950  5be4574ca950  0x6b0   0x6b0   R--    0x1

Section to segment mapping
  NR TYPE         SECTIONS
   1 INTERP       .interp
   2 LOAD         .note.gnu.property .note.gnu.build-id .interp .gnu.hash .dynsym .dynstr .gnu.version .gnu.version_r .rela.dyn .rela.plt
   3 LOAD         .init .plt .plt.got .plt.sec .text .fini
   4 LOAD         .rodata .eh_frame_hdr .eh_frame .note.ABI-tag .note.package
   5 LOAD         .init_array .fini_array .data.rel.ro .dynamic .got .data .bss
   6 DYNAMIC      .dynamic
   7 NOTE         .note.gnu.property
   8 NOTE         .note.gnu.build-id
   9 NOTE         .note.ABI-tag .note.package
  10 GNU_PROPERTY .note.gnu.property
  11 GNU_EH_FRAME .eh_frame_hdr
  13 GNU_RELRO    .init_array .fini_array .data.rel.ro .dynamic .got

Section headers (from the file)
  NR  NAME                TYPE        RUN TIME      OFFSET  SIZE    FLAGS  RESIDENT
   1  .note.gnu.property  NOTE        5be4574bd350  0x350   0x30    A      100%
   2  .note.gnu.build-id  NOTE        5be4574bd380  0x380   0x24    A      100%
   3  .interp             PROGBITS    5be4574bd3a4  0x3a4   0x1c    A      100%
   4  .gnu.hash           GNU_HASH    5be4574bd3c0  0x3c0   0x38    A      100%
   5  .dynsym             DYNSYM      5be4574bd3f8  0x3f8   0xca8   A      100%
   6  .dynstr             STRTAB      5be4574be0a0  0x10a0  0x5ac   A      100%
   7  .gnu.version        VERSYM      5be4574be64c  0x164c  0x10e   A      100%
   8  .gnu.version_r      VERNEED     5be4574be760  0x1760  0xc0    A      100%
   9  .rela.dyn           RELA        5be4574be820  0x1820  0x4b0   A      100%
  10  .rela.plt           RELA        5be4574becd0  0x1cd0  0xbb8   AI     100%
  11  .init               PROGBITS    5be4574c0000  0x3000  0x1b    AX     100%
  12  .plt                PROGBITS    5be4574c0020  0x3020  0x7e0   AX     100%
  13  .plt.got            PROGBITS    5be4574c0800  0x3800  0x10    AX     100%
  14  .plt.sec            PROGBITS    5be4574c0810  0x3810  0x7d0   AX     100%
  15  .text               PROGBITS    5be4574c0fe0  0x3fe0  0x6898  AX     100%
  16  .fini               PROGBITS    5be4574c7878  0xa878  0xd     AX     100%
  17  .rodata             PROGBITS    5be4574c8000  0xb000  0x1594  A      100%
  18  .eh_frame_hdr       PROGBITS    5be4574c9594  0xc594  0x124   A      100%
  19  .eh_frame           PROGBITS    5be4574c96b8  0xc6b8  0x5f4   A      100%
  20  .note.ABI-tag       NOTE        5be4574c9cac  0xccac  0x20    A      100%
  21  .note.package       NOTE        5be4574c9ccc  0xcccc  0x70    A      100%
  22  .init_array         INIT_ARRAY  5be4574ca950  0xd950  0x8     WA     100%
  23  .fini_array         FINI_ARRAY  5be4574ca958  0xd958  0x8     WA     100%
  24  .data.rel.ro        PROGBITS    5be4574ca960  0xd960  0x50    WA     100%
  25  .dynamic            DYNAMIC     5be4574ca9b0  0xd9b0  0x210   WA     100%
  26  .got                PROGBITS    5be4574cabc0  0xdbc0  0x428   WA     100%
  27  .data               PROGBITS    5be4574cb000  0xe000  0x148   WA     100%
  28  .bss                NOBITS      5be4574cb160  0xe148  0xdd8   WA     100%
  29  .gnu_debugaltlink   PROGBITS    -             0xe148  0x44
  30  .gnu_debuglink      PROGBITS    -             0xe18c  0x34
  31  .shstrtab           STRTAB      -             0xe1c0  0x13d

Dynamic section (from memory)
  TAG              VALUE
  NEEDED           libpam.so.0
  NEEDED           libselinux.so.1
  NEEDED           libc.so.6
  FLAGS            BIND_NOW
  FLAGS_1          NOW PIE
  (23 more entries with -v)
```

| Part | Meaning |
|---|---|
| first line | the object, its path, and where the headers were read from: `the file` (the usual case), `memory` (the vDSO), `memory (the file could not be opened)`, or `memory (the file was not read: REASON)`. The reasons are listed below this table. `.dynamic` is always read from memory |
| `header` | class (`ELF64`), byte order (`LSB`), type (`DYN` = PIE or shared library, `EXEC` = fixed-address executable) and machine; `entry`: the entry point in the file and at run time; `load bias`: how far the object was moved from its link-time addresses |
| second header line | the number and file position of the program and section headers; the build ID |
| `hardening` | `PIE` loaded at a random address (`DSO` for a library) · `RELRO` full/partial/no: how much loader data is made read-only after start-up · `BIND_NOW` all symbols resolved at start · `NX stack` the stack is not executable · `canary` stack-smashing protection · `FORTIFY` checked string and memory functions (`*_chk`) · `CET` Intel control-flow protection (`IBT` indirect branches, `SHSTK` shadow stack) |
| `Program headers` | one row per program header: `NR`, `TYPE` (`LOAD` = mapped into memory, `DYNAMIC`, `INTERP`, `NOTE`, `TLS`, `GNU_RELRO`, …), `OFFSET` in the file, `VADDR` (link-time address), `RUN TIME` (address in this process), `FILESZ` (bytes from the file), `MEMSZ` (bytes in memory; the difference is zero-filled, as for `.bss`), `FLAGS` (`R W X`), `ALIGN`, and `VMAS`: the VMAs that map a `LOAD` segment |
| `Section to segment mapping` | one row per program header that holds sections: `NR` and `TYPE` of the program header, and the `SECTIONS` inside it |
| `Section headers` | one row per section: `NR`, `NAME`, `TYPE`, `RUN TIME` address (`-` when not loaded), `OFFSET` and `SIZE` in the file, `FLAGS` (`W` writable · `A` loaded into memory · `X` executable · `M` mergeable · `S` strings · `I` info link · `L` link order · `G` group · `T` thread-local), and `RESIDENT`: the share of its pages now in RAM |
| `Dynamic section` | the loader's entries as found in memory, one row per entry: its `TAG` and `VALUE`: `NEEDED` libraries, `SONAME`, `RUNPATH`/`RPATH`, and `FLAGS`/`FLAGS_1` decoded. `-v` shows every entry. For an object the loader did not lay out, the section says `not mapped as the headers lay it out`. When its page is not in RAM, it says `not readable (REASON; map does not read it back)` |

The file is not read (`memory (the file was not read: REASON)`) in these cases:
- the 2 GiB of data that pmscan copies from object files and memory images for one process are
  used up, or the file alone is larger than 2 GiB;
- the file is in shared memory and part of it is not in RAM (`map` does not read it back in);
- reading it failed.

A `note  not read: ...` line follows the first line when the memory image did not fit in the copy
budget either. Only the object's header is then known. In JSON, `source` is `file` or `memory`,
`not_read` holds the REASON and `skipped` the note's text (each `null` otherwise).

## One address (`map PID ADDR`)

`map PID ADDR` explains one address, given in hex with or without `0x`. It names the VMA, object,
section and symbol the address belongs to. Then it shows the page-table walk level by level, the
physical frame, and the bytes there. Here is an address in `cron`'s libc, inside
`__libc_start_main`:
```
$ sudo ./pmscan map 5632 73228ca2a714
address   73228ca2a714  in VMA 73228ca28000-73228cbc0000 r-xp  /usr/lib/x86_64-linux-gnu/libc.so.6 + file offset 0x2a714
object    libc.so.6  LOAD1 R-X  section .text + 0x1f54   symbol __libc_start_main+0x84 (.dynsym)
walk      mm->pgd pa 0x0000000127e0c000, 4 levels, PTI: user copy of the PGD at pa 0x0000000127e0d000
  LEVEL[INDEX]  ENTRY AT               VALUE               NEXT TABLE             FLAGS
  PGD[0x0e6]    pa 0x0000000127e0c730  0x8000000127c8f067  PUD at pa 0x127c8f000  P W U A D NX (NX: kernel copy only)
  PUD[0x08a]    pa 0x0000000127c8f450  0x00000001285a0067  PMD at pa 0x1285a0000  P W U A D
  PMD[0x065]    pa 0x00000001285a0328  0x0000000135c4c067  PTE at pa 0x135c4c000  P W U A D
  PTE[0x02a]    pa 0x0000000135c4c150  0x00000001189cb025  -                      P U A, executable
frame     pa 0x00000001189cb714 · page-cache page 42 of the VMA's file · mapcount 154 · refcount 155 (pmscan's pin not counted)
bytes     73228ca2a714: 68 fe ff ff 4c 8b 35 79 78 1e 00 4d 8b 3e 49 8b
```

| Row | Meaning |
|---|---|
| `address` | the address, the VMA that contains it with its permissions, and where that is: `FILE + file offset` for a file mapping; `[name] + offset` for named anonymous memory (`[heap]`, `[stack]`, `[anon:...]`); `anonymous + offset` for unnamed anonymous memory; `NAME + offset (shared anonymous memory)` for shared anonymous memory and SysV shared memory. An address outside every VMA shows `is in no VMA`, with the gap and its neighbours (after the last VMA, the gap runs to the end of the user address space) |
| `object` | the ELF object, its segment, the section and the offset into it, and the nearest symbol before the address, with the table it came from (`.dynsym` exported symbols, `.symtab` the full symbol table) |
| `walk` | the physical address of the top-level page table (`mm->pgd`) and the number of levels. With PTI, also the user copy of that table, which the CPU uses while the process runs |
| `LEVEL[INDEX]` … `FLAGS` | the table under `walk`, one row per page-table level. `LEVEL[INDEX]`: the level (`PGD`, `PUD`, `PMD`, `PTE`) and the index into its table, taken from 9 bits of the address ([the four levels](#the-four-levels-of-the-page-table)). `ENTRY AT`: the physical address of the entry. `VALUE`: its raw 64-bit value. `NEXT TABLE`: the level and physical address of the table it points to (`-` on the last level). `FLAGS`: every bit that is set; the letters are listed below this table. With 5-level paging, a `P4D` row is added |
| `leaf` | shown when there is no normal page: no entry (never touched, or dropped and re-read from the file on the next access), swapped out (with swap type and offset), a 2 MiB or 1 GiB huge page, or another kind of entry (`migration`, `device`, `hwpoison`, `marker`, `bad`, `other`) |
| `frame` | the physical page: its address; what it is (`page-cache page N of the VMA's file`, an anonymous page, the zero page, a kernel page such as the vDSO or one a driver inserted, like an `io_uring` or packet ring, …); `mapcount` (how many page tables map it; shared library code is mapped by many processes); and `refcount` (the references held on it) |
| `bytes` | the 16 bytes at the address (up to the end of the page), with their source when it is not the process's own page: `(page cache)`, `(never touched: zeros)`, … |

**The `FLAGS` of a page-table entry:** `P` present · `W` writable · `U` user-accessible ·
`PWT`/`PCD` cache control · `A` accessed · `D` dirty · `PS` huge page (the walk ends here) · `G`
global · `NX` not executable · `PROTNONE` (PMD and PTE, with `P` clear) a page made inaccessible
on purpose. An entry that is not present for another reason shows `notpresent`. A huge-page entry
that the kernel is splitting is decoded and marked `invalidated`. On the last row, `executable` or
`not executable` sums up `NX`.

### The four levels of the page table

A program never sees physical memory. It uses virtual addresses, and the CPU translates each one
into a physical address. The CPU does this with the process's **page table**. The page table is
not one big list. It is a tree of small tables, four levels deep, like a postal address: country,
city, street, then house.

Every table in the tree is one 4 KiB page that holds 512 entries of 8 bytes each. To pick one of
512 entries, the CPU needs 9 bits of the address. So a 48-bit user address is cut into five parts:

| Level | Full name | Bits of the address | One entry covers |
|---|---|---|---|
| `PGD` | page global directory | 47–39 | 512 GiB |
| `PUD` | page upper directory | 38–30 | 1 GiB |
| `PMD` | page middle directory | 29–21 | 2 MiB |
| `PTE` | page table entry | 20–12 | 4 KiB, one page |
| offset | the byte inside the page | 11–0 | 1 byte |

The walk goes from the top level down. At each level, the CPU takes that level's 9 bits as an
index, reads the entry at that index, and follows it to the table of the next level. The `PTE`
entry points to the physical page itself. The offset then picks the byte inside that page.

Here is the walk of the example above, for address `73228ca2a714`:
1. `walk` says the top table, the `PGD`, is at physical address `0x127e0c000`.
2. Bits 47–39 of the address are `0x0e6`. Entry `0x0e6` of the `PGD` is at
   `0x127e0c000 + 0x0e6 × 8 = 0x127e0c730`, as `ENTRY AT` shows. It points to the `PUD` table at
   `0x127c8f000`.
3. Bits 38–30 are `0x08a`. That entry of the `PUD` points to the `PMD` table at `0x1285a0000`.
4. Bits 29–21 are `0x065`. That entry of the `PMD` points to the `PTE` table at `0x135c4c000`.
5. Bits 20–12 are `0x02a`. That entry of the `PTE` table points to the physical page at
   `0x1189cb000`.
6. Bits 11–0 are `0x714`. So the byte is at `0x1189cb000 + 0x714 = 0x1189cb714`, which is the
   address on the `frame` row.

The walk can end early. A `PMD` entry with the `PS` flag maps a 2 MiB huge page directly, and a
`PUD` entry with `PS` maps a 1 GiB one. Then the low 21 or 30 bits are the offset, and the rows
below are not printed. An entry without the `P` flag also ends the walk, and the `leaf` row says
why.

On a machine with 5-level paging, addresses have 57 bits. A fifth level, `P4D` (page 4th-level
directory), sits between `PGD` and `PUD`, and the walk has one more row. The `pmscan map` header
row and the `walk` row say which paging mode the machine uses.
