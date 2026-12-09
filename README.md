# pmscan

**Pull the code a process is really running straight out of its memory, and take it apart
yourself.**

The file on disk is not always what runs. The file may have been deleted after the program
started. It may have been replaced by an update, patched in memory, or unpacked while running.
Some programs have no file at all: they run from a memfd, a file that lives only in memory.

`pmscan extract PID` rebuilds the executable from the process's RAM, byte for byte. It reads the
memory through a small kernel module, not through ptrace, and it never changes the process. Only
two things can pull pages back into RAM: the checks, for the pages they need (turn this off with
`--passive`), and `extract --swapin`, when you ask for it. The result is a set of files that
standard tools can open:

```sh
sudo ./pmscan extract 4711          # -> pmscan_output/sleep.4711/
```

| File | What it is | Use it for |
|---|---|---|
| `sleep.elf` | the program as found in memory, with clean headers | Ghidra, IDA, objdump, or [REA](https://github.com/morluto/rea) with an AI agent: turn it into C-like pseudocode |
| `sleep.mem` | the exact bytes that were in RAM | evidence: hash it, keep it, compare it with the file on disk |
| `sleep.run` | a copy you can run | run it, debug it, trace it (in a VM or sandbox if the checks found something or `extract` printed `run  !`) |
| `sleep.map`, `libs.txt`, `manifest.txt` | where every byte came from, what the checks found, hashes | knowing which parts were missing, changed or injected |

In the same pass, `extract` checks the process for code that was loaded, changed or hidden in an
unusual way, and tells you where it is: a patched function, a hijacked library call, code with no
file behind it. From there, you take over with your own tools
([how](#reverse-engineer-an-extracted-program)).

pmscan has four commands. `extract` is the main one. The other three help you decide what to
extract and understand what you see:

| Command | Question it answers |
|---|---|
| [`pmscan extract PID`](docs/extract.md) | **What exactly is this process running? Rebuild its executable from memory, for analysis.** |
| [`pmscan libs PID`](docs/libs.md) | Which code is loaded in this process, why, and was any of it changed or hidden? |
| [`pmscan map PID`](docs/map.md) | What is mapped where in this process, down to the physical page? |
| [`pmscan ps`](docs/ps.md) | Which processes are there, how much memory do they use, and does any of them look odd? |

pmscan reads the kernel's own data structures instead of trusting `/proc`. Each check compares two
views that should agree: the kernel and the loader, memory and the file on disk, `/proc` and the
kernel's lists. If someone faked one view, it stands out. pmscan is a forensic and educational tool
for Linux on x86-64. It was built and tested on Ubuntu with kernel `7.0.0-48-generic`.

> **Warning:** pmscan loads code into the running kernel. A bug in a kernel module can freeze or
> crash the machine. Save your work first, or use a virtual machine. Loading the module marks the
> kernel as tainted until the next reboot.

## Contents
- [Requirements](#requirements)
- [Install](#install)
- [Try it: a first look at one process](#try-it-a-first-look-at-one-process)
- [Reverse-engineer an extracted program](#reverse-engineer-an-extracted-program)
- [Command reference](#command-reference)
- [Unload](#unload)
- [Troubleshooting](#troubleshooting)
- [Documentation](#documentation)
- [Development](#development)
- [Licence](#licence)
- [Author](#author)

---

## Requirements

| You need | Because |
|---|---|
| Linux on x86-64 | the module walks x86-64 page tables |
| A kernel close to `7.0` (tested: Ubuntu `7.0.0-48-generic`) | the module reads kernel structures directly |
| Root access (`sudo`) on the host | only root, outside containers, can open the module's files |
| Module signing not enforced (usually: Secure Boot off) | the module is not signed |
| `gcc`, `make` and the headers of the running kernel | to build the module |
| Python 3.8 or later (standard library only) | to run the `./pmscan` command |

## Install

### Step 1: check that the kernel will accept the module
```sh
cat /sys/module/module/parameters/sig_enforce   # want: N
cat /sys/kernel/security/lockdown               # want: [none] (the active mode is in brackets)
```
If `sig_enforce` is `Y`, the kernel accepts only signed modules. Loading then fails with
`Key was rejected by service`. Kernel lockdown (`integrity` or `confidentiality`) also refuses
unsigned modules, and loading fails with `Operation not permitted`. Secure Boot usually turns on
both. Turn it off, or sign the module yourself with a key you enrol with `mokutil --import`.

### Step 2: install the build tools
On Ubuntu or Debian:
```sh
sudo apt install build-essential linux-headers-$(uname -r) python3
```
Elsewhere, install `gcc`, `make`, Python 3 and the headers of the running kernel (`uname -r`; on
Fedora: `kernel-devel`).

### Step 3: get the source and build the module
```sh
git clone https://github.com/ytan88/pmscan.git
cd pmscan
make
```
This builds the module for the running kernel into `build/pmscan.ko`. You can ignore a line like
`Skipping BTF generation ... unavailability of vmlinux`. Run every later command from this
directory.

### Step 4: load the module
```sh
sudo scripts/load.sh
```
Use `scripts/load.sh` rather than plain `insmod`. The script passes the addresses of two kernel
symbols that the module needs but cannot always find on its own. It uses them as a fallback and
a cross-check ([details](docs/how-it-works.md#module-parameters)), and it unloads any older copy
first. `make load` builds and loads in one step.

### Step 5: check that it works
```sh
sudo cat /proc/pmscan/version      # pmscan 2 protocol 3 kernel=7.0.0-48-generic ...
sudo ./pmscan ps | head -5         # the system summary
```
If either command fails, see [Troubleshooting](#troubleshooting). After a kernel upgrade, rebuild
and reload: `make && sudo scripts/load.sh`.

---

## Try it: a first look at one process

This walkthrough runs each command on `sleep`, a harmless process that stays put, and shows what
to look for. Your PIDs, addresses and library lists will differ. The output below comes from an
Ubuntu machine where `sleep` is part of uutils coreutils. With GNU coreutils it is `/usr/bin/sleep`.

**1. Start a target, and keep its PID.**
```sh
sleep 600 & PID=$!; echo $PID
```

**2. Find it among all processes.** First, the system summary. Look for `nothing hidden`:
```sh
sudo ./pmscan ps | head -5
```
```
pmscan ps  2026-12-08 21:36   kernel 7.0.0-48-generic   4-level paging, PTI on   uptime 26 min
processes  177 (970 threads); 327 kernel threads not listed
memory     RSS 7.0 GiB (anon 3.0, file 3.7, shmem 0.2)   swap 0.0 MiB in 0 processes
found by   task list 177 · MGLRU lists 177 in 244 memcgs · swap list 0        init_mm ok (via kallsyms)
cross-view task list = /proc listing = MGLRU lists: nothing hidden       /etc/ld.so.preload: none
```
`ps` finds processes by walking three kernel lists, and compares what it finds with `/proc`. When
they agree, the `cross-view` line says `nothing hidden`. Then find the `sleep` row, with its
memory use, executable and hints:
```sh
sudo ./pmscan ps | grep -w sleep
```
```
20909 20900 r2                1  7.9M    -   55 sleep           /usr/lib/cargo/bin/coreutils/sleep
```
`grep` keeps only the matching rows, so the header row is gone. The columns are `PID PPID USER THR
RSS SWAP VMAS COMM EXE HINTS` ([ps.md](docs/ps.md#columns)). Yours is the row with the PID that
step 1 printed, here 20909.

**3. See its address space.** The full view has one row per mapping, 55 rows for `sleep`, so
here are its first 13 lines:
```sh
sudo ./pmscan map $PID | head -n 13
```
```
process 20909 sleep  /usr/lib/cargo/bin/coreutils/sleep   mm ffff88cf09720700  pgd pa 0x00000001f7c38000   4-level paging, PTI on
55 VMAs · 17.2 MiB virtual · 7.9 MiB resident (file 6.7, anon 0.2, private copies 1.1) · 0.0 MiB swapped

START         END           PERM  SIZE   RSS  SWAP  PRIV  OBJECT                SEGMENT                       SECTIONS (from the file)
59af649bc000  59af64ab0000  r--p  976K  976K     -     -  sleep                 LOAD0 R--                     .note.gnu.build-id .interp .gnu.* .dynsym .dynstr .rela.*
59af64ab0000  59af64f80000  r-xp  4.8M  2.2M     -     -  sleep                 LOAD1 R-X                     .init .plt .plt.got .text .fini
59af64f80000  59af65392000  r--p  4.1M  776K     -     -  sleep                 LOAD2 R--                     .rodata .debug_gdb_scripts .eh_frame_hdr .eh_frame .gcc_except_table .note.*
59af65392000  59af654f8000  r--p  1.4M  968K     -  968K  sleep                 LOAD3 RW- (RELRO)             .tdata .tbss .init_array .fini_array .data.rel.ro .dynamic .got
59af654f8000  59af654fe000  rw-p   24K   12K     -   12K  sleep                 LOAD3 RW-                     .data .bss
59af654fe000  59af654ff000  rw-p    4K    4K     -     -
59af8afe5000  59af8b006000  rw-p  132K  112K     -     -  [heap]
799eebe00000  799eebe28000  r--p  160K  160K     -     -  libc.so.6             LOAD0 R--                     .note.gnu.build-id .hash .gnu.* .dynsym .dynstr .rela.* .relr.dyn
799eebe28000  799eebfc0000  r-xp  1.6M  1.3M     -     -  libc.so.6             LOAD1 R-X                     .plt .plt.* .text
```
Each row is one mapping, one piece of the process's memory. The row names the ELF object,
segment and sections that live there. `PRIV` counts the pages the process has written to. That is
normal for data (`RW-`, `RELRO`). On an `R-X` code row it would mean the code was changed. To
follow one address down to its physical byte, add the address. For example, the `START` of
libc's `r-xp` row, the last row above:
```sh
sudo ./pmscan map $PID 799eebe28000
```
```
address   799eebe28000  in VMA 799eebe28000-799eebfc0000 r-xp  /usr/lib/x86_64-linux-gnu/libc.so.6 + file offset 0x28000
object    libc.so.6  LOAD1 R-X  section .plt + 0x0   no symbol (+0x28000 in the file's addresses)
walk      mm->pgd pa 0x00000001f7c38000, 4 levels, PTI: user copy of the PGD at pa 0x00000001f7c39000
  LEVEL[INDEX]  ENTRY AT               VALUE               NEXT TABLE             FLAGS
  PGD[0x0f3]    pa 0x00000001f7c38798  0x80000001036b6067  PUD at pa 0x1036b6000  P W U A D NX (NX: kernel copy only)
  PUD[0x07b]    pa 0x00000001036b63d8  0x00000002d2318067  PMD at pa 0x2d2318000  P W U A D
  PMD[0x15f]    pa 0x00000002d2318af8  0x00000002fb66a067  PTE at pa 0x2fb66a000  P W U A D
  PTE[0x028]    pa 0x00000002fb66a140  0x00000001189c9025  -                      P U A, executable
frame     pa 0x00000001189c9000 · page-cache page 40 of the VMA's file · mapcount 152 · refcount 153 (pmscan's pin not counted)
bytes     799eebe28000: ff 35 82 9b 1e 00 ff 25 84 9b 1e 00 0f 1f 40 00
```
The `walk` table follows the page table down its four levels to the physical page on the `frame`
row. [map.md](docs/map.md#the-four-levels-of-the-page-table) explains each level.

**4. Check its loaded code.**
```sh
sudo ./pmscan libs $PID
```
```
Process 20909 (sleep)  /usr/lib/cargo/bin/coreutils/sleep   root /
  found by   task-list walk · MGLRU list · not on swap list        tracer none
  env        21 variables; no LD_* variables        /etc/ld.so.preload: none

Loaded ELF objects (9): kernel view 9 · loader view 9 (1 namespace) · DT_NEEDED closure 7 (+ loader, vDSO)
     KIND    NAME                  ASKED FOR BY     PATH
     exe     sleep                 -                /usr/lib/cargo/bin/coreutils/sleep
     loader  ld-linux-x86-64.so.2  PT_INTERP        /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2
     needed  libc.so.6             sleep            /usr/lib/x86_64-linux-gnu/libc.so.6
     needed  libpcre2-8.so.0       libselinux.so.1  /usr/lib/x86_64-linux-gnu/libpcre2-8.so.0.14.0
     needed  libm.so.6             sleep            /usr/lib/x86_64-linux-gnu/libm.so.6
     needed  libgcc_s.so.1         sleep            /usr/lib/x86_64-linux-gnu/libgcc_s.so.1
     needed  libselinux.so.1       sleep            /usr/lib/x86_64-linux-gnu/libselinux.so.1
     needed  libsystemd.so.0       sleep            /usr/lib/x86_64-linux-gnu/libsystemd.so.0.42.0
     vdso    linux-vdso.so.1       (kernel)         [vdso]

Checks
    ID CHECK          STATUS     SUMMARY
    L1 closure        ok         6 needed, 0 preload
    L2 loader view    ok         8 objects, 1 namespace, names match inodes
    L3 preload        ok         none
    L4 locations      ok
    L5 packages       skipped    (--pkg not given)
    M1 code pages     ok         0 private copies in 1706 resident read-only pages
    M2 GOT/PLT        ok         786 slots in 8 objects (79 lazy)
    M3 constructors   ok         112 entries
    M4 .dynamic       ok         8 objects
    M5 program image  ok
    M6 RELRO data     ok         8 objects
    C1 anon code      ok
    C2 orphan code    ok
    C3 ELF in anon    ok
    C4 threads        ok         1 thread
    P1 tracer         ok         none
Verdict: no findings
```
Each loaded object is listed with the reason it was loaded. Then 16 checks look for code that was
loaded, changed or hidden in an unusual way. (15 run by default: L5 runs only with `--pkg`.) Most
checks compare memory with the files on disk and with the loader's own records. A clean process
ends with `Verdict: no findings` and exit status 0.

**5. See a finding.** Start a second `sleep`, with a library forced in through `LD_PRELOAD`.
glibc's malloc debugger is harmless and present on most glibc systems. On Debian and Ubuntu it is
at the path below. This one line starts the process, keeps its PID in `PID2`, and checks it:
```sh
LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libc_malloc_debug.so.0 sleep 600 & PID2=$!; sudo ./pmscan libs $PID2
```
Bash first prints a line such as `[2] 20939`: the job number and the new PID. Then comes the
report:
```
Process 20939 (sleep)  /usr/lib/cargo/bin/coreutils/sleep   root /
  found by   task-list walk · MGLRU list · not on swap list        tracer none
  env        22 variables; LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libc_malloc_debug.so.0        /etc/ld.so.preload: none

Loaded ELF objects (10): kernel view 10 · loader view 10 (1 namespace) · DT_NEEDED closure 7 (+ loader, vDSO)
     KIND     NAME                    ASKED FOR BY     PATH
     exe      sleep                   -                /usr/lib/cargo/bin/coreutils/sleep
     loader   ld-linux-x86-64.so.2    PT_INTERP        /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2
  !  preload  libc_malloc_debug.so.0  LD_PRELOAD       /usr/lib/x86_64-linux-gnu/libc_malloc_debug.so.0
     needed   libc.so.6               sleep            /usr/lib/x86_64-linux-gnu/libc.so.6
     needed   libpcre2-8.so.0         libselinux.so.1  /usr/lib/x86_64-linux-gnu/libpcre2-8.so.0.14.0
     needed   libm.so.6               sleep            /usr/lib/x86_64-linux-gnu/libm.so.6
     needed   libgcc_s.so.1           sleep            /usr/lib/x86_64-linux-gnu/libgcc_s.so.1
     needed   libselinux.so.1         sleep            /usr/lib/x86_64-linux-gnu/libselinux.so.1
     needed   libsystemd.so.0         sleep            /usr/lib/x86_64-linux-gnu/libsystemd.so.0.42.0
     vdso     linux-vdso.so.1         (kernel)         [vdso]

Checks
    ID CHECK          STATUS     SUMMARY
    L1 closure        ok         6 needed, 1 preload
    L2 loader view    ok         9 objects, 1 namespace, names match inodes
  ! L3 preload        finding    LD_PRELOAD
    L4 locations      ok
    L5 packages       skipped    (--pkg not given)
    M1 code pages     ok         0 private copies in 1708 resident read-only pages
  - M2 GOT/PLT        note       834 slots in 9 objects (79 lazy); 8 interposed
    M3 constructors   ok         116 entries
    M4 .dynamic       ok         9 objects
    M5 program image  ok
    M6 RELRO data     ok         9 objects
    C1 anon code      ok
    C2 orphan code    ok
    C3 ELF in anon    ok
    C4 threads        ok         1 thread
    P1 tracer         ok         none
Findings (1)
  ! L3 /usr/lib/x86_64-linux-gnu/libc_malloc_debug.so.0 is preloaded by
        LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libc_malloc_debug.so.0; loaded as
        libc_malloc_debug.so.0. It is loaded before the program's own libraries and can replace any
        function they call. Harmless uses: stdbuf, fakeroot, valgrind, jemalloc/tcmalloc, MangoHud,
        the Steam overlay, snoopy, and the bindtextdomain.so that snaps built on gnome-platform
        preload.
Notes (1)
  - M2 8 symbols bound to libc_malloc_debug.so.0 (interposition): calloc, free, mallinfo2, malloc,
        malloc_trim, malloc_usable_size, posix_memalign, realloc.
Verdict: 1 finding
```
Compare it with step 4. The `env` row now shows `LD_PRELOAD`, and the preloaded library has a row
of its own. L3 reports the preload as a finding. M2 adds a note, because the preload replaces 8
of libc's functions.

`!` marks a finding: something worth a look. `-` marks a note: something unusual that has a
normal explanation. Each finding also says what is usually behind it. The exit status is now 1.

**6. Rebuild its executable from memory.**
```sh
sudo ./pmscan extract $PID
```
```
sleep  pid 20909  /usr/lib/cargo/bin/coreutils/sleep
  image     pmscan_output/sleep.20909/sleep.mem   11,807,104 bytes   ELF64 DYN x86-64, 4 PT_LOAD, load bias 0x59af649bc000
  from RAM  100.0%: process frames 43.1% (private copies 8.5%), page cache 56.9%
  run       pmscan_output/sleep.20909/sleep.run   runnable; identical to the mapped file
  needs     NAME                  PATH                                            ASKED FOR BY
            libsystemd.so.0       /usr/lib/x86_64-linux-gnu/libsystemd.so.0.42.0  sleep
            libselinux.so.1       /usr/lib/x86_64-linux-gnu/libselinux.so.1       sleep
            libgcc_s.so.1         /usr/lib/x86_64-linux-gnu/libgcc_s.so.1         sleep
            libm.so.6             /usr/lib/x86_64-linux-gnu/libm.so.6             sleep
            libc.so.6             /usr/lib/x86_64-linux-gnu/libc.so.6             sleep
            libpcre2-8.so.0       /usr/lib/x86_64-linux-gnu/libpcre2-8.so.0.14.0  libselinux.so.1
            ld-linux-x86-64.so.2  /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2  PT_INTERP
  also      nothing else loaded
  checks    no findings in 15 checks, skipped L5 (--pkg not given); details in pmscan_output/sleep.20909/libs.txt
  note      /home/r2/projects/pmscan is writable by other users (mode 775, no sticky bit): they can replace or delete this extraction
  note      /home/r2/projects is writable by other users (mode 775, no sticky bit): they can replace or delete this extraction
```
The whole program was rebuilt from RAM, and the runnable copy is identical to the file on disk.
The `needs` table lists the libraries the program needs, and who asked for each one. The two
`note` rows warn that other users can write to folders above the output folder, so they could
replace the files later ([extract.md](docs/extract.md#who-else-could-change-the-files)).
The folder `pmscan_output/sleep.<PID>/` holds the files listed in the [table at the top](#pmscan).
The files belong to you, the user who ran `sudo`, not to root.

**7. Run the copy.** Multi-call programs (uutils coreutils, BusyBox) choose their tool by file
name, so give the copy its original name:
```sh
mkdir -p ~/pmscan-try
cp pmscan_output/sleep.$PID/sleep.run ~/pmscan-try/sleep
~/pmscan-try/sleep 1 && echo "the copy from memory runs"
```
```
the copy from memory runs
```

**8. Clean up** when you are done. If you want to follow the next section with this program, do
that first, because it uses the `pmscan_output` directory.
```sh
kill $PID $PID2                    # the two sleep processes
rm -rf pmscan_output ~/pmscan-try
sudo rmmod pmscan                  # unload the module, when you no longer need it
```

**Where next.** Take the extracted program apart
([next section](#reverse-engineer-an-extracted-program)). Try a process with more going on: your
shell (`sudo ./pmscan libs $$`), a desktop program, or a browser. Each command's page in the
[documentation](#documentation) lists its options and explains how to read its report.

---

## Reverse-engineer an extracted program

`extract` stops at the binary. The analysis is yours. Open `<name>.elf` in the tool you prefer:
`readelf` or `objdump` for a first look, Ghidra or IDA to decompile, or
[REA](https://github.com/morluto/rea), which lets an AI agent such as Claude Code drive Ghidra for
you. Know two facts about the image before you start:
- **Parts that were not in RAM are zeros.** `<name>.map` lists them. Ignore any code found there.
- **pmscan reports run-time addresses.** The program was moved from its link-time addresses by
  the *load bias*, which is in `manifest.txt`. Subtract the load bias to get the addresses that
  readelf and objdump show. For a PIE program, Ghidra adds `0x100000` to those.

For example, with the folder from the walkthrough:
```sh
cd pmscan_output/sleep.$PID
readelf -hlSdW sleep.elf                  # headers, segments, sections
claude                                    # with REA set up, then ask:
```
> Use REA to analyse `sleep.elf`, a memory image extracted by pmscan. `sleep.map` lists the missing
> ranges and `manifest.txt` the load bias. Decompile `main` and explain what the program does.

**The full guide is [docs/reverse-engineering.md](docs/reverse-engineering.md).** It shows how to
download REA, ask Claude to set it up, and ask Claude to turn an extracted file back into source,
with a worked example and safety notes.

---

## Command reference

```
sudo ./pmscan ps      [--hints] [--sort rss|swap|pid|vmas] [--tree] [-l] [--kernel] [--deep] [-v] [--json]
sudo ./pmscan map     PID [ADDR] [--phys] [--elf [OBJ]] [-v] [--json]
sudo ./pmscan libs    PID [--pkg] [--allow FILE] [--passive] [-v] [--json]
sudo ./pmscan extract PID [-o DIR] [--no-run] [--libs | --object OBJ] [--flagged] [--swapin]
                          [--pkg] [--allow FILE] [--passive] [-v] [--json]
```
`[ ]` marks what is optional. `UPPERCASE` is a value you supply: `PID` is a process ID, `ADDR` an
address in hex. `a|b` is a choice. Every command takes `-v` for more detail and `--json` for
machine-readable output. The exit status is:
- 0 when there is nothing to report;
- 1 for findings;
- 2 for an error;
- 3 when some checks could not run or the output is incomplete;
- 130 on Ctrl-C (129 and 143 for `SIGHUP` and `SIGTERM`);
- 141 when the reader closed the output early (`| head`).

[Details](docs/commands.md#exit-status). The command explains itself too. `--help` works without
root and without the module:
```sh
./pmscan --help              # the commands, examples, exit status
./pmscan extract --help      # one command: every argument and option, with examples
```

**Each command has a page of its own** with every option, examples, and a guide to its output:
[extract](docs/extract.md), [libs](docs/libs.md), [map](docs/map.md) and [ps](docs/ps.md).
[docs/commands.md](docs/commands.md) covers what they have in common, and explains the words the
pages use.

---

## Unload
```sh
sudo rmmod pmscan      # or: make unload
```
The kernel stays marked as tainted (`O`, `E`) until the next reboot. `make clean` removes the build.
`make distclean` also removes `./pmscan_output/`.

## Troubleshooting

| Message | Fix |
|---|---|
| `pmscan: run as root: sudo ./pmscan COMMAND ...` | use `sudo` |
| `pmscan: /proc/pmscan not found: load the module (sudo scripts/load.sh)` | `sudo scripts/load.sh` |
| `insmod: ... Key was rejected by service` | Secure Boot requires signed modules: turn it off, or sign the module |
| `insmod: ... Operation not permitted` | kernel lockdown (Secure Boot) refuses unsigned modules: turn it off, or sign the module |
| `make`: `/lib/modules/.../build: No such file or directory` | `sudo apt install linux-headers-$(uname -r)` |

For the other messages, with their causes and fixes, see
[docs/troubleshooting.md](docs/troubleshooting.md).

## Documentation

| Page | What it explains |
|---|---|
| [docs/commands.md](docs/commands.md) | what every command shares: the words used, the synopsis, values, common options, marks, exit status |
| [docs/extract.md](docs/extract.md) | `pmscan extract`: options, the summary, the output files, the `.map` format, the runnable copy |
| [docs/reverse-engineering.md](docs/reverse-engineering.md) | turning an extracted program back into source with REA and Claude Code |
| [docs/libs.md](docs/libs.md) | `pmscan libs`: options, every check and note, allow rules, the verdict |
| [docs/code-outside-libraries.md](docs/code-outside-libraries.md) | checks C1 to C4 in depth: code without a file, and telling JIT compilers from injected code |
| [docs/map.md](docs/map.md) | `pmscan map`: options, the VMA table, physical extents, the ELF view, the walk of one address |
| [docs/ps.md](docs/ps.md) | `pmscan ps`: options, header rows, columns, hints |
| [docs/how-it-works.md](docs/how-it-works.md) | the module and the command, the `/proc/pmscan` files, module parameters, JSON, limits, source layout, tests |
| [docs/troubleshooting.md](docs/troubleshooting.md) | error messages and their fixes |

## Development

```sh
make              # build/pmscan.ko
make check        # build with W=1 (extra compiler warnings)
make load         # build, then sudo scripts/load.sh
make test         # build the test programs, then run the unit tests (no root needed)
make clean        # remove everything .gitignore lists, except editor files and pmscan_output/
make distclean    # clean, and also remove ./pmscan_output/
```
To build the test programs outside the tree, run `make -C tests B=DIR` and set
`PMSCAN_TEST_BUILD=DIR` for `make unit` (DIR an absolute path; `make clean` leaves it alone).
Without the test programs (in `tests/build/` or in `PMSCAN_TEST_BUILD`), the live tests are skipped
and say so. The other make targets, what the tests cover, and the source layout are described in
[docs/how-it-works.md](docs/how-it-works.md#building-and-testing).

## Licence

pmscan is free software under the [GNU General Public License, version 2 only](LICENSE)
(`GPL-2.0-only`), the licence of the Linux kernel itself. The module must be GPL in any case,
because it uses kernel functions that are exported only to GPL-compatible modules.

## Author

Yiping Tan ([github.com/ytan88](https://github.com/ytan88)). Questions, bug reports and ideas: open
an [issue](https://github.com/ytan88/pmscan/issues).
