# How pmscan works

This page describes how pmscan is designed and why its results can be trusted. It covers its two
parts (the kernel module and the command), the principles behind every result, who may use it,
the kernel files you can read directly, the JSON output, what pmscan cannot see, and how to build
and test it. The words used here (page, page cache, swap, mapping, loader) are explained in
[commands.md](commands.md#words-used-in-the-documentation).

- [Two parts](#two-parts)
- [Principles](#principles)
- [Who can use it](#who-can-use-it)
- [The kernel files](#the-kernel-files)
- [Module parameters](#module-parameters)
- [JSON output](#json-output)
- [Limits](#limits)
- [Source layout](#source-layout)
- [Building and testing](#building-and-testing)

## Two parts

```
   sudo ./pmscan ps | map | libs | extract           (Python 3, lib/pmscan/)
          │   one-line requests, text and binary records
          ▼
   /proc/pmscan/{version,anchors,tasks,lru,swap,xcheck,proc,pmap,vtop,mem}
          │
   pmscan.ko                                          (kernel module, module/)
          │   reads the kernel's own structures
          ▼
   task list · MGLRU lists · swap list · mm_struct · VMAs · page tables · page cache
```

- **The kernel module** (`module/`) gives read-only access to one process at a time, through the
  files in `/proc/pmscan/`. It shows the process's memory map, its page tables, and the bytes of
  each page together with their source: the process's own frame, the page cache, swap, and so on.
  It finds processes by walking the kernel's own lists. It reads memory through physical frames,
  pinning each frame for the read, as the kernel's own fast paths do.
- **The `./pmscan` command** (`lib/pmscan/`, plain Python 3 with no dependencies) parses ELF files,
  follows the dynamic loader's data structures, runs the checks and writes the reports.
  [`lib/pmscan/kernel.py`](../lib/pmscan/kernel.py) is the only code that talks to the module.

The module only collects data and never changes the process. Everything that does not belong in
the kernel (ELF parsing, the loader's `link_map`, symbol lookups and the checks) is done by the
command.

## Principles

- **Look, don't touch.** The module never faults or swaps a page in. Two things do, through
  `/proc/PID/mem`: `extract --swapin`, on request, and the `libs` checks, for any page they need
  that is swapped out, or not in RAM when its file cannot be read. `--passive` turns that off, and
  `map` and `ps --deep` never do it. The memory image that `extract` writes is built only from
  RAM: pages the process never touched come from the page cache, never from disk. The checks and
  `map` do read the mapped files on disk, to compare memory with them. The runnable copy takes
  its writable data from the file when it is not in the page cache. A file in shared memory (a
  memfd, tmpfs or `/dev/shm` file) is an exception, because reading it could swap its pages back
  in. So with `--passive`, and always in `map` and `ps --deep`, pmscan reads it only from its page
  cache, through the module.
- **One program per run.** Every request carries the process's identity: its PID, start time and
  exec counter. If the process execs or exits during the run, `map`, `libs` and `extract` stop
  with exit status 2 instead of mixing two programs (`ps --deep` marks it `gone`). This holds even
  while another process still uses the memory of a process that exited (a child started with
  `vfork()`). A request that arrives while the process is in the middle of an exec waits for the
  exec to finish, as `/proc/PID/maps` does. Then it stops the run in the same way (`exec'd or
  exited during the run`).
- **Compare independent views.** Each check sets two sources against each other: the kernel
  against the loader, memory against the file, `/proc` against the kernel lists. A single faked
  view stands out.
- **Say what was not checked.** A check that cannot run is reported as such, never as "ok". When
  there is no finding, the exit status is then 3.
- **Explain, don't just flag.** Every finding says what was found, where, and what it usually
  means, including the harmless explanations.

## Who can use it

The module can read any process's memory without the usual ptrace checks, so access to it is
tightly limited:
- The files in `/proc/pmscan/` are root-only (mode 0600).
- Opening them also requires `CAP_SYS_ADMIN` in the initial PID namespace, so root inside a
  container cannot use them.
- Every command must therefore run with `sudo`. `extract` writes its files as the user who ran
  `sudo`, with that user's rights, so a directory that user cannot write to is refused. The files
  have mode 0600 (0700 for the runnable copy and the folders), because process memory can hold
  secrets.

Loading the module marks the kernel as tainted (`O` out-of-tree, `E` unsigned) until the next
reboot.

## The kernel files

You can also read the module's files directly. That is a good way to see the kernel structures
behind the commands. All of them require `sudo`.

| File | Content |
|---|---|
| `version` | module and protocol version (protocol 3) |
| `anchors` | the kernel's own memory descriptor (`init_mm`), the one swapper/0 is using (`init_task.active_mm`), the reader's, and the paging mode |
| `tasks`, `lru`, `swap` | one line per process memory descriptor (`mm_struct`), found three ways: the task list, the memory-cgroup MGLRU lists, and the swap list |
| `xcheck` | what each of the three walks found that the others did not |
| `proc`, `pmap`, `vtop`, `mem` | one process: its facts, its VMAs and physical extents, one address's page-table walk, and per-page bytes (binary). `./pmscan` writes a one-line request to them. `proc` and `pmap` can also be read with `cat`: they show the process set in `proc_pid`/`pmap_pid` (default: the reader) |

The text files have one record per line. In paths and VMA names, every byte below `0x20`, `0x7f`
and `\` is written as a three-digit octal escape (`\012` for a newline, `\134` for `\`). A path
is always the last field of its line, so spaces stay as they are. `comm` is escaped the same way,
and so are its spaces and every byte from `0x80` up.

You can read the text files yourself. `version` names the module and its protocol:
```
$ sudo cat /proc/pmscan/version
pmscan 2 protocol 3 kernel=7.0.0-48-generic srcversion=25C03F351C99864DF81AE27
```
`anchors` shows the kernel's own `init_mm` (its `pgd` equals `init_top_pgt` in `/proc/kallsyms`),
the `mm_struct` of the reader (`current`: here `cat`), and the paging mode:
```
$ sudo cat /proc/pmscan/anchors
== anchors ==
anchor current: pid=21064 comm=cat mm=ffff88cf278abf00 pgd=ffff88d0ffb56000 users=1 count=1 map_count=55 on_lru=1 on_swaplist=0 memcg=15152
anchor init_mm: mm=ffffffff95e92ec0 via=kallsyms pgd=ffffffff95c44000 pgd_pa=0x000000001f044000 users=2 count=2 map_count=0 swaplist_empty=1
anchor init_task(swapper/0): mm=0000000000000000 active_mm=ffff88cf0b9cb800 -> a borrowed user mm (lazy TLB), not init_mm
anchor paging: levels=4 pti=1 page_offset=0xffff88ce00000000 task_size_max=0x7ffffffff000
```
`tasks` has one line per process. This is the line of a shell with PID 19794 (in your own shell,
`grep " pid=$$ "` finds yours):
```
$ sudo cat /proc/pmscan/tasks | grep " pid=19794 "
tasks pid=19794 tgid=19794 ppid=18386 uid=1000 comm=bash mm=ffff88cf278a9c00 pgd=ffff88d0dfb32000 pgd_pa=0x00000002dfb32000 users=1 count=1 mm_id=59 vmas=32 vsz=15388 rss=9912 anon=5608 file=4304 shmem=0 swap=0 hwm=9912 lck=0 pin=0 data_vm=5560 exec_vm=2944 stack_vm=132 code=5ae52378d000-5ae52388f9a1 data=5ae5238c78f0-5ae5238d3888 brk=5ae5442d4000-5ae544816000 stack=7ffe4d1dd7c0 args=7ffe4d1de910-7ffe4d1de91e mmap_base=743f3eb14000 memcg=0 flags=L------- thr=1 start=1382087125762 vma_exec=5 vma_anon=7 vma_file=25 x_anon=0 wx=0 code_priv=0 ld_env=- argv0=bash exe_flags=- exe_dev=08:02 exe_ino=917945 uprobes=0 tracer=0 busy=0 exe=/usr/bin/bash
```
`xcheck` compares the three walks. `tasks \ lru` and `lru \ tasks` should be near 0:
```
$ sudo cat /proc/pmscan/xcheck
== xcheck ==
== tasks: entries=177 unique_mm=177 lists=0 kthreads_skipped=327 no_mm=0 dead_skipped=0 ==
== lru: entries=177 unique_mm=177 lists=244 kthreads_skipped=0 no_mm=0 dead_skipped=0 ==
== swap: entries=0 unique_mm=0 lists=0 kthreads_skipped=0 no_mm=0 dead_skipped=0 ==
-- tasks \ lru (expected: 0; >0 only for processes mid-fork/exec)
   count=0
-- lru \ tasks (expected: ~0; mm kept alive briefly by a get_task_mm() user)
   count=0
-- swap \ tasks (expected: ~0; swap list is a subset of live processes)
   count=0
-- swap mmlist covers 0 of 177 process mms
```

`./pmscan` checks the protocol version in `version`, and refuses to work with a module that speaks
another protocol.

## Module parameters

Set them at load time with `sudo scripts/load.sh NAME=VALUE`. `proc_pid` and `pmap_pid` (mode
0600, root only) can also be changed while the module is loaded:
```
$ echo 20991 | sudo tee /sys/module/pmscan/parameters/pmap_pid
20991
```
`pmap` now shows process 20991, a `sleep`. It has one line per extent (1,376 lines in all), so
here are its first 9:
```
$ sudo cat /proc/pmscan/pmap | head -n 9
id pid=20991 start=1616614239716 exec=14
# pmap pid=20991 comm=sleep mm=ffff88cf0e90c600 pgd=ffff88d0ff6ec000 pgd_pa=0x00000002ff6ec000
# VA_START-VA_END -> PA_START-PA_END|swap:TYPE:OFFSET|- COUNT x SIZE KIND FLAGS [zero-page]
# FLAGS: W write, A accessed, D dirty, X exec, S special, Z zero page, s soft-dirty, n NUMA hint (prot none), i VM_IO/VM_PFNMAP
vma 6407a4cb9000-6407a4dad000 r--p 00000000 08:02 918071 /usr/lib/cargo/bin/coreutils/sleep
  @ flags=- present=244 private=0 swap=0
  6407a4cb9000-6407a4cba000 -> 000114801000-000114802000      1 x 4K pte      -A-------
  6407a4cba000-6407a4cbb000 -> 0001103ce000-0001103cf000      1 x 4K pte      -A-------
  6407a4cbb000-6407a4cbc000 -> 00042e3d7000-00042e3d8000      1 x 4K pte      -A-------
```

| Parameter | Default | Meaning |
|---|---|---|
| `proc_pid`, `pmap_pid` | 0 | the process `cat` shows in `proc` and `pmap` (0 = the reader) |
| `max_entries` | 8192 | capacity of each process walk, 16–1048576, set at load time only. Raise it on machines with more processes (`ps` says `TRUNCATED` when it is too small) |
| `init_mm_addr`, `mmlist_lock_addr` | — | fallback addresses of `init_mm` and `mmlist_lock`; `load.sh` fills them in |
| `swapper_pgd_addr` | — | the address of `init_top_pgt`, which validates `init_mm` (its `pgd` must be this table); `load.sh` fills it in |

The module needs two kernel symbols that are not exported, `init_mm` and `mmlist_lock`. It looks
them up itself where it can (not on kernels built with Intel IBT or CFI). `scripts/load.sh` also
passes their addresses from `/proc/kallsyms`, as a fallback and a cross-check, together with
`init_top_pgt`, which validates `init_mm`. The module checks every address: it must lie inside
the kernel image, `init_mm`'s page table must be `init_top_pgt`, and `mmlist_lock` must read as an
unlocked spinlock. When the module could not look the symbols up itself, the kernel's symbol table
must also name each address passed as the start of that symbol. If any of this fails, the swap
walk is turned off, `ps` shows `init_mm unresolved`, and the kernel log says why
([troubleshooting](troubleshooting.md#kernel-log)). That is why you should load the module with
`load.sh` rather than plain `insmod`.

## JSON output

Every command accepts `--json`, and then prints one JSON object (schema 1) instead of text. The top
level has these keys (each command uses those that apply to it):

| Key | Content |
|---|---|
| `schema`, `command`, `pmscan_version`, `kernel`, `time` | what produced the object, and when |
| `process` | `pid`, `start`, `exec` (the identity), `exe`, `root` (the process's root as the host sees it, or `null` in another mount namespace), `host_root` |
| `complete`, `verdict` | whether every check ran, and the verdict line |
| `findings`, `notes`, `allowed`, `not_checked` | lists of items: `id` (the check), `severity`, `object`, `where`, `text`, `hint`; `not_checked` items have only `id`, `object` and `reason`; `allowed` items add `allowed_by` (the rule) |
| `checks` | one entry per check: `id`, `title`, `status`, `summary` |
| `warnings` | (`ps`, `libs`, `extract`) the self-check's `results may be filtered` reasons |

`process` appears for the commands that examine one process, and the check keys for `libs` and
`extract`. Each command adds data of its own:

| Command | Keys |
|---|---|
| `ps` | `walks`, `summary`, `cross_view`, `anchors`, `hints`, `processes` (one object per row) |
| `map` | `vmas`, `totals` and `incomplete` (`null`, or why the module cut its response short); with `--elf`, `elf` and `incomplete`; with `ADDR`, `address`, `walk` and `object` |
| `libs` | `objects` (one per loaded object) |
| `extract` | `objects`, and `image`: the folder (an absolute path), the name, `replaced`, the size, the byte counts by kind, the layout, the runnable copy's status (`run`, `run_detail`, and `run_sources`: the bytes from `memory`, `page cache`, `file` and `zero-filled`), `elf_changes`, the files written with their sha256, the notes, `script` (the script file an interpreter runs, or `null`), `via_loader` (started as `ld.so PROGRAM`) and `only_copy` (`"memfd"`, `"deleted"` or `null`) |

The exit status is the same as with text output. Strings keep their raw values: control
characters are not escaped as they are in the text output. A name or path that is not valid UTF-8
(a file name can be any bytes) cannot be written to JSON as it is. Its value then has U+FFFD in
place of each bad byte, and a key of the same name with `_hex` added holds the exact bytes in hex
(`"path": "/tmp/a�.so", "path_hex": "2f746d702f61ff2e736f"`). In a list, the `_hex` key is a
list of the same length, with `null` for the strings that need none. A string that is valid UTF-8
has no `_hex` key.

## Limits

pmscan cannot see everything. Know these limits before you trust a clean result:
- **The kernel itself.** A kernel rootkit can hide from the module too.
- **Hooks aimed at pmscan.** pmscan reads `/proc/pmscan` through the same C library as every other
  program, so a preload written against pmscan could filter its reads. The self-check catches the
  common cases (`results may be filtered: ...`).
- **Changes also made on disk or in the page cache**, such as a library modified before the
  process started, or a page-cache write like Dirty Pipe, look like the file and are invisible to
  M1. `--pkg` catches them for packaged files.
- **Data-pointer hooks** outside the GOT and RELRO data (function pointers on the heap or in
  `.data`) are not checked.
- **Code that does not stay put**, such as code that loads, runs and unloads between two looks, is
  not seen.
- **JIT processes:** anonymous code there reaches only note level, unless it lies inside a loaded
  object or starts with an ELF header. Any process becomes one by loading an engine library; the
  `jit` row then says it was not loaded at start-up.
- **Loaders:** the loader checks (L2, M2, M3, M6) need glibc's or musl's `link_map`. For static
  programs without a dynamic section (most Go programs among them) and for 32-bit processes, they
  are *not checked*. A glibc `static-pie` program has a `link_map` and is checked. L3's search for
  hidden preloads and audit libraries needs it too, so it is *not checked* in a 32-bit dynamically
  linked program.
- **Very large processes:** for one process, pmscan copies at most 2 GiB of data from object files
  and memory images. It copies each file once, usually whole (debugging data included, as the
  section table comes last). The holes of a sparse file are neither copied nor counted, and a file
  that only root can change is read in place and does not count. The program comes first, then
  the files the process executes, then the others, the smallest first in each group. A file that
  does not fit, or is larger than 2 GiB, is rebuilt from memory instead, never cut short. M1 and
  C2 then read its pages from the file one by one, and M4 and M6 are *not checked* for it. When
  its memory image does not fit either, only its header is read, and L1 says so (*not checked*).
  A file that cannot be opened is rebuilt from memory too. M4 and M6 are then *not checked* for
  it, and neither is any page M1 needs to compare with it. pmscan also looks through at most 4
  million section headers per process. It keeps at most 32 mapped files open at a time (with
  Python before 3.13, also one for each root-owned file it reads in place). At start-up it raises
  its soft limit on open files to the hard limit.
- **Start-up values set by the process itself.** Any process can rewrite its own start-up values
  (the auxiliary vector, and the ranges of its arguments and environment) with
  `prctl(PR_SET_MM_MAP)`, without any privilege. pmscan therefore takes the loader from the
  program's `PT_INTERP`, not from `AT_BASE`, and M5 reports an `AT_BASE` that points at another
  object. A process in a user namespace of its own (where it holds every capability) can also set
  its executable to a root-owned program and map that file. The default allow rules
  ([R8](libs.md#allow-rules)) that name a program then apply to it, because they apply whenever
  the file at that path is the mapped program and only root can change it. Other checks (L2, M5)
  usually show signs of it.
- **Platform:** x86-64 only, built and tested on Ubuntu with kernel `7.0.0-48-generic`. The module
  reads kernel structures directly, so another kernel version may need changes.

## Source layout

| Path | What it is |
|---|---|
| `pmscan` | the command; runs `lib/pmscan/cli.py` |
| `lib/pmscan/__init__.py` | the package, and its `VERSION` |
| `lib/pmscan/cli.py` | options, dispatch, exit codes |
| `lib/pmscan/kernel.py` | the only code that talks to `/proc/pmscan`: requests and parsers |
| `lib/pmscan/process.py` | one target process: identity, VMAs, memory reads, its root filesystem |
| `lib/pmscan/elf.py` | the ELF parser |
| `lib/pmscan/objects.py` | loaded ELF objects: grouping VMAs, images with provenance, the loader's `link_map` |
| `lib/pmscan/libs.py`, `extract.py`, `ps.py`, `addrspace.py` | the four commands (`map` is `addrspace.py`) |
| `lib/pmscan/report.py`, `allow.default` | findings, verdicts, tables, JSON; the default allow rules |
| `module/ms_main.c`, `pmscan.h`, `Kbuild` | module init and parameters, shared header, object list |
| `module/ms_procfs.c` | `/proc/pmscan/`: access checks, requests |
| `module/ms_walk.c` | the three process walks, the PID lookup, the request target and its identity |
| `module/ms_proc.c` | per-process facts and the `proc` file |
| `module/ms_ptwalk.c`, `ms_pmap.c` | the page-table walker; VMA lines, `pmap` and `vtop` |
| `module/ms_mem.c` | reading pages through their physical frames or the page cache; the `mem` file |
| `module/ms_report.c`, `ms_ksym.c` | `anchors`, `tasks`/`lru`/`swap`, `xcheck`; kernel symbol lookup |
| `scripts/load.sh` | loads the module, passing kernel symbol addresses as a fallback |
| `Makefile`, `tests/Makefile` | build, check, load and test targets; the test programs' build |
| `tests/` | unit tests, the `/proc/pmscan` emulator they use without root, and the source of their test programs |
| `docs/` | the documentation |
| `build/`, `pmscan_output/` | generated: the module, `extract` results |
| `LICENSE` | the GNU General Public License, version 2 |

## Building and testing

```sh
make              # build/pmscan.ko
make check        # build with W=1 (extra compiler warnings)
make compdb       # build/compile_commands.json for clangd
make load         # build, then sudo scripts/load.sh
make unload       # sudo rmmod pmscan
make log          # the module's lines in the kernel log
make test         # build the test programs (tests/build/), then run the unit tests
make unit         # the unit tests only
make clean        # remove everything .gitignore lists, except editor files and pmscan_output/
make distclean    # clean, and also remove ./pmscan_output/ (extracted evidence)
```
`make` alone rebuilds the module after a kernel upgrade; `clean` is not needed for that. For a
kernel built with gcc, the Makefile uses the compiler the kernel was built with, when it is
installed. That is the first word of `CONFIG_CC_VERSION_TEXT` in the kernel's `.config`, such as
`x86_64-linux-gnu-gcc-13`. Otherwise it uses the default `gcc`.

Every path is anchored to the Makefile's directory, so `make -f PATH/Makefile` works from
anywhere. The directories that `make clean` removes cannot be moved elsewhere from the command
line or the environment: `make` refuses a `MAKEFILE_LIST` given there. `tests/Makefile` does the
same, and always builds `tests/victim.c` (it ignores an `SRC` given to it). The path of the
checkout must not contain a space or a single quote. The Makefile refuses it, because `make`
cannot handle such a path safely.

The unit tests need neither root nor the module. The tests that examine a live process read it
through [tests/emu.py](../tests/emu.py), which serves the `/proc/pmscan` interface from `/proc` for
the test's own processes. They do not exercise the kernel module itself. Those tests run the test
programs in `tests/build/`, where `make test` always builds them. To build them elsewhere, run
`make -C tests B=DIR` and set `PMSCAN_TEST_BUILD=DIR` (an absolute path) for `make unit`. `make
clean` removes `tests/build/`, but never `DIR`. Without the test programs, the live tests are
skipped, and the skip message says so.

What the tests cover:

| File | What it tests |
|---|---|
| [`tests/test_elf.py`](../tests/test_elf.py) | the ELF parser (against `readelf`, with 10,000 mutated files, and with hostile and truncated input), and the 32-bit vDSO helper |
| [`tests/test_kernel.py`](../tests/test_kernel.py) | the kernel file formats (line framing, path escaping, flags, truncation, page kinds), the emulator, how the loader is identified from `AT_BASE` (an upgraded, chrooted or versioned loader included), which parts of object files are copied and the per-process limit, files that are not regular files (a FIFO), the limit on open files, and a process whose memory a `vfork()` child still uses |
| [`tests/test_libs.py`](../tests/test_libs.py) | the `libs` checks on live processes, their helpers, the default allow rules, and the text output |
| [`tests/test_formats.py`](../tests/test_formats.py) | the module's text formats as `./pmscan` parses them, the allow rules, the JSON output, `extract`'s `.map` round trip on a live process, its output folder (replacing, refusing, symlinks, modes, the folders above it, interruptions) and the runnable copy's comparison with the file, the interpreter command lines of the `script` row, the command line and the exit codes, the self-check, the files that `extract --flagged` saves, `ps` on live processes, and the helpers of `ps` and `map` |
| [`tests/test_scripts.py`](../tests/test_scripts.py) | `make clean` as a dry run, with paths (`TOP`, `SRC`, `BUILD`, `RMLINK`, `MAKEFILE_LIST`) given on the command line, in the environment or in `MAKEFLAGS`: it must name only paths in the checkout; and `scripts/load.sh` with stand-in commands, with and without a `/dev/kmsg` it can write its marker to |

The test program, [tests/victim.c](../tests/victim.c) (built three ways: `victim`, `victim-nopie`
and `victim-static-pie`), changes itself in one known way per mode, for the checks to find.
