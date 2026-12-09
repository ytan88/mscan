# `pmscan libs`: loaded code, and what is unusual about it

`pmscan libs PID` lists every ELF object loaded in one process: the program, the dynamic loader,
the shared libraries and the vDSO. It says why each one is there. Then it runs 16 checks for code
that was loaded, changed or hidden in an unusual way. `pmscan extract` runs the same checks and
saves this report as `libs.txt`.

This page explains every part of the report, using real reports. A shell (`bash`) is the short
example. The GNOME screensaver service (`gjs-console`, which runs JavaScript through SpiderMonkey)
is the worked example. The page also covers allow rules, and the rules that keep a normal system
free of false alarms. The C checks, C1 to C4 (code with no file behind it, and JIT compilers), have
a page of their own: [code-outside-libraries.md](code-outside-libraries.md). The words used here
(loader, `link_map`, soname, inode, GOT, RELRO, JIT) are explained in
[commands.md](commands.md#words-used-in-the-documentation).

- [Usage](#usage)
- [The report at a glance](#the-report-at-a-glance)
- [The worked example](#the-worked-example)
- [Header rows](#header-rows)
- [The object table](#the-object-table)
- [The Checks block](#the-checks-block)
- [The checks one by one](#the-checks-one-by-one)
- [Findings, notes and the other lists](#findings-notes-and-the-other-lists)
- [Verdict and exit status](#verdict-and-exit-status)
- [Allow rules](#allow-rules)
- [How pmscan keeps a clean system clean](#how-pmscan-keeps-a-clean-system-clean)
- [The example in one paragraph](#the-example-in-one-paragraph)

## Usage

```
sudo ./pmscan libs PID [--pkg] [--allow FILE] [--passive] [-v] [--json]
```

| Argument / option | Effect |
|---|---|
| `PID` | the process to check |
| `--pkg` | also run check L5: compare each mapped file with the package database (dpkg, inside the process's root). Without a dpkg database there, L5 is *not checked* |
| `--allow FILE` | extra [allow rules](#allow-rules) for findings you have reviewed. A matching finding is listed as *allowed*, not hidden. May be given more than once. [`lib/pmscan/allow.default`](../lib/pmscan/allow.default) is always read, and its rules that name a path count only for a file that only root can change |
| `--passive` | never read swapped-out pages back into RAM. Also, do not read shared memory (a memfd, a tmpfs or `/dev/shm` file, SysV or shared anonymous memory) whose pages are not in RAM, because that can bring them back from swap. The checks that need such pages become *not checked*. See below for what happens without it |
| `-v` | four more columns for each object (address range, inode, header source, `lm`); every note; every allowed finding; every reason a check could not run; and a `Limits:` paragraph before the verdict |
| `--json` | one JSON object instead of text |

Without `--passive`, a page a check needs is read through `/proc/PID/mem` when it is swapped out,
or when it is not in RAM and its file cannot be read. This brings the page back into the
process's RAM. pmscan does this on purpose: otherwise a process could page out its own GOT to
escape the check.

```sh
sudo ./pmscan libs 1772 -v
sudo ./pmscan libs 1772 --pkg --allow my-rules.txt
sudo ./pmscan libs 1772 --json > cron-libs.json
```

Before it looks at the target, pmscan checks its own process. It looks for preloads and unexpected
libraries, reads its own `link_map`, and compares the target's VMA list from the module with
`/proc/PID/maps`. It does this because a hook inside pmscan could hide what it reads. If it finds a
problem, the report starts with `results may be filtered: <reason>`, and its results may not be
trustworthy.

## The report at a glance

The complete report of a shell:
```
$ sudo ./pmscan libs 19794
Process 19794 (bash)  /usr/bin/bash   root /
  found by   task-list walk · MGLRU list · not on swap list        tracer none
  env        49 variables; no LD_* variables        /etc/ld.so.preload: none

Loaded ELF objects (5): kernel view 5 · loader view 5 (1 namespace) · DT_NEEDED closure 3 (+ loader, vDSO)
     KIND    NAME                  ASKED FOR BY  PATH
     exe     bash                  -             /usr/bin/bash
     loader  ld-linux-x86-64.so.2  PT_INTERP     /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2
     needed  libc.so.6             bash          /usr/lib/x86_64-linux-gnu/libc.so.6
     needed  libtinfo.so.6         bash          /usr/lib/x86_64-linux-gnu/libtinfo.so.6.6
     vdso    linux-vdso.so.1       (kernel)      [vdso]

Checks
    ID CHECK          STATUS     SUMMARY
    L1 closure        ok         2 needed, 0 preload
    L2 loader view    ok         4 objects, 1 namespace, names match inodes
    L3 preload        ok         none
    L4 locations      ok
    L5 packages       skipped    (--pkg not given)
    M1 code pages     ok         0 private copies in 948 resident read-only pages
    M2 GOT/PLT        ok         319 slots in 4 objects (0 lazy)
    M3 constructors   ok         11 entries
    M4 .dynamic       ok         4 objects
    M5 program image  ok
    M6 RELRO data     ok         4 objects
    C1 anon code      ok
    C2 orphan code    ok
    C3 ELF in anon    ok
    C4 threads        ok         1 thread
    P1 tracer         ok         none
Verdict: no findings
```

The report has five parts, in this order:

| Part | Lines | Says |
|---|---|---|
| [header rows](#header-rows) | `Process`, `found by`, `env` (and `jit`, `read` when they apply) | which process it is, and how it was started |
| [object table](#the-object-table) | `Loaded ELF objects (5)` and one row per object | what is loaded, and why |
| [Checks block](#the-checks-block) | `Checks` and one row per check | which checks found something |
| [lists](#findings-notes-and-the-other-lists) | `Findings (N)`, `Notes (N)`, `Allowed by rule (N)`, `Not checked (N)` | each item, explained; absent here, as the shell has none |
| [verdict](#verdict-and-exit-status) | `Verdict:` | the answer |

Read it from the bottom up. The **verdict** says whether anything needs a look. The **Checks**
block says which checks produced something. The **lists** above the verdict explain each item.

Everything pmscan reports is one of three kinds of item. A check's status in the `Checks` block is
the most serious kind it produced:

| Item | Mark | Meaning | Effect on the exit status |
|---|---|---|---|
| **finding** | `!` | something worth a look: it does not happen on a normal system, or only rarely | exit 1 |
| **note** | `-` | unusual, but with a normal explanation (plugins, JIT compilers, upgrades) | none |
| **not checked** | `?` | part of a check could not run, and the report says why | exit 3, if there is no finding |

Data that pmscan cannot read never becomes a finding. It becomes *not checked*. "Unknown" is never
reported as "different".

## The worked example

The rest of this page explains each part with the report of `gjs-console` running GNOME's
screensaver service (`gjs -m /usr/share/gnome-shell/org.gnome.ScreenSaver`). It is JavaScript run
by the SpiderMonkey JIT, with plugins loaded at run time. Its complete report:
```
$ sudo ./pmscan libs 8710
Process 8710 (gjs)  /usr/bin/gjs-console   root /
  found by   task-list walk · MGLRU list · not on swap list        tracer none
  env        42 variables; no LD_* variables        /etc/ld.so.preload: none
  jit        libmozjs-140.so.140.8.0

Loaded ELF objects (46): kernel view 46 · loader view 46 (1 namespace) · DT_NEEDED closure 39 (+ loader, vDSO)
     KIND       NAME                          ASKED FOR BY                  PATH
     exe        gjs-console                   -                             /usr/bin/gjs-console
     loader     ld-linux-x86-64.so.2          PT_INTERP                     /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2
     needed     libbrotlicommon.so.1          libbrotlidec.so.1             /usr/lib/x86_64-linux-gnu/libbrotlicommon.so.1.2.0
     needed     libXdmcp.so.6                 libxcb.so.1                   /usr/lib/x86_64-linux-gnu/libXdmcp.so.6.0.0
     needed     libbrotlidec.so.1             libfreetype.so.6              /usr/lib/x86_64-linux-gnu/libbrotlidec.so.1.2.0
     needed     libbz2.so.1.0                 libfreetype.so.6              /usr/lib/x86_64-linux-gnu/libbz2.so.1.0.4
     needed     libexpat.so.1                 libfontconfig.so.1            /usr/lib/x86_64-linux-gnu/libexpat.so.1.11.2
     needed     libblkid.so.1                 libmount.so.1                 /usr/lib/x86_64-linux-gnu/libblkid.so.1.1.0
     needed     libtinfo.so.6                 libreadline.so.8              /usr/lib/x86_64-linux-gnu/libtinfo.so.6.6
     needed     libgcc_s.so.1                 libmozjs-140.so.0             /usr/lib/x86_64-linux-gnu/libgcc_s.so.1
     needed     libpixman-1.so.0              libcairo.so.2                 /usr/lib/x86_64-linux-gnu/libpixman-1.so.0.46.4
     needed     libxcb-render.so.0            libcairo.so.2                 /usr/lib/x86_64-linux-gnu/libxcb-render.so.0.0.0
     needed     libxcb.so.1                   libcairo.so.2                 /usr/lib/x86_64-linux-gnu/libxcb.so.1.1.0
     needed     libXrender.so.1               libcairo.so.2                 /usr/lib/x86_64-linux-gnu/libXrender.so.1.3.0
     needed     libfreetype.so.6              libcairo.so.2                 /usr/lib/x86_64-linux-gnu/libfreetype.so.6.20.5
     needed     libfontconfig.so.1            libcairo.so.2                 /usr/lib/x86_64-linux-gnu/libfontconfig.so.1.16.1
     needed     libpng16.so.16                libcairo.so.2                 /usr/lib/x86_64-linux-gnu/libpng16.so.16.57.0
     needed     libselinux.so.1               libgio-2.0.so.0               /usr/lib/x86_64-linux-gnu/libselinux.so.1
     needed     libmount.so.1                 libgio-2.0.so.0               /usr/lib/x86_64-linux-gnu/libmount.so.1.1.0
     needed     libm.so.6                     libglib-2.0.so.0              /usr/lib/x86_64-linux-gnu/libm.so.6
     needed     libstdc++.so.6                libgjs.so.0                   /usr/lib/x86_64-linux-gnu/libstdc++.so.6.0.35
     needed     libXau.so.6                   libxcb.so.1                   /usr/lib/x86_64-linux-gnu/libXau.so.6.0.0
     needed     libXext.so.6                  libcairo.so.2                 /usr/lib/x86_64-linux-gnu/libXext.so.6.4.0
     needed     libX11.so.6                   libgjs.so.0                   /usr/lib/x86_64-linux-gnu/libX11.so.6.4.0
     needed     libmozjs-140.so.0             libgjs.so.0                   /usr/lib/x86_64-linux-gnu/libmozjs-140.so.140.8.0
     needed     libpcre2-8.so.0               libglib-2.0.so.0              /usr/lib/x86_64-linux-gnu/libpcre2-8.so.0.14.0
     needed     libreadline.so.8              libgjs.so.0                   /usr/lib/x86_64-linux-gnu/libreadline.so.8.3
     needed     libc.so.6                     gjs-console                   /usr/lib/x86_64-linux-gnu/libc.so.6
     needed     libxcb-shm.so.0               libcairo.so.2                 /usr/lib/x86_64-linux-gnu/libxcb-shm.so.0.0.0
     needed     libz.so.1                     libgio-2.0.so.0               /usr/lib/x86_64-linux-gnu/libz.so.1.3.1
     needed     libgmodule-2.0.so.0           libgio-2.0.so.0               /usr/lib/x86_64-linux-gnu/libgmodule-2.0.so.0.8800.0
     needed     libatomic.so.1                libglib-2.0.so.0              /usr/lib/x86_64-linux-gnu/libatomic.so.1.2.0
     needed     libcairo-gobject.so.2         libgjs.so.0                   /usr/lib/x86_64-linux-gnu/libcairo-gobject.so.2.11804.4
     needed     libcairo.so.2                 libgjs.so.0                   /usr/lib/x86_64-linux-gnu/libcairo.so.2.11804.4
     needed     libffi.so.8                   libgjs.so.0                   /usr/lib/x86_64-linux-gnu/libffi.so.8.2.0
     needed     libgirepository-2.0.so.0      libgjs.so.0                   /usr/lib/x86_64-linux-gnu/libgirepository-2.0.so.0.8800.0
     needed     libgio-2.0.so.0               gjs-console                   /usr/lib/x86_64-linux-gnu/libgio-2.0.so.0.8800.0
     needed     libgobject-2.0.so.0           gjs-console                   /usr/lib/x86_64-linux-gnu/libgobject-2.0.so.0.8800.0
     needed     libglib-2.0.so.0              gjs-console                   /usr/lib/x86_64-linux-gnu/libglib-2.0.so.0.8800.0
     needed     libgjs.so.0                   gjs-console                   /usr/lib/x86_64-linux-gnu/libgjs.so.0.0.0
     extra      libgnome-bluetooth-3.0.so.13  dlopen                        /usr/lib/x86_64-linux-gnu/libgnome-bluetooth-3.0.so.13.2.0
     extra      libgvfsdbus.so                dlopen                        /usr/lib/x86_64-linux-gnu/gio/modules/libgvfsdbus.so
     extra-dep  libupower-glib.so.3           libgnome-bluetooth-3.0.so.13  /usr/lib/x86_64-linux-gnu/libupower-glib.so.3.1.2
     extra-dep  libudev.so.1                  libgnome-bluetooth-3.0.so.13  /usr/lib/x86_64-linux-gnu/libudev.so.1.7.12
     extra-dep  libgvfscommon.so              libgvfsdbus.so                /usr/lib/x86_64-linux-gnu/gvfs/libgvfscommon.so
     vdso       linux-vdso.so.1               (kernel)                      [vdso]

Checks
    ID CHECK          STATUS     SUMMARY
  - L1 closure        note       38 needed, 0 preload, 2 extra
    L2 loader view    ok         45 objects, 1 namespace, names match inodes
    L3 preload        ok         none
    L4 locations      ok
    L5 packages       skipped    (--pkg not given)
    M1 code pages     ok         0 private copies in 6415 resident read-only pages
    M2 GOT/PLT        ok         7454 slots in 45 objects (1563 lazy)
    M3 constructors   ok         203 entries
    M4 .dynamic       ok         45 objects
    M5 program image  ok
    M6 RELRO data     ok         45 objects
  - C1 anon code      note       2 regions
  - C2 orphan code    note       1 orphan mapping
    C3 ELF in anon    ok
    C4 threads        ok         12 threads
    P1 tracer         ok         none
Notes (5)
  - L1 libgnome-bluetooth-3.0.so.13 was loaded with dlopen() (no DT_NEEDED asks for it): plugins and
        language extensions do this.
  - L1 libgvfsdbus.so was loaded with dlopen() (no DT_NEEDED asks for it): plugins and language
        extensions do this.
  - C1 executable anonymous memory [anon:js-executable-memory] 267bbabca000-267bbabd7000 r-xp (52K);
        the process runs the JIT engine libmozjs-140.so.140.8.0.
  - C1 executable anonymous memory [anon:js-executable-memory] 267bbabd7000-267bbabda000 r-xp (12K);
        the process runs the JIT engine libmozjs-140.so.140.8.0.
  - C2 774bbdf92000-774bbdf93000 r-xp maps libffi.so.8 a second time, outside its image (libffi's
        closure trampolines).
Verdict: no findings
```

## Header rows

The rows before the object table. The last column describes the [worked
example](#the-worked-example).

| Row | What it says | In the example |
|---|---|---|
| `Process` | the PID, the kernel's name for the process (`comm`), the executable, and the process's root: `/`, or `other` for a container or chroot (paths are then resolved inside it) | PID 8710, named `gjs`, running `/usr/bin/gjs-console`, on the host |
| `found by` | which of the kernel's process lists the module found it on. A process that is missing from the task list but present on another list is hidden | on the task list and an MGLRU list. It says `not on swap list`, because none of its memory has been swapped out |
| `tracer` | the PID of a debugger or tracer attached to it | none |
| `env` | the process's starting environment: how many variables, every `LD_*` variable, and the entries of `/etc/ld.so.preload`. Details below this table | 42 variables, none that changes loading |
| `jit` | shown only when a JIT engine library is loaded and accepted as one ([rule R4](#how-pmscan-keeps-a-clean-system-clean)). Executable memory without a file is then a note instead of a finding (C1, C2, C4). Details below this table | SpiderMonkey (`libmozjs-140.so.140.8.0`), loaded at start-up because `libgjs.so.0` needs it |
| `read` | shown only when pages that were not in RAM were read back for the checks (swapped out, or not in RAM while the file cannot be read): `N pages not in RAM read back`, and for what | absent: every page the checks needed was in RAM |

**The `env` row** shows:
- the number of variables in the process's starting environment;
- every `LD_*` variable. These change how libraries are loaded. For `LD_PRELOAD`, `LD_AUDIT`,
  `LD_LIBRARY_PATH` and `LD_BIND_NOW`, it shows the value the loader uses, followed by
  `(set N times)` when the variable is set more than once;
- the entries of `/etc/ld.so.preload` as the loader reads them, comments left out. `none` means
  there is no such file. `none (no entries)` means it lists nothing. `not reachable` means the
  process's root cannot be reached, or the file cannot be read there (or is not a regular file).

Instead of all this, the row says `not readable` when the environment cannot be read, or
`overwritten (a process title)` when the program wrote its status over it. When the title covers
only the start of the environment, an `env` row `overwritten in part (a process title); what is
left:` comes first. The usual row for the variables after the title follows.

**The `jit` row** names the engine. `(loaded with dlopen(), not at start-up)` follows the name
when the engine was loaded later as a plugin. It says `(no start-up library asks for it)` instead
when `link_map` is not read. This matters because any process can load an engine library itself,
injected code included. When several engines are loaded, the row names the first one found.

## The object table

The `Loaded ELF objects` title line, a header row, and one row per object.

### The three counts

The title line counts the objects in three independent ways. In the [worked
example](#the-worked-example):

| Count | Source | In the example |
|---|---|---|
| **kernel view** | the ELF objects pmscan finds in the process's memory map, through the kernel module | 46 |
| **loader view** | the dynamic loader's own list of what it loaded (glibc's `link_map`), read from the process's memory | 46 in 1 namespace: the same objects |
| **DT_NEEDED closure** | the program plus every library reached by following `DT_NEEDED`, the "I need library X" entries in each file, the way the loader does. The loader and the vDSO are not counted in it; `(+ loader, vDSO)` names those of them that are loaded | 39: the program and 38 libraries |

The kernel view counts every ELF object mapped. So an ELF file that is mapped only to be read (a
`data` row) makes it larger than the loader view without any finding. Code mapped without the
loader's knowledge is what L2 reports. The closure is smaller for two reasons: it leaves out the
loader and the vDSO, and plugins are loaded later with `dlopen()`. Those plugins are the `extra`
and `extra-dep` rows, and L1 explains each of them. In the example: 39 + the loader + the vDSO +
2 `extra` + 3 `extra-dep` = 46.

### Columns

| Column | Meaning |
|---|---|
| (no header) | the mark: `!` when a finding names this object |
| `KIND` | why the object is loaded ([Kinds](#kinds)) |
| `NAME` | the object's own name (`DT_SONAME`), or its file name |
| `ASKED FOR BY` | what caused it to load. The values are listed below this table |
| `PATH` | the mapped file. ` (deleted)` means it has been removed from disk since, but this is never shown for a memfd, which has no file on disk (`/memfd:NAME`). L4 says whether a package upgrade replaced it |
| `RANGE` `INODE` `HEADER` `LM` | with `-v`: the address range (the image its headers describe when the loader laid the object out, otherwise its own mappings), the file's inode, where the ELF headers were read (`file` or `memory`), and `lm` when the loader lists the object |

**The `ASKED FOR BY` values:**
- the object whose `DT_NEEDED` names it;
- `PT_INTERP` for the loader, or `ld.so PROGRAM` when the program was started through the loader;
- `LD_PRELOAD`, `LD_AUDIT`, `ld.so --preload`, `ld.so --audit`, `/etc/ld.so.preload` or `(hidden)`
  for preloads;
- `dlopen` for plugins; `dlmopen` for objects in another `link_map` namespace;
- `not in link_map` for code the loader does not list;
- `not asked for` when nothing asks for it and `link_map` is not read, so how it came is not known;
- `(kernel)` for the vDSO;
- `-` for the program, `data` and `unknown`.

The four `-v` columns, for the shell of [the report at a glance](#the-report-at-a-glance). `-v`
also adds the `Limits:` paragraph before the verdict:
```
$ sudo ./pmscan libs 19794 -v
Process 19794 (bash)  /usr/bin/bash   root /
  found by   task-list walk · MGLRU list · not on swap list        tracer none
  env        49 variables; no LD_* variables        /etc/ld.so.preload: none

Loaded ELF objects (5): kernel view 5 · loader view 5 (1 namespace) · DT_NEEDED closure 3 (+ loader, vDSO)
     KIND    NAME                  ASKED FOR BY  PATH                                            RANGE                      INODE   HEADER  LM
     exe     bash                  -             /usr/bin/bash                                   5ae52375c000-5ae5238e0000  917945  file    lm
     loader  ld-linux-x86-64.so.2  PT_INTERP     /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2  743f3ead5000-743f3eb14000  917598  file    lm
     needed  libc.so.6             bash          /usr/lib/x86_64-linux-gnu/libc.so.6             743f3e800000-743f3ea21000  917601  file    lm
     needed  libtinfo.so.6         bash          /usr/lib/x86_64-linux-gnu/libtinfo.so.6.6       743f3ea7c000-743f3eab1000  946877  file    lm
     vdso    linux-vdso.so.1       (kernel)      [vdso]                                          743f3ead3000-743f3ead5000  0       memory  lm

Checks
    ID CHECK          STATUS     SUMMARY
    L1 closure        ok         2 needed, 0 preload
    L2 loader view    ok         4 objects, 1 namespace, names match inodes
    L3 preload        ok         none
    L4 locations      ok
    L5 packages       skipped    (--pkg not given)
    M1 code pages     ok         0 private copies in 948 resident read-only pages
    M2 GOT/PLT        ok         319 slots in 4 objects (0 lazy)
    M3 constructors   ok         11 entries
    M4 .dynamic       ok         4 objects
    M5 program image  ok
    M6 RELRO data     ok         4 objects
    C1 anon code      ok
    C2 orphan code    ok
    C3 ELF in anon    ok
    C4 threads        ok         1 thread
    P1 tracer         ok         none

Limits: a kernel rootkit can hide from the module too; a preload aimed at pmscan can filter its reads (the self-check catches the common cases); changes also made in the page cache or on disk are invisible to M1 (--pkg finds them in packaged files); data-pointer hooks outside the GOT and RELRO are not checked; in JIT processes, anonymous code reaches only note level unless it lies inside a loaded object or starts with an ELF header, and any process becomes one by loading an engine library (the jit row then says it was not loaded at start-up).
Verdict: no findings
```

### Kinds

| Kind | Why it is loaded | In the example |
|---|---|---|
| `exe` | the program itself | `gjs-console` |
| `loader` | the dynamic loader named by the program (`PT_INTERP`) | `ld-linux-x86-64.so.2` |
| `preload` | `LD_PRELOAD`, `LD_AUDIT` or `/etc/ld.so.preload` forced it in first | none |
| `needed` | a `DT_NEEDED` entry asks for it, directly or through another library | 38, such as `libmozjs-140.so.0` for `libgjs.so.0` |
| `extra` | nothing asks for it. It was loaded at run time with `dlopen()` or `dlmopen()` (a plugin), or its code was mapped by hand (`not in link_map`, which L2 reports). When `link_map` is not read, how it came is not known (`not asked for`) | 2: `libgnome-bluetooth-3.0.so.13`, and the GIO module `libgvfsdbus.so` |
| `extra-dep` | an `extra` object asks for it | 3: `libupower-glib.so.3` and `libudev.so.1` for the Bluetooth library, `libgvfscommon.so` for the GIO module |
| `vdso` | the small library the kernel places in every process | `linux-vdso.so.1` |
| `data` | an ELF file mapped without execute permission | none |
| `unknown` | an ELF object with code whose header could not be read (L1 lists it as *not checked*) | none |

## The Checks block

The `Checks` title, a header row, and one row per check, always in the order L1 to P1:

| Column | Meaning |
|---|---|
| (no header) | the mark: `!` finding, `-` note, `?` incomplete; blank for `ok` and `skipped` |
| `ID` | the check's ID ([The checks one by one](#the-checks-one-by-one)) |
| `CHECK` | the check's name |
| `STATUS` | the result (below) |
| `SUMMARY` | what was examined, such as `45 objects` or `12 threads`; empty when there is nothing to count |

| Status | Meaning |
|---|---|
| `ok` | checked; nothing unusual |
| `note` (`-`) | notes only, each listed under `Notes` |
| `finding` (`!`) | at least one finding, listed under `Findings` |
| `incomplete` (`?`) | part of the check could not run; the reasons are under `Not checked` (with `-v`) and in the verdict |
| `skipped` | not asked for: L5 without `--pkg` |

The checks fall into four groups:

| Group | Question | Checks |
|---|---|---|
| **L** loaded | What is loaded, and why? | L1–L5 |
| **M** modified | Was loaded code or its data changed in memory? | M1–M6 |
| **C** code | Is there code that is not a loaded library? | C1–C4 |
| **P** process | Is someone attached to the process? | P1 |

### The check IDs and MITRE ATT&CK

The groups and IDs (L1 … P1) are pmscan's own, made for this tool. They are not an industry
standard, and other tools name their checks differently. The closest shared vocabulary is
[MITRE ATT&CK](https://attack.mitre.org/), which catalogues attack *techniques* rather than
checks. The table maps each check to the techniques whose traces it can see. The mapping is
pmscan's, not MITRE's. A finding is a trace worth a look, not proof of the technique. Most
findings have a harmless cause, which the finding names.

| Check | What it can reveal | Closest ATT&CK techniques |
|---|---|---|
| L1: closure | an inventory: plugins and other objects nothing asks for | none of its own (it reports notes only) |
| L2: loader view | code the loader does not list, or a `link_map` entry renamed or unlinked to hide a library | T1055 Process Injection; T1014 Rootkit (hiding) |
| L3: preload | `LD_PRELOAD`, `LD_AUDIT`, `/etc/ld.so.preload`, hidden preloads, a library from no search path | T1574.006 Hijack Execution Flow: Dynamic Linker Hijacking |
| L4: locations | libraries from `/tmp`, `/dev/shm`, a memfd or a place others can write; files replaced on disk; writable `RUNPATH`s | T1574 Hijack Execution Flow; T1620 Reflective Code Loading (memfd) |
| L5: packages | a mapped file that differs from its package | T1554 Compromise Host Software Binary |
| M1: code pages | code changed in memory | T1055.008 Ptrace System Calls; T1055.009 Proc Memory |
| M2: GOT/PLT | a hijacked function pointer (GOT hooking) | T1574 Hijack Execution Flow; T1055 Process Injection |
| M3: constructors | an init or fini pointer outside its object | T1574 Hijack Execution Flow |
| M4: .dynamic, M6: RELRO data | the loader's tables or read-only-after-start data changed in memory | T1574 Hijack Execution Flow; T1055 Process Injection |
| M5: program image | the program's image replaced or remapped (hollowing) | T1055 Process Injection (process hollowing) |
| C1: anon code, C2: orphan code | code with no file behind it, or a file mapped by hand | T1055 Process Injection; T1620 Reflective Code Loading |
| C3: ELF in anon | a library loaded from memory, without a file | T1620 Reflective Code Loading |
| C4: threads | a thread running in such code | T1055 Process Injection |
| P1: tracer | a debugger or injector attached | T1055.008 Ptrace System Calls |

## The checks one by one

For each check: what it compares, when it reports a finding, and how to read its summary, using
the [worked example](#the-worked-example). Each check is described with the same bullets:

| Bullet | Meaning |
|---|---|
| **Compares** (or **Looks for**, **Looks at**) | what the check examines, and what it holds that against |
| **Finding:** | when the check reports a *finding* (`!`), which counts toward exit status 1. `never` means the check reports only notes |
| **Not checked:** | when part of the check cannot run. That part is reported as *not checked* (`?`), never as a finding, and the check's status becomes `incomplete` (exit status 3 when there is no finding). A check without this bullet always runs in full |
| **Example:** | the check's row in the worked example, and how to read its `SUMMARY` |
| **Elsewhere:**, **Upgrades** | details that only one check has (L2, L4) |

A check may have several **Finding:** or **Not checked:** bullets, one per case. The
[three kinds of item](#the-report-at-a-glance) (finding, note, not checked) are explained above.

### L: what is loaded

#### L1: closure
- **Compares** the loaded objects with the `DT_NEEDED` closure. Two objects may answer to one
  `DT_NEEDED` name. Then the needed one is, as for `ld.so`, the one whose `DT_SONAME` is that name.
  A file that is only named so is not. Of two such objects, the first in `link_map` order is the
  needed one.
- **Finding:** never. An `extra` object from a normal library directory is a note, because plugins
  are normal. An object loaded with `dlmopen()` into a namespace of its own gets a note of its
  own. When `link_map` is not read, an object that nothing asks for gets a note that says how it
  came is not known (a plugin, or a preload).
- **Not checked:** an object of which only the header could be read. For one process, pmscan
  copies at most 2 GiB of data from object files and memory images. (A root-owned file that only
  root can write is read in place and does not count; see
  [Very large processes](how-it-works.md#limits).) An object whose file does not fit, or alone is
  larger than 2 GiB, is rebuilt from memory. One whose memory image does not fit either is known
  only by its header: `not read: the copy budget was used up ...; only its header is known`.
- **Example:** `38 needed, 0 preload, 2 extra`: 38 libraries were asked for by the program and
  its libraries, none was forced in, and 2 were loaded at run time (each one a note). The 3
  `extra-dep` objects that those 2 need are not counted.

#### L2: loader view
- **Compares** the kernel's view with the loader's `link_map`. Every code object must be listed.
  Every entry must be mapped at its address. Every entry's file name must lead to the file that is
  actually mapped.
- **Finding:** code is mapped that the loader does not list (mapped by hand, or unlinked to hide
  it). Or the loader lists something that is not mapped. Or the loader's list loops back on itself:
  `ld.so` never makes such a list, so it was edited by hand to hide what follows.
- **Finding:** an entry whose name does not lead to the mapped file. `ld.so` names each library by
  the path it opened, so such an entry was renamed, to pass for another library or to hide. This
  includes:
  - a bare name that is neither the mapped file's name nor its `DT_SONAME` (such as `libm.so.6` on
    another library's entry);
  - an empty name.

  The program's own entry and the vDSO's are exempt, and so is the loader's for `ld.so PROGRAM`.
- **Relative names.** A relative name (`./x.so`, as given to `LD_PRELOAD` or `dlopen()`) is looked
  up from the process's current directory, when the process has the same root directory as pmscan.
  - When it names another file there, that is a finding. There is one exception: when that file
    has the mapped file's name or its `DT_SONAME`, the process has changed directory since, and a
    note says so.
  - When it names no file there, it is not compared. The same holds when the process has another
    root (a container or chroot), where relative names are not looked up. In both cases, a name
    whose file name is neither the mapped file's name nor its `DT_SONAME` makes L2 *not checked*
    for that entry.
  - These names, and those of the note, are counted in the summary as `N relative names not
    compared` instead of `names match inodes`.
- **Not checked:** a list that is too long, or not readable to its end; and an entry whose name is
  not readable.
- **Left to L4:** an entry whose name no longer leads to the mapped file because that file was
  deleted or replaced on disk.
- **Snaps.** A snap's own loader names its libraries through `/snap/NAME/current/`. Such a name
  also leads to the mapped file when that file is the same path in another revision of the snap.
  A refresh moves `current` to the new revision, and a running process keeps the files of the one
  it started with.
- **Elsewhere:** L1, L3 and M2 use a `link_map` name only when it names the mapped file: its file
  name or `DT_SONAME`, or the same file by path (a relative one from the current directory). So a
  renamed entry cannot pass for a library the program needs.
- **Example:** `45 objects, 1 namespace, names match inodes`: all 45 code objects (the vDSO is
  not counted) are in the loader's list, and each name leads to the same file (inode) that is
  mapped.

#### L3: preload
- **Compares** the preload sources with what was loaded. The sources are `LD_PRELOAD`, `LD_AUDIT`,
  `/etc/ld.so.preload`, the loader's own command line (`ld.so --preload`/`--audit` PROGRAM) and
  audit entries in the files (`DT_AUDIT`). It also looks for libraries placed first in `link_map`,
  and audit libraries, with no visible cause.
- **How the sources are read.** The environment and the loader's command line are read as the
  loader reads them. Of a variable or option given more than once, it uses the last `LD_PRELOAD`,
  `LD_LIBRARY_PATH`, `--preload` and `--library-path`, and every `LD_AUDIT` and `--audit`. An empty
  `LD_LIBRARY_PATH` or `--library-path` is ignored, and a note says so.
- **How an entry is matched** with the object the loader recorded for it:
  1. Its `link_map` name comes first. So a relative entry (`LD_PRELOAD=./x.so`) is found even after
     the process has changed directory.
  2. Then an entry given as a path is matched by file (the same inode).
  3. A bare name (`LD_PRELOAD=libz.so.1`) is matched by name: first the file name in an object's
     `link_map` name (a symbolic link such as `libeatmydata.so` that leads to the mapped file),
     then its `DT_SONAME` or file name.

  Of two such objects, the first in `link_map` order is the one the loader opened for the entry. A
  later file with that name was opened another way.
- **Finding:** any preload or audit library that one of these sources names.
- **Finding:** `LD_PRELOAD`, `LD_AUDIT` or `LD_LIBRARY_PATH` set more than once in the environment.
  `getenv()` and the tools that read the environment see the first value, so this hides what the
  loader loads. (An `LD_BIND_NOW` set twice is shown in the `env` row, but is no finding: it
  changes when symbols are bound, not what is loaded.)
- **Finding:** a library loaded first with no visible cause (a hidden preload). The environment
  may have been wiped, or pmscan could not read one of the sources; the finding says which. A
  hidden preload may carry the name of a declared one (a second `libz.so.1` elsewhere), or the
  name of a library the program needs. The second case means a file merely named so
  (`DIR/libm.so.6` without that `DT_SONAME`), or one with that `DT_SONAME` that loads the real
  library by its path. It is a hidden preload when the real library comes later in the list. An
  object in a `link_map` namespace of its own that exports `la_version` (an audit library), and
  that no `LD_AUDIT`, `ld.so --audit` or `DT_AUDIT` entry names, is a hidden audit library.
- **Finding:** two files with the same `DT_SONAME` in one `link_map` namespace, one loaded at
  start-up and one opened later. `ld.so` loads a `DT_SONAME` once, so the second was opened by its
  path. The start-up one may stand in for the real library, and reach it that way. The finding
  names the start-up one, or the later one when only root can change the start-up one. It is a
  note when only root can change both files.
- **Finding:** a library loaded at start-up for a `DT_NEEDED` name, from a directory that nothing
  told the loader to search, when someone other than root can change it (the file, or a directory
  above it). "Nothing told the loader to search" means that none of these name its directory:
  - `LD_LIBRARY_PATH`;
  - `ld.so --library-path`;
  - a `RUNPATH` or `RPATH` of another start-up object (the library's own do not count: they serve
    its own `DT_NEEDED` names);
  - a `DT_NEEDED` given as a path;
  - `/etc/ld.so.conf` (includes followed);
  - the system directories.

  Naming its parent also counts when the directory is a `glibc-hwcaps`, `tls` or platform
  (`haswell`) subdirectory, which the loader also tries. A relative entry in a search path (other
  than `.`) counts for any directory whose path ends with it. Such a library was placed by an
  `LD_LIBRARY_PATH` that was wiped since, or is a preload that stands in for the needed one. It
  can also come from an `ld.so.cache` built from another configuration, which pmscan does not read
  (some sandbox runtimes build their own). This is not looked for when the process's root is not
  reachable or `link_map` is not read.
- **Not checked:** such a library, when pmscan cannot tell whether a search path names its
  directory. That happens in three cases:
  - the environment or the loader's command line is not readable;
  - the environment was overwritten by a process title (unless an `LD_LIBRARY_PATH` is left after
    the title);
  - a search path holds an empty entry or `.`, which means the directory current at start-up,
    and that is not known now.
- **Not checked:** the search for hidden preloads and audit libraries, in a dynamically linked
  program whose `link_map` is not read (a 32-bit process, or a list that cannot be read).
- **Not checked:** a hidden preload or audit library, when a process title was written over the
  environment block. Programs such as nginx and PostgreSQL write their status over `argv` and the
  environment that follows it. pmscan takes the block as overwritten when the title runs on past
  the end of `argv`, as the kernel does for `/proc/PID/cmdline`, or when the block holds no
  `NAME=value` item at all. The variables in the part overwritten are not known: the `env` row
  says so, a note says the same, and preloads and audit libraries are found by their place in
  `link_map` only. The variables after the title are still read as the loader read them, so an
  `LD_PRELOAD` there is still a finding.
- **Example:** `none`: nothing was forced in. Otherwise the summary names the sources, such as
  `LD_PRELOAD`, `LD_PRELOAD set twice`, `hidden preload`, `hidden audit library`,
  `SONAME loaded twice` or `library from no search path`.

#### L4: locations
- **Compares** where each object lives against where libraries normally live: memfds, `/tmp`,
  `/dev/shm`, directories others can write to, files deleted or replaced since start, `RUNPATH`s,
  and the loader the program names.
- **Finding:** an object from a memfd, `/tmp`, `/dev/shm` or a place another user can change.
- **Finding:** a file deleted or replaced on disk other than by a package upgrade. An upgrade that
  renamed the file, such as `libstdc++.so.6.0.30` to `.32`, counts as an upgrade when a newer
  packaged file in the same directory has the same `DT_SONAME`.
- **Finding:** a `RUNPATH`/`RPATH` that others can add libraries to (`/tmp` included, although it
  is sticky), or one with an empty entry, which is whatever directory the program runs in.
  `$ORIGIN`, `$LIB` and `$PLATFORM` are tried with every value the loader may give them, and shown
  as `DIR (EXPANDED)`. An `RPATH` is judged only when the file has no `RUNPATH`, because the
  loader ignores it otherwise.
- **Finding:** a loader other than the program's `PT_INTERP`. For `ld.so PROGRAM`, the loader
  named on the command line is the one that runs, so it is not compared.
- **Upgrades** ([R3](#how-pmscan-keeps-a-clean-system-clean)): the newer file must belong to root,
  and the package database counts only when only root can change it (`/var/lib/dpkg/info` and
  every directory above it are root's, and no one else can write to them). In a container whose
  root a user owns (a rootless container), a library upgraded since the process started is
  therefore a finding.
- **Example:** empty, with status `ok`: no object is in an unusual place. Otherwise, `N objects in
  unusual places`, which counts the findings.

#### L5: packages
- **Compares** each mapped file with the package database (dpkg's md5sums). Runs only with
  `--pkg`.
- **Finding:** a mapped file differs from what the package database says. With `--passive`, a
  file in shared memory (tmpfs) is *not checked*, because reading it could swap it back in.
- **Example:** `skipped`. With `--pkg`: `N files match their package, M unpackaged`.

### M: what was modified

#### M1: code pages
- **Compares** the read-only code pages in memory with the file. A page the process wrote to has a
  private copy, and pmscan compares its bytes. An ELF file mapped only to be read is never
  compared. For one mapped by hand with code, only its executable, read-only mappings are, and a
  finding names the place by file offset. The `[vdso]` must equal the kernel's vDSO for the
  process's word size: pmscan's own, or, for a 32-bit process, that of a tiny 32-bit helper that
  pmscan builds in memory and runs for a moment.
- **Finding:** a code page differs from the file. The report shows the difference, with the symbol
  and the bytes.
- **Not checked:** an object whose file page cannot be read, the reason given. An object whose
  file pmscan did not copy (the 2 GiB copy budget, or a file larger than that) is still compared,
  with the file pages read one by one.
- **Example:** `0 private copies in 6415 resident read-only pages`: no code page has been written
  to.

#### M2: GOT/PLT
- **Compares** every function pointer the loader filled in (`JUMP_SLOT` slots, and `GLOB_DAT`
  slots of functions) with the symbol it should point to, in that object's lookup scope. (Data
  pointers in RELRO are M6's job.)
- **Finding:** a GOT entry points somewhere other than a definition of its symbol: a hijacked
  function call.
- **Example:** `7454 slots in 45 objects (1563 lazy)`: all 7,454 slots checked point to a
  definition of their symbol, and 1,563 still point to their own lazy-binding stub (the function
  has not been called yet). With preloads, `; N interposed` counts the symbols a preload took over.

#### M3: constructors
- **Compares** the init and fini function pointers (`.preinit_array`, `.init_array`,
  `.fini_array`, `DT_INIT`, `DT_FINI`) with the object's own code.
- **Finding:** such a pointer points outside its object's code.
- **Example:** `203 entries`: all point into their object's code.

#### M4: .dynamic
- **Compares** each object's `.dynamic` table in memory (the loader's map of the object) with the
  file, and checks its shape. Only objects that the loader laid out are compared, the program and
  the loader included. An ELF file mapped by hand, or mapped only to be read, has other things at
  those addresses.
- **Finding:** the table differs from the file, is malformed, or is not mapped from the file at
  all.
- **Not checked:** an object whose headers come from memory because pmscan did not read its file,
  the reason given. The reasons: the file could not be opened; it is larger than 2 GiB, or did not
  fit in the 2 GiB copy budget; part of a shared-memory file is not in RAM under `--passive`; or
  the read failed.
- **Example:** `45 objects`: all identical to their files.

#### M5: program image
- **Compares** the program's image with the file and with the start-up values the kernel passed
  (`AT_PHDR`, `AT_ENTRY`, `AT_BASE`).
- **Finding:** the image is not one file at one address, or part of it was replaced.
- **Finding:** `AT_BASE` points at an object other than the loader the program names
  (`PT_INTERP`). Any process can rewrite its auxiliary vector (`prctl(PR_SET_MM_MAP)` needs no
  privilege for that), so pmscan takes the loader from `PT_INTERP` and reports the rewritten value.
  A loader that was deleted or replaced on disk since the process started (a glibc update) is
  still the loader in two cases:
  - its path is `PT_INTERP` with the symbolic links resolved in the process's root (a chroot or a
    jail with a loader of its own included);
  - it is a versioned loader such as `ld-2.31.so` in that directory, which a release upgrade
    removed.

  L4 says whether it was upgraded. A relative `PT_INTERP` (VS Code's cpptools names `./libc.so`,
  musl's loader) was looked up from the folder the program was started in, which pmscan cannot
  know. The loader is then the object whose path ends in it.
- **Not checked:** when `AT_ENTRY` or `AT_PHDR` (or, for a program with a loader, `AT_BASE`) is
  missing from the process's auxiliary vector.
- **Example:** empty: one file at one address. The summary says `static program` or
  `started through the loader` when that applies.

#### M6: RELRO data
- **Compares** the data that becomes read-only after start-up (vtables, function-pointer tables)
  with the file plus its relocations.
- **Finding:** the data differs from what the file and its relocations give.
- **Not checked:** an object whose file pmscan did not read, as for M4. Also RELRO data that is
  larger than pmscan compares, not mapped from the file, or not readable in memory.
- **Example:** `45 objects`: no change beyond what relocation explains.

### C: code that is not a loaded library

These checks are covered in depth in [code-outside-libraries.md](code-outside-libraries.md).

#### C1: anon code
- **Looks for** executable memory with no file behind it, and mappings of a loaded object's file
  that are both writable and executable. (A file mapped by hand, which no object in the loader's
  list maps, is C2's.)
- **Finding:** such memory, unless the process runs a JIT engine
  ([rule R4](#how-pmscan-keeps-a-clean-system-clean)). Then it is a note.
- **Example:** `2 regions`: two such regions, both named `[anon:js-executable-memory]` by
  SpiderMonkey. They are notes because the process runs that JIT engine (the `jit` row).

#### C2: orphan code
- **Looks for** executable file mappings that belong to no loaded object.
- **Finding:** a mapping of a file that the loader does not know, or a second mapping of a library
  the loader knows whose code differs from the file. In a program without a loader (a static
  program), every such mapping was made by hand. When `link_map` is not readable, a mapping of a
  file whose code a loaded object also maps may be a second mapping of a library, so it is *not
  checked*; any other one is a file mapped by hand.
- **Shared memory.** Executable shared memory that holds no ELF file (a memfd, tmpfs file or SysV
  segment mapped a second time) is treated like anonymous code: a note in a JIT process, otherwise
  a finding ([code-outside-libraries.md](code-outside-libraries.md)). JIT engines do this so that
  no memory is writable and executable at once.
- **Not checked:** executable shared memory whose first bytes cannot be read (with `--passive`:
  are not in RAM), because whether it holds an ELF file is not known.
- **Example:** `1 orphan mapping`: libffi's trampoline page, mapped once more to make callbacks
  (a note).

#### C3: ELF in anon
- **Looks for** an ELF image in executable anonymous memory: a library loaded without a file.
- **Finding:** any such image.
- **Example:** empty: none.

#### C4: threads
- **Compares** each thread's instruction pointer, and the return addresses near the top of its
  stack, with the anonymous and orphan code found by C1 and C2. The registers of a thread that is
  running at that moment cannot be read, so pmscan looks at it again, up to five more times over
  0.3 s. A kernel worker of the process (an io_uring SQPOLL or io-wq thread, a vhost worker)
  runs no user code and is skipped. The kernel marks such workers, and no process can.
- **Finding:** a thread runs, or will return, into such code. It is a note when the region is JIT
  code, unless the region lies inside a loaded object's image or starts with an ELF header. In a
  JIT process, a thread in a file mapped by hand is a note too (C2 reports the file). A thread in
  a patched copy of a library is always a finding
  ([code-outside-libraries.md](code-outside-libraries.md#what-the-checks-print)).
- **Not checked:** the threads whose registers or stack cannot be read, and the thread list when
  it cannot be read. So is a thread still running each time pmscan looked. A busy process (a thread
  that computes without pause) therefore ends with exit status 3 when there is no finding. To look
  at it, stop the process with `kill -STOP PID`, run pmscan, then resume it with `kill -CONT PID`.
  The *not checked* item names the command.
- **Example:** `12 threads`: none is running or returning into such code. A thread still running
  each time pmscan looked is counted as `N running (not looked at)`, and kernel workers as
  `N kernel workers (io_uring, vhost: no user code)`.

### P: the process

#### P1: tracer
- **Looks at** `TracerPid`: a debugger, `strace` or an injector attached to the process.
- **Finding:** never; an attached tracer is a note.
- **Example:** `none`. Otherwise, `traced by PID`.

## Findings, notes and the other lists

After the checks come up to four lists. Each item starts with its mark and check ID. An allowed
finding has no mark, and ends with the rule in brackets.

| List | Shown | Contents |
|---|---|---|
| `Findings (N)` | whenever there are any | what was found, where, and what it usually means, harmless explanations included |
| `Notes (N)` | the first 20; all with `-v` | unusual but explained items; a line such as `... 23 more with -v` counts the rest |
| `Allowed by rule (N)` | when a rule matched: the first 10; all with `-v` | findings that matched a rule in `allow.default` or `--allow FILE`, with the rule. They are counted, never hidden; a line such as `... 3 more with -v` counts the rest |
| `Not checked (N)` | with `-v` | every part that could not run, and why |

In the worked example, `Notes (5)` is 2 L1 notes (the `extra` plugins), 2 C1 notes (the JIT
regions) and 1 C2 note (libffi's second mapping). All 5 are printed, as there are no more than 20.

### A finding, explained

Each finding comes with a short explanation and, where there is one, a hint naming the common
harmless causes. [The checks one by one](#the-checks-one-by-one) says when each check reports a
finding. To accept a finding you understand, write an [allow rule](#allow-rules). The finding is
then listed as *allowed*, not hidden.

For example, here is `sleep` started with a library forced in through `LD_PRELOAD` (glibc's malloc
debugger, a harmless one):
```sh
LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libc_malloc_debug.so.0 sleep 3600 &
```
Its complete report:
```
$ sudo ./pmscan libs 20992
Process 20992 (sleep)  /usr/lib/cargo/bin/coreutils/sleep   root /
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
    M1 code pages     ok         0 private copies in 1669 resident read-only pages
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
The `!` mark appears three times: on the object row, on the check row, and on the finding itself.
The preload replaces 8 of libc's functions. M2 sees those GOT entries point into the preload, but
reports this only as a note, because L3 already reports the preload. The library lives in a system
directory, so L4 stays `ok`. The same library in `/tmp` would add an L4 finding.

### Catalogue of notes

Every note pmscan can print, what it means, and when it deserves a second look anyway:

| Check | Note (shortened) | Meaning | Look closer when … |
|---|---|---|---|
| L1 | `X was loaded with dlopen() (no DT_NEEDED asks for it)` | a plugin, codec, NSS module, GIO module or language extension | it is not from a normal library directory (L4 then reports it), or the program has no reason to load plugins |
| L1 | `X was loaded with dlmopen() into link_map namespace N (no DT_NEEDED asks for it)` | `LD_AUDIT` libraries and plugin hosts that isolate their plugins | nothing in the program should load into a namespace of its own |
| L1 | `X is loaded, and no DT_NEEDED asks for it; how it came is not known, as link_map is not read: ...` | an object nothing asks for, in a process whose `link_map` is not read (a 32-bit process, for example): a plugin opened with `dlopen()`, or a preload | the object is not a plugin the program loads |
| L1 | `X asks for Y, which is not mapped (lazy loading, or a filter/auxiliary library)` | a `DT_NEEDED` library is absent: deferred loading, or an auxiliary library | the library is a normal one that should always be there |
| L2 | `link_map name N names another file with the same name from the process's current directory: the process changed directory, or the file at that path was replaced, since it was loaded; not compared.` | a relative `link_map` name (`./x.so`) now leads to another file with the mapped file's name. The process moved to another directory, or the file there was replaced | the process has no reason to change directory, or the file there is the one you expected to be loaded |
| L3 | `LD_LIBRARY_PATH=...: libraries are searched there first` | the environment adds library directories, as snaps and app launchers do | other users can write to those directories (L4 checks `RUNPATH`s, not this variable) |
| L3 | `ld.so --library-path ...: libraries are searched there first` | the same, given on the loader's command line (`ld.so --library-path DIR PROGRAM`) | the same |
| L3 | `LD_LIBRARY_PATH is set but empty: ld.so ignores it.` / `ld.so --library-path is given an empty value: ld.so ignores it.` | the variable or option is there, but adds no directory | — |
| L3 | `the environment block was overwritten (a process title written over it): ...` (or `..., up to N variables at its end: ...` when some are left) | the program wrote its status over its arguments and environment, as nginx and PostgreSQL do. So the `LD_*` variables the loader used are not known (or only those after the title) | the program does not set a process title |
| L3 | `B (path) was opened after start-up in link_map namespace N, while A (path), another file with the same SONAME S, satisfies that name: ...` (as a note) | a second copy of a library opened by path, both files root's alone (a bundled copy of a system library, for example) | A is not a library the program needs, or B is not one it opens on purpose |
| L4 | `X was upgraded since the process started` | the file on disk is a newer packaged version; a restart loads it | never: this is a package upgrade (rule R3) |
| L4 | `X was replaced on disk since the process started by a newer file root owns; with no package database (dpkg) pmscan cannot tell ...` | on a system without dpkg, a newer root-owned file replaced the one loaded | no update ran since the process started |
| L4 | `X (kind): in a snap` / `in an AppImage mount` / `in the owner's home` | an unusual place that the user controls or a package format uses. A snap or AppImage note needs a mount of its own there, and files that only root or the process's own user can change; otherwise the place is a finding | the program does not normally live there |
| L4 | `the program P was started through the loader (ld.so PROGRAM), from a normal place` | run as `ld.so PROGRAM`, a way to run programs without the exec bit | the program is on a `noexec` mount or in a writable place (that is a finding) |
| L5 | `F belongs to no package` | dpkg did not install the file (self-built, vendor software, `/usr/local`) | system directories hold files that no package owns |
| M1 | `identical private copy of the code page at ...` | the page was written with the same bytes: a breakpoint set and then removed | — |
| M1 | `int3 (0xcc) at a function entry or SDT probe site: a uprobe` | an eBPF tracing agent or `perf` set a probe | no tracing tools run on the machine |
| M1 | `a private copy of a code page at ... is not readable (swapped out); the process has uprobes` | the copy could not be compared, but uprobes explain it | — |
| M1 | `X has TEXTREL: the loader writes its code pages` | an old-style library that the loader patches in place | — |
| M2 | `N symbols bound to X (interposition): f, g` | a library defines functions that override another's (preloads do this by design) | the preload itself is unexpected (L3 reports it) |
| M2 | `N symbols of A bound lazily to B, which was loaded after it (opened later with RTLD_GLOBAL): f, g` | a lazily bound call was resolved, at its first use, to a library opened later with `RTLD_GLOBAL` | B is not a library the program opens on purpose |
| C1 | `executable anonymous memory ...; the process runs the JIT engine E` | JIT-compiled code (rule R4) | the process should not run that engine ([code-outside-libraries.md](code-outside-libraries.md)), or E is followed by `(loaded with dlopen(), not at start-up)` in a program that has no reason to load it |
| C1 | `executable anonymous memory ...: the shape of PCRE2's regex JIT` | a regular expression compiled to machine code | there are many such regions |
| C1 | `F is mapped writable and executable at ...` | a mapping of a loaded object's file that is writable and executable, in a process that runs a JIT engine (a file mapped by hand, which no object in the loader's list maps, is C2's) | the file is not part of that engine |
| C1 | `X is named like a JIT engine, but is not taken for one: WHY (R4: ...)` | a library with an engine's name is loaded, but it exports none of the engine's symbols, or someone other than root could change it. The anonymous code stays a finding | always: a real engine passes both tests |
| C1 | `[uprobes] page at ...` | the kernel's uprobe trampoline page | — |
| C2 | `... maps X a second time, outside its image (libffi's closure trampolines)` | libffi maps its trampoline page again to make callbacks | — |
| C2 | `... maps X a second time, outside its image (a JIT engine remapping its built-in code)` | a JIT engine maps its own code again | — |
| C2 | `... maps X a second time, outside its image` | the loader knows the file, but this extra mapping has no known reason | the file is not one that normally does this |
| C2 | `executable shared memory ..., not an ELF file: JIT code mapped a second time to keep W^X; the process runs the JIT engine E` | a JIT engine maps its code twice, once writable and once executable (rule R4) | the process should not run that engine |
| C4 | `thread T is executing in / has a return address into anonymous memory ...` (as a note) | a thread is in JIT code | — |
| C4 | `thread T is executing in / has a return address into F ...: executable shared memory that holds no ELF file.` (as a note) | a thread is in JIT code mapped a second time from shared memory (the C2 note above) | — |
| P1 | `process T (exe) is tracing it (TracerPid)` | gdb, strace, a profiler or an injector is attached | nobody on the machine is debugging this process |
| the rule's check | ``the default allow rule `...` was not applied to ID findings: WHY`` | a rule in `allow.default` names a program or a file by path, but the file there is not the one mapped, or someone other than root could change it ([Allow rules](#allow-rules)) | always: the findings it would have allowed are listed as findings |

A note is never a verdict of "harmless". It means "a normal explanation exists". If a note does
not fit what you know about the program, treat it as a finding.

## Verdict and exit status

| Verdict line | Exit status |
|---|---|
| `Verdict: no findings` | 0 |
| `Verdict: N findings` | 1 |
| `Verdict: no findings, incomplete: <what could not run>` | 3 |
| `Verdict: N findings, incomplete: ...` | 1 (findings come first) |
| `... (N allowed by rule)` at the end | unchanged: allowed findings do not count |
| an error before the checks (no such process, no access) | 2 |
| interrupted: Ctrl-C, `SIGHUP`, `SIGTERM` | 130, 129, 143 |
| the reader closed the output early (`\| head`) | 141 |

## Allow rules

Some programs trip a check for a good reason. A browser's built-in JIT is one example. The file
[`lib/pmscan/allow.default`](../lib/pmscan/allow.default) lists those cases. To add your own, write
rules in a file and pass it with `--allow FILE` (the option may be repeated). One rule per line:
```
# EXE-GLOB                  CHECK-ID  [OBJECT-GLOB         [DETAIL-GLOB]]
/opt/google/chrome*/chrome  C1        *                    'executable anonymous memory *: code that came from no file.'
*                           M1        libGLdispatch.so.0*  '*: code changed in memory at libGLdispatch.so.0 wtext *'
```

| Field | Matches |
|---|---|
| `EXE-GLOB` | the program's path (for `ld.so PROGRAM`, the path of `PROGRAM`) |
| `CHECK-ID` | the check that reported the finding (`L3`, `C1`, …; case does not matter) |
| `OBJECT-GLOB` | the object the finding names, by path or file name. Optional (leave it out to match any object), except for L2, M1 and M2, which require one so that you must say which object you trust |
| `DETAIL-GLOB` | optional: a glob over the finding's whole text, so wrap a fragment in `*…*` |

The globs are shell-style, except that `*` also matches `/`, and each matches a whole string. Quote
a field that contains spaces. A `#` starts a comment, except inside quotes, so `'*#1*'` is a glob.
A malformed rule stops pmscan with the file name, the line number and the reason, such as
`want EXE-GLOB CHECK-ID [OBJECT-GLOB [DETAIL-GLOB]]`, `no check C9 (CHECK-ID is one of L1, ...)` or
`L2 rules need an OBJECT-GLOB`.

The two example rules above come from `allow.default`. Its rules for programs with a built-in JIT
match only the plain shape of a C1 finding (`code that came from no file`) and of a C4 finding (a
thread in plain anonymous memory: `'thread * anonymous memory *).'`). So the two R4 shapes, code
inside a loaded object's image and code that starts with an ELF header, stay findings. So do
threads in a file mapped by hand or in a patched copy of a library. The rules also name only
programs installed where only root can write.

A path is free to choose. Anyone can put a program at `/opt/firefox/firefox` in an `/opt` they own,
or in a mount namespace of their own. So a rule from `allow.default` that names the program (an
`EXE-GLOB` other than `*`), or an object by path (an `OBJECT-GLOB` starting with `/`), counts only
when all of these hold:
- the file at that path, in the process's root, is the file that is mapped;
- root owns it and every directory above it;
- none of those directories is writable by another user or group.

Otherwise the findings stay findings, and a note says which default rule was not applied and why.
Rules from your own `--allow` files are your choice and apply as written.

A finding that matches a rule is listed under `Allowed by rule` and counted as *allowed*. It is
never hidden, and it does not change the exit status. Preloads are not allowed by default, with
one exception: the `bindtextdomain.so` that snaps built on gnome-platform preload from their own
read-only image.

## How pmscan keeps a clean system clean

A tool that reported every unusual thing would bury the real findings. The following rules keep a
normal desktop or server at "no findings". Some messages cite them by ID, for example
`32-bit process: its link_map is not read (R9)`.

- **R1: unknown is not different.** When a check cannot run (a page is swapped out under
  `--passive`, the process's root is unreachable, …), the result is *not checked*, never a finding.
  When there is no finding, the exit status is then 3. A check you did not ask for (L5 without
  `--pkg`) is *skipped* and does not count.
- **R2: paths in the process's root.** Every path from the kernel is opened inside the process's
  own root (`/proc/PID/root`), so that containers and snaps resolve correctly. When that root
  cannot be reached, L4 and L5 are *not checked*.
- **R3: upgrades are notes.** A file deleted or replaced on disk is "upgraded since start" (a note)
  when three things hold: the file now in its place is newer than the process; root owns it; and
  it belongs to a package in a database that only root can change. When nothing is in its place,
  such a file in the same directory with the same `DT_SONAME` counts (an upgrade that renamed the
  file). Some daemons load their libraries and then chroot (avahi-daemon into `/etc/avahi`). They
  mapped files of the root they had before. When the daemon's own root has no answer, that earlier
  root and its package database are asked. Without a package database, a newer file that root
  owns is a note too. That note says that pmscan cannot tell an upgrade from anything else. In
  every other case it is a finding.
- **R4: JIT runtimes by their engine.** Node/V8, Java, SpiderMonkey (GNOME), LLVM, LuaJIT, .NET and
  GStreamer's ORC are recognised because their engine library is actually loaded, never by process
  name. The library must export the engine's own symbols, and only root may be able to change its
  file. A library merely named like one gets a C1 note saying why it was not accepted. Any process
  can load an engine library itself. So the `jit` row, the notes and the C1 and C2 findings that
  name it say when it was loaded with `dlopen()` rather than at start-up. In such a process,
  executable memory without a file is a note, and so is shared memory that holds no ELF file,
  mapped a second time, and a thread running in either. There is one exception: memory that lies
  inside a loaded object or starts with an ELF header stays a finding. PCRE2's regex JIT gets a
  narrower rule ([code-outside-libraries.md](code-outside-libraries.md)).
- **R5: locations by who can write.** A location is judged by who can write to it, not by its
  name. Your own home directory (VS Code extensions, conda, rustup, Steam) is a note. So are a snap
  and an AppImage mount, when they really are mounts of their own, with files no other user can
  change.
- **R6: GOT rules.** A GOT slot is accepted when it points to a definition of its symbol in a
  library its owner can see, to an IFUNC's chosen code, back to its own lazy-binding stub, or to a
  PLT entry. Anything else is a hijacked call (M2).
- **R7: code pages.** Code is found from the program headers, not from memory permissions. In a
  process with uprobes, a single breakpoint byte at a function entry or probe site is a uprobe (a
  note).
- **R8: allow files.** `allow.default` and `--allow FILE` turn reviewed findings into *allowed*
  ones, which are listed and counted but not hidden. A default rule that names a path counts only
  for a file that only root can change ([Allow rules](#allow-rules)).
- **R9: 32-bit processes.** Every check runs except the loader checks (L2, M2, M3, M6), which are
  *not checked*, because pmscan does not read a 32-bit process's `link_map`. So is L3's search for
  hidden preloads and audit libraries in a dynamically linked program. M4 then compares every
  object with code. A static program without a dynamic section (most Go programs) has no
  `link_map` either, so the same four checks are *not checked* there (`no dynamic loader (static
  program)`). A glibc `static-pie` program has one and is checked.

One more choice keeps the checks honest: **pages that are not in RAM are read anyway**, through
`/proc/PID/mem`, when a check needs them (swapped out, or never loaded while the file cannot be
read). Otherwise any process could page out its own GOT to escape the check. This brings those
pages back into the process's RAM. `--passive` turns it off. The checks that need those pages then
become *not checked* (R1).

## The example in one paragraph

The [worked example](#the-worked-example) has 46 objects, and the kernel and the loader agree on
every one of them. 38 libraries come from `DT_NEEDED`, and 2 are plugins loaded later (with 3
libraries they need), each plugin listed as an L1 note. Nothing is preloaded, and nothing lives in
an unusual place. No code page, GOT slot, constructor, `.dynamic` table or RELRO page differs
from its file. The 2 regions of executable memory without a file are labelled by SpiderMonkey
itself. They are notes because the process runs its JavaScript through SpiderMonkey (R4). The one
orphan mapping is libffi's trampoline page. No thread is in foreign code, and no tracer is attached. Verdict: no
findings, exit 0.
