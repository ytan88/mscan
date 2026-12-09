# `pmscan ps`: every process at a glance

`pmscan ps` prints one line per process: who it is, how much memory it uses, and a few words
(*hints*) when something deserves a closer look. It finds the processes by walking three kernel
lists instead of reading `/proc`. Then it compares what it found with the `/proc` listing, so a
process hidden from `/proc` stands out. The words used here (page, RAM, swap, mapping) are
explained in [commands.md](commands.md#words-used-in-the-documentation).

- [Usage](#usage)
- [The report at a glance](#the-report-at-a-glance)
- [Header rows](#header-rows)
- [Columns](#columns)
- [Hints](#hints)
- [Footer and exit status](#footer-and-exit-status)

## Usage

```
sudo ./pmscan ps [--hints] [--sort rss|swap|pid|vmas] [--tree] [-l] [--kernel] [--deep] [-v] [--json]
```
Without options, `ps` lists every process that has user memory, sorted by PID.

| Option | Effect |
|---|---|
| `--hints` | list only the processes that have hints |
| `--sort rss\|swap\|pid\|vmas` | sort by resident memory (`rss`), swap (`swap`) or number of mappings (`vmas`), largest first; or by PID (`pid`, the default) |
| `--tree` | indent each process under its parent |
| `-l` | more columns: `VSZ ANON FILE SHMEM START CGROUP`, and flags |
| `--kernel` | add kernel addresses (`mm_struct`, page table) and the kernel's anchors |
| `--deep` | run the [`libs` checks](libs.md) on every process and add a `VERDICT` column (slow). It is passive, like `libs --passive`: it never brings a page back into RAM, so some checks may be *not checked* |
| `-v` | full executable paths, what each hint means, and the differences between the kernel walks |
| `--json` | one JSON object instead of text |

```sh
sudo ./pmscan ps --sort rss | head -20     # the largest processes
sudo ./pmscan ps --hints                   # only what deserves a look
sudo ./pmscan ps --tree -l                 # parents and children, with more columns
sudo ./pmscan ps --deep                    # check every process's loaded code
```

## The report at a glance

Without options, `ps` lists every process: 177 rows on this desktop. `--hints` keeps only the
processes that have hints, and prints the same header rows and footer. Its complete output:
```
$ sudo ./pmscan ps --hints
pmscan ps  2026-12-08 21:36   kernel 7.0.0-48-generic   4-level paging, PTI on   uptime 26 min
processes  177 (980 threads); 327 kernel threads not listed
memory     RSS 7.0 GiB (anon 3.0, file 3.8, shmem 0.2)   swap 0.0 MiB in 0 processes
found by   task list 177 · MGLRU lists 177 in 244 memcgs · swap list 0        init_mm ok (via kallsyms)
cross-view task list = /proc listing = MGLRU lists: nothing hidden       /etc/ld.so.preload: none

  PID  PPID USER  THR   RSS SWAP VMAS COMM            EXE                                              HINTS
 5863     1 redis   6 15.5M    -   91 redis-server    /usr/bin/redis-check-rdb                         renamed
 8180  8157 r2      4  9.3M    -  188 gnome-session-i /usr/libexec/gnome-session-init-worker           jit wx
 8407  7931 r2     23  282M    - 1820 gnome-shell     /usr/bin/gnome-shell                             jit
 8479  7931 r2     12 31.9M    -  292 gjs             /usr/bin/gjs-console                             jit
 8710  7931 r2     12 31.9M    -  293 gjs             /usr/bin/gjs-console                             jit
 9413  8407 r2     16 78.7M    -  628 gjs             /usr/bin/gjs-console                             jit
 9671  7931 r2      4  6.3M    -  100 user-session-he ...p-integration/391/usr/bin/user-session-helper preload
 9735  9671 r2      5 35.6M    -  745 snapd-desktop-i ...gration/391/usr/bin/snapd-desktop-integration preload
 9775  7931 r2     62  246M    - 1330 code            /snap/code/283/usr/share/code/code               jit wx
 9857  9778 r2     23  453M    - 2493 code            /snap/code/283/usr/share/code/code               jit wx
10118  9775 r2     19  177M    -  984 code            /snap/code/283/usr/share/code/code               jit wx
10138  9775 r2     23  123M    -  787 code            /snap/code/283/usr/share/code/code               jit wx
10158  9775 r2     20  368M    - 1763 code            /snap/code/283/usr/share/code/code               jit wx
10180  9778 r2     21  274M    - 1288 code            /snap/code/283/usr/share/code/code               jit wx
10186  9775 r2     20  148M    - 1083 code            /snap/code/283/usr/share/code/code               jit wx
10190  9775 r2     22  279M    - 1241 code            /snap/code/283/usr/share/code/code               jit wx
10475 10158 r2      9  110M    -  730 code            /snap/code/283/usr/share/code/code               jit wx
11558 10158 r2      9  106M    -  683 code            /snap/code/283/usr/share/code/code               jit wx
11973 10158 r2     11  970M    - 2508 code            /snap/code/283/usr/share/code/code               jit wx
12133 12084 r2     11  144M    -  344 MainThread      /home/r2/.nvm/versions/node/v24.22.3/bin/node    jit wx
18378  7931 r2     41  230M    - 1137 ptyxis          /usr/bin/ptyxis                                  jit wx
20573  9778 r2     21  134M    -  882 code            /snap/code/283/usr/share/code/code               jit wx
20992 20967 r2      1  7.8M    -   60 sleep           /usr/lib/cargo/bin/coreutils/sleep               preload
hints: jit 19 · wx 15 · preload 3 · renamed 1 · hidden 0
```

The report has three parts: **header rows** about the whole system, a **table** with one row per
process, and a **footer** that counts the hints.

Read the `cross-view` line first. `nothing hidden` means that the kernel's process list, the
`/proc` listing and the memory-reclaim lists agree.

## Header rows

| Row | Meaning |
|---|---|
| `pmscan ps` | the time; the kernel version; the paging mode (`4-level paging` = 48-bit addresses, `5-level` = 57-bit); `PTI on` = page-table isolation, the Meltdown fix, which gives each process a second top-level page table without the kernel in it; the uptime |
| `processes` | how many processes have user memory and are listed, how many threads they run in total, and how many kernel threads were skipped (they have no user memory). When the task walk reached the module's `max_entries`, a line `! TRUNCATED: ...` follows. Processes are then missing, and the line says how to reload the module with a larger limit |
| `memory` | the total resident memory (RSS) of the listed processes, split into anonymous, file and shared memory, and their total swapped-out memory. A memory map shared by several processes (`vfork`) is counted once. Pages shared *between* maps, such as libc's code, count in every process, so the total is more than the RAM actually in use |
| `found by` | the three kernel walks, and how many distinct memory maps (`mm_struct`s) each found. `(truncated)` means a walk stopped at `max_entries`; `unavailable` means it could not run. The **task list** holds every process. The **MGLRU lists** are the page-reclaim lists, one per memory cgroup; `in N memcgs` counts the lists walked, many of them empty. The **swap list** holds only processes that have had pages swapped out |
| `init_mm` | at the end of the `found by` row. `ok (via kallsyms)`: the kernel's own memory descriptor was found and checked through the module's own lookup. `ok (via params)`: through the addresses `load.sh` passed. `unresolved`: not found or not valid, so the swap walk is unavailable (load the module with `scripts/load.sh`; the [kernel log](troubleshooting.md#kernel-log) says why) |
| `cross-view` | whether the task list, the `/proc` listing, the MGLRU lists and the swap list agree: `nothing hidden`, or `HIDDEN:` followed by what is hidden (details below this table). `/etc/ld.so.preload` shows the entries of the system-wide preload file as the loader reads them: `none` (no file) is normal; `none (no entries)` means the file exists but lists nothing |

**When something is hidden,** the `cross-view` row says `HIDDEN:` followed by
`N process(es) missing from the /proc listing` and/or `N mm(s) on a kernel list without a task`.
One indented line per item follows:
- `! hidden process PID (comm, exe): ...`;
- `! mm ... is on an MGLRU list (or the swap list) but no task owns it (last owner pid P COMM,
  users N)`, where `users` counts the references still held on it, pmscan's own left out.

## Columns

| Column | Meaning |
|---|---|
| `PID` | the process ID (thread-group ID), as the host's `ps` shows it |
| `PPID` | the parent's process ID; `0` for `systemd`, whose parent is the kernel's idle task |
| `USER` | the **real** user ID, as a name from the host's `/etc/passwd` (the number when it has no name) |
| `THR` | the number of threads. They share one address space, and so one row |
| `RSS` | resident memory: the pages in RAM (anonymous + file + shared memory), like `VmRSS` in `/proc/PID/status`. Units are binary: `K` KiB, `M` MiB, `G` GiB; `-` is zero |
| `SWAP` | the pages that are swapped out, like `VmSwap`; `-` is none |
| `VMAS` | the number of mappings (VMAs) in the address space, that is, the lines of `/proc/PID/maps` (`pmscan map PID` lists them); `-` when the process's memory-map lock was busy |
| `COMM` | the short name the process gives itself, at most 15 characters (`systemd-journald` shows as `systemd-journal`). The process can change it at any time. With `--tree` it is indented under its parent |
| `EXE` | the executable the kernel runs (`mm->exe_file`), which is much harder to fake than `COMM`. Paths over 48 characters are cut from the left as `...tail` (`-v` shows them whole). ` (deleted)` is added when the file was removed, but never for a memfd, which has no file on disk (`/memfd:NAME`) |
| `HINTS` | short words when something deserves a look; empty for most processes ([Hints](#hints)) |

### Extra columns with `-l`

| Column | Meaning |
|---|---|
| `VSZ` | virtual size: everything mapped, resident or not |
| `ANON` `FILE` `SHMEM` | the three parts of `RSS`: anonymous memory (heap, stacks), file pages (code, mapped files) and shared memory |
| `START` | when the process started: `HH:MM` today, `MonDD` this year, otherwise the year |
| `FLAGS` | five letters, `-` when off: `L` on an MGLRU list · `S` on the swap list · `K` KSM page merging on · `H` registered for transparent huge pages (khugepaged) · `D` the memory map is shared with another process (`vfork`, `CLONE_VM`) |
| `CGROUP` | the process's control group (from `/proc/PID/cgroup`), such as its systemd service or user session |

### Extra columns with `--kernel`

| Column | Meaning |
|---|---|
| `MM` | the kernel address of the process's `mm_struct` |
| `PGD` | the kernel address of its top-level page table |
| `PGD_PA` | that table's physical address |

`--kernel` also adds an `anchors` block above the table, with one row per anchor under a header
row `ANCHOR VALUE`. The anchors are the kernel's own `init_mm`; the memory descriptor that
swapper/0 (the idle task) is using (`init_task.active_mm`); the `mm_struct` of the pmscan process
itself; and the paging mode.

### The `VERDICT` column with `--deep`

`--deep` runs the [`libs` checks](libs.md) on every process and adds a `VERDICT` column:

| Verdict | Meaning |
|---|---|
| `ok` | no findings |
| `! N findings` | the checks found something; the findings are listed after the table |
| `? incomplete` | no findings, but some checks could not run |
| `gone` | the process exited or exec'd during the run |
| `error: ...` | the checks could not run at all |
| `- pmscan itself` | the pmscan process running the command |

A `deep:` line counts the verdicts. `--deep` is slow, because it runs a full `libs` check on every
process. It is also passive: it never brings a page back into any process's RAM. So a process
whose loader data is swapped out shows `? incomplete`. So do a 32-bit process, whose `link_map`
is not read, and a static program without a dynamic section, which has none
([R9](libs.md#how-pmscan-keeps-a-clean-system-clean)). So does a busy process with a thread that
kept running each time C4 looked ([C4](libs.md#c4-threads)). To check such a process, stop it
with `kill -STOP PID`, run `pmscan libs PID`, then resume it with `kill -CONT PID`.

## Hints

A hint is a pointer, not a verdict. To find out whether something is really wrong, run
`pmscan libs PID` on the process.

| Hint | Meaning |
|---|---|
| `deleted` / `upgraded` | the executable was deleted or replaced on disk since the process started (`upgraded`: by a package update) |
| `memfd` | it runs from a memfd or tmpfs: the program exists only in memory |
| `odd-path` | the executable is in `/tmp`, `/dev/shm`, `/var/tmp`, or another place other users can write to |
| `preload` | `LD_PRELOAD` or `LD_AUDIT` is set in its environment (`preload?`: the environment is swapped out) |
| `jit` | it has executable memory that comes from no file, as JIT compilers produce |
| `wx` | a mapping is writable and executable at once |
| `code-written` | a code page has a private copy: patched code, a breakpoint or a uprobe |
| `uprobes` | the kernel has placed uprobes in it |
| `traced` | a debugger or tracer is attached |
| `renamed` | its name does not match its executable or `argv[0]` (`renamed?`: `argv[0]` is swapped out) |
| `kthread-name` | a user process named like a kernel thread (`kworker/0:1`) |
| `hidden` | found by a kernel walk but missing from `/proc` |
| `busy` | its memory-map lock was held, so its counters were skipped |

## Footer and exit status

The `hints:` footer counts the processes with each hint. `-v` adds a table of the hints that
occur, under a header row `HINT MEANING`. It then adds the differences between the kernel walks
(`walk tasks \ lru: 0`: how many processes one walk found and the other did not).

| Code | Meaning |
|---|---|
| 0 | nothing to look at |
| 1 | a hidden process or an orphan `mm_struct`, or, with `--deep`, a process with findings |
| 2 | error; nothing produced |
| 3 | nothing hidden was found, but the task walk was truncated (`! TRUNCATED`), so processes are missing |
| 130 | interrupted by Ctrl-C (129: `SIGHUP`, 143: `SIGTERM`) |
| 141 | the reader closed the output early (`\| head`) |

An incomplete `--deep` check shows as `? incomplete` in the table, but does not change the exit
status.
