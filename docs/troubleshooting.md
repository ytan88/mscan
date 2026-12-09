# Troubleshooting

The messages you may see, what causes each one, and how to fix it. Run every command from the
pmscan directory.

| Message | Cause | Fix |
|---|---|---|
| `pmscan: run as root: sudo ./pmscan COMMAND ...` | not root | use `sudo` |
| `pmscan: /proc/pmscan not found: load the module (sudo scripts/load.sh)` | module not loaded | `sudo scripts/load.sh` |
| `pmscan: /proc/pmscan/FILE: permission denied: run as root` | not root | use `sudo` |
| `pmscan: module protocol N (pmscan V), this tool needs protocol 3: rebuild and reload the module` | an older module is loaded | `make && sudo scripts/load.sh` |
| `pmscan: /proc/pmscan/FILE: needs CAP_SYS_ADMIN in the initial PID namespace` | run inside a container | run on the host |
| `pmscan: N is a thread of process M: give the process ID` | a thread ID was given | use the process ID it names |
| `pmscan: N is a kernel thread: it has no user memory` | kernel threads have no user memory | pick a user process (`pgrep -a NAME`) |
| `pmscan: process N is a zombie: its memory is gone` / `no process N` | the process exited | pick a running process |
| `pmscan: process N exec'd or exited during the run` | it changed while being read | run again |
| `pmscan: process N has no memory (exiting or exited)` / `process N is exiting` | the process is exiting | pick a running process |
| `pmscan COMMAND: error: argument PID: invalid int value: '...'` | the PID is not a number | give a numeric PID |
| `pmscan: ADDR '...' is not an address: give it in hexadecimal, such as 7f12a4c01000` | `map PID ADDR` with a value that is not hex | give the address in hex, with or without `0x` |
| `pmscan: 0x... is a kernel address: map explains user addresses (below 0x...)` | the address is above the user address space | give a user address |
| `pmscan: no loaded object '...' in process N: give a file name, soname, path or an address inside it` | `map --elf OBJ` matched no object | take a name from `pmscan libs PID` |
| `pmscan: cannot write to DIR: Permission denied (the output is written as USER, the user who ran sudo)` | `extract` writes as you, and you cannot write to `DIR` | use `-o` with a directory you can write to. To write as root (an evidence folder only root may write in), run `sudo env -u SUDO_UID ./pmscan extract ...` ([extract.md](extract.md#the-output-folder)) |
| `pmscan: DIR/NAME.PID exists and is not an earlier extraction: not replacing it` | a file, a symbolic link, or a non-empty folder without `manifest.txt` has that name | use another `-o DIR`, or move it |
| `pmscan: could not delete the earlier extraction, now DIR/.NAME.PID.old-XXXXXXXX: ...; the new extraction is complete` | `extract` was interrupted, or failed, while it deleted the extraction it replaced | delete that folder yourself |
| `pmscan: FILE:N: want EXE-GLOB CHECK-ID [OBJECT-GLOB [DETAIL-GLOB]]` / `pmscan: FILE:N: L2 rules need an OBJECT-GLOB` | line N of an allow file is malformed | fix that line ([allow rules](libs.md#allow-rules)) |
| `pmscan: FILE:N: no check X (CHECK-ID is one of L1, ..., P1)` | line N of an allow file names a check that does not exist | use one of the IDs listed ([allow rules](libs.md#allow-rules)) |
| `pmscan: FILE:N: No closing quotation (quote a glob that has a quote character in it)` | an unbalanced quote in an allow file | fix that line ([allow rules](libs.md#allow-rules)) |
| `pmscan: internal error (traceback above)` | a bug in pmscan (exit status 2) | report it, with the traceback |
| `note  PATH belongs to uid N, not to the writing user or root: ...` / `note  PATH is writable by other users (mode M, no sticky bit): ...` (also `mode M with an ACL`) / `note  PATH has an NFSv4 ACL (mode M): ...` (`extract`) | `PATH` is `DIR` or a folder above it. Another user can, or may be able to, replace or delete the extraction after the run | use `-o` with a directory of your own, below folders that only you or root can change |
| `run  not written: N KiB of SECTIONS not in memory (KINDS); try --swapin` | parts of the code were swapped out or never loaded | `--swapin`, or use `.mem`/`.elf` |
| `results may be filtered: ...` | something is preloaded into pmscan itself, or its view of memory differs from `/proc` | find and remove the preload, then run again |
| `! TRUNCATED: ...` (`ps`) | the task walk reached the module's `max_entries`, so processes are missing (exit status 3) | `sudo scripts/load.sh max_entries=16384` |
| `incomplete: ...` (`map`); `the module's output was cut short` (`libs`, `extract`) | the module had to cut its response about the process short; the results are partial (exit status 3) | run again; the reason names what was cut |
| `init_mm unresolved` (`ps`) | the module could not find or validate `init_mm`, so the swap walk is unavailable | load with `sudo scripts/load.sh`, which passes its address; the kernel log says why ([below](#kernel-log)) |
| `make`: `/lib/modules/.../build: No such file or directory` | kernel headers missing | `sudo apt install linux-headers-$(uname -r)` |
| `make`: `pmscan: the path to this directory must not contain spaces: move or rename it` (also: `... a quote (')`, `cannot find this Makefile's own directory (a space in its path?)`) | the checkout's path has a space or a single quote, which the build cannot handle safely | move or rename the directory |
| `make`: `pmscan: MAKEFILE_LIST must not be set on the command line or in the environment` (`tests/Makefile: ...` from `make -C tests`) / `pmscan: KDIR must not contain a quote (')` | `MAKEFILE_LIST` was given to `make` (it would point the paths `make clean` removes at another directory), or `KDIR` has a single quote | leave `MAKEFILE_LIST` out; give a `KDIR` without a quote |
| `load.sh: run as root (sudo)` | `scripts/load.sh` without `sudo` | `sudo scripts/load.sh` |
| `load.sh: .../build/pmscan.ko not found, run make first` | the module is not built | `make` |
| `load.sh: kallsyms addresses hidden; the module will try kallsyms itself (not possible on IBT/CFI kernels: swap walker then disabled)` | `/proc/kallsyms` hides addresses (`kptr_restrict`, or lockdown `confidentiality`) | none needed if the module finds them itself. On kernels with Intel IBT or CFI it cannot, and `ps` then shows `init_mm unresolved` |
| `insmod: ... Key was rejected by service` | Secure Boot requires signed modules | turn Secure Boot off, or sign the module |
| `insmod: ... Operation not permitted` | kernel lockdown (usually from Secure Boot) refuses unsigned modules | turn Secure Boot off, or sign the module |
| `insmod: ... Invalid module format` | built for another kernel | `make && sudo scripts/load.sh` |

When a command stops with exit status 2, its one-line message says why.

## Kernel log

The module also writes to the kernel log. `make log` shows its lines. `load.sh` prints the lines
of the load it just did. It finds them by a marker that it writes to the log first. Sometimes the
marker cannot be written (`kernel.printk_devkmsg=off`), or it is no longer in the log (the ring
buffer was overwritten). Then `load.sh` prints the last 30 `pmscan:` lines instead, which may
include earlier loads. After a failed `insmod` it ends with
`load.sh: insmod failed (exit N); see the pmscan: lines above`, or with `...; no pmscan: lines in
the kernel log` when there are none. The lines that point to a problem:

| Kernel log line (`pmscan: ...`) | Meaning |
|---|---|
| `IBT/CFI kernel: not calling kallsyms_lookup_name via kprobe address` / `kprobe on kallsyms_lookup_name failed (N)` | the module cannot look the addresses up itself on this kernel, and relies on those `load.sh` passes |
| `need init_mm, mmlist_lock and swapper_pg_dir addresses (run scripts/load.sh)` | the module could not look them up itself, and none were passed: load it with `scripts/load.sh` (on a kernel that hides `/proc/kallsyms` addresses, `load.sh` cannot pass them either) |
| `module parameters disagree with kallsyms: ...` | the addresses `load.sh` passed (named in the line) differ from the module's own lookup |
| `init_mm candidate rejected: its pgd is not swapper_pg_dir` | an `init_mm` address failed validation |
| `mmlist_lock candidate rejected: does not read as an unlocked spinlock` | an `mmlist_lock` address failed validation |
| `init_mm, mmlist_lock or swapper_pg_dir address outside the kernel image` | an address passed to the module is not a kernel symbol |
| `init_mm_addr or mmlist_lock_addr is not that symbol's address (kallsyms)` | the module could not look the addresses up itself, and the kernel's symbol table names a passed address as something else |
| `init_mm/mmlist_lock not resolved (N): swap walker and init_mm anchor disabled` | the result of any of the above: everything works except the swap walk and the `init_mm` anchor (`ps` shows `init_mm unresolved`) |
| `max_entries must be in [16, 1048576]` | the module refused a `max_entries` value |
| `init_mm.mmlist looks inconsistent (racing update?)` | harmless: the list of processes with swapped-out memory changed while the module checked it; `init_mm` is still accepted |
