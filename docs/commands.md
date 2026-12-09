# Using the commands

This page covers what every `./pmscan` command has in common: the words the documentation uses,
the synopsis and how to read it, the values you supply, the common options and the exit status.
Each command then has a page of its own, with its options, examples and a guide to its output:

| Command | Page | Question it answers |
|---|---|---|
| `pmscan extract PID` | [extract.md](extract.md) | What exactly is this process running? Rebuild its executable from memory. |
| `pmscan libs PID` | [libs.md](libs.md) | Which code is loaded, why, and was any of it changed or hidden? |
| `pmscan map PID` | [map.md](map.md) | What is mapped where, down to the physical page? |
| `pmscan ps` | [ps.md](ps.md) | Which processes are there, and does any of them look odd? |

The same information is built into the command. `--help` works without root and without the
module:
```sh
./pmscan --help              # the commands, examples, exit status
./pmscan libs --help         # one command: what it does, every argument and option, examples
./pmscan --version
```

- [Words used in the documentation](#words-used-in-the-documentation)
- [Synopsis](#synopsis)
- [Values](#values)
- [Options of every command](#options-of-every-command)
- [Marks in the output](#marks-in-the-output)
- [Exit status](#exit-status)

## Words used in the documentation

The pages use a few technical words over and over. Here is what they mean.

| Word | What it means |
|---|---|
| **process** | a program that is running. Each one has a number, its **PID** |
| **thread** | one line of work inside a process. A process can run many threads at once. They all share the same memory |
| **kernel** | the core of Linux. It owns the hardware and keeps the records about every process |
| **kernel module** | a piece of code loaded into the running kernel. pmscan's module reads the kernel's records for the `./pmscan` command |
| **page** | the unit the kernel manages memory in: 4 KiB, or 2 MiB and 1 GiB for *huge pages* |
| **RAM**, **resident** | memory that is physically in the machine right now. A page that is *resident* is in RAM |
| **swap** | space on disk where the kernel parks pages it needs RAM for. A *swapped-out* page is not in RAM |
| **page cache** | the kernel's copy of file contents in RAM. A program's code pages are page-cache pages of its file |
| **virtual address** | an address as the process sees it. The kernel's **page tables** translate it to a **physical address** in RAM |
| **mapping** (VMA) | one piece of a process's memory, such as "the code of libc" or "the stack". `/proc/PID/maps` and `pmscan map` list them, one per row |
| **file-backed**, **anonymous** | a mapping that shows a file is *file-backed*. One with no file behind it (the heap, the stack) is *anonymous* |
| **ELF** | the file format of Linux programs and libraries. An ELF file has a header, **segments** (the parts the kernel loads) and **sections** (finer parts, such as `.text` for code) |
| **executable**, **library** | the program file, and the shared code files (`.so`) it uses |
| **loader** | `ld-linux-x86-64.so.2`, the program that loads a program's libraries at start-up. It keeps a list of them, the **`link_map`** |
| **soname** | a library's own name, stored inside it (`DT_SONAME`), such as `libc.so.6` |
| **inode** | the number by which the file system knows a file. Two paths with the same inode are the same file |
| **GOT**, **PLT** | the table of addresses through which a program calls library functions, and the small stubs that use it |
| **RELRO** | data that the loader makes read-only once start-up is done |
| **memfd** | a file that lives only in memory, with no path on disk |
| **JIT** | a *just-in-time* compiler: it makes machine code while the program runs, in memory with no file behind it |
| **load bias** | how far a program was moved from the addresses in its file when it was loaded |
| **finding**, **note**, **not checked** | the three kinds of result ([below](#marks-in-the-output)) |

## Synopsis

```
sudo ./pmscan ps      [--hints] [--sort rss|swap|pid|vmas] [--tree] [-l] [--kernel] [--deep] [-v] [--json]
sudo ./pmscan map     PID [ADDR] [--phys] [--elf [OBJ]] [-v] [--json]
sudo ./pmscan libs    PID [--pkg] [--allow FILE] [--passive] [-v] [--json]
sudo ./pmscan extract PID [-o DIR] [--no-run] [--libs | --object OBJ] [--flagged] [--swapin]
                          [--pkg] [--allow FILE] [--passive] [-v] [--json]
```

| Notation | Meaning | Example |
|---|---|---|
| plain word | type it as shown | `ps`, `--hints` |
| `UPPERCASE` | a value you supply ([Values](#values)) | `PID` → `1772` |
| `[ ... ]` | optional | `[--tree]`: add it or leave it out |
| `[--elf [OBJ]]` | an optional option whose value is also optional | `--elf` or `--elf libc.so.6` |
| `a\|b\|c` | exactly one of these values | `--sort rss` |
| `[--libs \| --object OBJ]` | one or the other, not both | `--libs` |

Options may come in any order, before or after `PID`, with one exception. Put `map --elf` after
the PID (`map 1772 --elf`). In `map --elf 1772`, the `1772` is taken as `OBJ`. `--allow FILE` may
be given more than once.

## Values

| Value | What to give | Example |
|---|---|---|
| `PID` | a process ID, as the host's `ps` shows it. A thread ID, a kernel thread or a zombie is refused, with a one-line reason | `1772`, `$$` (your shell), `$(pgrep -x cron)` |
| `ADDR` | a virtual address in the process, in hex, with or without `0x` (no sign, no `_`) | `0x7f3a40a29234` |
| `OBJ` | a loaded ELF object: its file name, soname or path, or any address inside it (with `0x`, or at least 8 hex digits) | `libc.so.6`, `0x7f3a40a29234` |
| `DIR` | a directory for `extract`'s output; created if missing. Under `sudo`, the output is written as the user who ran `sudo`, so that user must be able to write there | `~/evidence` |
| `FILE` | a file of allow rules ([format](libs.md#allow-rules)) | `my-rules.txt` |

## Options of every command

| Option | Effect |
|---|---|
| `-h`, `--help` | show the command's help and exit |
| `-v`, `--verbose` | more detail; each command's page says what it adds |
| `--json` | print one JSON object instead of text ([format](how-it-works.md#json-output)) |

`map`, `libs` and `extract` pin down the identity of the process they examine: its PID, its start
time and its exec counter. If the process execs or exits during the run, they stop with exit
status 2. They never mix two programs in one report. `ps --deep` marks such a process `gone` and
goes on.

## Marks in the output

| Mark | Meaning |
|---|---|
| `!` | a **finding**: something worth a look |
| `-` | a **note**: unusual, but with a normal explanation |
| `?` | **not checked**: something could not be examined, and the output says why |

## Exit status

| Code | Meaning | Returned by |
|---|---|---|
| 0 | done; nothing to look at | all |
| 1 | done; findings, or a hidden process or `mm_struct` | `libs`, `extract`; `ps` for a hidden process or an orphan `mm_struct`, or for findings with `--deep` |
| 2 | error or refusal; nothing produced | all |
| 3 | done, but incomplete: some checks could not run, or the module cut its output short (the output says which, and why) | `libs`, `extract` when there is no finding; `map` when the module cut its response short (`incomplete: ...`); `ps` when nothing hidden was found but the task walk was truncated (`! TRUNCATED`) |
| 130 | interrupted by Ctrl-C (`SIGINT`) | all |
| 129, 143 | stopped by `SIGHUP` (the terminal or ssh session closed) or by `SIGTERM` (`kill`) | all |
| 141 | the reader closed the output early (`\| head`); `extract`'s files are complete | all |

When a command stops with status 2, its one-line message says why. The common messages and their
fixes are listed in [troubleshooting.md](troubleshooting.md). An unexpected error (a bug in pmscan)
also exits with 2, after a Python traceback and `pmscan: internal error (traceback above)`. Please
report it.

An interrupted command stops cleanly, on Ctrl-C, `SIGHUP` and `SIGTERM` alike. `extract` deletes
its unfinished folder, and an earlier extraction of the same PID stays as it was. Once the new
extraction is complete and in place, it stays. If an earlier one could not be deleted, its name
is printed on stderr. Only `SIGKILL` can leave an unfinished folder behind
([extract.md](extract.md#the-output-folder)).
