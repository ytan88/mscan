# `pmscan extract`: rebuild a program from memory

`pmscan extract PID` rebuilds the program a process is running from that process's memory, byte for
byte. It runs the [`libs` checks](libs.md) in the same pass. It writes three copies of the
program, each for a different use, plus files that record where every byte came from.

This page explains the options, the console summary and every output file. To analyse the
extracted code, continue with [reverse-engineering.md](reverse-engineering.md). The words used
here (page, RAM, swap, page cache, segment) are explained in
[commands.md](commands.md#words-used-in-the-documentation).

- [Usage](#usage)
- [The console summary](#the-console-summary)
- [Kinds of bytes](#kinds-of-bytes)
- [The output folder](#the-output-folder)
- [Why three copies of the program](#why-three-copies-of-the-program)
- [The runnable copy](#the-runnable-copy)
- [The `.map` file](#the-map-file)
- [`manifest.txt`](#manifesttxt)

## Usage

```
sudo ./pmscan extract PID [-o DIR] [--no-run] [--libs | --object OBJ] [--flagged] [--swapin]
                          [--pkg] [--allow FILE] [--passive] [-v] [--json]
```
The image is built only from RAM. Pages that the process never touched are taken from the page
cache, never from disk. Bytes that are not in RAM at all (swapped out, or never loaded) are
written as zeros and reported. Only the runnable copy's writable data may come from the program
file on disk ([below](#the-runnable-copy)).

| Argument / option | Effect |
|---|---|
| `PID` | the process whose program to rebuild |
| `-o DIR` | write `DIR/<name>.<pid>/` instead of `./pmscan_output/<name>.<pid>/`. Under `sudo`, the output is written as the user who ran `sudo`, so that user must be able to write to `DIR` ([below](#the-output-folder)) |
| `--no-run` | do not write the runnable copy `<name>.run` |
| `--libs` | also extract every loaded library, into `objects/` |
| `--object OBJ` | also extract one loaded object, into `objects/` (not together with `--libs`). If no object matches, `extract` still runs and says so in a `note` row |
| `--flagged` | also save the memory regions that C1–C4 and M5 findings point at, into `anon/` (at most 64 MiB each; swapped-out pages only with `--swapin`). This includes the writable and executable mappings of a file that C1 names. Also save every object with findings, into `objects/`. It can be combined with `--libs` or `--object` |
| `--swapin` | also read swapped-out and never-loaded pages through `/proc/PID/mem`. This brings them into the process's memory, so the process is no longer left untouched |
| `--pkg` | as for `libs`: also run check L5 |
| `--allow FILE` | as for `libs`: extra [allow rules](libs.md#allow-rules) |
| `--passive` | as for `libs`: never bring a page back into RAM; the checks that need such a page are *not checked*. A program whose file is shared memory (a memfd, a tmpfs or `/dev/shm` file) is not read back for the runnable copy either. The copy is then built from the pages in RAM only, so it may be not written or not compared |
| `-v` | also list the notes about parts that were not written |
| `--json` | one JSON object instead of text |

```sh
sudo ./pmscan extract 1772 -o ~/evidence             # -> ~/evidence/cron.1772/
sudo ./pmscan extract 1772 --object libc.so.6        # also libc, as found in memory
sudo ./pmscan extract 1772 --flagged                 # also everything a check flagged
```
The exit status is that of the `libs` checks: 0, 1 for findings, 3 when some checks could not run,
and 2 on an error. On an error nothing is written, and an earlier extraction of the same PID stays
as it was. The same holds for a run interrupted before its files are complete: 130 for Ctrl-C, 129
for `SIGHUP` and 143 for `SIGTERM`. A run can also be interrupted after that, while the earlier
extraction is being deleted (still 130, 129 or 143). Then the new extraction stays, and the
message on stderr names the earlier folder left behind ([below](#the-output-folder)). When the
reader closes the console output early (`| head`), the status is 141, and the files are complete.

## The console summary

The complete console output for a `sleep` process:
```
$ sudo ./pmscan extract 20991
sleep  pid 20991  /usr/lib/cargo/bin/coreutils/sleep
  image     pmscan_output/sleep.20991/sleep.mem   11,807,104 bytes   ELF64 DYN x86-64, 4 PT_LOAD, load bias 0x6407a4cb9000
  from RAM  100.0%: process frames 42.5% (private copies 8.5%), page cache 57.5%
  run       pmscan_output/sleep.20991/sleep.run   runnable; identical to the mapped file
  needs     NAME                  PATH                                            ASKED FOR BY
            libsystemd.so.0       /usr/lib/x86_64-linux-gnu/libsystemd.so.0.42.0  sleep
            libselinux.so.1       /usr/lib/x86_64-linux-gnu/libselinux.so.1       sleep
            libgcc_s.so.1         /usr/lib/x86_64-linux-gnu/libgcc_s.so.1         sleep
            libm.so.6             /usr/lib/x86_64-linux-gnu/libm.so.6             sleep
            libc.so.6             /usr/lib/x86_64-linux-gnu/libc.so.6             sleep
            libpcre2-8.so.0       /usr/lib/x86_64-linux-gnu/libpcre2-8.so.0.14.0  libselinux.so.1
            ld-linux-x86-64.so.2  /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2  PT_INTERP
  also      nothing else loaded
  checks    no findings in 15 checks, skipped L5 (--pkg not given); details in pmscan_output/sleep.20991/libs.txt
  note      /home/r2/projects/pmscan is writable by other users (mode 775, no sticky bit): they can replace or delete this extraction
  note      /home/r2/projects is writable by other users (mode 775, no sticky bit): they can replace or delete this extraction
```
The two `note` rows warn that other users can write to folders above the output folder
([below](#the-output-folder)).

Read three rows first:
- `from RAM`: how much of the program could be rebuilt from memory.
- `run`: whether a runnable copy was written, and whether it matches the file on disk.
- `checks`: the `libs` verdict.

| Row | Meaning |
|---|---|
| first line | the executable's name, the PID and the executable's path. For a memfd, the path is `/memfd:NAME`, as `libs`, `map` and `ps` show it, without the ` (deleted)` the kernel adds; the `.map` file and `manifest.txt` keep the kernel's text |
| `replaced` | only when shown: this PID's earlier output folder was replaced by the new one. (This is unrelated to the `replaced` kind of bytes) |
| `image` | the `.mem` file; its size (the size of the program file); and the layout read from its ELF header: class, type, machine, number of `PT_LOAD` segments and load bias. `header not in memory (layout from the VMAs)` when the header page was not in RAM |
| `from RAM` | how much of the file came from RAM. **Process frames** are pages the process has mapped (kinds `file`, `anon`, `zero` and `replaced`). **Private copies** are those it wrote to (`anon`). **Page cache** is the file's own copy in RAM, read without disk I/O, for pages the process never mapped (`cache`). **Replaced**, shown only when there is any, counts ranges that something else is mapped over (finding M5) |
| `missing` | only when shown: the bytes that were not in RAM, by [kind](#kinds-of-bytes), each spelled out (`swapped out 4 KiB`). They are zeros in the image |
| `swapin` | only with `--swapin`: how many pages were read back through `/proc/PID/mem` |
| `only copy` | only when shown: the executable was deleted, replaced on disk, or runs from a memfd, so this image is the only copy left |
| `loader` | only when shown: the process was started as `ld.so PROGRAM`: `started through LOADER: the image is the program PATH, not the loader` |
| `script` | only when shown: an interpreter (python, perl, a shell, node, …) is running a script file, named here. The script is not extracted. See the rules below this table |
| `run` | the runnable copy, and how it compares with the mapped program file. See the values below this table |
| `needs` | a table of the libraries the program needs, under a header row: `NAME`, the `PATH` of the file it was found in, and `ASKED FOR BY`, the program or library whose `DT_NEEDED` names it (as in the [`libs` object table](libs.md#columns)). The loader comes last, asked for by `PT_INTERP`, or by `ld.so PROGRAM` when the process was started through it. `nothing (static program)` for a statically linked program; `-` when none could be identified |
| `also` | a table of everything else that is loaded, under a header row: a mark (`!` has a finding, `-` otherwise), `NAME`, `PATH`, and `WHY` it is there. The reasons are listed below this table. `nothing else loaded` when there is nothing |
| `checks` | the `libs` verdict in one line, with the checks that were skipped (L5 without `--pkg`) and `(N allowed by rule)` when rules allowed findings; or up to eight findings and their count. The full report is in `libs.txt` |
| `run  !` | only when shown, with or without findings: a warning that the runnable copy differs from the program file on disk. When the two could not be compared, it warns that the copy contains code the checks found changed. Start it only in a VM or sandbox |
| `note` | only when shown: something that was not written, or written in part, and why (with `-v`, also the copies that were not written). Also a warning that `DIR`, or a folder above it, belongs to another user, or that other users can write to it ([below](#the-output-folder)) |

**The `script` row.** The script file is read from the interpreter's command line, by that
interpreter's own option rules, without bringing it back into RAM. For `ld.so PROGRAM`, the
loader's own options are skipped first. The row appears only when it names a script file for
certain. It does not appear for code given on the command line (`-c`, `-e`), a module (`-m`),
standard input (`-`, `bash -s`), or an interpreter pmscan does not know. For `java` it appears only
with `-jar FILE`, and for `awk` only with `-f FILE`.

**The `run` row** says one of these:
- `identical to the mapped file`;
- `same as the mapped file except the zeroed section-table fields`: the ELF header's section-table
  fields were zeroed, because the section table was not in memory;
- `differs from the mapped file in` followed by the parts that differ and their byte counts. The
  parts are `the ELF header`, `program headers` (the program-header table itself), the names of
  the sections the other bytes lie in, or `(no section)` for bytes outside every section. Then
  `(N bytes not in memory, not compared)` when some bytes were zero-filled; they never count as
  differences;
- `not compared:` and why: the file is not readable, its size differs from the copy's, or, with
  `--passive`, it is shared memory not all in RAM;
- `not written (--no-run)`, or `not written:` and why. With `--passive`, for a program in shared
  memory, the reason is `the writable segment's starting values are not all in RAM (shared memory:
  not read back with --passive)`.

**The `WHY` column of the `also` table** says one of these: `preloaded (LD_PRELOAD)` (or another
preload source); `preloaded (hidden: no preload source names it, see L3)` for a hidden preload;
`dlopen() plugin`; `dlmopen() plugin (own namespace)`; `not in link_map: not loaded by ld.so`
(code mapped by hand); `nothing needs it (link_map not readable: dlopen() or a wiped preload)`;
`needed by LIB`; or `header not readable`.

## Kinds of bytes

Every byte of the image has a kind. The `.map` file and `manifest.txt` use these names. The console
describes them in words: `process frames` = `file` + `anon` + `zero` + `replaced`, `private copies`
= `anon`, `page cache` = `cache`, and the `missing` row spells out each missing kind.

| Kind | Where the byte came from |
|---|---|
| `file` | a page-cache page the process has mapped (the file's own page); for the `[vdso]`, the kernel's vDSO page |
| `anon` | a private copy the process wrote to (relocations, `.data`, the tail of `.bss`) |
| `zero` | the shared zero page |
| `cache` | the file's page cache, for a page the process never mapped |
| `replaced` | something else is mapped over this part of the program (finding M5) |
| `swap` | missing: swapped out (also shared memory whose page is in swap) |
| `nopte` | missing: never loaded, and not in the page cache |
| `novma` | missing: nothing is mapped there |
| `noread` | missing: a memory error, memory the module must not read (device, hugetlb or inaccessible memory), or a page that is not the mapped file's own (a page a driver inserted) |
| `busy` | missing: it kept changing while it was being read |
| `other` | missing: another kind of page-table entry: a page being migrated, device memory, a guard marker or a poisoned page |
| `gap` | missing: loaded by no segment and not cached (the section headers, for example) |

## The output folder

The files go to `./pmscan_output/<name>.<pid>/`, or to `DIR/<name>.<pid>/` with `-o DIR`.
For the `sleep` above:
```
$ ls -l pmscan_output/sleep.20991
total 34796
-rw------- 1 r2 r2     3118 Dec  8 21:36 libs.txt
-rw------- 1 r2 r2     2236 Dec  8 21:36 manifest.txt
-rw------- 1 r2 r2 11807104 Dec  8 21:36 sleep.elf
-rw------- 1 r2 r2   192681 Dec  8 21:36 sleep.map
-rw------- 1 r2 r2 11807104 Dec  8 21:36 sleep.mem
-rwx------ 1 r2 r2 11807104 Dec  8 21:36 sleep.run
```

| File | Content |
|---|---|
| `<name>.mem` | **the evidence**: the program file as found in memory, every byte at its file offset; missing bytes are zeros |
| `<name>.elf` | **for analysis** (readelf, objdump, Ghidra): the same image with only the loader's own run-time changes undone. `.dynamic` is restored to the file's values and `DT_DEBUG` is cleared. When the section header table was not in RAM, `e_shoff`, `e_shnum` and `e_shstrndx` are zeroed. `manifest.txt` lists every change. Not runnable |
| `<name>.run` | **the runnable copy**: code and read-only data from memory, writable data from the program file's starting values ([below](#the-runnable-copy)) |
| `<name>.map` | where every byte came from: one line per run of bytes, with its kind, virtual address and physical address ([below](#the-map-file)) |
| `libs.txt` | the full `pmscan libs` report at the time of extraction. When the self-check printed `results may be filtered: ...` lines, they come first |
| `manifest.txt` | process identity, time, kernel, options, coverage per segment, the sources of `.run`, and the sha256 of every other file ([below](#manifesttxt)) |
| `objects/` | with `--libs`, `--object`, or `--flagged` (the objects with findings): the loaded objects, as `<name>.mem` and `<name>.map`. A second object with the same file name is saved as `<name>.<base address in hex>` |
| `anon/` | with `--flagged`: the regions that C1–C4 and M5 findings point at, as `<start>-<end>.bin` (raw bytes; `<end>` is the end of what was saved, at most 64 MiB). Pages that were not in RAM are zeros, or, in a file mapping, read from the mapped file; a `note` counts both |

### The folder's name

- `<name>` is the executable's file name, not the name the process gives itself.
- Characters other than letters, digits and `._+-` are replaced by `_`. Leading dots are removed,
  so the folder is never hidden (`.x` gives `x`). A name left empty gives `exe`.
- A program running from a memfd is named `memfd-<name>`.
- A name longer than 64 characters is cut to 55 and ends with `-` and 8 hex digits of the SHA-256
  of the whole name. `manifest.txt` and the `.map` file keep the full path.

### Replacing an earlier extraction

- While `extract` runs, the folder is `DIR/.<name>.<pid>.part-XXXXXXXX`. It is renamed to
  `<name>.<pid>` only when it is complete. So a failed run, or one stopped by Ctrl-C, `SIGHUP` or
  `SIGTERM`, leaves nothing behind. Only `SIGKILL` (or a power cut) can leave the `.part` folder;
  delete it by hand.
- Extracting the same PID again replaces an earlier extraction (a folder with `manifest.txt`, or an
  empty folder), but only once the new one is complete.
- A file, a symbolic link, or a non-empty folder without `manifest.txt` of that name stops
  `extract` with `... exists and is not an earlier extraction: not replacing it`.
- To replace it, `extract` first moves the earlier extraction aside, to
  `DIR/.<name>.<pid>.old-XXXXXXXX`. Then it renames the new folder into place, and then it deletes
  the old one. If that last step is interrupted or fails, the new extraction is complete, and
  `pmscan: could not delete the earlier extraction, now DIR/.<name>.<pid>.old-XXXXXXXX: ...` names
  the folder left behind.

### Who owns the files

- Under `sudo`, every file and folder is written as the user who ran `sudo`. So the files belong
  to you, not to root, and `DIR` must be writable by you. Otherwise: `cannot write to DIR:
  Permission denied (the output is written as USER, the user who ran sudo)`.
- The files have mode 0600, because process memory can hold secrets. The runnable copy and the
  folders have mode 0700.
- The user and group are those that `sudo` passes on (`SUDO_UID`, `SUDO_GID`). The group comes
  from `/etc/passwd` only when `SUDO_GID` is not set. The user's name comes from `/etc/passwd`, or
  from `SUDO_USER` for a user who is not in it (LDAP, sssd). The other groups come from the
  system's user database.
- Without `SUDO_UID` (a root shell, or `sudo env -u SUDO_UID ./pmscan extract ...`), the output is
  written as root. Use this for a `DIR` that only root may write in, such as an evidence folder.

### Who else could change the files

The files themselves are always created safely. But whoever owns `DIR` or a folder above it, or
may rename files in one of them, can replace or delete the extraction afterwards. (A folder above
`DIR` can be renamed away and a fake `DIR` put in its place.) So `extract` checks `DIR` and every
folder above it, up to `/`, and adds a `note` for each folder that:
- belongs to a user other than you or root: `PATH belongs to uid N, not to the writing user or
  root: ...`;
- other users can write to, and that has no sticky bit: `PATH is writable by other users (mode M,
  no sticky bit): ...`.

`PATH` is `DIR` as given, or the real path of a folder above it. Use a directory of your own for
evidence.

Write access for the folder's group does not count when that group is your own private group, as
the local files show it. That means all of these are true:
- you are in `/etc/passwd` with that group as your primary group;
- `/etc/group` has a line for it that lists no other member;
- no other user in `/etc/passwd` has it as primary group;
- the system's user database agrees: it lists the group with no member but you.

These cases get the note anyway:
- a user or group that comes from elsewhere (LDAP, sssd, NIS, or members that the user database
  adds to a local group);
- an `/etc/group` line whose group ID is not a number (NIS's `+`);
- a folder with an access ACL (POSIX, or NFSv4 on an NFS mount whose server supports ACLs). The
  group bits are then the limit for named users and groups too (`mode M with an ACL, no sticky
  bit`);
- a folder with an NFSv4 ACL, even when its mode lets no one else write, because the mode bits do
  not show who may write there (`PATH has an NFSv4 ACL (mode M): ...`). The NFS client lists such
  an ACL whenever the server supports ACLs, so every folder on such a mount gets the note.

ACLs on CIFS mounts are not seen.

## Why three copies of the program

The code is the same in all three copies. They differ in the writable data. In memory, that data
holds the *running process's state*: heap pointers, counters, and addresses the loader has already
adjusted. That state is evidence. A hijacked GOT entry, for example, is visible only there.

| Copy | Writable data | Use it to |
|---|---|---|
| `.mem` | as found in memory | keep as evidence: exactly what was in RAM |
| `.elf` | as found in memory, without the loader's own bookkeeping | open in readelf, objdump or Ghidra |
| `.run` | the file's starting values | run it |

`.mem` and `.elf` keep the process's state, so they crash if started. `.run` replaces just that
state with the file's starting values, so it starts cleanly. In return, it cannot show hooks in
writable data.

## The runnable copy

Start the runnable copy as you would the program. For example, a shell extracted from memory:
```
$ sudo ./pmscan extract 19794
bash  pid 19794  /usr/bin/bash
  image     pmscan_output/bash.19794/bash.mem   1,540,520 bytes   ELF64 DYN x86-64, 4 PT_LOAD, load bias 0x5ae52375c000
  from RAM  100.0%: process frames 95.2% (private copies 3.2%), page cache 4.8%
  run       pmscan_output/bash.19794/bash.run   runnable; identical to the mapped file
  needs     NAME                  PATH                                            ASKED FOR BY
            libtinfo.so.6         /usr/lib/x86_64-linux-gnu/libtinfo.so.6.6       bash
            libc.so.6             /usr/lib/x86_64-linux-gnu/libc.so.6             bash
            ld-linux-x86-64.so.2  /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2  PT_INTERP
  also      nothing else loaded
  checks    no findings in 15 checks, skipped L5 (--pkg not given); details in pmscan_output/bash.19794/libs.txt
  note      /home/r2/projects/pmscan is writable by other users (mode 775, no sticky bit): they can replace or delete this extraction
  note      /home/r2/projects is writable by other users (mode 775, no sticky bit): they can replace or delete this extraction
```
```
$ ./pmscan_output/bash.19794/bash.run -c 'echo hi'
hi
```

You can also make the copy your shell. Started with no arguments, it takes over the terminal tab as
an interactive shell. It reads your `~/.bashrc` like any `bash`, so its prompt looks the same as
before. Two commands typed into it show which shell is really running. Here, with the shell
extracted above:
```
$ cd pmscan_output/bash.19794
$ ./bash.run
$ pstree -sp $$
systemd(1)───systemd(7931)───ptyxis(18378)───ptyxis-agent(18386)───bash(19794)───bash.run(21612)───pstree(21613)
$ readlink /proc/$$/exe
/home/r2/projects/pmscan/pmscan_output/bash.19794/bash.run
```
`$$` is the PID of the shell that reads the command. `pstree -sp` prints that process with all its
parents, each with its PID. Read the chain from the right:
- `pstree(21613)`: the command just typed;
- `bash.run(21612)`: the shell that ran it, which is the copy rebuilt from memory;
- `bash(19794)`: the shell the copy was started from. Here it is also the shell that was extracted;
- `ptyxis-agent(18386)`, `ptyxis(18378)`: the terminal app, with `systemd` above it.

`readlink /proc/$$/exe` names the program file of that same shell: the extracted `bash.run`. So the
commands typed now run in the extracted program. That proves the copy works as a real shell, not
just for one command. Type `exit` to leave it and return to your own shell.

Notes on the runnable copy:
- A multi-call program (BusyBox, uutils coreutils) picks its tool by its file name. Copy it to that
  name first: `mkdir -p ~/try && cp ls.run ~/try/ls && ~/try/ls`.
- It is written only when all code and read-only data were in RAM, because zeros in code would run
  as wrong instructions. Otherwise the `run` row says `not written: N KiB of SECTIONS not in
  memory (KINDS); try --swapin`.
- It starts fresh, like typing the command. It does not get the original arguments, environment,
  open files or privileges, and it uses the libraries installed now.
- Its writable data comes from the page cache when the file's pages are cached there, and
  otherwise from the program file on disk. `manifest.txt` (`run`) says how many bytes came from
  each source.
- **The runnable copy contains the code that ran, changes included.** When it differs from the
  program file on disk, `extract` says so (`run  !`), whether or not the checks found something.
  Start such a copy only in a VM or sandbox. Bytes that were not in memory (zero-filled) are left
  out of that comparison and counted (`N bytes not in memory, not compared`).

## The `.map` file

The `.map` file records where every byte of `.mem` came from. Names and paths are escaped as in
[`manifest.txt`](#manifesttxt). It has one line per run of bytes, so it is long. These commands
show it in parts. First, its header lines, segment lines and VMA lines, for the `sleep` above:
```
$ grep -E '^(#|seg|vma)' pmscan_output/sleep.20991/sleep.map
# exe pid=20991 comm=sleep mm=ffff88cf0e90c600 pagecache=1 inode_size=11807104 path=/usr/lib/cargo/bin/coreutils/sleep
# id pid=20991 start=1616614239716 exec=14
# found by=task-list-walk on_tasks=yes on_lru=yes on_swap=no
# pmscan 2.0 extract layout=header pagecache=1
# elf class=64 type=DYN machine=62 entry=0x109930 phoff=0x40 phnum=15 shoff=0xb42100 shnum=34 shentsize=64
# hdr_va=6407a4cb9000 bias=0x6407a4cb9000 auxv_bias=0x6407a4cb9000 ok
# size=11807104 load_end=0xb41f78 sht_end=0xb42980
seg 0 ph=2 off=0x0 filesz=0xf30f0 memsz=0xf30f0 vaddr=0x0 R-- va=6407a4cb9000-6407a4dac0f0 carries=0x0-0xf30f0
seg 1 ph=3 off=0xf4000 filesz=0x4cf3ed memsz=0x4cf3ed vaddr=0xf4000 R-X va=6407a4dad000-6407a527c3ed carries=0xf4000-0x5c33ed
seg 2 ph=4 off=0x5c4000 filesz=0x411ed0 memsz=0x411ed0 vaddr=0x5c4000 R-- va=6407a527d000-6407a568eed0 carries=0x5c4000-0x9d5ed0
seg 3 ph=5 off=0x9d69f0 filesz=0x16b588 memsz=0x16b980 vaddr=0x9d69f0 RW- va=6407a568f9f0-6407a57fb370 carries=0x9d6000-0xb41f78
vma 6407a4cb9000-6407a4dad000 r--p 00000000 08:02 918071 /usr/lib/cargo/bin/coreutils/sleep
vma 6407a4dad000-6407a527d000 r-xp 000f4000 08:02 918071 /usr/lib/cargo/bin/coreutils/sleep
vma 6407a527d000-6407a568f000 r--p 005c4000 08:02 918071 /usr/lib/cargo/bin/coreutils/sleep
vma 6407a568f000-6407a57f5000 r--p 009d6000 08:02 918071 /usr/lib/cargo/bin/coreutils/sleep
vma 6407a57f5000-6407a57fb000 rw-p 00b3c000 08:02 918071 /usr/lib/cargo/bin/coreutils/sleep
# FILE_START-FILE_END KIND SEG VA_START-VA_END PA_START-PA_END
# total size=11807104 file=4018112 anon=1000840 zero=0 cache=6788152 replaced=0 nopte=0 swap=0 other=0 busy=0 noread=0 novma=0 gap=0
```
Between `# FILE_START-FILE_END ...` and `# total` come the runs, one per line. This file has
2,332 of them:
```
$ grep -c '^  ' pmscan_output/sleep.20991/sleep.map
2332
```
```
$ grep '^  ' pmscan_output/sleep.20991/sleep.map | head -12
  00000000-00001000 file    0 6407a4cb9000-6407a4cba000 000114801000-000114802000
  00001000-00002000 file    0 6407a4cba000-6407a4cbb000 0001103ce000-0001103cf000
  00002000-00003000 file    0 6407a4cbb000-6407a4cbc000 00042e3d7000-00042e3d8000
  00003000-00004000 file    0 6407a4cbc000-6407a4cbd000 0001147ed000-0001147ee000
  00004000-00018000 file    0 6407a4cbd000-6407a4cd1000 000119f64000-000119f78000
  00018000-00019000 file    0 6407a4cd1000-6407a4cd2000 000117a87000-000117a88000
  00019000-0001a000 file    0 6407a4cd2000-6407a4cd3000 00011210a000-00011210b000
  0001a000-0001c000 file    0 6407a4cd3000-6407a4cd5000 000119fa0000-000119fa2000
  0001c000-00025000 file    0 6407a4cd5000-6407a4cde000 000117a88000-000117a91000
  00025000-00026000 file    0 6407a4cde000-6407a4cdf000 000119f63000-000119f64000
  00026000-00028000 file    0 6407a4cdf000-6407a4ce1000 000119fde000-000119fe0000
  00028000-0002d000 file    0 6407a4ce1000-6407a4ce6000 00011a01c000-00011a021000
```

| Line | Meaning |
|---|---|
| `# exe` | the process, its `mm_struct` address, whether the page cache was used, the file size and the path of the executable the kernel runs |
| `# program` | only for `ld.so PROGRAM`, the second line: the program the image is (device, inode, `inode_size` or `-`, path), because `# exe` then describes the loader |
| `# object` | (in `objects/*.map`, instead of `# exe`) the PID, the object's name, its base address and its path |
| `# id` | the process identity that every request carried: PID, start time (ns since boot), exec counter |
| `# found` | the kernel lists the process was found on |
| `# pmscan` | the pmscan version, and `layout=header` (from the ELF header in memory) or `layout=vmas` (from the memory map, when the header was not in RAM) |
| `# elf` | the ELF header fields: class, type, machine (62 = x86-64), entry point, positions of the program and section headers |
| `# hdr_va` | where the header is mapped, the load bias, the bias the kernel reported at start (`auxv_bias`), and `ok` when they agree, `MISMATCH` when they do not (compare finding M5). `auxv_bias=- (AT_ENTRY is not this object's)` for any object other than the executable (a library, or the program of `ld.so PROGRAM`), and `- (no AT_ENTRY)` when the kernel passed none |
| `# size` | the image size, the end of the last loaded byte (`load_end`) and the end of the section header table (`sht_end`) |
| `# header not in memory` | replaces `# elf`, `# hdr_va` and `# size` when the ELF header was not in RAM (`layout=vmas`), and gives the image size. The `seg` lines then carry only `off`, `filesz` and `va`, taken from the VMAs (`ph=-`) |
| `seg` | one per `PT_LOAD`: its index among the `PT_LOAD`s, `ph=` its program header number, file offset, sizes, link-time address, flags, run-time range (`va=`), and the file bytes this segment supplies (`carries=`) |
| `vma` | the program's mappings, as in `/proc/PID/maps` |
| runs | one line per run of bytes with the same source: the file range in `.mem`, the [kind](#kinds-of-bytes), the segment, the virtual range, and the physical range (`-` when there is none, and `- - -` for bytes that no segment maps) |
| `# total` | the bytes of each kind; they add up to `size` |

## `manifest.txt`

`manifest.txt` has one row per fact. For the `sleep` above:
```
$ cat pmscan_output/sleep.20991/manifest.txt
pmscan 2.0 extract
time        2026-12-08 21:36:54 -0800
kernel      7.0.0-48-generic
process     pid=20991 start=1616614239716 exec=14 comm=sleep
exe         /usr/lib/cargo/bin/coreutils/sleep dev=08:02 ino=918071 size=11807104 flags=-
program     /usr/lib/cargo/bin/coreutils/sleep
options     none
layout      header, load bias 0x6407a4cb9000
coverage    11807104 of 11807104 bytes from RAM (100.0%)
bytes by kind
  cache          6788152  not mapped by the process, copied from the file's page cache
  file           4018112  page-cache frames mapped by the process (the file's own pages)
  anon           1000840  private copies the process wrote to (relocations, .data, .bss tail)
segments
  seg 0 R-- off=0x0 size=0xf30f0: 100.0% from RAM
  seg 1 R-X off=0xf4000 size=0x4cf3ed: 100.0% from RAM
  seg 2 R-- off=0x5c4000 size=0x411ed0: 100.0% from RAM
  seg 3 RW- off=0x9d69f0 size=0x16b588: 100.0% from RAM
elf         sleep.elf is sleep.mem with 8 changes:
  .dynamic[12] tag 0x6ffffef5 at 0xb267e0: 0x6407a4cb93c8 -> 0x3c8
  .dynamic[13] tag 0x5 at 0xb267f0: 0x6407a4cbb0c0 -> 0x20c0
  .dynamic[14] tag 0x6 at 0xb26800: 0x6407a4cb9410 -> 0x410
  .dynamic[17] tag 0x15 at 0xb26830: 0x7de556292b58 -> 0x0
  .dynamic[18] tag 0x3 at 0xb26840: 0x6407a57df958 -> 0xb26958
  .dynamic[21] tag 0x17 at 0xb26870: 0x6407a4dac048 -> 0xf3048
  .dynamic[22] tag 0x7 at 0xb26880: 0x6407a4cbc4c8 -> 0x34c8
  .dynamic[29] tag 0x6ffffff0 at 0xb268f0: 0x6407a4cbbff4 -> 0x2ff4
run         memory 4018112 bytes, page cache 7788992 bytes; identical to the mapped file
note        /home/r2/projects/pmscan is writable by other users (mode 775, no sticky bit): they can replace or delete this extraction
note        /home/r2/projects is writable by other users (mode 775, no sticky bit): they can replace or delete this extraction
verdict     no findings
sha256
  5f32679390c9574dceecb624aaa5eeb0e6cdb9d269331e39e057f4494d04eeb7  libs.txt
  48ca7493eb01faac397c3114114d88180d46b1108a3453493b4fcd55f5ebd4d5  sleep.elf
  f38883376fdb8b51a0042a79184be3ba325aa3f9368e23e3963e52c68819c4ee  sleep.map
  31df5a3238e4018ba167ad1bef91ce58f6609b3bfe7fe5fa9a309838a0d0735f  sleep.mem
  f84e76ea4da1e0c4e92254bd0d7dccdabe2c8b3098e734f27997dae3ee5d8e02  sleep.run
```

A name or path that holds a control character, or a byte that is not UTF-8, is written with
escapes (`\n`, `\x1b`, `\udcff`). Its backslashes are then doubled, so that an escape cannot be
confused with text.

| Row | Content |
|---|---|
| first line | `pmscan VERSION extract`: the pmscan version that wrote it |
| `time`, `kernel` | when it was written, and on which kernel |
| `process` | PID, start time, exec counter, `comm` |
| `exe` | path, device, inode, size, flags |
| `program`, `script`, `options` | the program extracted (`(started through the loader)` for `ld.so PROGRAM`); `PROG runs PATH (not extracted)` when an interpreter runs a script file (the console's `script` row); and the options that change what was written or the verdict, as given (`--libs`, `--object OBJ`, `--flagged`, `--swapin`, `--no-run`, `--passive`, `--pkg`, `--allow FILE`), or `none` |
| `layout` | where the layout came from (`header` or `vmas`), and the load bias |
| `coverage` | the bytes that came from RAM |
| `bytes by kind` | the byte count of each kind, with what it means |
| `segments` | coverage per `PT_LOAD` segment |
| `elf` | only when `<name>.elf` was written: how many changes it has compared with `<name>.mem`, one indented line per change (`e_shoff at 0x28: 0x... -> 0`, `.dynamic[7] tag 0x... at 0x...: 0x... -> 0x...`) |
| `run` | only when `<name>.run` was written: how many bytes of it came from each source, and how it compares with the file. For example `memory 4018112 bytes, page cache 7788992 bytes; identical to the mapped file`, which may end with `(N bytes not in memory, not compared)`. The sources are explained below this table |
| `swapped in` | only when pages were read back: how many pages were read through `/proc/PID/mem` |
| `note` | what was not written, or written in part, and why; `incomplete: <reason>` when the module cut its output short; the warnings about `DIR` ([above](#the-output-folder)) |
| `warning` | only when shown: `results may be filtered: ...`, from the self-check ([libs.md](libs.md#usage)) |
| `verdict` | the `libs` verdict |
| `sha256` | the hash of every other file written |

**The sources in the `run` row** add up to the size of `.run`. Only the sources with bytes are
listed:
- `memory`: code and read-only data from RAM;
- `page cache`: cached file pages, and the writable data when it is cached;
- `file`: the writable data read from the program file on disk, when it is not cached;
- `zero-filled`: bytes outside every segment that were neither in RAM nor cached, such as
  uncached section headers.
