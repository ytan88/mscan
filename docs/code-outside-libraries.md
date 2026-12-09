# Code outside the loaded libraries: checks C1 to C4

Almost all the code a program runs comes from its program file and the libraries the loader
loaded for it. The four **C checks** of `pmscan libs` look for code that does not. That is code
which sits in memory with no file behind it, or which came from a file the loader does not know.
Attackers like such code because it is hard to see. Some honest programs make it too, so this
page also explains how pmscan tells the two apart.

The rest of the `libs` report is explained in [libs.md](libs.md).

- [Words used on this page](#words-used-on-this-page)
- [The big idea](#the-big-idea)
- [The four checks at a glance](#the-four-checks-at-a-glance)
- [C1: code in memory with no file](#c1-code-in-memory-with-no-file)
- [C2: code from a file the loader does not know](#c2-code-from-a-file-the-loader-does-not-know)
- [C3: a whole library hidden in memory](#c3-a-whole-library-hidden-in-memory)
- [C4: threads running in that code](#c4-threads-running-in-that-code)
- [Why attackers like code with no file](#why-attackers-like-code-with-no-file)
- [Why honest programs have it too: JIT compilers](#why-honest-programs-have-it-too-jit-compilers)
- [How pmscan tells a JIT from injected code](#how-pmscan-tells-a-jit-from-injected-code)
- [What the checks print](#what-the-checks-print)
- [Following up a finding](#following-up-a-finding)
- [Limits](#limits)
- [In the code](#in-the-code)

## Words used on this page

| Word | What it means |
|---|---|
| **process** | a program that is running |
| **mapping** (VMA) | one piece of a process's memory, such as "the code of libc" or "the stack". `pmscan map PID` lists them all, one per row |
| **executable** | memory the processor is allowed to run as code (the `x` in `r-xp`) |
| **file-backed** | a mapping that shows a file on disk. The kernel remembers which file, so pmscan can compare the two |
| **anonymous** | a mapping with no file behind it. Normally it holds data (the heap, the stack), not code |
| **shared memory** | memory that two mappings, or two processes, can share: a *memfd*, a file in `/dev/shm`, a SysV segment |
| **loader** | `ld-linux-x86-64.so.2`, the part of the system that loads a program's libraries and keeps a list of them (`link_map`) |
| **ELF** | the format of Linux programs and libraries. Every ELF file starts with the four bytes `7f 45 4c 46` (`\x7fELF`) |
| **thread** | one line of work inside a process. A process can run many threads at once |
| **JIT** | a *just-in-time* compiler: it turns code into machine instructions while the program runs |
| **finding / note / not checked** | the three kinds of result ([libs.md](libs.md#the-report-at-a-glance)): *finding* (`!`) is worth a look, *note* (`-`) is unusual but has a normal explanation, *not checked* (`?`) means pmscan could not look |

## The big idea

Think of a process as a cook in a kitchen. Every recipe the cook follows should come from a book
on the shelf. Because the books are on the shelf, anyone can check that a recipe in use matches
its book.

Now imagine a loose sheet of paper on the counter, with no book it came from. Maybe the cook
wrote it down while working, which is fine. Maybe someone slipped it in, which is not. Either way,
there is no book to check it against.

Code with no file is that loose sheet. The C checks find every loose sheet, say where it is, and
judge whether there is a normal reason for it.

## The four checks at a glance

| Check | Question it answers | A finding looks like |
|---|---|---|
| **C1** anon code | Is there executable memory with no file behind it? | `executable anonymous memory 7f..-7f.. rwxp (64K): code that came from no file.` |
| **C2** orphan code | Is there executable memory from a file that no loaded library owns? | `... of /tmp/x.so belongs to no object the loader knows: the file was mapped by hand.` |
| **C3** ELF in anon | Is a whole program or library sitting in memory without a file? | `an ELF image is loaded in anonymous memory at 0x...: a library loaded without a file (reflective loading).` |
| **C4** threads | Is a thread running that code right now, or about to return into it? | `thread 11280 is executing in anonymous memory 5a..-5a.. (ip 0x...).` |

C1, C2 and C3 look at **memory**. C4 looks at the **threads**, to see whether any of them is using
the code the others found.

## C1: code in memory with no file

**What it looks for.** C1 goes through every mapping of the process and picks out:

- **anonymous memory that is executable,** such as `7039e50d4000-7039e50e4000 rwxp 00000000 00:00 0`
  in `/proc/PID/maps`;
- **a library's file mapped writable *and* executable** (`rwxp`). Code that can be rewritten
  while it runs is unusual. A file mapped this way that no loaded library owns is C2's job, not
  C1's;
- **the kernel's `[uprobes]` page,** which debuggers and tracers use. It is always a note.

`[vsyscall]` is skipped: it is a fixed page of the kernel, not real memory of the process. A
private mapping of `/dev/zero` counts as anonymous memory.

**What it decides.** For each anonymous code region, C1 asks these questions in order and stops at
the first "yes":

1. Does the region **lie inside a loaded library's image**, or **start with an ELF header**?
   Then it is a **finding**, always. No JIT puts its code there. The first shape means code was
   replaced in place (*hollowing*). The second means a library was loaded without a file.
2. Does it have **the shape of PCRE2's regular-expression JIT** (see
   [below](#pcre2-a-narrower-rule)), with no other JIT engine in the process? Then it is a
   **note**.
3. Does the process **run a JIT engine** that pmscan accepts (rule R4)? Then it is a **note**.
4. Otherwise, it is a **finding**: `code that came from no file`.

A writable and executable file mapping is a note in a JIT process, and a finding otherwise.

**Its summary** in the `Checks` table counts the regions: `4 regions`, for example.

## C2: code from a file the loader does not know

**What it looks for.** C2 looks at *orphan mappings*: executable memory that shows a file, but
does not belong to any library the loader loaded. It sorts each one into one of these cases:

| Case | What it is | Result |
|---|---|---|
| a **second copy** of a library the loader knows, outside that library's image | some libraries do this on purpose. libffi maps its trampoline page again to make callbacks, and some JIT engines map their own code again | a **note**, after C2 compares the copy's changed pages with the file |
| the same, but the copy's **code differs from the file** | someone patched a copy of a library | a **finding**: `its code differs from the file` |
| **shared memory that holds no ELF file** (a memfd, a `/dev/shm` file, a SysV segment) | a JIT engine maps its code twice, once to write and once to run, so that no memory is writable and executable at once (*W^X*) | treated like C1's anonymous code: a **note** in a JIT process, otherwise a **finding**. The two shapes of C1's step 1 are always findings |
| **any other file** | a file mapped by hand, without the loader | a **finding**: `the file was mapped by hand` |

In a program without a loader (a *static* program), every orphan mapping was made by hand.

**Not checked.** C2 cannot decide in three cases:
- when the start of the shared memory cannot be read (with `--passive`: it is not in RAM),
  because then it does not know whether an ELF file is there;
- when the loader's list cannot be read and a loaded object maps the same file, because then it
  cannot tell a second copy of a library from a file mapped by hand;
- when it cannot compare a second copy of a library, because a changed page of the copy, or the
  matching page of the file, cannot be read.

**Its summary** counts the orphan mappings: `1 orphan mapping`.

A memfd counts as a file for the kernel. So a whole ELF library or program loaded from a memfd is
reported by **L4** (a library from an unusual place), not by C2.

## C3: a whole library hidden in memory

**What it looks for.** C3 reads the first bytes of every anonymous code region that C1 found, and
of the anonymous page just before it (a loaded library usually has its header there). If they are
`\x7fELF`, a whole ELF program or library was copied into memory and is being run from there. This
trick is called *reflective loading*: the library never appears on disk or in the loader's list.

**Result:** always a **finding**, even in a JIT process. No JIT engine writes ELF files into memory.
When that first page cannot be read, C3 reports it as *not checked*.

C3 has no summary. Its row in the `Checks` table is `ok` or `finding`. When C3 finds something, C1
usually reports the same region as `starts with an ELF header`.

## C4: threads running in that code

C1, C2 and C3 find the suspicious memory. C4 asks whether a **thread is using it**. Code that a
thread is running right now matters more than code that just sits there.

**What it looks at.** For each thread, C4 reads:

- the **instruction pointer**: the address of the instruction the thread runs next;
- the top of the **stack** (up to 512 bytes). The *return addresses* there tell where the thread
  will go back to when the current function ends. In a 32-bit process, they are read 4 bytes at a
  time.

If either one points into code that C1 or C2 found, C4 reports the thread: `is executing in ...`,
or `has a return address into ... near the top of its stack`. Two kinds of region are left out:
the `[uprobes]` page, and a second copy of a library whose code still matches the file.

**What it decides.** A thread in JIT code is a **note**: the process runs a JIT engine, or the
region has PCRE2's shape. It is a **finding** when the region has one of the two shapes of C1's
step 1, when it is a patched copy of a library, and in any other case.

**Busy threads.** The kernel shows the registers only of a thread that is stopped or waiting. If a
thread is busy, C4 looks again, up to five more times over 0.3 seconds. A thread that is busy every
time cannot be checked. C4 counts it in its summary (`12 threads, 1 running (not looked at)`) and
reports it as *not checked*, so it is never missed silently. To check it anyway, pause the process
with `kill -STOP PID`, run pmscan, then let it go on with `kill -CONT PID`.

**Kernel workers.** Some threads belong to the kernel (io_uring and vhost workers) and run no
program code. C4 skips them and counts them in its summary.

**Its summary** counts the threads: `12 threads`.

## Why attackers like code with no file

Code with no file leaves nothing on the disk, and there is no file to compare it with. That is why
attackers use it:

- **Shellcode injection:** a few instructions written into a running process, with `ptrace`,
  `process_vm_writev` or `/proc/PID/mem`. C1 finds the memory, and C4 finds the thread running it.
- **Reflective loading:** a whole library copied into memory and run from there. C3 finds the ELF
  header, and C1 finds the memory.
- **Hollowing:** a program's or library's code replaced in place. C1 sees code inside a library's
  image; check M1 sees that the code pages changed.
- **Patched copies and hand-made mappings:** a library mapped a second time and changed, or a file
  mapped without the loader. C2 finds both.

## Why honest programs have it too: JIT compilers

A **JIT compiler** makes code while the program runs. It writes machine instructions into
anonymous memory, makes that memory executable, and jumps there. To C1, this looks exactly like
injected code. Many common programs do it:

| JIT engine | Typical programs |
|---|---|
| V8 (JavaScript) | Node, Electron apps, VS Code, Chrome |
| SpiderMonkey (`libmozjs`) | Firefox, GNOME Shell, `gjs` apps |
| HotSpot / OpenJ9 (`libjvm`) | Java programs |
| CoreCLR (`libcoreclr`) | .NET programs |
| LLVM (`libLLVM`) | Mesa's llvmpipe graphics driver, PostgreSQL's `llvmjit` |
| LuaJIT, ORC (`liborc-0.4`) | Lua programs, GStreamer |
| PCRE2 (`libpcre2-8`) | anything that speeds up regular expressions with JIT: GLib, VTE, grep |

For example, the `gjs-console` process in [libs.md](libs.md#the-worked-example) runs JavaScript
through SpiderMonkey. Its report has four C1 notes, one for each region of JIT code, and one C2
note for libffi's trampoline page.

## How pmscan tells a JIT from injected code

**Rule R4: look for the engine, not the name.** pmscan accepts a process as a JIT process only when
the JIT engine's library is really loaded in it. It never trusts the process's name, because any
program can call itself `node`. A library's file name is just as easy to fake, so the library must
pass two more tests:

1. It **exports the engine's own functions** (its *symbols*). A fake `libv8.so` that does not
   contain V8 fails.
2. Its file can **only be changed by root**: root owns it and every folder above it.

| A process counts as a JIT process when … | Engine names and their symbols |
|---|---|
| a loaded library passes both tests | `libnode` (`napi_…`, `_ZN2v8…`), `libv8` (`_ZN2v8…`), `libjvm` (`JNI_CreateJavaVM`), `libmozjs` (`_ZN2JS…`), `libLLVM` (`LLVMInitialize…`), `libluajit` (`luaJIT_…`), `libcoreclr` (`coreclr_initialize`), `liborc-` (`orc_init…`) |
| the program itself passes both tests as V8 | Node and Electron built as one file (`_ZN2v8…`, `napi_…`) |

When a library has an engine's name but fails a test, C1 adds a note that says which test it
failed: `X is named like a JIT engine, but is not taken for one: ...`. Its regions then stay
findings. The engine library itself is checked like every other library (L1–L4, M1–M6).

When R4 accepts an engine, the report's header shows a `jit` row that names it.

**Programs with a built-in JIT.** Firefox, Chrome, WebKit, QEMU, Erlang and PyPy build their JIT
into the program file itself, so R4 cannot see it. Instead,
[`allow.default`](../lib/pmscan/allow.default) has rules for these programs. The rules apply only
where the program is installed in a place only root can change. Their plain C1 and C4 findings are
then listed as *allowed*: counted and shown, but they do not change the exit status.

**Two shapes are never excused.** Even in a JIT process, code that lies **inside a library's
image**, or that **starts with an ELF header**, stays a finding (C1, C2's shared memory, and C4).
JIT engines never put their code in those places.

### PCRE2: a narrower rule

PCRE2 is a library for regular expressions. GLib needs it, so it is loaded in almost every desktop
process, even when that process never uses its JIT. If PCRE2 counted as a full JIT engine, nearly
every desktop process would have its anonymous code excused. That is exactly where an attacker
would hide.

So for PCRE2, pmscan excuses only regions that look exactly like the ones its JIT makes:

| A region is a PCRE2 note only when all of these are true | Why |
|---|---|
| a `libpcre2-*` library is loaded, exports `pcre2_jit_compile`, and only root can change its file | PCRE2 is really there |
| the region is anonymous and has no name | PCRE2 does not name its regions |
| its permissions are exactly `rwxp` | PCRE2's memory is readable, writable and executable |
| its size is a whole number of 64 KiB blocks | PCRE2 asks for memory in 64 KiB blocks |
| it is not inside a library's image, and does not start with an ELF header | the two shapes that are never excused |

Anything else in that process stays a finding: `r-x` anonymous code, a 4 KiB `rwx` page, or a
64 KiB region with an ELF image in it. C4 also treats only the matching regions as JIT code.

**The trade-off:** malware in a process that loads PCRE2 could make its own 64 KiB `rwx` region and
be reported only as a note. Notes are still listed, though, and code of any other shape stays a
finding. Without this rule, ordinary desktop processes such as `gnome-session-init-worker` and the
`ptyxis` terminal would show findings.

## What the checks print

These are the lines the C checks write under `Findings` and `Notes` in a `libs` report, with the
addresses shortened. For a complete report with C1 and C2 notes, see the
[worked example in libs.md](libs.md#the-worked-example).

| Check | Result | Text (shortened) | Meaning |
|---|---|---|---|
| C1 | finding | `executable anonymous memory 7f..-7f.. rwxp (64K): code that came from no file.` | no JIT engine is loaded; nothing explains the code |
| C1 | finding | `executable anonymous memory … lies inside the image of libz.so.1 …: a JIT engine (liborc-0.4.so.0.42.0) is loaded, but JIT code does not go there.` | a shape that is never excused, in a JIT process |
| C1 | finding | `executable anonymous memory … starts with an ELF header: …` | a library loaded without a file (C3 usually reports it too) |
| C1 | finding or note | `/opt/x/plugin.so is mapped writable and executable at …` | a library's file mapped `rwx`: a note in a JIT process |
| C1 | note | `executable anonymous memory [anon:js-executable-memory] 19d1…-19d1… r-xp (52K); the process runs the JIT engine libmozjs-140.so.140.8.0.` | JIT code (rule R4); from the worked example |
| C1 | note | `executable anonymous memory … rwxp (64K): the shape of PCRE2's regex JIT (rwx, whole 64 KiB chunks), and libpcre2-8.so.0.14.0 is loaded.` | the PCRE2 rule |
| C1 | note | `[uprobes] page at …: the kernel's uprobe trampolines.` | a debugger or tracer set probes |
| C1 | note | `X is named like a JIT engine, but is not taken for one: …` | a library has an engine's name but fails R4's tests, so its regions stay findings |
| C2 | note | `73ee…-73ee… r-xp maps libffi.so.8 a second time, outside its image (libffi's closure trampolines).` | a normal second copy; from the worked example |
| C2 | finding | `… maps LIB a second time, outside its image, and its code differs from the file: N bytes, the first at file offset 0x… (…; file: …).` | a patched copy of a library |
| C2 | finding or note | `executable shared memory /memfd:… 7f..-7f.. r-xs (…), not an ELF file: …` | JIT code mapped a second time: a note in a JIT process (`JIT code mapped a second time to keep W^X`), otherwise a finding (`code that came from no file`) |
| C2 | finding | `executable mapping … of /tmp/x.so belongs to no object the loader knows: the file was mapped by hand.` | a file mapped without the loader |
| C3 | finding | `an ELF image is loaded in anonymous memory at 0x… (rwxp): a library loaded without a file (reflective loading).` | a whole library hidden in memory |
| C4 | finding or note | `thread 11280 is executing in anonymous memory 5a..-5a.. (ip 0x…).` | a thread runs such code: a note when it is JIT code |
| C4 | finding or note | `thread 11280 has a return address into anonymous memory … near the top of its stack (0x… at sp+0x…).` | the same, for a thread that will return there |
| C4 | finding | `thread 11280 is executing in anonymous memory … (ip 0x…): that region lies inside the image of …, which is not where JIT code goes.` | a shape that is never excused |
| C4 | finding or note | `thread 11280 is executing in /memfd:… 7f..-7f.. (ip 0x…): executable shared memory that holds no ELF file.` | a thread in the shared memory of the C2 line above; a note in a JIT process. When C2 could not read the start of that memory, the line ends with `executable shared memory whose first bytes are not known, which C2 could not check.` |
| C4 | finding or note | `thread 11280 is executing in /home/u/x.so 7f..-7f.. (ip 0x…): a file mapped by hand, which C2 reports.` | a thread in a file the loader does not know; a note in a JIT process |
| C4 | finding | `thread 11280 is executing in … : a second mapping of LIB whose code differs from the file or cannot be read, which C2 reports.` | a thread in a patched copy of a library: always a finding |

`pmscan ps` gives a process the hint `jit` whenever it has executable anonymous memory, for any
reason, because `ps` does not run the checks. Run `pmscan libs PID` to find out which it is.

## Following up a finding

1. **Which program is it?** A browser, an emulator or a language runtime with a built-in JIT is the
   usual answer. `pmscan libs PID -v` lists its libraries, and `pmscan map PID` shows what is around
   the region.
2. **What is in the region?** `pmscan map PID ADDR` shows the region's pages and the bytes at an
   address.
   - JIT code is usually many small functions, padded with `cc` (`int3`) or `90` (`nop`) bytes.
   - The bytes `7f 45 4c 46` at the start mean a whole library loaded from memory (C3).
3. **Is a thread in it?** Look for a C4 line in the same report.
4. **Do other checks agree?** Injected code often comes with C3 (an ELF image in memory), C2 (a
   file mapped by hand, or a patched copy), L2 (code the loader does not list) or M1 (changed code
   pages). JIT code usually shows up alone.
5. **To save the evidence,** `pmscan extract PID --flagged` writes every region a C finding points
   at to `anon/<start>-<end>.bin` ([extract.md](extract.md#the-output-folder)).
6. **If it is honest,** write an [allow rule](libs.md#allow-rules). The finding is then listed as
   *allowed*: still counted and shown, never hidden.
   ```
   # EXE-GLOB              CHECK-ID  OBJECT-GLOB  DETAIL-GLOB
   /opt/myapp/bin/myapp    C1        *            'executable anonymous memory *: code that came from no file.'
   /opt/myapp/bin/myapp    C4        *            'thread * anonymous memory *).'
   ```
   These patterns, like the ones in `allow.default`, match only the plain shape. Code inside a
   library's image or starting with an ELF header stays a finding. So do threads in a file mapped
   by hand or in a patched copy of a library, because their C4 text never ends in `).`. Save the
   rules to a file and pass it with `--allow FILE`. Rules for programs that many people run belong
   in [`lib/pmscan/allow.default`](../lib/pmscan/allow.default). A new JIT engine library belongs in
   `JIT_ENGINES` in [`libs.py`](../lib/pmscan/libs.py), with a test case.

## Limits

- **In a JIT process, code with no file is only a note,** unless it has one of the two shapes that
  are never excused. Code injected into Node, Firefox or Java looks like JIT code to C1.
- **Any process can become a JIT process** by loading an engine library itself. Injected code
  could load a root-owned `liborc-0.4.so.0`, and its own code would then be a note too. When the
  engine was loaded after start-up, pmscan says so: the `jit` row and the related lines add
  `(loaded with dlopen(), not at start-up)`, or `(no start-up library asks for it)` when the
  loader's list cannot be read, and L1 lists the engine as a plugin. A program with no reason to
  load that engine deserves a closer look.
- **Code that comes and goes** between two looks is not seen. Each check is a snapshot of one
  moment.
- **Busy threads** cannot be checked by C4 (see [C4](#c4-threads-running-in-that-code)). They are
  reported as *not checked*, so the exit status is 3 when there is no finding.

## In the code

| Where | What |
|---|---|
| [`lib/pmscan/objects.py`](../lib/pmscan/objects.py) `find_objects()` | collects the anonymous code regions (`anonx`) and the orphan mappings (`orphans`) |
| [`lib/pmscan/libs.py`](../lib/pmscan/libs.py) `check_C1`, `check_C2`, `check_C3`, `check_C4` | the four checks |
| `libs.py` `_jit_engine`, `_engine_obj`, `JIT_ENGINES`, `file_trust`, `jit_text` | rule R4: recognising a JIT engine |
| `libs.py` `_not_jit_code` | the two shapes that are never excused |
| `libs.py` `_pcre2_jit`, `PCRE2`, `PCRE2_CHUNK` | the PCRE2 rule |
| `libs.py` `_c2_own`, `_shm_code`, `_orphan_copy` | C2's cases: a file mapped by hand, shared memory with code, a patched copy |
| `libs.py` `C4_RESAMPLE` | how often C4 looks again at a busy thread |
