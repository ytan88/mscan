# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Yiping Tan
"""The `./pmscan` command line: options, help text, dispatch and exit codes."""
import argparse
import contextlib
import os
import resource
import signal
import sys
import traceback

from . import VERSION
from .kernel import Kernel, KernelError
from .report import EXIT_ERROR, allow_rules, dump_json, envelope, safe

EXIT_PIPE = 141                 # 128 + SIGPIPE: the reader closed the output early (`| head`)

EXIT_PIPE_LINE = "  141  the reader closed the output early (e.g. | head)"
EXIT_STOP_LINE = "  130  interrupted by Ctrl-C (129: SIGHUP, 143: SIGTERM)"
EXIT_HELP = f"""exit status:
    0  done; nothing to look at
    1  done; findings (libs, extract, ps --deep), or a hidden process or
       mm_struct (ps)
    2  error or refusal; nothing produced
    3  done, but incomplete: some checks could not run, or the module cut its
       output short (the output says which)
{EXIT_STOP_LINE}
{EXIT_PIPE_LINE}"""
EXIT_PS = f"""exit status:
    0  done; nothing to look at
    1  done; a hidden process or an orphan mm_struct, or with --deep a
       process with findings
    2  error; nothing produced
    3  done; nothing hidden found, but the task walk was truncated (! TRUNCATED)
{EXIT_STOP_LINE}
{EXIT_PIPE_LINE}"""
EXIT_MAP = f"""exit status:
    0  done
    2  error or refusal; nothing produced
    3  done, but the module cut its response short (the output ends with
       incomplete: ...)
{EXIT_STOP_LINE}
{EXIT_PIPE_LINE}"""
EXIT_CHECKS = """exit status:
    0  done; no findings
    1  done; findings (allowed findings do not count)
    2  error or refusal: no such process, or it exec'd or exited during the run;
       nothing produced
    3  done; no findings, but some checks could not run (the output says which)"""
EXIT_LIBS = f"""{EXIT_CHECKS}
{EXIT_STOP_LINE}
{EXIT_PIPE_LINE}"""
EXIT_EXTRACT = f"""{EXIT_CHECKS}
{EXIT_STOP_LINE};
       before the files are complete, the unfinished folder is deleted and an
       earlier extraction stays; after, the new extraction stays (stderr names
       an earlier one it could not delete, left as .NAME.PID.old-*)
{EXIT_PIPE_LINE}; the files are complete"""

MAIN_DESCRIPTION = """\
pmscan shows what is in a running process's memory, read from the kernel's own
structures through the pmscan kernel module (/proc/pmscan) instead of /proc.

The commands need root (sudo) and the module loaded (sudo scripts/load.sh).
--help works without either."""

MAIN_EPILOG = f"""\
examples:
  sudo ./pmscan ps --hints          the processes that deserve a look
  sudo ./pmscan map 1772            the address space of process 1772
  sudo ./pmscan libs 1772           its loaded code, checked
  sudo ./pmscan extract 1772        its executable, rebuilt from memory

Run './pmscan COMMAND --help' for the arguments of one command.

{EXIT_HELP}

Each command has a page in the source tree, with its options and how to read
its output: docs/ps.md, map.md, libs.md and extract.md. What they share:
docs/commands.md."""

PS_DESCRIPTION = """\
List every process that has user memory, one line each: its memory use, its
executable, and hints when something deserves a closer look. The processes are
found by walking three kernel lists (the task list, the MGLRU page-reclaim lists
and the swap list) and are compared with /proc to spot hidden ones."""

PS_EPILOG = """\
examples:
  sudo ./pmscan ps                      every process, sorted by PID
  sudo ./pmscan ps --sort rss | head -20  the biggest processes
  sudo ./pmscan ps --hints              only the processes with hints
  sudo ./pmscan ps --tree -l            parents and children, with more columns
  sudo ./pmscan ps --deep               check every process's loaded code (slow)

The output is explained in docs/ps.md."""

MAP_DESCRIPTION = """\
Show the address space of one process: every mapping (VMA), with the ELF
object, segment and sections that live in it. Options add the physical memory
behind each mapping, the ELF structure of an object, or a full explanation of
one address. map never brings a page into the process."""

MAP_EPILOG = """\
examples:
  sudo ./pmscan map 1772                  one line per VMA
  sudo ./pmscan map 1772 --phys           with the physical pages behind each VMA
  sudo ./pmscan map 1772 --elf            the program's ELF headers and hardening
  sudo ./pmscan map 1772 --elf libc.so.6  the same for a loaded library
  sudo ./pmscan map 1772 0x7f3a40a29234   one address, down to the physical byte
Given ADDR, map explains that address only (--phys and --elf are ignored).

The output is explained in docs/map.md."""

LIBS_DESCRIPTION = """\
List every ELF object loaded in one process (the program, the dynamic loader,
the shared libraries, the vDSO), say why each one is loaded, and run 16 checks
for code that was loaded, changed or hidden outside the normal way:
  L1-L5  what is loaded, and why (preloads, hidden libraries, odd locations)
  M1-M6  loaded code or its data changed in memory (code pages, GOT, ...)
  C1-C4  code that is not a loaded library (anonymous code, threads in it)
  P1     a debugger or tracer attached
Each item is a finding (!, worth a look), a note (-, usually normal) or not
checked (?, with the reason)."""

LIBS_EPILOG = """\
examples:
  sudo ./pmscan libs 1772                       the report
  sudo ./pmscan libs 1772 -v                    with every note and reason
  sudo ./pmscan libs 1772 --pkg                 also compare files with dpkg
  sudo ./pmscan libs 1772 --allow mine.rules    accept findings you reviewed

The report, every check and allow rules are explained in docs/libs.md."""

EXTRACT_DESCRIPTION = """\
Rebuild the executable a process is running from that process's memory, byte
for byte, and run the libs checks in the same pass. The image comes only from
RAM: the process's own pages, and the page cache for pages it never touched;
bytes in neither are zeros and are reported. It writes DIR/<name>.<pid>/ with:
  <name>.mem    the program exactly as found in memory (the evidence)
  <name>.elf    the same, cleaned for readelf, objdump or Ghidra (not runnable)
  <name>.run    a runnable copy (only when all code and read-only data were in
                RAM; its writable data starts from the file's values, from the
                page cache or disk)
  <name>.map    where every byte came from
  libs.txt      the full libs report
  manifest.txt  identity, coverage, and the sha256 of every other file
The files are written as the user who ran sudo (so DIR must be writable by that
user), mode 0600 (0700 for .run). The runnable copy contains the program's code
as it was in memory: when the checks found changes in the program, or the
summary says the copy differs from the file on disk (run !), run it only in a
VM or sandbox."""

EXTRACT_EPILOG = """\
examples:
  sudo ./pmscan extract 1772                     -> ./pmscan_output/cron.1772/
  sudo ./pmscan extract 1772 -o ~/evidence       -> ~/evidence/cron.1772/
  sudo ./pmscan extract 1772 --object libc.so.6  also libc, as found in memory
  sudo ./pmscan extract 1772 --flagged           also everything a check flagged

The summary and the files are explained in docs/extract.md. How to
analyse the extracted code (readelf, Ghidra, REA): docs/reverse-engineering.md."""


def build_parser():
    fmt = argparse.RawDescriptionHelpFormatter
    p = argparse.ArgumentParser(prog="pmscan", description=MAIN_DESCRIPTION, epilog=MAIN_EPILOG,
                                formatter_class=fmt)
    p.add_argument("--version", action="version", version=f"pmscan {VERSION}")
    sub = p.add_subparsers(dest="command", required=True, metavar="COMMAND",
                           title="commands")

    def command(name, summary, description, epilog, exits):
        return sub.add_parser(name, help=summary, description=description,
                              epilog=epilog + "\n\n" + exits, formatter_class=fmt)

    def pid(sp):
        sp.add_argument("pid", type=int, metavar="PID",
                        help="the process ID, as ps shows it (not a thread ID or a kernel thread)")

    def common(sp, verbose):
        sp.add_argument("-v", "--verbose", action="store_true", help=verbose)
        sp.add_argument("--json", action="store_true",
                        help="print one JSON object (schema 1) instead of text")

    def checks(sp, extract=False):
        sp.add_argument("--pkg", action="store_true",
                        help="also run check L5: compare each mapped file with the package "
                             "database (dpkg, inside the process's root)")
        sp.add_argument("--allow", metavar="FILE", action="append", default=[],
                        help="extra allow rules for findings you have reviewed, one per line: "
                             "EXE-GLOB CHECK-ID [OBJECT-GLOB [DETAIL-GLOB]] (OBJECT-GLOB is required "
                             "for L2, M1 and M2). A matching finding is "
                             "listed as allowed, not hidden. May be given more than once; "
                             "lib/pmscan/allow.default is always read, and its rules that name "
                             "a path count only for files that only root can change")
        sp.add_argument("--passive", action="store_true",
                        help="never bring a page back into RAM: the checks that need a page that "
                             "is not in RAM (swapped out, shared memory, or a file page whose file "
                             "cannot be read) are reported as not checked. " +
                             ("A program in shared memory (memfd, tmpfs, /dev/shm) is not read back "
                              "for the runnable copy either: the copy may then be not written or not "
                              "compared. " if extract else "") +
                             "Without it, such pages are read through /proc/PID/mem, which brings "
                             "them back into the process")

    sp = command("ps", "every process at a glance", PS_DESCRIPTION, PS_EPILOG, EXIT_PS)
    sp.add_argument("--hints", action="store_true", help="show only the processes that have hints")
    sp.add_argument("--sort", choices=("rss", "swap", "pid", "vmas"), default="pid",
                    metavar="rss|swap|pid|vmas",
                    help="sort by resident memory, swap or number of mappings (biggest first), "
                         "or by PID (the default)")
    sp.add_argument("--tree", action="store_true", help="indent each process under its parent")
    sp.add_argument("-l", dest="long", action="store_true",
                    help="more columns: VSZ ANON FILE SHMEM START CGROUP, and flags")
    sp.add_argument("--kernel", action="store_true",
                    help="add kernel addresses (mm_struct, page table) and the kernel's anchors")
    sp.add_argument("--deep", action="store_true",
                    help="run the libs checks on every process and add a VERDICT column (slow). "
                         "Passive (as libs --passive): never brings a page back into RAM, so some "
                         "checks may be reported as not checked")
    common(sp, "full executable paths, what each hint means, and the differences between "
               "the kernel walks")

    mp = command("map", "one address space in detail", MAP_DESCRIPTION, MAP_EPILOG, EXIT_MAP)
    pid(mp)
    mp.add_argument("addr", nargs="?", metavar="ADDR",
                    help="explain one address (hex, with or without 0x): its VMA, object, section "
                         "and symbol, the page-table walk, the physical frame and the bytes there")
    mp.add_argument("--phys", action="store_true",
                    help="add the physical memory behind each VMA: runs of physical pages, with "
                         "page size and flags")
    mp.add_argument("--elf", nargs="?", const="", metavar="OBJ",
                    help="show the ELF structure (headers, sections, dynamic entries, hardening) "
                         "of the program, or of the loaded object OBJ: its file name, soname or "
                         "path (libc.so.6), or any address inside it (0x..., or 8+ hex digits). "
                         "Put it after PID (map PID --elf), or OBJ takes the PID")
    common(mp, "list every section name and every dynamic entry")

    lp = command("libs", "loaded code, and what is unusual about it", LIBS_DESCRIPTION, LIBS_EPILOG,
                 EXIT_LIBS)
    pid(lp)
    checks(lp)
    common(lp, "add four columns to each object (RANGE, INODE, HEADER: where its header was "
               "read from, LM: in the link_map), list every note and every allowed finding, "
               "every reason a check could not run, and the Limits paragraph")

    e = command("extract", "rebuild the executable from the process's memory",
                EXTRACT_DESCRIPTION, EXTRACT_EPILOG, EXIT_EXTRACT)
    pid(e)
    e.add_argument("-o", dest="output", default="pmscan_output", metavar="DIR",
                   help="write DIR/<name>.<pid>/ (default: ./pmscan_output), as the user who ran "
                        "sudo. Extracting the same PID again replaces an earlier extraction, once "
                        "the new one is complete")
    e.add_argument("--no-run", action="store_true", help="do not write the runnable copy <name>.run")
    g = e.add_mutually_exclusive_group()
    g.add_argument("--libs", action="store_true", help="also extract every loaded library, into objects/")
    g.add_argument("--object", metavar="OBJ",
                   help="also extract one loaded object: its file name, soname or path "
                        "(libc.so.6), or any address inside it (0x..., or 8+ hex digits). If none "
                        "matches, a note says so")
    e.add_argument("--flagged", action="store_true",
                   help="also save the memory regions that C1-C4 and M5 findings point at (into "
                        "anon/, at most 64 MiB each; swapped-out pages only with --swapin) and the "
                        "objects with findings (into objects/)")
    e.add_argument("--swapin", action="store_true",
                   help="also read swapped-out and never-loaded pages through /proc/PID/mem. This "
                        "brings them into the process's memory")
    e.add_argument("--no-pagecache", action="store_true", help=argparse.SUPPRESS)
    checks(e, extract=True)
    common(e, "also list the notes about parts that were not written")
    return p


def cmd_libs(k, args):
    from .libs import analyse, self_check
    from .process import Process
    rules = allow_rules(args.allow)
    proc = Process(k, args.pid, passive=args.passive)
    try:
        warnings = self_check(k, proc)
        lb = analyse(proc, pkg=args.pkg, rules=rules)
        proc.still_same()
        if args.json:
            dump_json(envelope("libs", k.version(), proc, lb.res, warnings=warnings, objects=lb.as_json()))
        else:
            for w in warnings:
                print(f"results may be filtered: {safe(w)}")
            lb.print(args.verbose)
        return lb.res.exit_code
    finally:
        proc.close()


def cmd_extract(k, args):
    from .extract import Extract
    from .libs import Libs, self_check
    from .process import Process
    rules = allow_rules(args.allow)
    proc = Process(k, args.pid, passive=args.passive, pagecache=not args.no_pagecache)
    try:
        warnings = self_check(k, proc)
        lb = Libs(proc, pkg=args.pkg, rules=rules)
        x = Extract(proc, lb, args, warnings).run()
        if args.json:
            dump_json(envelope("extract", k.version(), proc, lb.res, warnings=warnings, objects=lb.as_json(),
                               image=x.as_json()))
        else:
            for w in warnings:
                print(f"results may be filtered: {safe(w)}")
            x.print(args.verbose)
        return lb.res.exit_code
    finally:
        proc.close()


def cmd_ps(k, args):
    from . import ps
    return ps.main(k, args)


def cmd_map(k, args):
    from . import addrspace
    return addrspace.main(k, args)


COMMANDS = {"extract": cmd_extract, "libs": cmd_libs, "ps": cmd_ps, "map": cmd_map}


class Terminated(BaseException):
    """SIGTERM or SIGHUP (a kill, a closed terminal or ssh session): stop as cleanly as on Ctrl-C."""

    def __init__(self, signum):
        super().__init__(signum)
        self.signum = signum


def _terminate(signum, frame):
    for s in (signal.SIGTERM, signal.SIGHUP):   # a second one must not interrupt the clean-up
        signal.signal(s, signal.SIG_IGN)
    raise Terminated(signum)


@contextlib.contextmanager
def _stop_cleanly():
    """SIGTERM and SIGHUP raise Terminated, so that `finally` blocks run (extract deletes its
    unfinished folder); the earlier handlers come back afterwards."""
    sigs = (signal.SIGTERM, signal.SIGHUP)
    try:
        old = {s: signal.signal(s, _terminate) for s in sigs}
    except ValueError:                  # not the main thread (embedded use): leave them alone
        old = {}
    try:
        yield
    finally:
        for s, h in old.items():
            signal.signal(s, h)


def raise_nofile():
    """Raise the soft limit on open files to the hard one: pmscan keeps the files a process maps
    open while it checks them (a process can map hundreds), and the usual soft limit is 1024."""
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft != hard:
            resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
    except (OSError, ValueError):       # a limit that cannot be raised: run with the one there is
        pass


def main(argv=None, kernel=None):
    """Run one command; @kernel replaces /proc/pmscan (tests). Returns the exit status."""
    args = build_parser().parse_args(argv)
    raise_nofile()
    try:
        with _stop_cleanly():
            if kernel is None and os.geteuid() != 0:
                raise KernelError(f"run as root: sudo ./pmscan {args.command} ...")
            k = kernel or Kernel()
            k.version()
            rc = COMMANDS[args.command](k, args)
            sys.stdout.flush()
            return rc
    except KernelError as e:            # includes Gone and Stale
        print(f"pmscan: {safe(e)}", file=sys.stderr)
    except BrokenPipeError:             # `| head`: stop quietly, as a program killed by SIGPIPE
        try:                            # no second error when Python flushes stdout at exit
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except (OSError, ValueError):
            pass
        return EXIT_PIPE
    except (OSError, ValueError) as e:
        print(f"pmscan: {safe(e)}", file=sys.stderr)
    except KeyboardInterrupt:
        return 130
    except Terminated as e:             # 128 + the signal, as for a program the signal killed
        return 128 + e.signum
    except Exception:                   # a bug: never exit 1, which means "findings"
        traceback.print_exc()
        print("pmscan: internal error (traceback above)", file=sys.stderr)
    return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
