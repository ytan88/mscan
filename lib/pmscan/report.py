# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Yiping Tan
"""Findings, verdicts, allow rules and output (tables, JSON) shared by every
command.
"""
import fnmatch
import json
import os
import shlex
import sys
import textwrap
import time

from . import VERSION

MARKS = {"finding": "!", "note": "-", "not_checked": "?", "allowed": " ", "ok": " ", "skipped": " "}
EXIT_OK, EXIT_FINDINGS, EXIT_ERROR, EXIT_INCOMPLETE = 0, 1, 2, 3
SCHEMA = 1


class Item:
    __slots__ = ("id", "severity", "object", "where", "text", "hint", "allowed_by")

    def __init__(self, id, severity, object, text, where="", hint=""):
        self.id, self.severity, self.object = id, severity, object or ""
        self.text, self.where, self.hint = text, where or "", hint or ""
        self.allowed_by = None

    def as_json(self):
        if self.severity == "not_checked":
            return {"id": self.id, "object": self.object, "reason": self.text}
        d = {"id": self.id, "severity": self.severity, "object": self.object,
             "where": self.where, "text": self.text, "hint": self.hint}
        if self.allowed_by:
            d["allowed_by"] = self.allowed_by
        return d


class Check:
    """One line of the check table: its outcome and a short summary."""
    __slots__ = ("id", "title", "status", "summary")

    def __init__(self, id, title):
        self.id, self.title, self.status, self.summary = id, title, "ok", ""


class Result:
    def __init__(self, command):
        self.command = command
        self.items = []
        self.checks = {}

    # ---- recording
    def check(self, id, title):
        c = self.checks.get(id)
        if c is None:
            c = self.checks[id] = Check(id, title)
        return c

    def add(self, id, severity, obj, text, where="", hint=""):
        it = Item(id, severity, obj, text, where, hint)
        self.items.append(it)
        return it

    def finding(self, id, obj, text, where="", hint=""):
        return self.add(id, "finding", obj, text, where, hint)

    def note(self, id, obj, text, where="", hint=""):
        return self.add(id, "note", obj, text, where, hint)

    def not_checked(self, id, obj, reason):
        return self.add(id, "not_checked", obj, reason)

    def skip(self, id, title, why):
        c = self.check(id, title)
        c.status, c.summary = "skipped", why

    # ---- views
    def of(self, severity, id=None):
        return [i for i in self.items if i.severity == severity and (id is None or i.id == id)]

    findings = property(lambda self: self.of("finding"))
    notes = property(lambda self: self.of("note"))
    unchecked = property(lambda self: self.of("not_checked"))
    allowed = property(lambda self: self.of("allowed"))

    @property
    def complete(self):
        return not self.unchecked

    def settle(self):
        """Set each check's status from its items (worst first)."""
        for c in self.checks.values():
            if c.status == "skipped":
                continue
            sev = {i.severity for i in self.items if i.id == c.id}
            for s in ("finding", "not_checked", "note"):
                if s in sev:
                    c.status = s
                    break

    @property
    def verdict(self):
        f = len(self.findings)
        if f:
            v = f"{f} finding{'s' if f != 1 else ''}"
        else:
            v = "no findings"
        if not self.complete:
            v += ", incomplete: " + incomplete_summary(self.unchecked)
        a = len(self.allowed)
        if a:
            v += f" ({a} allowed by rule)"
        return v

    @property
    def exit_code(self):
        if self.findings:
            return EXIT_FINDINGS
        return EXIT_OK if self.complete else EXIT_INCOMPLETE

    # ---- allow rules (R8)
    def apply_allow(self, rules, exe_path, exe_ok=True, object_ok=None):
        """Mark the findings a rule allows. A default rule (allow.default) whose EXE-GLOB names a
        program applies only when @exe_ok, and one whose OBJECT-GLOB is a path only when
        @object_ok(item.object) says the file is what that path names (a path is free to choose).
        Rules from an --allow file are the operator's own choice and apply as written. Returns
        [(rule, item)] of the findings a default rule would have allowed but for that."""
        held = []
        for it in self.items:
            if it.severity != "finding":
                continue
            mine = []
            for r in rules:
                if not r.matches(exe_path, it):
                    continue
                if r.default and ((r.exe != "*" and not exe_ok) or (
                        r.obj is not None and r.obj.startswith("/") and object_ok is not None and
                        not object_ok(it.object))):
                    mine.append((r, it))
                    continue
                it.severity, it.allowed_by = "allowed", r.text
                break
            else:
                held += mine
        return held


def plural(n, word, many=None):
    """'1 object', '2 objects'; @many for irregular plurals (plural(n, 'entry', 'entries'))."""
    return f"{n} {word if n == 1 else many or word + 's'}"


def incomplete_summary(items):
    """'M2 4 objects (swapped out); L2, M2, M3, M6 (32-bit process ...)': one part per reason."""
    groups = {}
    for i in items:
        ids, objs = groups.setdefault(i.text, ({}, {}))
        ids[i.id] = None
        if i.object:
            objs[i.object] = None
    parts = []
    for reason, (ids, objs) in groups.items():
        n = f" {plural(len(objs), 'object')}" if len(objs) > 1 else (f" {next(iter(objs))}" if objs else "")
        parts.append(f"{', '.join(ids)}{n} ({reason})")
    return "; ".join(parts)


# ---------------------------------------------------------------- allow files
RULE_SYNTAX = "EXE-GLOB CHECK-ID [OBJECT-GLOB [DETAIL-GLOB]]"


class Rule:
    """EXE-GLOB CHECK-ID [OBJECT-GLOB [DETAIL-GLOB]]; OBJECT-GLOB is required for L2, M1 and M2.

    Every glob matches a whole string (fnmatch, where `*` also matches `/`): EXE-GLOB the program's
    path, OBJECT-GLOB the finding's object (its path, or the file name of that path), DETAIL-GLOB the
    finding's text."""
    NEED_OBJECT = ("L2", "M1", "M2")

    def __init__(self, exe, check, obj, detail, text, default=False):
        self.exe, self.check, self.obj, self.detail, self.text = exe, check, obj, detail, text
        self.default = default          # from the shipped allow.default (apply_allow checks its paths)

    def matches(self, exe_path, it):
        return (fnmatch.fnmatchcase(exe_path, self.exe) and it.id == self.check and
                (self.obj is None or fnmatch.fnmatchcase(it.object, self.obj) or
                 fnmatch.fnmatchcase(os.path.basename(it.object), self.obj)) and
                (self.detail is None or fnmatch.fnmatchcase(it.text, self.detail)))


def strip_comment(line):
    """@line without its comment: from the first `#` that is not inside quotes (shell rules)."""
    quote, i = None, 0
    while i < len(line):
        c = line[i]
        if quote:
            if c == quote:
                quote = None
            elif c == "\\" and quote == '"':
                i += 1
        elif c in "'\"":
            quote = c
        elif c == "\\":
            i += 1
        elif c == "#":
            return line[:i]
        i += 1
    return line


def load_rules(path, default=False):
    """[Rule] from an allow file; raises ValueError with the line number on a bad rule.

    A `#` starts a comment, except inside quotes: '*#1*' is a glob with a `#` in it.
    @default: the file is the shipped allow.default."""
    from .libs import CHECKS            # here: libs imports this module
    valid = [cid for cid, _ in CHECKS]
    rules = []
    with open(path) as f:
        for n, line in enumerate(f, 1):
            line = strip_comment(line).strip()
            if not line:
                continue
            try:
                t = shlex.split(line)
            except ValueError as e:
                raise ValueError(f"{path}:{n}: {e} (quote a glob that has a quote character in it)") from None
            if len(t) < 2 or len(t) > 4:
                raise ValueError(f"{path}:{n}: want {RULE_SYNTAX}")
            exe, check = t[0], t[1].upper()
            if check not in valid:
                raise ValueError(f"{path}:{n}: no check {safe(t[1])} (CHECK-ID is one of {', '.join(valid)})")
            obj = t[2] if len(t) > 2 else None
            if obj is None and check in Rule.NEED_OBJECT:
                raise ValueError(f"{path}:{n}: {check} rules need an OBJECT-GLOB")
            rules.append(Rule(exe, check, obj, t[3] if len(t) > 3 else None, line, default))
    return rules


def default_rules_path():
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "allow.default")


def allow_rules(extra=()):
    """The rules of allow.default (when it exists), then those of each file in @extra."""
    rules = load_rules(default_rules_path(), default=True) if os.path.exists(default_rules_path()) else []
    return rules + [r for p in extra for r in load_rules(p)]


# ---------------------------------------------------------------- formatting
def safe(s):
    """@s with every non-printable character escaped ('\\x0c', '\\u2028', a byte that is not UTF-8
    as '\\udcff'), for terminals and text files. When a string needs escaping, its backslashes are
    doubled too, so the escapes in it cannot be confused with text. A string that needs none is
    returned as it is, so safe(safe(s)) == safe(s).

    Names and paths come from the process being examined, which chooses them: a raw control
    character could forge a line of a report or drive the terminal. JSON keeps the raw value
    (json_clean() writes a name that is not UTF-8 recoverably).
    """
    s = str(s)
    if s.isprintable():
        return s
    return "".join(("\\\\" if c == "\\" else c) if c.isprintable() else repr(c)[1:-1] for c in s)


def size(n, unit="B"):
    """1536 -> '1.5K', 102359 -> '100K', 1048575 -> '1.0M'; for pages use size(pages * 4096).
    The value is rounded first, then the unit chosen from the rounded value."""
    if n is None:
        return "?"
    if n < 1 << 10:
        return f"{n}" if unit == "B" else f"{n}{unit}"
    for s, k in (("K", 1 << 10), ("M", 1 << 20), ("G", 1 << 30)):
        v = n / k
        txt = f"{v:.1f}" if round(v, 1) < 100 and n % k else f"{v:.0f}"
        if float(txt) < 1024 or s == "G":
            return txt + s
    raise AssertionError("unreachable")


def kib(n):
    return f"{n / 1024:,.0f} KiB" if n >= 1024 else f"{n} bytes"


def pct(a, b):
    return f"{100 * a / b:.1f}%" if b else "-"


def table(rows, header=None, right=(), indent="", gap=2):
    """Lines of a column-aligned table. @right: column indexes aligned right. Cells go through safe()."""
    rows = [[safe(c) for c in r] for r in rows]
    allr = ([[safe(c) for c in header]] if header else []) + rows
    if not allr:
        return []
    ncol = max(len(r) for r in allr)
    w = [max((len(r[i]) for r in allr if i < len(r)), default=0) for i in range(ncol)]
    out = []
    for r in allr:
        cells = []
        for i, c in enumerate(r):
            last = i == len(r) - 1
            cells.append(c.rjust(w[i]) if i in right else (c if last else c.ljust(w[i])))
        out.append(indent + (" " * gap).join(cells).rstrip())
    return out


def wrap(text, width=100, indent="        "):
    """@text (through safe()) in lines of at most @width characters where the words allow it.

    The leading spaces of @text are kept as they are, and so is the spacing inside it; lines after
    the first start with @indent. A word longer than a line (a path) is never cut."""
    text = safe(text)
    body = text.lstrip(" ")
    lines = textwrap.wrap(body, width, initial_indent=text[:len(text) - len(body)], subsequent_indent=indent,
                          break_long_words=False, break_on_hyphens=False)
    return "\n".join(line for line in lines if line.strip())


def print_items(res, verbose=False, out=None):
    """Findings, then notes (with -v also not-checked items), each with its explanation."""
    out = out or sys.stdout
    f = res.findings
    if f:
        print(f"Findings ({len(f)})", file=out)
        for it in f:
            print(wrap(f"  ! {it.id} {it.text}" + (f" {it.hint}" if it.hint else "")), file=out)
    n = res.notes
    if n:
        print(f"Notes ({len(n)})", file=out)
        for it in n[: None if verbose else 20]:
            print(wrap(f"  - {it.id} {it.text}" + (f" {it.hint}" if it.hint and verbose else "")), file=out)
        if not verbose and len(n) > 20:
            print(f"    ... {len(n) - 20} more with -v", file=out)
    a = res.allowed
    if a:
        print(f"Allowed by rule ({len(a)})", file=out)
        for it in a[: None if verbose else 10]:
            print(wrap(f"    {it.id} {it.text}   [{it.allowed_by}]"), file=out)
        if not verbose and len(a) > 10:
            print(f"    ... {len(a) - 10} more with -v", file=out)
    u = res.unchecked
    if u and verbose:
        print(f"Not checked ({len(u)})", file=out)
        for it in u:
            print(wrap(f"  ? {it.id} {it.object + ': ' if it.object else ''}{it.text}"), file=out)


# ---------------------------------------------------------------- JSON
def envelope(command, kernel=None, proc=None, res=None, **data):
    """The schema-1 JSON object (docs/how-it-works.md, JSON output)."""
    d = {"schema": SCHEMA, "command": command, "pmscan_version": VERSION,
         "kernel": (kernel or {}).get("kernel") or os.uname().release,
         "time": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    if proc is not None:
        # root: /proc/PID/root as the host sees it. A process in another mount namespace (a
        # container) reads back as "/" without being at the host's root: null then, and
        # host_root says which (the text output's `root /` or `root other`).
        try:
            root = os.readlink(f"/proc/{proc.pid}/root")
        except OSError:
            root = None
        r = getattr(proc, "root", None)
        host = r.is_host if r is not None else root == "/"
        if not host and root == "/":
            root = None
        d["process"] = {"pid": proc.ident.pid, "start": proc.ident.start, "exec": proc.ident.exec,
                        "exe": proc.info.exe_path, "root": root, "host_root": host}
    if res is not None:
        d["complete"] = res.complete
        d["verdict"] = res.verdict
        d["findings"] = [i.as_json() for i in res.findings]
        d["notes"] = [i.as_json() for i in res.notes]
        d["allowed"] = [i.as_json() for i in res.allowed]
        d["not_checked"] = [i.as_json() for i in res.unchecked]
        d["checks"] = [{"id": c.id, "title": c.title, "status": c.status, "summary": c.summary}
                       for c in res.checks.values()]
    d.update(data)
    return d


def dump_json(obj, out=None):
    json.dump(json_clean(obj), out or sys.stdout, indent=1, default=_json_default)
    (out or sys.stdout).write("\n")


def _not_utf8(s):
    try:
        s.encode("utf-8")
        return False
    except UnicodeEncodeError:
        return True


def _raw(s):
    """The bytes a name decoded with surrogateescape came from."""
    try:
        return s.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:              # a surrogate that is no escaped byte
        return s.encode("utf-8", "surrogatepass")


def _lossy(s):
    return _raw(s).decode("utf-8", "replace")


def json_clean(o):
    """@o ready for JSON: a string that is not valid UTF-8 (a name with bytes that do not decode,
    kept by surrogateescape) cannot be written as it is: json would write lone surrogates
    ('\\udcff'), which strict parsers refuse and jq turns into U+FFFD. Such a string is written
    with U+FFFD in place of each bad byte, and its exact bytes go into a sibling key KEY_hex (hex of
    the raw bytes). In a list, KEY_hex is a list of the same length with null for the good strings.
    A string that is valid UTF-8 is written as it is, and has no KEY_hex."""
    if isinstance(o, dict):
        out = {}
        for k, v in o.items():
            k = _lossy(k) if isinstance(k, str) and _not_utf8(k) else k
            if isinstance(v, str) and _not_utf8(v):
                out[k], out[f"{k}_hex"] = _lossy(v), _raw(v).hex()
            elif isinstance(v, (list, tuple)) and any(isinstance(x, str) and _not_utf8(x) for x in v):
                out[k] = [_lossy(x) if isinstance(x, str) and _not_utf8(x) else json_clean(x) for x in v]
                out[f"{k}_hex"] = [_raw(x).hex() if isinstance(x, str) and _not_utf8(x) else None for x in v]
            else:
                out[k] = json_clean(v)
        return out
    if isinstance(o, (list, tuple)):
        return [_lossy(x) if isinstance(x, str) and _not_utf8(x) else json_clean(x) for x in o]
    return o


def _json_default(o):
    if isinstance(o, (set, frozenset)):
        return sorted(o)
    if isinstance(o, bytes):
        return o.hex()
    return str(o)


# ---------------------------------------------------------------- output files
def sudo_ids():
    """(uid, gid) of the user who ran sudo, or None."""
    try:
        return int(os.environ["SUDO_UID"]), int(os.environ.get("SUDO_GID", "-1"))
    except (KeyError, ValueError):
        return None

