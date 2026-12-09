# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Yiping Tan
"""The top-level Makefile and scripts/load.sh, without root and without the module.

Makefile: `make -n clean` (a dry run) must name only paths in this checkout, whatever
the command line or the environment says. load.sh runs with stand-in id/insmod/rmmod/
dmesg programs and a /dev/kmsg it cannot open (kernel.printk_devkmsg=off)."""

import os
import re
import shutil
import subprocess
import tempfile
import unittest

# make -C chdirs and the Makefile takes its own directory from getcwd(), which is the
# physical path: compare with the checkout's real path (it may be reached through a symlink)
TOP = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))

# make's own variables a calling make (`make test -j4 X=Y`) would pass down
MAKE_ENV = ("MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKEFILES", "MAKEOVERRIDES",
            "TOP", "SRC", "BUILD", "KDIR", "RMLINK", "MAKEFILE_LIST")


def clean_env(**extra):
    env = {k: v for k, v in os.environ.items() if k not in MAKE_ENV}
    env.update(extra)
    return env


@unittest.skipUnless(shutil.which("make"), "make not installed")
class MakefileClean(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        # another tree that passes the Makefile's "is this a checkout" test
        self.other = os.path.join(tmp.name, "other") + "/"
        for d, f in (("module", "Kbuild"), ("scripts", "load.sh"), ("tests", "victim.c"),
                     ("tests", "test_formats.py")):
            os.makedirs(os.path.join(self.other, d), exist_ok=True)
            open(os.path.join(self.other, d, f), "w").close()
        self.victim = os.path.join(tmp.name, "victim")
        os.mkdir(self.victim)

    def dry(self, *args, env=None):
        return subprocess.run(["make", "-n", "-C", TOP, *args], capture_output=True,
                              text=True, env=env or clean_env(), timeout=120)

    def assert_only_here(self, r):
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"rm -rf '{TOP}/build'", r.stdout)
        for bad in (self.other, self.victim):
            self.assertNotIn(bad, r.stdout)
        # every quoted absolute path (the recipes quote them all) is in this checkout
        for path in re.findall(r"'(/[^']*)'", r.stdout):
            if path != TOP:
                self.assertTrue(path.startswith(TOP + "/"), path)

    def test_plain(self):
        self.assert_only_here(self.dry("distclean"))

    def test_command_line(self):
        self.assert_only_here(self.dry("distclean", f"TOP={self.other}", f"SRC={self.victim}",
                                       f"BUILD={self.victim}"))

    def test_environment(self):
        env = clean_env(TOP=self.other, SRC=self.victim, BUILD=self.victim)
        self.assert_only_here(self.dry("-e", "distclean", env=env))
        self.assert_only_here(self.dry("distclean", env=env))

    def show_rmlink(self, *args, env=None):
        """The RMLINK all/check/compdb would run (clean never runs it), without building."""
        r = subprocess.run(["make", "-s", "--no-print-directory", "-C", TOP, "--eval",
                            "pmscan-test-show-rmlink: ; @echo $(RMLINK)", *args,
                            "pmscan-test-show-rmlink"], capture_output=True, text=True,
                           env=env or clean_env(), timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.strip()

    def test_rmlink(self):
        want = f"rm -f {TOP}/build/source"
        bad = "rm -rf /nonexistent"
        self.assertEqual(self.show_rmlink(), want)
        self.assertEqual(self.show_rmlink(f"RMLINK={bad}"), want)
        self.assertEqual(self.show_rmlink("-e", env=clean_env(RMLINK=bad)), want)
        self.assertEqual(self.show_rmlink(env=clean_env(RMLINK=bad)), want)
        # MAKEFLAGS escapes the spaces of a variable's value with backslashes
        flags = "RMLINK=" + bad.replace(" ", "\\ ")
        self.assertEqual(self.show_rmlink(env=clean_env(MAKEFLAGS=flags)), want)

    def test_makefile_list_refused(self):
        lst = self.other + "Makefile"
        for r in (self.dry("clean", f"MAKEFILE_LIST={lst}"),
                  self.dry("-e", "clean", env=clean_env(MAKEFILE_LIST=lst)),
                  self.dry("clean", env=clean_env(MAKEFLAGS=f"MAKEFILE_LIST={lst}"))):
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("MAKEFILE_LIST", r.stderr)
            self.assertNotIn("rm ", r.stdout)


@unittest.skipUnless(shutil.which("sh"), "no /bin/sh")
class LoadScript(unittest.TestCase):
    def run_load(self, kmsg=None):
        """Run a copy of load.sh that writes its marker to KMSG (None: a file dmesg shows)."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = tmp.name
        for d in ("scripts", "build", "bin"):
            os.mkdir(os.path.join(root, d))
        open(os.path.join(root, "build", "pmscan.ko"), "w").close()
        log = os.path.join(root, "kmsg")
        with open(os.path.join(TOP, "scripts", "load.sh")) as f:
            text = f.read()
        self.assertIn("/dev/kmsg", text)
        with open(os.path.join(root, "scripts", "load.sh"), "w") as f:
            f.write(text.replace("/dev/kmsg", kmsg or log))
        calls = os.path.join(root, "calls")
        stubs = {
            "id": "echo 0",
            "insmod": f'echo "insmod $*" >> "{calls}"',
            "rmmod": f'echo "rmmod $*" >> "{calls}"',
            "dmesg": f'echo "[1.0] pmscan: old load"; cat "{log}" 2>/dev/null; '
                     'echo "[2.0] pmscan: loaded"',
        }
        for name, body in stubs.items():
            p = os.path.join(root, "bin", name)
            with open(p, "w") as f:
                f.write(f"#!/bin/sh\n{body}\n")
            os.chmod(p, 0o755)
        env = dict(os.environ, PATH=os.path.join(root, "bin") + ":" + os.environ["PATH"])
        r = subprocess.run(["sh", os.path.join(root, "scripts", "load.sh")], env=env,
                           capture_output=True, text=True, timeout=60)
        try:
            with open(calls) as f:
                return r, f.read()
        except FileNotFoundError:
            return r, ""

    def test_devkmsg_off(self):
        # an open that fails (EACCES here, EPERM with printk_devkmsg=off) must not stop the load
        if os.access("/proc/version", os.W_OK):
            self.skipTest("/proc/version is writable")
        r, calls = self.run_load("/proc/version")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("insmod ", calls)
        # no marker in the log: the last pmscan: lines, earlier loads included
        self.assertIn("pmscan: old load", r.stdout)
        self.assertIn("pmscan: loaded", r.stdout)

    def test_marker(self):
        r, calls = self.run_load()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("insmod ", calls)
        # only the lines after this load's marker
        self.assertNotIn("pmscan: old load", r.stdout)
        self.assertIn("pmscan: loaded", r.stdout)


if __name__ == "__main__":
    unittest.main()
