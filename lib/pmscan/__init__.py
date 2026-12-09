# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Yiping Tan
"""pmscan: process memory from the kernel's own structures.

cli (command line), kernel (the only code that talks to /proc/pmscan), process
(one target process), elf (the ELF parser), objects (loaded ELF objects),
report (findings and output), and one module per command: ps, addrspace (map),
libs, extract.
"""
VERSION = "2.0"
