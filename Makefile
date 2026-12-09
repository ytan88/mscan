# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Yiping Tan
#
# Build the kernel module (sources in module/) into build/, and run the tests.
# kbuild's MO= option keeps every generated file out of the source tree.
# Every path is anchored to this Makefile's directory, so `make -f PATH/Makefile`
# from elsewhere builds and cleans here, and neither TOP, SRC nor BUILD can be
# redirected from the environment or the command line (clean removes files there).

# TOP comes from MAKEFILE_LIST, which a command line (or MAKEFLAGS, or the environment
# with make -e) could also set to another directory's Makefile: only make's own value.
ifneq ($(origin MAKEFILE_LIST),file)
$(error pmscan: MAKEFILE_LIST must not be set on the command line or in the environment)
endif
override TOP := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
# make splits words on spaces: with a space in TOP, `rm -rf $(BUILD)` would remove the
# wrong directory. kbuild cannot build there either, so refuse before any rule runs.
# The recipes also quote every path ('...'), so a single quote is refused as well.
ifneq ($(words $(TOP)),1)
$(error pmscan: the path to this directory must not contain spaces: move or rename it)
endif
ifneq ($(findstring ',$(TOP)),)
$(error pmscan: the path to this directory must not contain a quote ('): move or rename it)
endif
# `make -f "dir with space/Makefile"` splits MAKEFILE_LIST, so TOP can be one word and
# still wrong (the tail after the space, taken from the current directory): make sure
# TOP is this checkout before any rule can remove something under it.
ifneq ($(words $(wildcard $(TOP)module/Kbuild $(TOP)scripts/load.sh)),2)
$(error pmscan: cannot find this Makefile's own directory (a space in its path?): move or rename it)
endif
KDIR  ?= /lib/modules/$(shell uname -r)/build
ifneq ($(findstring ',$(KDIR)),)
$(error pmscan: KDIR must not contain a quote ('))
endif
override SRC := $(TOP)module
override BUILD := $(TOP)build
# Use the compiler the kernel was built with: the first word of CONFIG_CC_VERSION_TEXT
# (e.g. x86_64-linux-gnu-gcc-13), when it is installed. That silences kbuild's "compiler
# differs" warning. Only for a gcc-built kernel (CONFIG_CC_IS_GCC), never a clang-built one;
# only a plain program name (letters, digits, . _ + -) is taken from .config.
KCCNAME := $(shell grep -qs '^CONFIG_CC_IS_GCC=y' '$(KDIR)/.config' && \
		sed -n 's/^CONFIG_CC_VERSION_TEXT="\([A-Za-z0-9._+-]*\)[ "].*/\1/p' '$(KDIR)/.config')
KCC   := $(strip $(if $(KCCNAME),$(shell command -v '$(KCCNAME)' 2>/dev/null)))
KMAKE  = $(MAKE) -C '$(KDIR)' M='$(SRC)' MO='$(BUILD)' $(if $(KCC),CC='$(KCC)')
# kbuild recreates $(BUILD)/source -> module/ on every run (a convenience link, unused
# by the build); it makes editors show a recursive copy of the tree, so drop it.
override RMLINK = rm -f '$(BUILD)/source'

all: | $(BUILD)
	$(KMAKE) modules
	@$(RMLINK)

$(BUILD):
	mkdir -p '$@'

# Everything .gitignore lists except editor files (.vscode/, .idea/, .cache/, ...) and
# the output of ./pmscan extract: build output, test programs, Python caches.
# A rebuild after a kernel upgrade needs only `make`: kbuild rebuilds on changed flags.
# The tests sub-make gets B=build explicitly: a B=DIR given here would reach it through
# MAKEFLAGS, and its clean removes $(B).
clean:
	rm -rf '$(BUILD)'
	$(MAKE) -C '$(TOP)tests' B=build clean
	cd '$(SRC)' && rm -f *.o .*.o *.ko *.mod *.mod.c .*.cmd *.d .*.d *.symvers modules.order \
		compile_commands.json
	find '$(TOP)' -name .git -prune -o -name __pycache__ -prune -exec rm -rf {} + \
		-o -name '*.pyc' -exec rm -f {} +

# clean, and also the evidence ./pmscan extract left in this directory (pmscan_output/)
distclean: clean
	rm -rf '$(TOP)pmscan_output'

# Extra warnings; add C=2 for sparse if installed (sudo apt install sparse)
check: | $(BUILD)
	$(KMAKE) W=1 modules
	@$(RMLINK)

# build/compile_commands.json for clangd / VS Code (clangd looks in build/ automatically)
compdb: all
	$(KMAKE) compile_commands.json
	@$(RMLINK)

load: all
	sudo '$(TOP)scripts/load.sh'

unload:
	sudo rmmod pmscan

log:
	sudo dmesg | grep 'pmscan:' | tail -n 300

# Unit tests (user space, no root, no module needed). The tests that run a live process
# read it through tests/emu.py, which stands in for /proc/pmscan using /proc.
#   unit    python unittests: elf.py against readelf and mutated files, formats, rules, JSON
#   test    build the test program (tests/build/) first, so the tests that run it don't skip
unit:
	cd '$(TOP)' && python3 -I -m unittest discover -s tests

test:
	$(MAKE) -C '$(TOP)tests' B=build
	cd '$(TOP)' && python3 -I -m unittest discover -s tests

.PHONY: all clean distclean check compdb load unload log unit test
