# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Yiping Tan
#
# Build tests/victim.c into tests/build/ for the unit tests.
# `make -C tests B=DIR` builds into DIR instead (then set PMSCAN_TEST_BUILD=DIR for the tests).
# clean removes tests/build/ only, never B: B can come from any make command line (the top
# Makefile's clean passes its variables on), so it must not name what clean deletes.

# HERE comes from MAKEFILE_LIST, which a command line (or MAKEFLAGS, or the environment with
# make -e) could set to another checkout's tests/Makefile, so that clean removes its build/:
# only make's own value (as in the top Makefile).
ifneq ($(origin MAKEFILE_LIST),file)
$(error tests/Makefile: MAKEFILE_LIST must not be set on the command line or in the environment)
endif
override HERE := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
# As in the top Makefile: with a space or a quote in the path, or `make -f` given a path that
# make split at a space, HERE could name another directory: refuse before any rule runs.
ifneq ($(words $(HERE)),1)
$(error tests/Makefile: the path to this directory must not contain spaces: move or rename it)
endif
ifneq ($(findstring ',$(HERE)),)
$(error tests/Makefile: the path to this directory must not contain a quote ('): move or rename it)
endif
ifneq ($(words $(wildcard $(HERE)victim.c $(HERE)test_formats.py)),2)
$(error tests/Makefile: cannot find this Makefile's own directory (a space in its path?): move or rename it)
endif
override OWN_BUILD := $(HERE)build

CFLAGS = -O1 -g -Wall -Wextra
B = $(OWN_BUILD)
override SRC := $(HERE)victim.c

all: $(B)/victim $(B)/victim-nopie $(B)/victim-static-pie

$(B):
	mkdir -p "$@"

$(B)/victim: $(SRC) | $(B)
	$(CC) $(CFLAGS) -o "$@" "$<" -ldl -lpthread
$(B)/victim-nopie: $(SRC) | $(B)
	$(CC) $(CFLAGS) -no-pie -fno-pie -o "$@" "$<" -ldl -lpthread
# Needs the static C library (libc6-dev on Debian/Ubuntu; glibc-static elsewhere). Without it
# this one is skipped, and so are the tests that read it; a compile error in victim.c still fails.
$(B)/victim-static-pie: $(SRC) | $(B)
	@if echo 'int main(void) { return 0; }' | \
	    $(CC) -static-pie -x c -o /dev/null - -lpthread >/dev/null 2>&1; then \
		echo '$(CC) $(CFLAGS) -DSTATIC -static-pie -o "$@" "$<" -lpthread'; \
		$(CC) $(CFLAGS) -DSTATIC -static-pie -o "$@" "$<" -lpthread; \
	else \
		echo "tests/Makefile: $@ not built (no static C library); its tests are skipped"; \
	fi

clean:
	rm -rf -- '$(OWN_BUILD)'

.PHONY: all clean
