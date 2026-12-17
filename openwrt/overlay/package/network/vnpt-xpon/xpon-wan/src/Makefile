# SPDX-License-Identifier: GPL-2.0-only
CC ?= cc
CPPFLAGS ?=
CFLAGS ?= -Os
# OpenWrt passes CFLAGS on the make command line, and a command-line variable
# overrides a plain `CFLAGS +=` in this file. Use `override` so the GNU
# feature-test macro (required for struct ucred / accept4 / SO_PEERCRED on
# musl) and the C dialect are always applied, whether built standalone or from
# the OpenWrt tree. `-Werror` is intentionally not forced on the cross-build:
# FORTIFY + gcc-14 can emit non-fatal warnings that would otherwise block the
# firmware image; `-Wall -Wextra` still surface them in the build log.
override CFLAGS += -D_GNU_SOURCE -std=gnu11 -Wall -Wextra
LDFLAGS ?=

CORE_SOURCES := xpon_wan_contract.c xpon_wan_core.c

all: xpon-wan

xpon-wan: xpon_wan.c xpon_wan_openwrt.c $(CORE_SOURCES)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ \
		xpon_wan.c xpon_wan_openwrt.c $(CORE_SOURCES) \
		-lubus -lubox -luci

test-xpon-wan: test_xpon_wan.c $(CORE_SOURCES)
	$(CC) $(CPPFLAGS) -O0 -g $(CFLAGS) $(LDFLAGS) -o $@ \
		test_xpon_wan.c $(CORE_SOURCES)

check: test-xpon-wan
	./test-xpon-wan

clean:
	rm -f xpon-wan test-xpon-wan
