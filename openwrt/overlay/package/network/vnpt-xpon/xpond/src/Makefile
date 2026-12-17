# SPDX-License-Identifier: GPL-2.0-only
CC ?= cc
CFLAGS ?= -Os
# See xpon-wan/src/Makefile: OpenWrt's command-line CFLAGS overrides a plain
# `+=`, so force the mandatory flags with `override`. `-Werror` is not forced
# on the cross-build so FORTIFY/gcc-14 warnings do not block the image.
override CFLAGS += -D_GNU_SOURCE -std=gnu11 -Wall -Wextra
LDLIBS += -lm

all: xponctl xpond xpon-provision xpon-doctor

fuzz-omci-engine: fuzz_omci_engine.c omci_engine.c omci_mib.c omci_schema.c omci_inventory.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -fsanitize=fuzzer,address,undefined \
		$(LDFLAGS) -o $@ fuzz_omci_engine.c omci_engine.c omci_mib.c \
		omci_schema.c omci_inventory.c $(LDLIBS)

check: test-omci-engine test-service-plan test-xpon-provider test-xpon-wan-client
	./test-omci-engine
	./test-service-plan
	./test-xpon-provider
	./test-xpon-wan-client

test-omci-engine: test_omci_engine.c omci_engine.c omci_engine.h omci_mib.c omci_mib.h omci_schema.c omci_schema.h omci_inventory.c omci_inventory.h
	$(CC) $(CPPFLAGS) -O0 -g $(CFLAGS) $(LDFLAGS) -o $@ test_omci_engine.c omci_engine.c omci_mib.c omci_schema.c omci_inventory.c $(LDLIBS)

test-service-plan: test_service_plan.c service_plan.c service_plan.h xpon_service_v4.h omci_mib.c omci_mib.h omci_schema.c omci_schema.h omci_inventory.c omci_inventory.h
	$(CC) $(CPPFLAGS) -O0 -g $(CFLAGS) $(LDFLAGS) -o $@ test_service_plan.c service_plan.c omci_mib.c omci_schema.c omci_inventory.c $(LDLIBS)

test-xpon-provider: test_xpon_provider.c xpon_provider.c xpon_provider.h xpon_netlink.h xpon_wan_client.h service_plan.c service_plan.h multicast_plan.c multicast_plan.h xpon_service_v4.h omci_mib.c omci_mib.h omci_schema.c omci_schema.h omci_inventory.c omci_inventory.h
	$(CC) $(CPPFLAGS) -O0 -g $(CFLAGS) $(LDFLAGS) -o $@ test_xpon_provider.c xpon_provider.c service_plan.c multicast_plan.c omci_mib.c omci_schema.c omci_inventory.c $(LDLIBS)

test-xpon-wan-client: test_xpon_wan_client.c xpon_wan_client.c xpon_wan_client.h service_plan.h
	$(CC) $(CPPFLAGS) -O0 -g $(CFLAGS) $(LDFLAGS) -o $@ test_xpon_wan_client.c xpon_wan_client.c $(LDLIBS)

xponctl: xponctl.c airoha_xpon_uapi.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ xponctl.c $(LDLIBS)

xpond: xpond.c omci_engine.c omci_engine.h omci_mib.c omci_mib.h omci_schema.c omci_schema.h omci_inventory.c omci_inventory.h service_plan.c service_plan.h multicast_plan.c multicast_plan.h xpon_service_v4.h xpon_provider.c xpon_provider.h xpon_netlink.c xpon_netlink.h xpon_wan_client.c xpon_wan_client.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ xpond.c omci_engine.c omci_mib.c omci_schema.c omci_inventory.c service_plan.c multicast_plan.c xpon_provider.c xpon_netlink.c xpon_wan_client.c $(LDLIBS)

xpon-provision: xpon-provision.c airoha_xpon_uapi.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ xpon-provision.c $(LDLIBS)

xpon-doctor: xpon-doctor.c xpon_netlink.c xpon_netlink.h xpon_wan_client.c xpon_wan_client.h service_plan.h xpon_service_v4.h airoha_xpon_uapi.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ xpon-doctor.c \
		xpon_netlink.c xpon_wan_client.c $(LDLIBS)

clean:
	rm -f xponctl xpond xpon-provision xpon-doctor test-omci-engine test-service-plan \
		test-xpon-provider test-xpon-wan-client fuzz-omci-engine
