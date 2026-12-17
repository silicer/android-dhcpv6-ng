CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -Werror
NDK_API ?= 30

DAEMON_SRCS = src/dhcp6_proto.c src/dhcp6_net.c src/dhcp6na.c
TEST_SRCS = src/dhcp6_proto.c src/test_dhcp6na.c

.PHONY: all test test-san android zip clean

all: test

test:
	@TMPDIR=$$(mktemp -d); \
	trap 'rm -rf "$$TMPDIR"' EXIT; \
	$(CC) $(CFLAGS) $(DAEMON_SRCS) -o "$$TMPDIR/dhcp6na_host" && \
	$(CC) $(CFLAGS) $(TEST_SRCS) -o "$$TMPDIR/test_dhcp6na" && \
	"$$TMPDIR/test_dhcp6na"

test-san:
	@TMPDIR=$$(mktemp -d); \
	trap 'rm -rf "$$TMPDIR"' EXIT; \
	$(CC) -O1 -g -fsanitize=address,undefined -Wall -Wextra -Werror -Wconversion -Wshadow \
		$(DAEMON_SRCS) -o "$$TMPDIR/dhcp6na_san" && \
	$(CC) -O1 -g -fsanitize=address,undefined -Wall -Wextra -Werror -Wconversion -Wshadow \
		$(TEST_SRCS) -o "$$TMPDIR/test_dhcp6na_san" && \
	"$$TMPDIR/test_dhcp6na_san"

# Usage:
#   ANDROID_NDK_HOME=/path/to/ndk make android
#   # or with an NDK installed under $ANDROID_HOME/ndk (e.g. mise android-sdk):
#   mise run android
android:
	@NDK="$(ANDROID_NDK_HOME)"; \
	if [ -z "$$NDK" ] && [ -n "$(ANDROID_HOME)" ]; then \
		NDK=$$(ls -d "$(ANDROID_HOME)"/ndk/* 2>/dev/null | sort -V | tail -n 1); \
	fi; \
	if [ -z "$$NDK" ] || [ ! -d "$$NDK/toolchains/llvm/prebuilt" ]; then \
		echo "Error: Set ANDROID_NDK_HOME or install an NDK under ANDROID_HOME/ndk (mise run ndk)"; \
		exit 1; \
	fi; \
	HOST_TAG=$$(ls "$$NDK/toolchains/llvm/prebuilt" | head -n 1); \
	TOOLCHAIN="$$NDK/toolchains/llvm/prebuilt/$$HOST_TAG/bin"; \
	mkdir -p module/bin && \
	"$$TOOLCHAIN/aarch64-linux-android$(NDK_API)-clang" -O2 -Wall -Wextra -Werror -fPIE -pie -s $(DAEMON_SRCS) -o module/bin/dhcp6na-arm64-v8a && \
	"$$TOOLCHAIN/armv7a-linux-androideabi$(NDK_API)-clang" -O2 -Wall -Wextra -Werror -fPIE -pie -s $(DAEMON_SRCS) -o module/bin/dhcp6na-armeabi-v7a && \
	"$$TOOLCHAIN/x86_64-linux-android$(NDK_API)-clang" -O2 -Wall -Wextra -Werror -fPIE -pie -s $(DAEMON_SRCS) -o module/bin/dhcp6na-x86_64

zip:
	@if [ ! -d module/bin ] || [ -z "$$(ls -A module/bin 2>/dev/null)" ]; then \
		echo "Warning: module/bin is empty; run 'make android' first to include prebuilt binaries."; \
	fi
	mkdir -p dist
	rm -f dist/dhcpv6-client-ng.zip
	cd module && zip -r9 ../dist/dhcpv6-client-ng.zip . -x "*.DS_Store"

clean:
	rm -rf dist module/bin
