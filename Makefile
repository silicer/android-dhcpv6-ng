CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -Werror
NDK_API ?= 30

.PHONY: all test test-san android zip clean

all: test

test:
	@TMPDIR=$$(mktemp -d); \
	trap 'rm -rf "$$TMPDIR"' EXIT; \
	$(CC) $(CFLAGS) src/dhcp6na.c -o "$$TMPDIR/dhcp6na_host" && \
	$(CC) $(CFLAGS) src/test_dhcp6na.c -o "$$TMPDIR/test_dhcp6na" && \
	"$$TMPDIR/test_dhcp6na"

test-san:
	@TMPDIR=$$(mktemp -d); \
	trap 'rm -rf "$$TMPDIR"' EXIT; \
	$(CC) -O1 -g -fsanitize=address,undefined -Wall -Wextra -Werror -Wconversion -Wshadow \
		src/test_dhcp6na.c -o "$$TMPDIR/test_dhcp6na_san" && \
	"$$TMPDIR/test_dhcp6na_san"

# Usage: ANDROID_NDK_HOME=/path/to/ndk make android
android:
	@if [ -z "$(ANDROID_NDK_HOME)" ]; then echo "Error: Set ANDROID_NDK_HOME"; exit 1; fi
	@HOST_TAG=$$(ls "$(ANDROID_NDK_HOME)/toolchains/llvm/prebuilt" | head -n 1); \
	TOOLCHAIN="$(ANDROID_NDK_HOME)/toolchains/llvm/prebuilt/$$HOST_TAG/bin"; \
	mkdir -p module/bin && \
	"$$TOOLCHAIN/aarch64-linux-android$(NDK_API)-clang" -O2 -Wall -Wextra -Werror -fPIE -pie -s src/dhcp6na.c -o module/bin/dhcp6na-arm64-v8a && \
	"$$TOOLCHAIN/armv7a-linux-androideabi$(NDK_API)-clang" -O2 -Wall -Wextra -Werror -fPIE -pie -s src/dhcp6na.c -o module/bin/dhcp6na-armeabi-v7a && \
	"$$TOOLCHAIN/x86_64-linux-android$(NDK_API)-clang" -O2 -Wall -Wextra -Werror -fPIE -pie -s src/dhcp6na.c -o module/bin/dhcp6na-x86_64

zip:
	@if [ ! -d module/bin ] || [ -z "$$(ls -A module/bin 2>/dev/null)" ]; then \
		echo "Warning: module/bin is empty; run 'make android' first to include prebuilt binaries."; \
	fi
	mkdir -p dist
	rm -f dist/dhcpv6-client-ng.zip
	cd module && zip -r9 ../dist/dhcpv6-client-ng.zip . -x "*.DS_Store"

clean:
	rm -rf dist module/bin
