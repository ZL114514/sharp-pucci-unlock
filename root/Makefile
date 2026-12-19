# Build the Sharp 803SH device-side temporary-root binary.
#
# Usage:
#   make -C root
#   make -C root NDK=/path/to/android-ndk
#   make -C root CC=/path/to/aarch64-linux-android29-clang
#   make -C root clean

NDK ?= $(or $(ANDROID_NDK_HOME),$(ANDROID_NDK_ROOT),$(HOME)/Library/Android/sdk/ndk/28.2.13676358)

ifneq ($(wildcard $(NDK)/toolchains/llvm/prebuilt/darwin-x86_64),)
HOST_TAG := darwin-x86_64
else ifneq ($(wildcard $(NDK)/toolchains/llvm/prebuilt/linux-x86_64),)
HOST_TAG := linux-x86_64
else
HOST_TAG := $(shell uname -s | tr '[:upper:]' '[:lower:]')-x86_64
endif

ifeq ($(origin CC),default)
CC := $(NDK)/toolchains/llvm/prebuilt/$(HOST_TAG)/bin/aarch64-linux-android29-clang
endif
CFLAGS ?= -O2 -static -pthread -Wall -Wextra

OUT_DIR ?= ../out
TARGET := $(OUT_DIR)/root-sharp-r2c
SRCS := main.c kaslr.c root.c
DEPS := payloads.h kernels.h

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(SRCS) $(DEPS)
	mkdir -p $(OUT_DIR)
	$(CC) $(CFLAGS) -o $@ $(SRCS)

clean:
	rm -f $(TARGET)
