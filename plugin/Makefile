ifeq ($(strip $(DEVKITPRO)),)
$(error "Please set DEVKITPRO in your environment")
endif

PREFIX := $(DEVKITPRO)/devkitA64/bin/aarch64-none-elf-
include $(DEVKITPRO)/libounce/switch2_cpu.mk
ARCH := $(SWITCH2_CPU) -mtp=soft -fPIE
CFLAGS := $(ARCH) -std=gnu11 -O2 -Wall -Wextra -ffunction-sections -fdata-sections \
    -D__SWITCH__ -D__SWITCH2__ \
    -I$(DEVKITPRO)/portlibs/switch2/include -I$(DEVKITPRO)/libounce/include
LDFLAGS := $(ARCH) -specs=$(DEVKITPRO)/libounce/switch.specs -Wl,--gc-sections
LIBS := -L$(DEVKITPRO)/portlibs/switch2/lib -L$(DEVKITPRO)/libounce/lib \
    -lkaihen_plugin -lounce_core

all: dnsguard.nso

build/main.o: source/main.c ../common/shared.h
	@mkdir -p build
	$(PREFIX)gcc $(CFLAGS) -c $< -o $@

build/dnsguard.elf: build/main.o
	$(PREFIX)gcc $(LDFLAGS) $^ $(LIBS) -o $@

dnsguard.nso: build/dnsguard.elf
	$(DEVKITPRO)/tools/bin/elf2nso $< $@

clean:
	rm -rf build dnsguard.nso

.PHONY: all clean
