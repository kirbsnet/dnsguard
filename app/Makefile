ifeq ($(strip $(DEVKITPRO)),)
$(error "Please set DEVKITPRO in your environment")
endif

include $(DEVKITPRO)/libounce/switch2_rules

ARCH := $(SWITCH2_CPU) -mtp=soft -fPIE
CFLAGS := $(ARCH) -std=gnu11 -O2 -Wall -Wextra -ffunction-sections -fdata-sections \
    $(CPPFLAGS) -I$(LIBNX)/include

all: dns-guard.nro

build/main.o: source/main.c ../common/shared.h
	@mkdir -p build
	$(CC) $(CFLAGS) -c $< -o $@

build/dns-guard.elf: build/main.o
	$(CC) -specs=$(LIBNX)/switch.specs $(ARCH) -Wl,--gc-sections $^ \
	    -L$(PORTLIBS_SWITCH2)/lib -L$(LIBNX)/lib -lnx -o $@

romfs/dnsguard.nso: ../plugin/dnsguard.nso
	@mkdir -p romfs
	cp $< $@

dns-guard.nro: build/dns-guard.elf romfs/dnsguard.nso
	nacptool --create "DNS Guard" "homebrew" "0.1.0" build/dns-guard.nacp
	elf2nro $< $@ --nacp=build/dns-guard.nacp --romfsdir=romfs

clean:
	rm -rf build romfs dns-guard.nro

.PHONY: all clean
