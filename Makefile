# AirPort Extreme (Broadcom BCM43xx) for AmigaOS 4.1 on G4 Macs
#   make CC=~/opt/ppc-amigaos/bin/ppc-amigaos-gcc
CC      ?= ppc-amigaos-gcc
CFLAGS  := -O2 -Wall -std=gnu99 -ffreestanding -fno-builtin \
           -fno-tree-loop-distribute-patterns -Wno-deprecated-declarations
all: bcmprobe bcmfw bcmscan airport.device airtest
bcmprobe: src/bcmprobe.c
	$(CC) $(CFLAGS) -nostartfiles -nostdlib -o $@ $< -lgcc
bcmfw: src/bcmfw.c
	$(CC) $(CFLAGS) -nostartfiles -nostdlib -o $@ $< -lgcc
bcmscan: src/bcmscan.c src/bcm_hw.c src/bcm_gphy.c src/bcm.h
	$(CC) $(CFLAGS) -nostartfiles -nostdlib -o $@ src/bcmscan.c src/bcm_hw.c src/bcm_gphy.c -lgcc
DEVSRC := src/airport_device.c src/bcm_init.c src/bcm_hw.c src/bcm_gphy.c src/wlan_crypto.c
airport.device: $(DEVSRC) src/bcm.h src/wlan_crypto.h src/sana2wireless.h
	$(CC) $(CFLAGS) -nostartfiles -nostdlib -o $@ $(DEVSRC) -lgcc
airtest: src/airtest.c src/sana2wireless.h
	$(CC) $(CFLAGS) -nostartfiles -nostdlib -o $@ src/airtest.c -lgcc
clean:
	rm -f bcmprobe bcmfw bcmscan airport.device airtest
.PHONY: all clean
