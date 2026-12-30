# airport.device: AirPort Extreme Wi-Fi for AmigaOS 4.1 on G4 Macs

This is a SANA-II network driver for the original AirPort Extreme card
(Broadcom BCM4306 rev 3, PCI ID `14e4:4320`, G PHY with a 2050 radio)
in G4 Macs running AmigaOS 4.1. It works with the Roadshow TCP/IP stack
and with WirelessManager, which handles WPA/WPA2 key negotiation.

**Status:** experimental. The driver joins a WPA2-PSK (AES/CCMP)
802.11g network, gets an address by DHCP and moves data in both
directions on two machines: a Mac mini G4 and a 17" PowerBook G4
(PowerBook5,7). Other networks and machines are untested.
Version 0.53 copies packets through the native hook that Roadshow offers
(`S2_SANA2HOOK`) instead of its 68k functions; tested on the PowerBook for a
few minutes at 54 Mbit/s: files identical both ways, 940 full packets a second
received (1.4 MB/s).

What it does:

- scanning, open-system authentication and association (802.11b and g)
- CCMP (AES) encryption and decryption in software; WirelessManager
  supplies the keys
- TKIP (WPA) in software, for WPA networks and for WPA2 networks whose
  group key is TKIP; untested against a real TKIP network so far. Two
  MIC failures within 60 seconds make the driver leave the network for
  60 seconds, as the standard requires; it cannot send the failure
  report to the AP, which only the supplicant can sign
- WEP (40- and 104-bit keys, the four default keys, open-system or
  shared-key authentication); untested against a real WEP network so far
- reassembly of fragmented frames, for every cipher (for TKIP the MIC is
  checked over the reassembled frame, as the standard requires);
  untested so far, because the test AP does not fragment
- transmit rate control (picks the fastest reliable rate, up to 54 Mbit/s)
- DMA receive; PIO transmit
- adjacent channel interference mitigation, on by default
- radio off when idle: five seconds after the interface goes offline,
  or while it has no network to join, the driver switches the radio off;
  a scan or join switches it back on

What it does not do (yet): sending fragmented frames, ad-hoc or access point mode,
802.11 power-save mode, the BCM4318 and later AirPort Extreme cards.

## Firmware

The card needs Broadcom's firmware, which cannot be distributed here.
Extract it yourself with `b43-fwcutter` (tested with version 021) from
Broadcom's `broadcom-wl-5.100.138` driver package:

    b43-fwcutter -w out broadcom-wl-5.100.138/linux/wl_apsta.o

This gives firmware 666.2. Copy these four files from `out/b43/` to
`DEVS:Firmware/b43/` on the Amiga:

    ucode5.fw  pcm5.fw  b0g0initvals5.fw  b0g0bsinitvals5.fw

## Installing

1. Copy `airport.device` to `DEVS:Networks/`.
2. Put the firmware in `DEVS:Firmware/b43/` (see above).
3. Get `WirelessManager` from the `prism2` driver archive on OS4Depot
   (by Neil Cafferkey) and copy it to `C:`.
4. Describe your network in `ENVARC:Sys/Wireless.prefs` (and copy it to
   `ENV:Sys/` for the current session):

       network={
           ssid="YourNetwork"
           psk="your passphrase"
       }

5. Create a Roadshow interface file, for example `SYS:Storage/WIFI`:

       device=airport.device
       unit=0
       configure=dhcp

   Keep it out of `DEVS:NetInterfaces/` so that Roadshow does not start it
   before WirelessManager.

6. Start WirelessManager, wait until it has joined the network, then add
   the interface, for example in `S:Network-Startup`:

       Run >NIL: C:WirelessManager airport.device
       Wait 25
       AddNetInterface QUIET SYS:Storage/WIFI TIMEOUT=30

## Wired and wireless on the same subnet

Do not run the Wi-Fi interface and a wired interface on the same IP subnet
at the same time. Roadshow then sends every reply out of the wired
interface, and a TCP connection that arrives over Wi-Fi locks up the
whole network stack (the driver keeps running). Use Wi-Fi as the only
interface, or put the two interfaces on different subnets.

## Settings

Set these with `SetEnv` before WirelessManager opens the device. All are
optional.

| Variable | Effect |
|---|---|
| `AIRPORT_DEBUG=1` | Write a log, with a status report every 10 seconds. |
| `AIRPORT_LOG=<file>` | Where the log goes (default `RAM:airport.log`). Each line is flushed, so a log on disk survives a crash. |
| `AIRPORT_FIRMWARE=<dir>` | Firmware directory (default `DEVS:Firmware/b43`). |
| `AIRPORT_RATE=<n>` | Fixed transmit rate in 500 kbit/s units, for example `108` for 54 Mbit/s (default: rate control). |
| `AIRPORT_MAXRATE=<n>` | Offer the access point OFDM rates only up to *n* (500 kbit/s units). |
| `AIRPORT_GMODE=0` | Join with 802.11b rates only (default 802.11g). |
| `AIRPORT_ACI=0` | No adjacent channel interference mitigation (default on). |
| `AIRPORT_PIO=1` | Receive by PIO instead of DMA. |

The card's DMA reaches only the first 1 GB of memory: the BCM4306 has no
address extension bits (checked as the spec describes, by writing them and
reading them back). The driver therefore keeps its receive buffers below
1 GB, trying up to 16 allocations; small blocks come from low memory anyway,
so this matters only on machines with more than 1 GB. If it gets no memory
below 1 GB, or the card reports a DMA error, it receives by PIO instead.

## Performance

Measured with 4 MB file transfers over TCP on the Mac mini G4, Wi-Fi as
the only interface, access point a few metres away:

| Version | Receive | Transmit |
|---|---|---|
| 0.42 (PIO, byte-wise AES) | 4.5 Mbit/s | 8.3 Mbit/s |
| 0.44 (table AES) | 6.5 Mbit/s | 11.2 Mbit/s |
| 0.46 (DMA receive) | 10.0 Mbit/s | 12.1 Mbit/s |

## Building

    make CC=ppc-amigaos-gcc

builds `airport.device` and the test tools `bcmprobe` (read-only look at
the card), `bcmfw`, `bcmscan` and `airtest` (SANA-II test client).

## Sources and credits

Hardware programming follows the public reverse-engineered specifications
of the Broadcom 802.11 chips (the bcm-v4 / bcm-specs pages). The SANA-II
wireless interface follows Neil Cafferkey's documented extension, used
by WirelessManager. No code from other drivers is included.

## License

GPL version 2, see `LICENSE`.
