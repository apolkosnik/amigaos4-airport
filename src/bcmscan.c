/*
 * bcmscan - stage 2 test for the AirPort Extreme driver: bring the 802.11 core,
 * G PHY and 2050 radio up for receiving, then listen on each channel and report
 * the firmware's receive counters and any beacons read through PIO.
 * Nothing is transmitted on purpose (the PHY calibrations use internal dummy
 * transmissions). Afterwards the radio is turned off and the core put back in reset.
 *
 * Written from the public bcm-v4 / bcm-specs hardware specifications only.
 *
 *   bcmscan [DIR=<firmware dir>] [CHANNELS=1,6,11] [DWELL=<ms>] [DUMP=<n raw frames>]
 *           [NORX/S] (counters only)
 */
#include <exec/exec.h>
#include <dos/dos.h>
#include <devices/timer.h>
#include <proto/exec.h>
#include <proto/dos.h>
#include <proto/expansion.h>
#include <proto/timer.h>
#include <stdarg.h>
#include "bcm.h"

struct ExecIFace *IExec;
struct Library *DOSBase;
struct DOSIFace *IDOS;
struct PCIIFace *IPCI;

static const char __attribute__((used)) verstag[] = "$VER: bcmscan 0.2 (16.12.2026)";

static void VARARGS68K logf(const char *fmt, ...)
{
    va_list ap;
    va_startlinear(ap, fmt);
    IDOS->VPrintf(fmt, va_getlinearva(ap, CONST_APTR));
    va_end(ap);
}

/* freestanding build: small string helpers */
static int memcmp(const void *a, const void *b, uint32 n)
{
    const uint8 *x = a, *y = b;
    while (n--) { if (*x != *y) return *x - *y; x++; y++; }
    return 0;
}
void *memcpy(void *d, const void *s, uint32 n)
{
    uint8 *x = d; const uint8 *y = s;
    while (n--) *x++ = *y++;
    return d;
}
void *memset(void *d, int c, uint32 n)
{
    uint8 *x = d;
    while (n--) *x++ = c;
    return d;
}

struct fw { uint8 *buf; uint32 size, len; };

static void cpy(char *d, CONST_STRPTR s, uint32 n)
{
    uint32 i = 0;
    while (i + 1 < n && s[i]) { d[i] = s[i]; i++; }
    d[i] = 0;
}

static BOOL load_fw(STRPTR dir, CONST_STRPTR name, char type, struct fw *f)
{
    char path[256];
    BPTR fh;
    int64 len;

    cpy(path, dir, sizeof path);
    IDOS->AddPart(path, name, sizeof path);
    if (!(fh = IDOS->Open(path, MODE_OLDFILE))) { logf("cannot open %s\n", path); return FALSE; }
    len = IDOS->GetFileSize(fh);
    f->buf = NULL;
    if (len > 8 && len < 0x40000 && (f->buf = IExec->AllocVecTags((uint32)len, AVT_Type, MEMF_PRIVATE, TAG_DONE)))
        if (IDOS->Read(fh, f->buf, (int32)len) != (int32)len) { IExec->FreeVec(f->buf); f->buf = NULL; }
    IDOS->Close(fh);
    if (!f->buf) { logf("cannot read %s\n", path); return FALSE; }
    f->size = ((uint32)f->buf[4] << 24) | ((uint32)f->buf[5] << 16) | ((uint32)f->buf[6] << 8) | f->buf[7];
    f->len = (uint32)len - 8;
    if (f->buf[0] != type || f->buf[1] != 1 || (type != 'i' && f->size != f->len)) {
        logf("%s: bad header\n", path);
        IExec->FreeVec(f->buf); f->buf = NULL;
        return FALSE;
    }
    return TRUE;
}

/* ---- PIO receive (2-byte PIO queue 0) ----------------------------------- */

static uint8 frame[2400];
static BOOL quiet;
static uint32 dump_left;

struct bss { uint8 bssid[6]; char ssid[33]; uint8 ch, dsch; uint16 cap, bint; uint32 n, presp; int32 jssi; };
static uint32 presp_to_us, acks_to_us;
static struct bss bsslist[96];
static uint32 nbss;

#define RXHDR_WORDS 12     /* length word + 11; firmware 666 (seen on the mini) */
static uint32 leftover_words;

static int32 pio_rx(struct bcm *b, uint16 *hdr)
{
    uint32 i, len, words;
    uint16 ctl = bcm_rd16(b, D11_PIO_RX0_CTL);

    if (!(ctl & 1)) return -1;
    bcm_wr16(b, D11_PIO_RX0_CTL, 1);
    for (i = 0; i < 10; i++) {
        if (bcm_rd16(b, D11_PIO_RX0_CTL) & 2) break;
        bcm_udelay(b, 10);
    }
    if (i == 10) return -2;
    len = bcm_rd16(b, D11_PIO_RX0_DATA);
    hdr[0] = len;
    for (i = 1; i < RXHDR_WORDS; i++) hdr[i] = bcm_rd16(b, D11_PIO_RX0_DATA);
    if (len > 0x700 || len == 0) {
        for (i = 0; i < 15; i++) (void)bcm_rd16(b, D11_PIO_RX0_DATA);
        bcm_wr16(b, D11_PIO_RX0_CTL, 2);
        return -3;
    }
    words = (len + 1) / 2;
    for (i = 0; i < words; i++) {
        uint16 w = bcm_rd16(b, D11_PIO_RX0_DATA);
        frame[i * 2] = w & 0xff;
        frame[i * 2 + 1] = w >> 8;
    }
    /* anything still pending belongs to this frame: count it and drain */
    for (i = 0; i < 64 && (bcm_rd16(b, D11_PIO_RX0_CTL) & 2); i++)
        (void)bcm_rd16(b, D11_PIO_RX0_DATA);
    leftover_words += i;
    return (int32)len;
}

static void note_beacon(struct bcm *b, const uint8 *f, uint32 len, const uint16 *hdr)
{
    uint32 i, p;
    struct bss *s = NULL;
    /* frame control 0x80 = beacon, 0x50 = probe response */
    if (len < 36 || (f[0] != 0x80 && f[0] != 0x50)) return;
    for (i = 0; i < nbss; i++)
        if (!memcmp(bsslist[i].bssid, f + 16, 6)) { s = &bsslist[i]; break; }
    if (!s) {
        if (nbss == 96) return;
        s = &bsslist[nbss++];
        memset(s, 0, sizeof *s);
        memcpy(s->bssid, f + 16, 6);
    }
    s->n++;
    if (f[0] == 0x50 && !memcmp(f + 4, b->mac, 6)) { s->presp++; presp_to_us++; }
    s->ch = b->channel;
    s->jssi = hdr[3] & 0xff;
    s->bint = f[32] | (f[33] << 8);
    s->cap = f[34] | (f[35] << 8);
    for (p = 36; p + 2 <= len; p += 2 + f[p + 1]) {
        uint8 id = f[p], l = f[p + 1];
        if (p + 2 + l > len) break;
        if (id == 0 && l <= 32) { memcpy(s->ssid, f + p + 2, l); s->ssid[l] = 0; }
        if (id == 3 && l == 1) s->dsch = f[p + 2];
    }
}

static void listen(struct bcm *b, uint32 ms, BOOL dorx)
{
    uint16 hdr[RXHDR_WORDS];
    uint32 t, got = 0, bad = 0;
    for (t = 0; t < ms * 10; t++) {
        int32 len;
        if (!dorx) { bcm_udelay(b, 100); continue; }
        len = pio_rx(b, hdr);
        if (len == -1) { bcm_udelay(b, 100); continue; }
        if (len < 0) { bad++; continue; }
        got++;
        if (dump_left) {
            uint32 i;
            dump_left--;
            logf("  frame len %ld hdr", len);
            for (i = 0; i < RXHDR_WORDS; i++) logf(" %04lx", (uint32)hdr[i]);
            logf("\n   ");
            for (i = 0; i < (uint32)len && i < 48; i++) logf(" %02lx", (uint32)frame[i]);
            logf("\n");
        }
        if (len >= 6 + 10 && frame[6] == 0xD4 && !memcmp(frame + 10, b->mac, 6)) acks_to_us++;
        /* the PLCP header (6 bytes) precedes the 802.11 frame */
        if (len > 6 + 36) note_beacon(b, frame + 6, len - 6, hdr);
    }
    if (dorx && !quiet) logf("  PIO: %ld frames, %ld errors, %ld leftover words\n", got, bad, leftover_words);
}

static void counters(struct bcm *b, const char *when)
{
    logf("  %s: ucode state %ld, good PLCP %ld, bad PLCP %ld, bad FCS %ld, CRS glitch %ld, too short %ld, mgmt to us %ld, intr %08lx\n",
        when, (uint32)shm_rd16(b, 0x40), (uint32)shm_rd16(b, 0x110), (uint32)shm_rd16(b, 0x10C),
        (uint32)shm_rd16(b, 0x10A), (uint32)shm_rd16(b, 0x10E), (uint32)shm_rd16(b, 0x106),
        (uint32)shm_rd16(b, 0x114), bcm_rd32(b, D11_INTR));
}

static void rate_memory_init(struct bcm *b)
{
    static const uint8 ofdm[8] = { 0xB, 0xF, 0xA, 0xE, 0x9, 0xD, 0x8, 0xC };
    static const uint8 cck[4] = { 0x0A, 0x14, 0x37, 0x6E };
    uint32 i, off;
    for (i = 0; i < 8; i++) {
        off = 0x480 + 2 * (ofdm[i] & 0xF);
        shm_wr16(b, off + 0x20, shm_rd16(b, off));
    }
    for (i = 0; i < 4; i++) {
        off = 0x4C0 + 2 * (cck[i] & 0xF);
        shm_wr16(b, off + 0x20, shm_rd16(b, off));
    }
}

/* broadcast probe request; ssid NULL = wildcard */
static uint8 txbuf[512];
static uint16 cookie = 0x1000;

static void txcounters(struct bcm *b, const char *when)
{
    if (quiet) return;
    logf("  %s: tx sent %ld ack %ld, underflow fifo0-5 %ld %ld %ld %ld %ld %ld, tpl %ld, phy err %ld, fifo sz %04lx %04lx %04lx, ctl %04lx room %ld\n",
        when, (uint32)shm_rd16(b, 0xE0), (uint32)shm_rd16(b, 0xE6),
        (uint32)shm_rd16(b, 0xEC), (uint32)shm_rd16(b, 0xEE), (uint32)shm_rd16(b, 0xF0),
        (uint32)shm_rd16(b, 0xF2), (uint32)shm_rd16(b, 0xF4), (uint32)shm_rd16(b, 0xF6),
        (uint32)shm_rd16(b, 0xFC), (uint32)shm_rd16(b, 0xFE),
        (uint32)shm_rd16(b, 0x98), (uint32)shm_rd16(b, 0x9A), (uint32)shm_rd16(b, 0x9C),
        (uint32)bcm_rd16(b, D11_PIO_TX1_CTL), (uint32)bcm_rd16(b, D11_PIO_TX1_BUFSZ));
}

static uint8 dest[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };

static void send_probe(struct bcm *b, const char *ssid, uint32 rate)
{
    static const uint8 rates[] = { 0x01, 0x04, 0x82, 0x84, 0x8B, 0x96,
                                   0x32, 0x08, 0x0C, 0x12, 0x18, 0x24, 0x30, 0x48, 0x60, 0x6C };
    uint8 f[24 + 34 + sizeof rates];
    uint32 i, n = 0, sl = 0, total, t;
    struct bcm_txstat st;
    int32 r;

    if (ssid) while (ssid[sl] && sl < 32) sl++;
    f[n++] = 0x40; f[n++] = 0x00;                          /* probe request */
    f[n++] = 0; f[n++] = 0;                                /* duration */
    for (i = 0; i < 6; i++) f[n++] = dest[i];              /* DA */
    for (i = 0; i < 6; i++) f[n++] = b->mac[i];            /* SA */
    for (i = 0; i < 6; i++) f[n++] = dest[i];              /* BSSID */
    f[n++] = 0; f[n++] = 0;                                /* sequence (hardware) */
    f[n++] = 0; f[n++] = sl;
    for (i = 0; i < sl; i++) f[n++] = ssid[i];
    for (i = 0; i < sizeof rates; i++) f[n++] = rates[i];

    total = bcm_build_tx(b, txbuf, f, n, rate, ++cookie);
    {
        static const uint16 pr[] = { 0x15, 0x2A, 0x429, 0x802, 0x803, 0x810, 0x811, 0x812, 0x814, 0x815, 0x80F, 0x60, 0x28, 0x29, 0x47A, 0x48E, 0x4A0 };
        static const uint16 rr[] = { 0x43, 0x51, 0x52, 0x5A, 0x7A, 0x78, 0x04 };
        if (!quiet) {
        logf("  phy:");
        for (i = 0; i < sizeof pr / 2; i++) logf(" %03lx=%04lx", (uint32)pr[i], (uint32)phy_rd(b, pr[i]));
        logf("\n  radio:");
        for (i = 0; i < sizeof rr / 2; i++) logf(" %02lx=%02lx", (uint32)rr[i], (uint32)rad_rd(b, rr[i]));
        logf("  3E6=%04lx 3F0=%04lx\n", (uint32)bcm_rd16(b, D11_PHY_ACTIVE), (uint32)bcm_rd16(b, D11_CHANNEL));
        }
    }
    if (!quiet) logf("  SHM ACK/CTS phyctl %04lx, beacon %04lx, probe resp %04lx; our phyctl %04lx\n", (uint32)shm_rd16(b, 0x22),
         (uint32)shm_rd16(b, 0x54), (uint32)shm_rd16(b, 0x188), (uint32)(txbuf[8] | (txbuf[9] << 8)));
    txcounters(b, "before");
    r = bcm_pio_tx(b, txbuf, total);
    if (r < 0) { logf("  probe: PIO TX error %ld (ctl %04lx, room %ld)\n", r,
                     (uint32)bcm_rd16(b, D11_PIO_TX1_CTL), (uint32)bcm_rd16(b, D11_PIO_TX1_BUFSZ)); return; }
    for (t = 0; t < 500; t++) {
        if (bcm_txstatus(b, &st)) {
            logf("  probe sent: status %04lx cookie %04lx seq %04lx phy %02lx (tx count %ld, suppress %ld)\n",
                (uint32)st.status, (uint32)st.cookie, (uint32)st.seq, (uint32)st.phystat,
                (uint32)(st.status >> 12), (uint32)((st.status >> 2) & 7));
            txcounters(b, "after ");
            if (!quiet) logf("  PHY TX error: reg 3EE %04lx, phy 007 %04lx, phy 407 %04lx\n", (uint32)bcm_rd16(b, 0x3EE),
                 (uint32)phy_rd(b, 0x007), (uint32)phy_rd(b, 0x407));
            return;
        }
        bcm_udelay(b, 100);
    }
    logf("  probe: no TX status (ctl %04lx, room %ld, intr %08lx)\n", (uint32)bcm_rd16(b, D11_PIO_TX1_CTL),
         (uint32)bcm_rd16(b, D11_PIO_TX1_BUFSZ), bcm_rd32(b, D11_INTR));
}

enum { ARG_DIR, ARG_CHANNELS, ARG_DWELL, ARG_DUMP, ARG_NORX, ARG_PROBE, ARG_SSID, ARG_RATE, ARG_DEST, ARG_ANT, ARG_RFIELD, ARG_PIOPLAIN, ARG_PWRUP, ARG_NOPLLDOWN, ARG_PADSWEEP, ARG_COUNT };

int32 _start(STRPTR argstr, int32 arglen, struct ExecBase *sysbase)
{
    LONG args[ARG_COUNT] = { 0 };
    struct RDArgs *rda = NULL;
    struct Library *ExpBase = NULL;
    struct MsgPort *tport = NULL;
    struct TimeRequest *treq = NULL;
    struct fw ucode = { 0 }, pcm = { 0 }, iv = { 0 }, bsiv = { 0 };
    static struct bcm bb;
    struct bcm *b = &bb;
    uint8 chans[14], nch = 0;
    uint16 oldcmd = 0;
    uint32 oldwin = 0, dwell = 1000, i, v;
    BOOL locked = FALSE, touched = FALSE, enabled = FALSE;
    STRPTR dir = (STRPTR)"DEVS:Firmware/b43";
    int32 rc = RETURN_FAIL;

    (void)argstr; (void)arglen;
    IExec = (struct ExecIFace *)sysbase->MainInterface;
    IExec->Obtain();
    if (!(DOSBase = IExec->OpenLibrary("dos.library", 50))) goto out;
    if (!(IDOS = (struct DOSIFace *)IExec->GetInterface(DOSBase, "main", 1, NULL))) goto out;
    if (!(rda = IDOS->ReadArgs("DIR/K,CHANNELS/K,DWELL/N,DUMP/N,NORX/S,PROBE/S,SSID/K,RATE/N,DEST/K,ANT/N,RFIELD/K,PIOPLAIN/S,PWRUP/N,NOPLLDOWN/S,PADSWEEP/S", args, NULL)))
    { IDOS->PrintFault(IDOS->IoErr(), "bcmscan"); goto out; }
    if (args[ARG_DIR]) dir = (STRPTR)args[ARG_DIR];
    if (args[ARG_DWELL]) dwell = *(LONG *)args[ARG_DWELL];
    if (args[ARG_DUMP]) dump_left = *(LONG *)args[ARG_DUMP];
    if (args[ARG_CHANNELS]) {
        STRPTR s = (STRPTR)args[ARG_CHANNELS];
        while (*s && nch < 14) {
            uint32 c = 0;
            while (*s >= '0' && *s <= '9') c = c * 10 + (*s++ - '0');
            if (c >= 1 && c <= 14) chans[nch++] = c;
            while (*s && (*s < '0' || *s > '9')) s++;
        }
    }
    b->pio_plain = args[ARG_PIOPLAIN] ? 1 : 0;
    quiet = args[ARG_PADSWEEP] ? TRUE : FALSE;
    b->tx_ant = args[ARG_ANT] ? *(LONG *)args[ARG_ANT] : 3;
    if (args[ARG_RFIELD]) {     /* hex */
        STRPTR s = (STRPTR)args[ARG_RFIELD];
        uint32 v = 0, c;
        while ((c = *s++ | 0x20) && ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            v = v * 16 + (c <= '9' ? c - '0' : c - 'a' + 10);
        b->rate_field = v;
    }
    if (args[ARG_DEST]) {
        STRPTR s = (STRPTR)args[ARG_DEST];
        for (i = 0; i < 6; i++) {
            uint32 v = 0, d;
            for (d = 0; d < 2; d++, s++) {
                uint32 c = *s | 0x20;
                v = v * 16 + ((c >= 'a' && c <= 'f') ? c - 'a' + 10 : c - '0');
            }
            dest[i] = v;
            if (*s == ':' || *s == '-') s++;
        }
    }
    if (!nch) for (nch = 0; nch < 13; nch++) chans[nch] = nch + 1;

    /* timer for microsecond delays */
    if (!(tport = IExec->AllocSysObjectTags(ASOT_PORT, TAG_DONE)) ||
        !(treq = IExec->AllocSysObjectTags(ASOT_IOREQUEST, ASOIOR_Size, sizeof(struct TimeRequest),
                                           ASOIOR_ReplyPort, tport, TAG_DONE)) ||
        IExec->OpenDevice(TIMERNAME, UNIT_MICROHZ, (struct IORequest *)treq, 0))
    { logf("no timer.device\n"); if (treq) { IExec->FreeSysObject(ASOT_IOREQUEST, treq); treq = NULL; } goto out; }
    b->ITimer = (struct TimerIFace *)IExec->GetInterface((struct Library *)treq->Request.io_Device, "main", 1, NULL);
    if (!b->ITimer) { logf("no timer interface\n"); goto out; }
    b->log = logf;

    if (!load_fw(dir, "ucode5.fw", 'u', &ucode) || !load_fw(dir, "pcm5.fw", 'p', &pcm) ||
        !load_fw(dir, "b0g0initvals5.fw", 'i', &iv) || !load_fw(dir, "b0g0bsinitvals5.fw", 'i', &bsiv))
        goto out;

    if (!(ExpBase = IExec->OpenLibrary("expansion.library", 50)) ||
        !(IPCI = (struct PCIIFace *)IExec->GetInterface(ExpBase, "pci", 1, NULL)))
    { logf("no PCI interface\n"); goto out; }
    if (!(b->pci = IPCI->FindDeviceTags(FDT_VendorID, 0x14e4, FDT_Class, 0x028000, FDT_ClassMask, 0xffff00, TAG_DONE)))
    { logf("no Broadcom network controller\n"); rc = RETURN_WARN; goto out; }
    if (!(locked = b->pci->Lock(PCI_LOCK_EXCLUSIVE))) { logf("card is in use\n"); goto out; }
    if (!(b->pci->ReadConfigLong(BCM_GPIO_IN) & 0x40)) { logf("crystal is off\n"); goto out; }
    b->regs = (volatile uint8 *)(b->pci->ReadConfigLong(PCI_BASE_ADDRESS_0) & PCI_BASE_ADDRESS_MEM_MASK);
    oldcmd = b->pci->ReadConfigWord(PCI_COMMAND);
    oldwin = b->pci->ReadConfigLong(BCM_BAR0_WIN);
    touched = TRUE;
    b->pci->WriteConfigWord(PCI_COMMAND, oldcmd | PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER);

    if (!bcm_attach(b)) { logf("attach failed\n"); goto restore; }
    logf("chip %04lx rev %ld pkg %ld, 802.11 core %ld rev %ld, PCI core rev %ld, board %04lx:%04lx rev %02lx flags %04lx\n",
        b->chipid, b->chiprev, b->chippkg, b->d11core, b->corerev, b->pcirev,
        (uint32)b->boardvendor, (uint32)b->boardtype, (uint32)b->boardrev, (uint32)b->boardflags);
    logf("MAC %02lx:%02lx:%02lx:%02lx:%02lx:%02lx\n", (uint32)b->mac[0], (uint32)b->mac[1], (uint32)b->mac[2],
        (uint32)b->mac[3], (uint32)b->mac[4], (uint32)b->mac[5]);

    /* ---- core reset ---- */
    b->gmode = TRUE;    /* 0x4320: PHY connected */
    bcm_core_enable(b, D11_GMODE | D11_PHYCLK | D11_PHYRESET);
    enabled = TRUE;
    bcm_udelay(b, 150);
    bcm_wr32(b, SSB_TMSLOW, (bcm_rd32(b, SSB_TMSLOW) & ~D11_PHYRESET) | TMSL_FGC);
    (void)bcm_rd32(b, SSB_TMSLOW); bcm_udelay(b, 1);
    bcm_wr32(b, SSB_TMSLOW, bcm_rd32(b, SSB_TMSLOW) & ~TMSL_FGC);
    (void)bcm_rd32(b, SSB_TMSLOW); bcm_udelay(b, 1);
    bcm_wr16(b, D11_PHY_ACTIVE, 0);
    bcm_wr32(b, D11_MACCTL, bcm_rd32(b, D11_MACCTL) | MACCTL_IHR);

    v = bcm_rd16(b, D11_PHYVER);
    b->analog = v >> 12; b->phy_type = (v >> 8) & 0xf; b->phy_rev = v & 0xf;
    bcm_wr16(b, D11_RADIO_CTL, 1); v = (uint32)bcm_rd16(b, D11_RADIO_HI) << 16;
    bcm_wr16(b, D11_RADIO_CTL, 1); v |= bcm_rd16(b, D11_RADIO_LO);
    b->radio_rev = v >> 28; b->radio_ver = (v >> 12) & 0xffff; b->radio_manuf = v & 0xfff;
    logf("PHY type %ld rev %ld analog %ld, radio %04lx rev %ld\n", (uint32)b->phy_type, (uint32)b->phy_rev,
        (uint32)b->analog, (uint32)b->radio_ver, (uint32)b->radio_rev);
    if (b->phy_type != PHYTYPE_G || b->radio_ver != 0x2050) { logf("only G PHY + 2050 radio is supported\n"); goto disable; }
    b->rcc = 0xFFFF;
    b->channel = 6;

    /* ---- chip init ---- */
    bcm_wr32(b, D11_INTRMASK, 0);
    if (!bcm_upload_fw(b, ucode.buf + 8, ucode.len, pcm.buf + 8, pcm.len)) { logf("firmware did not start\n"); goto disable; }
    logf("firmware %ld.%ld up\n", (uint32)shm_rd16(b, 0), (uint32)shm_rd16(b, 2));
    bcm_gpio_init(b);
    if (!bcm_upload_initvals(b, iv.buf + 8, iv.size, iv.len)) { logf("initvals failed\n"); goto disable; }
    shm_wr16(b, SHM_ANTSWAP, 0xA);
    bcm_wr32(b, 0x100, 0x01000000);
    bcm_wr32(b, D11_MACCTL, (bcm_rd32(b, D11_MACCTL) & ~MACCTL_AP) | MACCTL_INFRA);
    bcm_wr32(b, D11_DMA_RX0_CTL, 0x100);            /* direct FIFO (PIO) receive */
    shm_wr16(b, SHM_RXPADOFF, 0);
    shm_wr16(b, SHM_PRMAXTIME, 0);
    shm_wr16(b, 0x400, 0x8);
    shm_wr16(b, SHM_SLOTTIME, 20);
    bcm_wr16(b, 0x684, 510 + 20);
    bcm_wr32(b, 0x188, 0x80000000);
    bcm_wr32(b, 0x18C, 0x02000000);
    bcm_wr32(b, D11_INTR, 0x4000);
    bcm_wr32(b, 0x24, 0x1DC00); bcm_wr32(b, 0x2C, 0xDC00); bcm_wr32(b, 0x34, 0xDC00);
    bcm_wr32(b, 0x3C, 0x1DC00); bcm_wr32(b, 0x44, 0xDC00); bcm_wr32(b, 0x4C, 0xDC00);
    bcm_wr32(b, SSB_TMSLOW, bcm_rd32(b, SSB_TMSLOW) | D11_MACPHYCLK);
    shm_wr16(b, SHM_COREREV, b->corerev);
    bcm_shm_write16(b, OBJ_80211, 6, 7);            /* short retry limit */
    bcm_shm_write16(b, OBJ_80211, 7, 4);            /* long retry limit */
    shm_wr16(b, 0x44, 3);
    shm_wr16(b, 0x46, 2);
    bcm_set_macfilter(b, 0, b->mac);
    {
        uint32 hf = HF_SYMW;
        if (b->boardflags & BFL_PACTRL) hf |= HF_OFDMPABOOST;
        else if (b->phy_rev < 3) hf |= HF_CCKBOOST;
        if (b->radio_ver == 0x2050 && b->radio_rev < 6) hf |= HF_SYNTHPUWAR;
        if (b->pcirev <= 10) hf |= HF_PCISCW;
        if (args[ARG_NOPLLDOWN]) hf |= 0x400;       /* disable slow clock request in ucode */
        bcm_hf_write(b, hf);
    }

    /* ---- band init ---- */
    if (!bcm_upload_initvals(b, bsiv.buf + 8, bsiv.size, bsiv.len)) { logf("bsinitvals failed\n"); goto disable; }
    bcm_wr16(b, D11_PHY_ACTIVE, 0);
    bcm_radio_on(b);
    logf("radio on, channel %ld; PHY init...\n", (uint32)b->channel);
    bcm_gphy_init(b);
    logf("dummy TX: %ld done, last waited %ld us for 0x80, TXE status %04lx, intr %08lx\n", b->dummy_n, b->dummy_us,
         (uint32)b->dummy_txst, bcm_rd32(b, D11_INTR));
    logf("PHY init done: bb %ld rf %ld txctl1 %ld, power ctl reg %04lx\n",
        (uint32)b->bbatt, (uint32)b->rfatt, (uint32)b->txctl1, (uint32)b->pctl_reg);
    bcm_set_antenna_div(b, 3);
    bcm_set_tx_antenna(b, 3);
    bcm_shm_write16(b, OBJ_80211, 3, 0xF);          /* CW min */
    bcm_shm_write16(b, OBJ_80211, 4, 0x3FF);        /* CW max */
    rate_memory_init(b);
    shm_wr16(b, SHM_PHYTYPE, b->phy_type);
    shm_wr16(b, SHM_PHYVER, b->phy_rev);
    shm_wr16(b, 0x3C, 0x1E);
    bcm_wr16(b, 0x612, 0x50);
    shm_wr16(b, 0x416, 0x50);
    shm_wr16(b, 0x414, 0x1F4);
    bcm_wr16(b, 0x43C, 0xC);

    {   /* fast powerup delay (core rev > 4) */
        uint32 pll = 0, fref = 0;
        if (bcm_map_core(b, b->cccore)) {
            pll = bcm_rd32(b, 0xB0); fref = bcm_rd32(b, 0xB4);
            bcm_map_core(b, b->d11core);
        }
        logf("CC pll_on_delay %ld, fref_sel_delay %ld; 0x6A8 = %ld", pll, fref, (uint32)bcm_rd16(b, 0x6A8));
        if (args[ARG_PWRUP]) {
            bcm_wr16(b, 0x6A8, *(LONG *)args[ARG_PWRUP]);
            logf(" -> %ld", (uint32)bcm_rd16(b, 0x6A8));
        }
        logf("\n");
    }

    /* ---- receive everything ---- */
    bcm_wr32(b, D11_MACCTL, bcm_rd32(b, D11_MACCTL) | MACCTL_PROMISC | MACCTL_BEACPROMISC);
    bcm_mac_enable(b);
    IDOS->Delay(5);
    counters(b, "after enable");

    for (i = 0; i < nch; i++) {
        bcm_mac_suspend(b);
        bcm_set_channel(b, chans[i], TRUE);
        bcm_mac_enable(b);
        logf("channel %ld (%ld MHz):\n", (uint32)chans[i], (uint32)bcm_chan_freq(chans[i]));
        counters(b, "start");
        if (args[ARG_PADSWEEP]) {
            uint32 pad;
            for (pad = 0; pad <= 48; pad += 2) {
                uint32 e0 = shm_rd16(b, 0xFE), s0 = shm_rd16(b, 0xE0);
                b->txhdr_pad = pad;
                logf(" pad %2ld:", pad);
                send_probe(b, (const char *)args[ARG_SSID], RATE_CCK_1M);
                listen(b, 100, TRUE);
                logf("      -> sent +%ld, phy err +%ld, acks to us %ld, presp to us %ld\n", shm_rd16(b, 0xE0) - s0,
                     shm_rd16(b, 0xFE) - e0, acks_to_us, presp_to_us);
            }
        } else
        if (args[ARG_PROBE]) {
            uint32 before = presp_to_us;
            send_probe(b, (const char *)args[ARG_SSID], args[ARG_RATE] ? *(LONG *)args[ARG_RATE] : RATE_CCK_1M);
            listen(b, dwell, !args[ARG_NORX]);
            logf("  probe responses to us on this channel: %ld\n", presp_to_us - before);
        } else
        listen(b, dwell, !args[ARG_NORX]);
        counters(b, "end  ");
        if (IDOS->CheckSignal(SIGBREAKF_CTRL_C)) { logf("*** break\n"); break; }
    }
    if (nbss) {
        logf("\n%ld networks:\n", nbss);
        for (i = 0; i < nbss; i++) {
            struct bss *s = &bsslist[i];
            logf("  %02lx:%02lx:%02lx:%02lx:%02lx:%02lx  ch %2ld (heard on %2ld)  %3ld bcn/resp %2ld  jssi %3ld  %s%s  \"%s\"\n",
                (uint32)s->bssid[0], (uint32)s->bssid[1], (uint32)s->bssid[2], (uint32)s->bssid[3],
                (uint32)s->bssid[4], (uint32)s->bssid[5], (uint32)s->dsch, (uint32)s->ch, s->n, s->presp, s->jssi,
                (s->cap & 0x10) ? (STRPTR)"encrypted" : (STRPTR)"open", (s->cap & 2) ? (STRPTR)" ad-hoc" : (STRPTR)"",
                s->ssid);
        }
    }
    if (args[ARG_PROBE]) logf("probe responses to us: %ld, ACKs to us: %ld\n", presp_to_us, acks_to_us);
    rc = RETURN_OK;

disable:
    if (enabled) {
        bcm_mac_suspend(b);
        if (b->phy_type == PHYTYPE_G) bcm_radio_off(b);
        bcm_wr32(b, D11_INTRMASK, 0);
        bcm_wr32(b, D11_MACCTL, MACCTL_IHR);            /* stop the PSM */
        bcm_wr16(b, D11_PHY_ACTIVE, 0xF4);
        bcm_core_disable(b, 0);
        logf("core back in reset\n");
    }
restore:
    if (touched) {
        b->pci->WriteConfigLong(BCM_BAR0_WIN, oldwin);
        b->pci->WriteConfigWord(PCI_COMMAND, oldcmd);
    }
out:
    if (locked) b->pci->Unlock();
    if (b->pci) IPCI->FreeDevice(b->pci);
    if (IPCI) IExec->DropInterface((struct Interface *)IPCI);
    if (ExpBase) IExec->CloseLibrary(ExpBase);
    if (ucode.buf) IExec->FreeVec(ucode.buf);
    if (pcm.buf) IExec->FreeVec(pcm.buf);
    if (iv.buf) IExec->FreeVec(iv.buf);
    if (bsiv.buf) IExec->FreeVec(bsiv.buf);
    if (b->ITimer) IExec->DropInterface((struct Interface *)b->ITimer);
    if (treq) {
        if (treq->Request.io_Device) IExec->CloseDevice((struct IORequest *)treq);
        IExec->FreeSysObject(ASOT_IOREQUEST, treq);
    }
    if (tport) IExec->FreeSysObject(ASOT_PORT, tport);
    if (rda) IDOS->FreeArgs(rda);
    if (IDOS) IExec->DropInterface((struct Interface *)IDOS);
    if (DOSBase) IExec->CloseLibrary(DOSBase);
    IExec->Release();
    return rc;
}
