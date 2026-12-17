/*
 * AirPort Extreme (Broadcom BCM4306, G PHY + 2050 radio): bring-up and
 * shutdown shared by airport.device and the bcmscan test tool.
 *
 * The sequence is the one tested with bcmscan 0.2 on the Mac mini G4.
 * Written from the public bcm-v4 / bcm-specs hardware specifications only.
 */
#include <exec/exec.h>
#include <dos/dos.h>
#include <proto/exec.h>
#include <proto/dos.h>
#include <proto/expansion.h>
#include "bcm.h"

extern struct DOSIFace *IDOS;
extern struct PCIIFace *IPCI;

#define LOGF(...) do { if (b->log) b->log(__VA_ARGS__); } while (0)

/* ---- firmware files ------------------------------------------------------ */

static void cpy(char *d, CONST_STRPTR s, uint32 n)
{
    uint32 i = 0;
    while (i + 1 < n && s[i]) { d[i] = s[i]; i++; }
    d[i] = 0;
}

static BOOL load_fw(struct bcm *b, CONST_STRPTR dir, CONST_STRPTR name, char type, struct bcm_fw *f)
{
    char path[256];
    BPTR fh;
    int64 len;

    cpy(path, dir, sizeof path);
    IDOS->AddPart(path, name, sizeof path);
    f->buf = NULL;
    if (!(fh = IDOS->Open(path, MODE_OLDFILE))) { LOGF("cannot open %s\n", path); return FALSE; }
    len = IDOS->GetFileSize(fh);
    if (len > 8 && len < 0x40000 && (f->buf = IExec->AllocVecTags((uint32)len, AVT_Type, MEMF_PRIVATE, TAG_DONE)))
        if (IDOS->Read(fh, f->buf, (int32)len) != (int32)len) { IExec->FreeVec(f->buf); f->buf = NULL; }
    IDOS->Close(fh);
    if (!f->buf) { LOGF("cannot read %s\n", path); return FALSE; }
    f->size = ((uint32)f->buf[4] << 24) | ((uint32)f->buf[5] << 16) | ((uint32)f->buf[6] << 8) | f->buf[7];
    f->len = (uint32)len - 8;
    if (f->buf[0] != type || f->buf[1] != 1 || (type != 'i' && f->size != f->len)) {
        LOGF("%s: bad header\n", path);
        IExec->FreeVec(f->buf); f->buf = NULL;
        return FALSE;
    }
    return TRUE;
}

BOOL bcm_load_fwset(struct bcm *b, CONST_STRPTR dir, struct bcm_fwset *fs)
{
    if (load_fw(b, dir, "ucode5.fw", 'u', &fs->ucode) && load_fw(b, dir, "pcm5.fw", 'p', &fs->pcm) &&
        load_fw(b, dir, "b0g0initvals5.fw", 'i', &fs->iv) && load_fw(b, dir, "b0g0bsinitvals5.fw", 'i', &fs->bsiv))
        return TRUE;
    bcm_free_fwset(fs);
    return FALSE;
}

void bcm_free_fwset(struct bcm_fwset *fs)
{
    if (fs->ucode.buf) IExec->FreeVec(fs->ucode.buf);
    if (fs->pcm.buf) IExec->FreeVec(fs->pcm.buf);
    if (fs->iv.buf) IExec->FreeVec(fs->iv.buf);
    if (fs->bsiv.buf) IExec->FreeVec(fs->bsiv.buf);
    fs->ucode.buf = fs->pcm.buf = fs->iv.buf = fs->bsiv.buf = NULL;
}

/* ---- PCI ----------------------------------------------------------------- */

BOOL bcm_pci_open(struct bcm *b)
{
    if (!(b->pci = IPCI->FindDeviceTags(FDT_VendorID, 0x14e4, FDT_Class, 0x028000, FDT_ClassMask, 0xffff00, TAG_DONE)))
    { LOGF("no Broadcom network controller\n"); return FALSE; }
    if (!(b->pci_locked = b->pci->Lock(PCI_LOCK_EXCLUSIVE))) { LOGF("card is in use\n"); return FALSE; }
    if (!(b->pci->ReadConfigLong(BCM_GPIO_IN) & 0x40)) { LOGF("crystal is off\n"); return FALSE; }
    b->regs = (volatile uint8 *)(b->pci->ReadConfigLong(PCI_BASE_ADDRESS_0) & PCI_BASE_ADDRESS_MEM_MASK);
    b->old_cmd = b->pci->ReadConfigWord(PCI_COMMAND);
    b->old_win = b->pci->ReadConfigLong(BCM_BAR0_WIN);
    b->pci_touched = TRUE;
    b->pci->WriteConfigWord(PCI_COMMAND, b->old_cmd | PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER);
    if (!bcm_attach(b)) { LOGF("attach failed\n"); return FALSE; }
    LOGF("chip %04lx rev %ld, 802.11 core rev %ld, PCI core rev %ld, board %04lx:%04lx rev %02lx flags %04lx\n",
         b->chipid, b->chiprev, b->corerev, b->pcirev,
         (uint32)b->boardvendor, (uint32)b->boardtype, (uint32)b->boardrev, (uint32)b->boardflags);
    LOGF("MAC %02lx:%02lx:%02lx:%02lx:%02lx:%02lx\n", (uint32)b->mac[0], (uint32)b->mac[1], (uint32)b->mac[2],
         (uint32)b->mac[3], (uint32)b->mac[4], (uint32)b->mac[5]);
    return TRUE;
}

void bcm_pci_close(struct bcm *b)
{
    if (!b->pci) return;
    if (b->pci_touched) {
        b->pci->WriteConfigLong(BCM_BAR0_WIN, b->old_win);
        b->pci->WriteConfigWord(PCI_COMMAND, b->old_cmd);
        b->pci_touched = FALSE;
    }
    if (b->pci_locked) { b->pci->Unlock(); b->pci_locked = FALSE; }
    IPCI->FreeDevice(b->pci);
    b->pci = NULL;
}

/* ---- chip ---------------------------------------------------------------- */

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

BOOL bcm_chip_up(struct bcm *b, struct bcm_fwset *fs, uint32 hf_extra)
{
    uint32 v;

    /* core reset */
    b->gmode = TRUE;    /* 0x4320: PHY connected */
    bcm_core_enable(b, D11_GMODE | D11_PHYCLK | D11_PHYRESET);
    b->core_on = TRUE;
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
    LOGF("PHY type %ld rev %ld analog %ld, radio %04lx rev %ld\n", (uint32)b->phy_type, (uint32)b->phy_rev,
         (uint32)b->analog, (uint32)b->radio_ver, (uint32)b->radio_rev);
    if (b->phy_type != PHYTYPE_G || b->radio_ver != 0x2050) { LOGF("only G PHY + 2050 radio is supported\n"); return FALSE; }
    b->rcc = 0xFFFF;
    if (!b->channel) b->channel = 6;

    /* chip init */
    bcm_wr32(b, D11_INTRMASK, 0);
    if (!bcm_upload_fw(b, fs->ucode.buf + 8, fs->ucode.len, fs->pcm.buf + 8, fs->pcm.len))
    { LOGF("firmware did not start\n"); return FALSE; }
    LOGF("firmware %ld.%ld up\n", (uint32)shm_rd16(b, 0), (uint32)shm_rd16(b, 2));
    bcm_gpio_init(b);
    if (!bcm_upload_initvals(b, fs->iv.buf + 8, fs->iv.size, fs->iv.len)) { LOGF("initvals failed\n"); return FALSE; }
    shm_wr16(b, SHM_ANTSWAP, 0xA);
    bcm_wr32(b, 0x100, 0x01000000);
    bcm_wr32(b, D11_MACCTL, (bcm_rd32(b, D11_MACCTL) & ~MACCTL_AP) | MACCTL_INFRA);
    if (b->rx_dma && !bcm_dma_rx_start(b)) {
        LOGF("RX DMA: memory above 1 GB and no address extension, using PIO\n");
        b->rx_dma = FALSE;
    }
    if (!b->rx_dma) bcm_wr32(b, D11_DMA_RX0_CTL, 0x100);   /* direct FIFO (PIO) receive */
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
    shm_wr16(b, 0x44, 3);                           /* fallback retry limits */
    shm_wr16(b, 0x46, 2);
    bcm_set_macfilter(b, 0, b->mac);
    {
        uint32 hf = HF_SYMW | hf_extra;
        if (b->boardflags & BFL_PACTRL) hf |= HF_OFDMPABOOST;
        else if (b->phy_rev < 3) hf |= HF_CCKBOOST;
        if (b->radio_ver == 0x2050 && b->radio_rev < 6) hf |= HF_SYNTHPUWAR;
        if (b->pcirev <= 10) hf |= HF_PCISCW;
        bcm_hf_write(b, hf);
    }

    /* band init */
    if (!bcm_upload_initvals(b, fs->bsiv.buf + 8, fs->bsiv.size, fs->bsiv.len)) { LOGF("bsinitvals failed\n"); return FALSE; }
    bcm_wr16(b, D11_PHY_ACTIVE, 0);
    bcm_radio_on(b);
    bcm_gphy_init(b);
    LOGF("PHY init done: bb %ld rf %ld txctl1 %ld, channel %ld\n",
         (uint32)b->bbatt, (uint32)b->rfatt, (uint32)b->txctl1, (uint32)b->channel);
    bcm_set_antenna_div(b, 3);
    bcm_set_tx_antenna(b, 3);
    if (!b->tx_ant) b->tx_ant = 3;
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

    /* not promiscuous: on a busy channel the PIO RX FIFO overflows, and frames
     * for us are then neither stored nor ACKed; all beacons still pass */
    /* stay awake, no hardware power saving: otherwise the ucode treats the
     * station as dozing and the AP starts buffering our frames (and with a
     * PCI core rev <= 10 the device must stay awake anyway). A station has
     * no use for the power management queue: never drained, it fills up. */
    bcm_wr32(b, D11_MACCTL, (bcm_rd32(b, D11_MACCTL) & ~MACCTL_HWPS) | MACCTL_AWAKE | MACCTL_DISCARD_PMQ | MACCTL_BEACPROMISC);
    bcm_mac_enable(b);
    b->up = TRUE;
    return TRUE;
}

void bcm_chip_down(struct bcm *b)
{
    if (!b->core_on) return;
    if (b->up) {
        bcm_mac_suspend(b);
        bcm_radio_off(b);
    }
    bcm_wr32(b, D11_INTRMASK, 0);
    if (b->rx_dma) bcm_dma_rx_stop(b);             /* before the buffers go away */
    bcm_wr32(b, D11_MACCTL, MACCTL_IHR);            /* stop the PSM */
    bcm_wr16(b, D11_PHY_ACTIVE, 0xF4);
    bcm_core_disable(b, 0);
    b->core_on = b->up = FALSE;
}

/* ---- DMA receive (32-bit layout, RX channel 0) ---------------------------- */

static inline void st_le32(uint32 *p, uint32 v) { __asm__ volatile ("stwbrx %0,0,%1" : : "r"(v), "r"(p) : "memory"); }

/* write back and drop the data cache lines over [p, p+len) */
static void dc_flush(const void *p, uint32 len)
{
    uint32 a = (uint32)p & ~31UL, end = (uint32)p + len;
    for (; a < end; a += 32) __asm__ volatile ("dcbf 0,%0" : : "r"(a) : "memory");
    __asm__ volatile ("sync" : : : "memory");
}

/* Addresses the core puts on the backplane reach host memory through the PCI
 * core only with routing 1 in bits 31:30, "client mode translation (1GB)"
 * (spec 802.11/DMA, descriptor address field); bits 29:0 are the address.
 * Address bits 31:30 then go into the "address extension" bits 17:16 of the
 * descriptor control word (buffers) and of the channel control word (ring),
 * where the card has them: check by writing them and reading them back. */
#define BCM_DMA_ROUTE 0x40000000
#define DMA_ADDR(a)   (((a) & 0x3FFFFFFF) | BCM_DMA_ROUTE)
#define DMA_EXT(a)    ((((a) >> 30) & 3) << 16)

/* Spec "Receive DMA Initialization": every descriptor gets its 2K buffer (the
 * descriptors are never written by the chip), the last one ends the table.
 * Frame offset 30 leaves room for the RX header in front of the frame. All but
 * one descriptor are posted: the stop index is the first one not to be used.
 * FALSE: the memory needs the address extension and the card has none. */
BOOL bcm_dma_rx_start(struct bcm *b)
{
    uint32 i;
    if (b->rx_high) {
        uint32 v;
        bcm_wr32(b, D11_DMA_RX0_CTL, 0x30000);
        v = bcm_rd32(b, D11_DMA_RX0_CTL);
        bcm_wr32(b, D11_DMA_RX0_CTL, 0);
        LOGF("RX DMA: address extension %s (%08lx)\n", (v & 0x30000) == 0x30000 ? "works" : "missing", v);
        if ((v & 0x30000) != 0x30000) return FALSE;
    }
    for (i = 0; i < BCM_RXD_N; i++) {
        uint32 ctl = BCM_RXBUF_SZ | DMA_EXT(b->rxb_phys[i]) | (i == BCM_RXD_N - 1 ? 0x10000000 : 0);
        st_le32(&b->rxd[2 * i], ctl);
        st_le32(&b->rxd[2 * i + 1], DMA_ADDR(b->rxb_phys[i]));
        dc_flush(b->rxb[i], BCM_RXBUF_SZ);
    }
    dc_flush(b->rxd, BCM_RXD_N * 8);
    b->rx_cur = b->rx_skip = 0;
    bcm_wr32(b, D11_DMA_RX0_CTL, (BCM_RX_FRAMEOFF << 1) | 0x400 | 1 | DMA_EXT(b->rxd_phys));   /* offset, overflow continue, enable */
    bcm_wr32(b, D11_DMA_RX0_RING, DMA_ADDR(b->rxd_phys));
    bcm_wr32(b, D11_DMA_RX0_INDEX, (BCM_RXD_N - 1) * 8);
    return TRUE;
}

/* Spec "Reset Receiving DMA": control 0, wait (10 ms) until disabled */
void bcm_dma_rx_stop(struct bcm *b)
{
    uint32 i;
    bcm_wr32(b, D11_DMA_RX0_CTL, 0);
    for (i = 0; i < 1000; i++) {
        if (!((bcm_rd32(b, D11_DMA_RX0_STATUS) >> 12) & 0xF)) break;
        bcm_udelay(b, 10);
    }
}

/* One frame from the ring, same contract as bcm_pio_rx: RX header words to
 * hdr (index 0 = length of PLCP + frame + FCS), the frame copied to frame. */
int32 bcm_dma_rx(struct bcm *b, uint16 *hdr, uint8 *frame, uint32 max)
{
    uint32 st = bcm_rd32(b, D11_DMA_RX0_STATUS);
    uint32 cur = (st & 0xFFF) / 8, i, len, n, last;
    const uint8 *p;
    int32 ret;

    if ((st >> 16) & 0xF) b->rx_dmaerr++;
    if (b->rx_cur == cur) return -1;
    if (b->rx_skip) {                                /* continuation buffers of an oversized frame */
        last = b->rx_cur;
        dc_flush(b->rxb[last], BCM_RXBUF_SZ);
        b->rx_cur = (b->rx_cur + 1) % BCM_RXD_N;
        b->rx_skip--;
        bcm_wr32(b, D11_DMA_RX0_INDEX, last * 8);
        return -3;
    }
    p = b->rxb[b->rx_cur];
    len = p[0] | (p[1] << 8);
    for (i = 0; i < RXHDR_WORDS; i++) hdr[i] = (uint16)(p[2 * i] | (p[2 * i + 1] << 8));
    n = (len + BCM_RX_FRAMEOFF + BCM_RXBUF_SZ - 1) / BCM_RXBUF_SZ;
    if (len == 0 || len > max || n != 1) {
        if (n > 1) { b->rx_skip = n - 1; b->rx_span++; }
        ret = -3;
    } else {
        const uint8 *s = p + BCM_RX_FRAMEOFF;
        uint8 *d = frame;
        for (i = 0; i < len; i++) d[i] = s[i];
        ret = (int32)len;
    }
    last = b->rx_cur;
    dc_flush(b->rxb[last], len + BCM_RX_FRAMEOFF < BCM_RXBUF_SZ ? len + BCM_RX_FRAMEOFF : BCM_RXBUF_SZ);
    b->rx_cur = (b->rx_cur + 1) % BCM_RXD_N;
    bcm_wr32(b, D11_DMA_RX0_INDEX, last * 8);       /* hand the buffer back */
    return ret;
}

/* ---- PIO receive (2-byte queue 0) ---------------------------------------- */

int32 bcm_pio_rx(struct bcm *b, uint16 *hdr, uint8 *frame, uint32 max)
{
    uint32 i, len, words;

    if (!(bcm_rd16(b, D11_PIO_RX0_CTL) & 1)) return -1;
    bcm_wr16(b, D11_PIO_RX0_CTL, 1);
    for (i = 0; i < 10; i++) {
        if (bcm_rd16(b, D11_PIO_RX0_CTL) & 2) break;
        bcm_udelay(b, 10);
    }
    if (i == 10) return -2;
    len = bcm_rd16(b, D11_PIO_RX0_DATA);
    hdr[0] = len;
    for (i = 1; i < RXHDR_WORDS; i++) hdr[i] = bcm_rd16(b, D11_PIO_RX0_DATA);
    if (len > 0x700 || len == 0 || len > max) {
        for (i = 0; i < 15; i++) (void)bcm_rd16(b, D11_PIO_RX0_DATA);
        bcm_wr16(b, D11_PIO_RX0_CTL, 2);
        return -3;
    }
    words = (len + 1) / 2;
    for (i = 0; i < words; i++) {
        uint16 w = bcm_rd16(b, D11_PIO_RX0_DATA);
        frame[i * 2] = w & 0xff;
        if (i * 2 + 1 < max) frame[i * 2 + 1] = w >> 8;
    }
    /* anything still pending belongs to this frame */
    for (i = 0; i < 64 && (bcm_rd16(b, D11_PIO_RX0_CTL) & 2); i++)
        (void)bcm_rd16(b, D11_PIO_RX0_DATA);
    return (int32)len;
}
