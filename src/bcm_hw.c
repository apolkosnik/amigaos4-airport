/*
 * AirPort Extreme driver: backplane, register, memory and MAC helpers.
 * Written from the public bcm-v4 / bcm-specs hardware specifications only.
 */
#include <proto/exec.h>
#include "bcm.h"

/* ---- backplane ---------------------------------------------------------- */

BOOL bcm_map_core(struct bcm *b, uint32 idx)
{
    uint32 want = SSB_ENUM_BASE + idx * 0x1000, i;
    for (i = 0; i < 10; i++) {
        b->pci->WriteConfigLong(BCM_BAR0_WIN, want);
        if (b->pci->ReadConfigLong(BCM_BAR0_WIN) == want) return TRUE;
    }
    return FALSE;
}

static uint32 reject_bit(struct bcm *b)
{
    /* Sonics revision code in Core ID Low: 0 = 2.2 (reject 0x2), else 2.3 (0x4) */
    return (bcm_rd32(b, SSB_IDLOW) >> 28) ? 0x4 : 0x2;
}

void bcm_core_disable(struct bcm *b, uint32 flags)
{
    uint32 tl = bcm_rd32(b, SSB_TMSLOW), rej = reject_bit(b), i;
    if (tl & TMSL_RESET) return;
    if (tl & TMSL_CLOCK) {
        bcm_wr32(b, SSB_TMSLOW, tl | rej); (void)bcm_rd32(b, SSB_TMSLOW); bcm_udelay(b, 1);
        for (i = 0; i < 1000 && (bcm_rd32(b, SSB_TMSHIGH) & TMSH_BUSY); i++) bcm_udelay(b, 10);
        if (bcm_rd32(b, SSB_IDLOW) & 0x80) {
            bcm_wr32(b, SSB_IMSTATE, bcm_rd32(b, SSB_IMSTATE) | 0x02000000);
            (void)bcm_rd32(b, SSB_IMSTATE); bcm_udelay(b, 1);
            for (i = 0; i < 1000 && (bcm_rd32(b, SSB_IMSTATE) & 0x01800000); i++) bcm_udelay(b, 10);
        }
        bcm_wr32(b, SSB_TMSLOW, flags | TMSL_FGC | TMSL_CLOCK | rej | TMSL_RESET);
        (void)bcm_rd32(b, SSB_TMSLOW); bcm_udelay(b, 10);
        if (bcm_rd32(b, SSB_IDLOW) & 0x80)
            bcm_wr32(b, SSB_IMSTATE, bcm_rd32(b, SSB_IMSTATE) & ~0x02000000);
    }
    bcm_wr32(b, SSB_TMSLOW, flags | rej | TMSL_RESET);
    (void)bcm_rd32(b, SSB_TMSLOW); bcm_udelay(b, 1);
}

void bcm_core_enable(struct bcm *b, uint32 flags)
{
    uint32 v;
    bcm_core_disable(b, flags);
    bcm_wr32(b, SSB_TMSLOW, flags | TMSL_FGC | TMSL_CLOCK | TMSL_RESET);
    (void)bcm_rd32(b, SSB_TMSLOW); bcm_udelay(b, 1);
    if (bcm_rd32(b, SSB_TMSHIGH) & TMSH_SERR) bcm_wr32(b, SSB_TMSHIGH, 0);
    v = bcm_rd32(b, SSB_IMSTATE);
    if (v & (IMS_IBE | IMS_TO)) bcm_wr32(b, SSB_IMSTATE, v & ~(IMS_IBE | IMS_TO));
    bcm_wr32(b, SSB_TMSLOW, flags | TMSL_FGC | TMSL_CLOCK);
    (void)bcm_rd32(b, SSB_TMSLOW); bcm_udelay(b, 1);
    bcm_wr32(b, SSB_TMSLOW, flags | TMSL_CLOCK);
    (void)bcm_rd32(b, SSB_TMSLOW); bcm_udelay(b, 1);
}

BOOL bcm_attach(struct bcm *b)
{
    uint32 i, n = 0;
    uint16 w;

    if (!bcm_map_core(b, 0)) return FALSE;
    {
        uint32 idh = bcm_rd32(b, SSB_IDHIGH);
        if (((idh & 0x8ff0) >> 4) == 0x800) {
            uint32 cid = bcm_rd32(b, CC_CHIPID);
            b->cccore = 0;
            b->ccrev = ((idh & 0x7000) >> 8) | (idh & 0xf);
            b->chipid = cid & 0xffff;
            b->chiprev = (cid >> 16) & 0xf;
            b->chippkg = (cid >> 20) & 0xf;
            b->cccaps = bcm_rd32(b, CC_CAPS);
            if (b->ccrev >= 4) n = (cid >> 24) & 0xf;
        }
    }
    if (!n) n = (b->chipid == 0x4306) ? 6 : 5;
    b->d11core = b->pcicore = 0xff;
    for (i = 0; i < n; i++) {
        uint32 idh, type;
        if (!bcm_map_core(b, i)) return FALSE;
        idh = bcm_rd32(b, SSB_IDHIGH);
        type = (idh & 0x8ff0) >> 4;
        if (type == 0x812 && b->d11core == 0xff) {
            b->d11core = i; b->corerev = ((idh & 0x7000) >> 8) | (idh & 0xf);
        } else if (type == 0x804) {
            b->pcicore = i; b->pcirev = ((idh & 0x7000) >> 8) | (idh & 0xf);
        }
    }
    if (b->d11core == 0xff) return FALSE;

    /* SPROM shadow (second 4K of BAR0) */
    for (i = 0; i < 64; i++) b->sprom[i] = bcm_rd16(b, 0x1000 + i * 2);
    b->boardvendor = b->pci->ReadConfigWord(PCI_SUBSYSTEM_VENDOR_ID);
    b->boardtype = b->pci->ReadConfigWord(PCI_SUBSYSTEM_ID);
    b->boardrev = b->sprom[0x5C / 2] & 0xff;
    w = b->sprom[0x72 / 2];
    b->boardflags = (w == 0xffff) ? 0 : w;
    /* Apple board type 0x4E with revision > 0x40 always has BFL_PACTRL */
    if (b->boardvendor == 0x106b && b->boardtype == 0x4e && b->boardrev > 0x40) b->boardflags |= BFL_PACTRL;
    for (i = 0; i < 3; i++) {
        w = b->sprom[0x48 / 2 + i];
        b->mac[i * 2] = w >> 8; b->mac[i * 2 + 1] = w & 0xff;
    }
    for (i = 0; i < 3; i++) b->pa0b[i] = (int16)b->sprom[0x5E / 2 + i];
    b->maxpwr_bg = b->sprom[0x68 / 2] & 0xff;      /* B/G-only card: value is in the low byte */
    b->idle_tssi = b->sprom[0x70 / 2] & 0xff;
    w = b->sprom[0x74 / 2];
    b->antgain_bg = (w == 0xffff) ? 2 : (int8)(w & 0x3f);

    return bcm_map_core(b, b->d11core);
}

/* ---- object memory (SHM etc.) ------------------------------------------- */

static void obj_select(struct bcm *b, uint32 routing, uint32 off, uint32 *dataoff)
{
    if (routing == OBJ_SHM) {
        bcm_wr32(b, D11_OBJCTL, routing | (off >> 2));
        *dataoff = (off & 2) ? D11_OBJDATAHI : D11_OBJDATA;
    } else {
        bcm_wr32(b, D11_OBJCTL, routing | off);
        *dataoff = D11_OBJDATA;
    }
}

uint16 bcm_shm_read16(struct bcm *b, uint32 routing, uint32 off)
{
    uint32 d; obj_select(b, routing, off, &d); return bcm_rd16(b, d);
}
uint32 bcm_shm_read32(struct bcm *b, uint32 routing, uint32 off)
{
    uint32 d; obj_select(b, routing, off, &d); return bcm_rd32(b, D11_OBJDATA);
}
void bcm_shm_write16(struct bcm *b, uint32 routing, uint32 off, uint16 v)
{
    uint32 d; obj_select(b, routing, off, &d); bcm_wr16(b, d, v);
}
void bcm_shm_write32(struct bcm *b, uint32 routing, uint32 off, uint32 v)
{
    uint32 d; obj_select(b, routing, off, &d); bcm_wr32(b, D11_OBJDATA, v);
}

void bcm_hf_write(struct bcm *b, uint32 hf)
{
    b->hostflags = hf;
    shm_wr16(b, SHM_HF_LO, hf & 0xffff);
    shm_wr16(b, SHM_HF_MI, hf >> 16);
}

/* ---- PHY, radio, internal lookup tables --------------------------------- */

uint16 bcm_phy_read(struct bcm *b, uint16 reg)
{
    b->phy_writes = 0;
    bcm_wr16(b, D11_PHY_CTL, reg);
    return bcm_rd16(b, D11_PHY_DATA);
}

void bcm_phy_write(struct bcm *b, uint16 reg, uint16 v)
{
    /* after 24 writes without a read, flush with a read of the version register */
    if (++b->phy_writes > 24) (void)bcm_phy_read(b, 0);
    bcm_wr16(b, D11_PHY_CTL, reg);
    bcm_wr16(b, D11_PHY_DATA, v);
}

uint16 bcm_radio_read(struct bcm *b, uint16 reg)
{
    if (reg != 1 && (b->phy_type == PHYTYPE_G || b->phy_type == PHYTYPE_B)) reg |= 0x80;
    bcm_wr16(b, D11_RADIO_CTL, reg);
    return bcm_rd16(b, D11_RADIO_LO);
}

void bcm_radio_write(struct bcm *b, uint16 reg, uint16 v)
{
    bcm_wr16(b, D11_RADIO_CTL, reg);
    bcm_wr16(b, D11_RADIO_LO, v);
}

void bcm_ilt_write(struct bcm *b, uint16 off, uint16 v)
{
    phy_wr(b, 0x472, off);
    phy_wr(b, 0x473, v);
}

uint16 bcm_ilt_read(struct bcm *b, uint16 off)
{
    phy_wr(b, 0x472, off);
    return phy_rd(b, 0x473);
}

/* ---- template RAM (little endian: MAC control big endian bit is off) ----- */

void bcm_tpl_write(struct bcm *b, uint32 off, const uint8 *data, uint32 len)
{
    uint32 i;
    for (i = 0; i < len; i += 4) {
        uint32 w = data[i];
        if (i + 1 < len) w |= (uint32)data[i + 1] << 8;
        if (i + 2 < len) w |= (uint32)data[i + 2] << 16;
        if (i + 3 < len) w |= (uint32)data[i + 3] << 24;
        bcm_wr32(b, D11_TPL_CTL, off + i);
        bcm_wr32(b, D11_TPL_DATA, w);
    }
}

/* ---- firmware ------------------------------------------------------------- */

static inline uint32 be32(const uint8 *p)
{
    return ((uint32)p[0] << 24) | ((uint32)p[1] << 16) | ((uint32)p[2] << 8) | p[3];
}

BOOL bcm_upload_fw(struct bcm *b, const uint8 *ucode, uint32 ulen, const uint8 *pcm, uint32 plen)
{
    uint32 i;
    bcm_wr32(b, D11_MACCTL, MACCTL_IHR | MACCTL_PSM_JMP0);
    bcm_wr32(b, D11_OBJCTL, OBJ_AUTOINC_W | OBJ_AUTOINC_R | OBJ_UCODE);
    for (i = 0; i < ulen; i += 4) bcm_wr32(b, D11_OBJDATA, be32(ucode + i));
    if (pcm) {
        bcm_wr32(b, D11_OBJCTL, OBJ_IHR | 0x1EA);
        bcm_wr32(b, D11_OBJDATA, 0x4000);
        bcm_wr32(b, D11_OBJCTL, OBJ_IHR | 0x1EB);
        for (i = 0; i < plen; i += 4) bcm_wr32(b, D11_OBJDATA, be32(pcm + i));
    }
    bcm_wr32(b, D11_INTR, 0xFFFFFFFF);
    bcm_wr32(b, D11_MACCTL, MACCTL_INFRA | MACCTL_IHR | MACCTL_PSM_RUN);
    for (i = 0; i < 100000; i += 10) {
        if (bcm_rd32(b, D11_INTR) & INTR_MAC_SUSPENDED) break;
        bcm_udelay(b, 10);
    }
    (void)bcm_rd32(b, D11_INTR);
    return (bcm_rd32(b, D11_INTR) & INTR_MAC_SUSPENDED) != 0;
}

/* Initial values: count entries of { be16 offset|0x8000 if 32 bit, be16/be32 value } */
BOOL bcm_upload_initvals(struct bcm *b, const uint8 *iv, uint32 count, uint32 len)
{
    uint32 n, p = 0;
    for (n = 0; n < count; n++) {
        uint16 os;
        if (p + 2 > len) return FALSE;
        os = ((uint16)iv[p] << 8) | iv[p + 1]; p += 2;
        if (os & 0x8000) {
            if (p + 4 > len) return FALSE;
            bcm_wr32(b, os & 0x7fff, be32(iv + p)); p += 4;
        } else {
            if (p + 2 > len) return FALSE;
            bcm_wr16(b, os & 0x7fff, ((uint16)iv[p] << 8) | iv[p + 1]); p += 2;
        }
    }
    return p == len;
}

/* ---- GPIOs ---------------------------------------------------------------- */

void bcm_gpio_init(struct bcm *b)
{
    uint32 mask = 0x1F, set = 0x0F, v;

    bcm_wr32(b, D11_MACCTL, bcm_rd32(b, D11_MACCTL) & ~MACCTL_GPOUTSEL);
    bcm_wr16(b, D11_GPIO_MASK, bcm_rd16(b, D11_GPIO_MASK) | 0x000F);   /* LED pins */
    if (b->boardflags & BFL_PACTRL) { mask |= 0x200; set |= 0x200; }
    /* backplane GPIO control (ChipCommon 0x6C): give these pins to the 802.11 core */
    if (b->cccore != 0xff && bcm_map_core(b, b->cccore)) {
        v = bcm_rd32(b, CC_GPIOCTL);
        bcm_wr32(b, CC_GPIOCTL, (v & ~mask) | set);
        bcm_map_core(b, b->d11core);
    }
}

/* ---- MAC ------------------------------------------------------------------ */

void bcm_mac_enable(struct bcm *b)
{
    bcm_wr32(b, D11_MACCTL, bcm_rd32(b, D11_MACCTL) | MACCTL_ENABLED);
    bcm_wr32(b, D11_INTR, INTR_MAC_SUSPENDED);
    (void)bcm_rd32(b, D11_MACCTL);
    (void)bcm_rd32(b, D11_INTR);
}

void bcm_mac_suspend(struct bcm *b)
{
    uint32 i;
    bcm_wr32(b, D11_MACCTL, bcm_rd32(b, D11_MACCTL) & ~MACCTL_ENABLED);
    (void)bcm_rd32(b, D11_INTR);
    for (i = 0; i < 35000; i += 10) {
        if (bcm_rd32(b, D11_INTR) & INTR_MAC_SUSPENDED) return;
        bcm_udelay(b, 10);
    }
}

void bcm_set_macfilter(struct bcm *b, uint16 idx, const uint8 *mac)
{
    bcm_wr16(b, D11_MACFILTER_CTL, idx | 0x20);
    bcm_wr16(b, D11_MACFILTER_DATA, ((uint16)mac[1] << 8) | mac[0]);
    bcm_wr16(b, D11_MACFILTER_DATA, ((uint16)mac[3] << 8) | mac[2]);
    bcm_wr16(b, D11_MACFILTER_DATA, ((uint16)mac[5] << 8) | mac[4]);
}

/* A frame handed straight to the TX engine (an ACK) used by the calibrations */
void bcm_dummy_tx(struct bcm *b)
{
    static const uint8 pkt_bg[20] = {
        0x6E, 0x84, 0x0B, 0x00, 0x00, 0x00, 0xD4, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00 };
    static const uint8 pkt_a[20] = {
        0xCC, 0x01, 0x02, 0x00, 0x00, 0x00, 0xD4, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00 };
    uint32 i;
    BOOL old2050 = (b->radio_ver == 0x2050 && b->radio_rev <= 5);

    bcm_tpl_write(b, 0, b->phy_type == PHYTYPE_A ? pkt_a : pkt_bg, 20);
    (void)bcm_rd32(b, D11_MACCTL);
    bcm_wr16(b, 0x568, 0);
    bcm_wr16(b, 0x7C0, 0);
    bcm_wr16(b, 0x50C, b->phy_type == PHYTYPE_A ? 1 : 0);
    bcm_wr16(b, 0x508, 0);
    bcm_wr16(b, 0x50A, 0);
    bcm_wr16(b, 0x54C, 0);
    bcm_wr16(b, 0x56A, 0x14);
    bcm_wr16(b, 0x568, 0x826);
    bcm_wr16(b, 0x500, 0);
    bcm_wr16(b, 0x502, 0x30);
    if (old2050) rad_wr(b, 0x51, 0x17);
    for (i = 0; i < (b->phy_type == PHYTYPE_A ? 300u : 2500u); i += 10) {
        if (bcm_rd16(b, 0x50E) & 0x80) break;
        bcm_udelay(b, 10);
    }
    b->dummy_us = i;
    for (i = 0; i < 100; i += 10) {
        if (bcm_rd16(b, 0x50E) & 0x400) break;
        bcm_udelay(b, 10);
    }
    for (i = 0; i < 100; i += 10) {
        if (!(bcm_rd16(b, 0x690) & 0x100)) break;
        bcm_udelay(b, 10);
    }
    if (old2050) rad_wr(b, 0x51, 0x37);
    b->dummy_txst = bcm_rd16(b, 0x50E);
    b->dummy_n++;
}

/* ---- transmit ------------------------------------------------------------ */

static void put16(uint8 *p, uint16 v) { p[0] = v & 0xff; p[1] = v >> 8; }

/* 6-byte PLCP for rate (500 kbit/s units); len = MPDU including FCS.
   The hardware fills in the CCK CRC / OFDM parity. */
static void make_plcp(uint8 *p, uint32 rate, uint32 len)
{
    uint32 i;
    for (i = 0; i < 6; i++) p[i] = 0;
    if (rate == 2 || rate == 4 || rate == 11 || rate == 22) {
        uint32 us = (len * 16 + rate - 1) / rate;          /* len*8 bits / (rate/2) Mbit/s */
        p[0] = rate * 5;                                   /* signal in 100 kbit/s */
        p[1] = 0x04;                                       /* locked clocks */
        if (rate == 22 && (us * 11 - len * 8) >= 8) p[1] |= 0x80;  /* length extension */
        put16(p + 2, us);
    } else {
        static const uint8 sig[] = { 12, 0xB, 18, 0xF, 24, 0xA, 36, 0xE, 48, 0x9, 72, 0xD, 96, 0x8, 108, 0xC };
        uint32 v = 0xB;
        for (i = 0; i < sizeof sig; i += 2) if (sig[i] == rate) v = sig[i + 1];
        v |= (len & 0xFFF) << 5;
        {   /* even parity over bits 0-16 goes in bit 17 */
            uint32 x = v, par = 0;
            while (x) { par ^= x & 1; x >>= 1; }
            v |= par << 17;
        }
        p[0] = v; p[1] = v >> 8; p[2] = v >> 16;
    }
}

static BOOL rate_is_ofdm(uint32 rate) { return !(rate == 2 || rate == 4 || rate == 11 || rate == 22); }

/* Build TX header + PLCP + frame into out; returns total length.
   frame is the 802.11 MPDU without FCS (hardware appends it). */
uint32 bcm_build_tx(struct bcm *b, uint8 *out, const uint8 *frame, uint32 len, uint32 rate, uint16 cookie)
{
    return bcm_build_tx2(b, out, frame, len, rate, rate, cookie);
}

uint32 bcm_build_tx2(struct bcm *b, uint8 *out, const uint8 *frame, uint32 len, uint32 rate, uint32 fbrate, uint16 cookie)
{
    uint8 *h = out;
    uint32 i, ofdm = rate_is_ofdm(rate);
    uint16 macctl = 0x0008;                                /* start MSDU */
    const uint8 *ra = frame + 4;

    uint32 hl = TXHDR_LEN + b->txhdr_pad;
    for (i = 0; i < hl; i++) h[i] = 0;
    if (!(ra[0] & 1)) macctl |= 0x0001;                    /* unicast: expect an ACK */
    if (((frame[0] >> 2) & 3) == 0 || ((frame[0] >> 2) & 3) == 2)
        macctl |= 0x0010;                                  /* hardware sequence number */
    put16(h + 0x00, macctl);
    put16(h + 0x04, frame[0] | (frame[1] << 8));          /* frame control copy */
    put16(h + 0x08, ofdm | ((b->tx_ant & 0xF) << 6));    /* encoding, antenna */
    put16(h + 0x12, b->rate_field ? b->rate_field : (rate | (rate << 8)));
    put16(h + 0x14, rate_is_ofdm(fbrate) | ((uint16)b->channel << 8));   /* fallback encoding, channel code */
    for (i = 0; i < 6; i++) h[0x26 + i] = ra[i];
    make_plcp(h + 0x36, fbrate, len + 4);                  /* fallback rate PLCP */
    h[0x3C] = frame[2]; h[0x3D] = frame[3];                /* fallback duration */
    put16(h + 0x4C, cookie);
    make_plcp(out + hl, rate, len + 4);
    for (i = 0; i < len; i++) out[hl + 6 + i] = frame[i];
    return hl + 6 + len;
}

/* 2-byte PIO, TX queue 1. Returns 0, or <0 on error. */
int32 bcm_pio_tx(struct bcm *b, const uint8 *buf, uint32 len)
{
    uint32 i, room = bcm_rd16(b, D11_PIO_TX1_BUFSZ);
    uint16 ctl = bcm_rd16(b, D11_PIO_TX1_CTL);

    if (ctl & 0x0100) return -1;                           /* queue suspended */
    if (room < 80 || len > room - 80) return -2;
    if (b->pio_plain) {                                    /* v3 sequence: bare command values */
        bcm_wr16(b, D11_PIO_TX1_CTL, 0x0008);
        bcm_wr16(b, D11_PIO_TX1_CTL, 0x0003);
        for (i = 0; i + 1 < len; i += 2)
            bcm_wr16(b, D11_PIO_TX1_DATA, buf[i] | (buf[i + 1] << 8));
        if (len & 1) {
            bcm_wr16(b, D11_PIO_TX1_CTL, 0x0001);
            bcm_wr16(b, D11_PIO_TX1_DATA, buf[len - 1]);
        }
        bcm_wr16(b, D11_PIO_TX1_CTL, 0x0004);
        return 0;
    }
    ctl = 0x0008;                                          /* frame ready */
    bcm_wr16(b, D11_PIO_TX1_CTL, ctl);
    ctl |= 0x0003;                                         /* write both bytes */
    bcm_wr16(b, D11_PIO_TX1_CTL, ctl);
    for (i = 0; i + 1 < len; i += 2)
        bcm_wr16(b, D11_PIO_TX1_DATA, buf[i] | (buf[i + 1] << 8));
    if (len & 1) {
        ctl &= ~0x0002;                                    /* low byte only */
        bcm_wr16(b, D11_PIO_TX1_CTL, ctl);
        bcm_wr16(b, D11_PIO_TX1_DATA, buf[len - 1]);
    }
    bcm_wr16(b, D11_PIO_TX1_CTL, ctl | 0x0004);            /* end of frame */
    return 0;
}

BOOL bcm_txstatus(struct bcm *b, struct bcm_txstat *st)
{
    uint32 v0 = bcm_rd32(b, D11_TXSTAT0), v1;
    if (!(v0 & 1)) return FALSE;
    v1 = bcm_rd32(b, D11_TXSTAT1);
    st->status = v0 & 0xFFFF;
    st->cookie = v0 >> 16;
    st->seq = v1 & 0xFFFF;
    st->phystat = (v1 >> 16) & 0xFF;
    return TRUE;
}
