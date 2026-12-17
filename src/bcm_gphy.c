/*
 * AirPort Extreme driver: G PHY (with its internal B and A parts) and 2050 radio.
 * Includes the loopback gain and the TX local oscillator (LO) measurement
 * for the attenuation in use.
 *
 * Written from the public bcm-v4 / bcm-specs hardware specifications only.
 */
#include <proto/exec.h>
#include "bcm.h"

/* ---- channel and radio on/off --------------------------------------------- */

static void synthpu_war(struct bcm *b, uint8 ch)
{
    if (b->radio_ver != 0x2050 || b->radio_rev >= 6) return;
    bcm_wr16(b, D11_CHANNEL, bcm_chan_freq(ch <= 10 ? ch + 4 : 1) - 2400);
    bcm_udelay(b, 100);
    bcm_wr16(b, D11_CHANNEL, bcm_chan_freq(ch) - 2400);
}

void bcm_set_channel(struct bcm *b, uint8 ch, BOOL synthpu)
{
    uint16 r5c = 0;
    if (ch < 1 || ch > 14) ch = 6;
    if (b->radio_rev == 8) { r5c = rad_rd(b, 0x5C); rad_maskset(b, 0x5C, 0xF0, 0x5); }
    if (synthpu) synthpu_war(b, ch);
    bcm_wr16(b, D11_CHANNEL, bcm_chan_freq(ch) - 2400);
    if (b->phy_type == PHYTYPE_G) bcm_hf_write(b, b->hostflags | HF_ACPR);
    if (ch == 14) {
        bcm_wr16(b, 0x3F4, bcm_rd16(b, 0x3F4) | 0x0800);
        rad_or(b, 0x51, 0x0004);
    } else {
        bcm_wr16(b, 0x3F4, bcm_rd16(b, 0x3F4) & 0xF7BF);
        if (b->phy_type == PHYTYPE_B) rad_and(b, 0x51, 0xFFFB);
    }
    shm_wr16(b, SHM_CHANNEL, ch);
    bcm_udelay(b, 2000);
    if (b->radio_rev == 8) rad_wr(b, 0x5C, r5c);
    b->channel = ch;
}

void bcm_radio_on(struct bcm *b)
{
    if (b->corerev >= 5) {
        phy_wr(b, 0x811, 0);
    } else {
        phy_wr(b, 0x15, 0x8000);
        phy_wr(b, 0x15, 0xCC00);
        phy_wr(b, 0x15, b->gmode ? 0xC0 : 0);
    }
    bcm_set_channel(b, b->channel ? b->channel : 6, TRUE);
}

void bcm_radio_off(struct bcm *b)
{
    if (b->corerev >= 5) {
        phy_or(b, 0x811, 0x8C);
        phy_and(b, 0x812, 0xFF73);
    } else
        phy_wr(b, 0x15, 0xAA00);
}

/* Radio off and back on while the chip stays up (MAC suspended by the
 * caller). Off is the spec's "turning the radio off" for a G PHY on core
 * revision 5 and later, which overrides bits in PHY 0x811 and 0x812; on puts
 * back exactly what was there (bcm_radio_on would clear 0x811, losing the
 * PHY init's settings) and sets the channel again, as turning the radio on
 * does. */
void bcm_radio_park(struct bcm *b, BOOL off)
{
    if (off == b->radio_parked || b->corerev < 5 || b->phy_type != PHYTYPE_G) return;
    if (off) {
        b->park811 = phy_rd(b, 0x811);
        b->park812 = phy_rd(b, 0x812);
        bcm_radio_off(b);
    } else {
        phy_wr(b, 0x811, b->park811);
        phy_wr(b, 0x812, b->park812);
        bcm_set_channel(b, b->channel, TRUE);
    }
    b->radio_parked = off;
}

/* ---- TX power (attenuation) ---------------------------------------------- */

void bcm_set_txpower(struct bcm *b, uint16 bb, uint16 rf, uint16 txctl1)
{
    if (b->analog == 0)      bcm_wr16(b, D11_PHY_ACTIVE, (bcm_rd16(b, D11_PHY_ACTIVE) & 0xFFF0) | bb);
    else if (b->analog == 1) phy_maskset(b, 0x60, ~0x78, (bb << 3) & 0x78);
    else                     phy_maskset(b, 0x60, ~0x3C, (bb << 2) & 0x3C);
    shm_wr16(b, SHM_RADIO_ATT, rf);
    if (b->radio_ver == 0x2050 && b->radio_rev == 8) phy_wr(b, 0x43, rf);
    else rad_maskset(b, 0x43, 0xFFF0, rf & 0xF);
    if (b->radio_ver == 0x2050) {
        if (b->radio_rev < 6)       rad_maskset(b, 0x43, 0xFF8F, (txctl1 << 4) & 0x70);
        else if (b->radio_rev != 8) rad_maskset(b, 0x52, 0xFF8F, (txctl1 << 4) & 0x70);
        else                        rad_wr(b, 0x52, (txctl1 << 4) | b->txctl2);
    }
    if (b->radio_rev != 8) rad_maskset(b, 0x52, 0xFFF0, b->txctl2 & 0xF);
    b->bbatt = bb; b->rfatt = rf; b->txctl1 = txctl1;
    if (b->phy_type == PHYTYPE_G) phy_wr(b, 0x810, b->lo_ctl);    /* LO adjust */
}

static void default_txpower(struct bcm *b, uint16 *bb, uint16 *rf, uint16 *tx1)
{
    *bb = (b->radio_ver == 0x2050 && b->radio_rev < 6) ? 0 : 2;
    *tx1 = (b->radio_rev == 1) ? 3 : (b->radio_rev < 6) ? 2 : (b->radio_rev == 8) ? 1 : 0;
    switch (b->radio_rev) {
    case 0: *rf = 5; break;
    case 1: *rf = (b->boardvendor == 0x14e4 && (b->boardtype == 0x416 ||
                   (b->boardtype == 0x421 && b->boardrev >= 30))) ? 3 : 1; break;
    case 2: if (b->boardvendor == 0x14e4 && b->boardtype == 0x421 && b->boardrev >= 30) *rf = 3;
            else if (b->boardvendor == 0x14e4 && b->boardtype == 0x416) *rf = 5;
            else if (b->pci->ReadConfigWord(PCI_DEVICE_ID) == 0x4320) *rf = 4;
            else *rf = 3;
            break;
    case 3: *rf = 5; break;
    case 4: case 5: *rf = 1; break;
    case 8: *rf = 0x1A; break;
    default: *rf = 5; break;
    }
}

/* ---- gains --------------------------------------------------------------- */

/* The spec's AllGains / OriginalGains set PHY 0x811 bit 2 and clear 0x812
 * bit 2 around the dummy transmission, and set the TR bits of 0x4A2 like
 * those of 0x4A0/0x4A1. On the Mac mini that measured worse (76-78% instead
 * of 84-85% of frames received on the first try), so neither is done. */
static void gain_dummy_tx(struct bcm *b)
{
    bcm_dummy_tx(b);
}

static void all_gains(struct bcm *b, uint16 first, uint16 second, int16 third)
{
    uint16 base = (b->phy_rev <= 1) ? 0x5000 : 0x400, lo = (b->phy_rev <= 1) ? 0x10 : 0x8, i;
    for (i = 0; i < 4; i++) bcm_ilt_write(b, base + i, first);
    for (i = lo; i < lo + 16; i++) bcm_ilt_write(b, base + i, second);
    if (third != -1) {
        uint16 v = ((uint16)third << 14) | ((uint16)third << 6);
        phy_maskset(b, 0x4A0, 0xBFBF, v);
        phy_maskset(b, 0x4A1, 0xBFBF, v);
        phy_maskset(b, 0x4A2, 0xBFBF, v);
    }
    gain_dummy_tx(b);
}

static void original_gains(struct bcm *b)
{
    uint16 base = (b->phy_rev <= 1) ? 0x5000 : 0x400, lo = (b->phy_rev <= 1) ? 0x10 : 0x8, i;
    for (i = 0; i < 4; i++)
        bcm_ilt_write(b, base + i, (i & 0xFFFC) | ((i & 1) << 1) | ((i >> 1) & 1));
    for (i = lo; i < lo + 16; i++) bcm_ilt_write(b, base + i, i - lo);
    phy_maskset(b, 0x4A0, 0xBFBF, 0x4040);
    phy_maskset(b, 0x4A1, 0xBFBF, 0x4040);
    phy_maskset(b, 0x4A2, 0xBFBF, 0x4000);
    gain_dummy_tx(b);
}

/* ---- B PHY revision 6 part ----------------------------------------------- */

static void b6_init(struct bcm *b)
{
    uint16 off, val, i;
    uint8 oldch;

    phy_wr(b, 0x3E, 0x817A);
    rad_or(b, 0x7A, 0x58);
    if (b->radio_rev == 4 || b->radio_rev == 5) {
        rad_wr(b, 0x51, 0x37); rad_wr(b, 0x52, 0x70); rad_wr(b, 0x53, 0xB3); rad_wr(b, 0x54, 0x9B);
        rad_wr(b, 0x5A, 0x88); rad_wr(b, 0x5B, 0x88); rad_wr(b, 0x5D, 0x88); rad_wr(b, 0x5E, 0x88);
        rad_wr(b, 0x7D, 0x88);
        bcm_hf_write(b, b->hostflags | 0x200);
    }
    if (b->radio_rev == 8) {
        rad_wr(b, 0x51, 0x00); rad_wr(b, 0x52, 0x40); rad_wr(b, 0x53, 0xB7); rad_wr(b, 0x54, 0x98);
        rad_wr(b, 0x5A, 0x88); rad_wr(b, 0x5B, 0x6B); rad_wr(b, 0x5C, 0x0F);
        if (b->boardflags & 0x8000) { rad_wr(b, 0x5D, 0xFA); rad_wr(b, 0x5E, 0xD8); }
        else                        { rad_wr(b, 0x5D, 0xF5); rad_wr(b, 0x5E, 0xB8); }
        rad_wr(b, 0x73, 0x03); rad_wr(b, 0x7D, 0xA8); rad_wr(b, 0x7C, 0x01); rad_wr(b, 0x7E, 0x08);
    }
    for (i = 0, off = 0x88, val = 0x1E1F; i < 16; i++, off++, val -= 0x202) phy_wr(b, off, val);
    for (i = 0, off = 0x98, val = 0x3E3F; i < 16; i++, off++, val -= 0x202) phy_wr(b, off, val);
    for (i = 0, off = 0xA8, val = 0x2120; i < 32; i++, off++, val += 0x202) phy_wr(b, off, val & 0x3F3F);
    if (b->phy_type == PHYTYPE_G) {
        rad_or(b, 0x7A, 0x20);
        rad_or(b, 0x51, 0x04);
        phy_or(b, 0x802, 0x100);
        phy_or(b, 0x42B, 0x2000);
        phy_wr(b, 0x5B, 0);
        phy_wr(b, 0x5C, 0);
    }
    oldch = b->channel ? b->channel : 6;
    bcm_set_channel(b, oldch >= 8 ? 1 : 13, FALSE);
    rad_wr(b, 0x50, 0x20);
    rad_wr(b, 0x50, 0x23);
    bcm_udelay(b, 40);
    if (b->radio_rev < 6 || b->radio_rev == 8) {
        rad_or(b, 0x7C, 0x02);
        rad_wr(b, 0x50, 0x20);
    }
    if (b->radio_rev <= 2) {
        rad_wr(b, 0x50, 0x20);
        rad_wr(b, 0x5A, 0x70);
        rad_wr(b, 0x5B, 0x7B);
        rad_wr(b, 0x5C, 0xB0);
    }
    rad_or(b, 0x7A, 0x07);
    bcm_set_channel(b, oldch, FALSE);
    phy_wr(b, 0x14, 0x200);
    phy_wr(b, 0x2A, b->radio_rev >= 6 ? 0x88C2 : 0x8AC0);
    phy_wr(b, 0x38, 0x668);
    {
        uint16 bb, rf, tx1;
        default_txpower(b, &bb, &rf, &tx1);
        bcm_set_txpower(b, bb, rf, tx1);
    }
    if (b->radio_rev == 4 || b->radio_rev == 5) phy_maskset(b, 0x5D, 0xFF80, 0x3);
    if (b->radio_rev <= 2) rad_wr(b, 0x5D, 0x0D);
    if (b->analog == 4) {
        bcm_wr16(b, 0x3E4, 9);
        phy_and(b, 0x61, 0x0FFF);
    } else
        phy_maskset(b, 0x02, 0xFFC0, 0x04);
    if (b->phy_type == PHYTYPE_G) bcm_wr16(b, D11_PHY_ACTIVE, 0);
}

/* ---- the A (OFDM) part of a G PHY ----------------------------------------- */

static const uint16 noisescale_g[27] = {
    0x6C77, 0x5162, 0x3B40, 0x3335, 0x2F2D, 0x2A2A, 0x2527, 0x1F21, 0x1A1D,
    0x1719, 0x1616, 0x1414, 0x1414, 0x1400, 0x1414, 0x1614, 0x1716, 0x1A19,
    0x1F1D, 0x2521, 0x2A27, 0x2F2A, 0x332D, 0x3B35, 0x5140, 0x6C62, 0x0077 };

static const uint16 sigmasq_g2[53] = {
    0x007A, 0x0075, 0x0071, 0x006C, 0x0067, 0x0063, 0x005E, 0x0059, 0x0054,
    0x0050, 0x004B, 0x0046, 0x0042, 0x003D, 0x003D, 0x003D, 0x003D, 0x003D,
    0x003D, 0x003D, 0x003D, 0x003D, 0x003D, 0x003D, 0x003D, 0x003D, 0x0000,
    0x003D, 0x003D, 0x003D, 0x003D, 0x003D, 0x003D, 0x003D, 0x003D, 0x003D,
    0x003D, 0x003D, 0x003D, 0x003D, 0x0042, 0x0046, 0x004B, 0x0050, 0x0054,
    0x0059, 0x005E, 0x0063, 0x0067, 0x006C, 0x0071, 0x0075, 0x007A };

static const uint16 sigmasq_g3[53] = {
    0x00DE, 0x00DC, 0x00DA, 0x00D8, 0x00D6, 0x00D4, 0x00D2, 0x00CF, 0x00CD,
    0x00CA, 0x00C7, 0x00C4, 0x00C1, 0x00BE, 0x00BE, 0x00BE, 0x00BE, 0x00BE,
    0x00BE, 0x00BE, 0x00BE, 0x00BE, 0x00BE, 0x00BE, 0x00BE, 0x00BE, 0x0000,
    0x00BE, 0x00BE, 0x00BE, 0x00BE, 0x00BE, 0x00BE, 0x00BE, 0x00BE, 0x00BE,
    0x00BE, 0x00BE, 0x00BE, 0x00BE, 0x00C1, 0x00C4, 0x00C7, 0x00CA, 0x00CD,
    0x00CF, 0x00D2, 0x00D4, 0x00D6, 0x00D8, 0x00DA, 0x00DC, 0x00DE };

static const uint16 noisefig_g[8] = { 0x5484, 0x3C40, 0, 0, 0, 0, 0, 0 };

static void alt_agc(struct bcm *b)
{
    uint16 t = (b->phy_rev == 1) ? 0x4C00 : 0x0000;
    bcm_ilt_write(b, t + 0, 0xFE);
    bcm_ilt_write(b, t + 1, 0x0D);
    bcm_ilt_write(b, t + 2, 0x13);
    bcm_ilt_write(b, t + 3, 0x19);
    if (b->phy_rev == 1) {
        bcm_ilt_write(b, 0x1800, 0x2710);
        bcm_ilt_write(b, 0x1801, 0x9B83);
        bcm_ilt_write(b, 0x1802, 0x9B83);
        bcm_ilt_write(b, 0x1803, 0x0F8D);
        phy_wr(b, 0x455, 0x4);
    }
    phy_maskset(b, 0x4A5, 0x00FF, 0x5700);
    phy_maskset(b, 0x41A, 0xFF80, 0x000F);
    phy_maskset(b, 0x41A, 0xC07F, 0x2B80);
    phy_maskset(b, 0x48C, 0xF0FF, 0x0300);
    rad_or(b, 0x7A, 0x0008);
    phy_maskset(b, 0x4A0, 0xFFF0, 0x0008);
    phy_maskset(b, 0x4A1, 0xF0FF, 0x0600);
    phy_maskset(b, 0x4A2, 0xF0FF, 0x0700);
    phy_maskset(b, 0x4A0, 0xF0FF, 0x0100);
    if (b->phy_rev == 1) phy_maskset(b, 0x4A2, 0xFFF0, 0x0007);
    phy_maskset(b, 0x488, 0xFF00, 0x001C);
    phy_maskset(b, 0x488, 0xC0FF, 0x0200);
    phy_maskset(b, 0x496, 0xFF00, 0x001C);
    phy_maskset(b, 0x489, 0xFF00, 0x0020);
    phy_maskset(b, 0x489, 0xC0FF, 0x0200);
    phy_maskset(b, 0x482, 0xFF00, 0x002E);
    phy_maskset(b, 0x496, 0x00FF, 0x1A00);
    phy_maskset(b, 0x481, 0xFF00, 0x0028);
    phy_maskset(b, 0x481, 0x00FF, 0x2C00);
    if (b->phy_rev == 1) {
        phy_wr(b, 0x430, 0x092B);
        phy_maskset(b, 0x41B, 0xFFE1, 0x0002);
    } else {
        phy_and(b, 0x41B, 0xFFE1);
        phy_wr(b, 0x41F, 0x287A);
        phy_maskset(b, 0x420, 0xFFF0, 0x0004);
    }
    if (b->phy_rev >= 6) {
        phy_wr(b, 0x422, 0x287A);
        phy_maskset(b, 0x420, 0x0FFF, 0x3000);
    }
    phy_maskset(b, 0x4A8, 0x8080, 0x7874);
    phy_wr(b, 0x48E, 0x1C00);
    if (b->phy_rev == 1) {
        phy_maskset(b, 0x4AB, 0xF0FF, 0x0600);
        phy_wr(b, 0x48B, 0x005E);
        phy_maskset(b, 0x48C, 0xFF00, 0x001E);
        phy_wr(b, 0x48D, 0x0002);
    }
    t = (b->phy_rev == 1) ? 0x5400 : 0x0800;
    bcm_ilt_write(b, t + 0, 0x00);
    bcm_ilt_write(b, t + 1, 0x07);
    bcm_ilt_write(b, t + 2, 0x10);
    bcm_ilt_write(b, t + 3, 0x1C);
    if (b->phy_rev >= 6) {
        phy_and(b, 0x426, 0xFFFC);
        phy_and(b, 0x426, 0xEFFF);
    }
}

static void aphy_init_g(struct bcm *b)
{
    uint16 i;

    if (b->phy_rev >= 6) {
        if (phy_rd(b, 0x449) & 0x0200) phy_or(b, 0x449, 0x10);
        else phy_and(b, 0x449, ~0x10);
    }
    /* A PHY setup, G PHY revisions 2 and up (not 1) */
    phy_wr(b, 0x803, 0xBA98);               /* TR lookup table original values */
    phy_wr(b, 0x804, 0x7654);
    if (b->phy_rev == 2) {                  /* CRS ED */
        phy_wr(b, 0x4C0, 0x1861);
        phy_wr(b, 0x4C1, 0x0271);
    } else {
        phy_wr(b, 0x4C0, 0x0098);
        phy_wr(b, 0x4C1, 0x0070);
        phy_wr(b, 0x4C9, 0x0080);
    }
    phy_or(b, 0x42B, 0x800);
    for (i = 0; i < 64; i++) bcm_ilt_write(b, 0x4000 + i, i);     /* RSSI lookup */
    for (i = 0; i < 8; i++) bcm_ilt_write(b, 0x1800 + i, noisefig_g[i]);
    for (i = 0; i < 27; i++) bcm_ilt_write(b, 0x1400 + i, noisescale_g[i]);
    for (i = 0; i < 53; i++)
        bcm_ilt_write(b, 0x5000 + i, b->phy_rev == 2 ? sigmasq_g2[i] : sigmasq_g3[i]);
    for (i = 0; i < 32; i++) bcm_ilt_write(b, 0x1000 + i, 0x0820);  /* WRSSI */
    alt_agc(b);
    if ((phy_rd(b, 0x400) & 0xFF) <= 2) {   /* analog */
        bcm_ilt_write(b, 0x3003, 0x1044);
        bcm_ilt_write(b, 0x3004, 0x7201);
        bcm_ilt_write(b, 0x3006, 0x0040);
    } else
        phy_wr(b, 0x403, 0x1000);
    bcm_ilt_write(b, 0x3C02, 0x000F);       /* TX PU off / RX PU on */
    bcm_ilt_write(b, 0x3C03, 0x0014);
    /* board based */
    if (!(b->boardvendor == 0x14e4 && b->boardtype == 0x416 && b->boardrev == 0x17)) {
        bcm_ilt_write(b, 0x0401, 0x2);
        bcm_ilt_write(b, 0x0402, 0x1);
        if ((b->boardflags & BFL_EXTLNA) && b->phy_rev >= 7) {
            phy_and(b, 0x811, 0xF7FF);
            bcm_ilt_write(b, 0x0420, 0x1);
            bcm_ilt_write(b, 0x0421, 0x1);
            bcm_ilt_write(b, 0x0422, 0x1);
            bcm_ilt_write(b, 0x0423, 0x0);
            bcm_ilt_write(b, 0x0400, 0x0);
            bcm_ilt_write(b, 0x0403, 0x2);
        }
    }
    /* CPLL non-pilot (all PHYs, after the board based workarounds) */
    bcm_ilt_write(b, 0x4404, 0);
    bcm_ilt_write(b, 0x4405, 0);
    if (b->boardflags & BFL_FEM) {
        phy_wr(b, 0x803, 0x3120);
        phy_wr(b, 0x804, 0xC480);
    }
    if (b->boardflags & BFL_PACTRL) phy_maskset(b, 0x46E, 0xE000, 0x03CF);
}

/* ---- 2050 radio core calibration ------------------------------------------ */

static const uint16 rcc_table[16] = {
    0x0002, 0x0003, 0x0001, 0x000F, 0x0006, 0x0007, 0x0005, 0x000F,
    0x000A, 0x000B, 0x0009, 0x000F, 0x000E, 0x000F, 0x000D, 0x000F };

static uint16 bitrev4(uint16 v)
{
    return ((v & 1) << 3) | ((v & 2) << 1) | ((v & 4) >> 1) | ((v & 8) >> 3);
}

static uint16 radio2050_calibrate(struct bcm *b)
{
    BOOL gm = b->gmode, done = FALSE;
    uint32 acc1 = 0, acc2 = 0;
    uint16 r43, r51, r52, p15, p5a, p59, p58, p35, m3e6, m3f4, rccval, saved = 0, r60, i, j;
    uint16 p811 = 0, p812 = 0, p814 = 0, p815 = 0, p429 = 0, p802 = 0;

    r43 = rad_rd(b, 0x43); r51 = rad_rd(b, 0x51); r52 = rad_rd(b, 0x52);
    p15 = phy_rd(b, 0x15); p5a = phy_rd(b, 0x5A); p59 = phy_rd(b, 0x59); p58 = phy_rd(b, 0x58);
    if (gm) {
        p811 = phy_rd(b, 0x811); p812 = phy_rd(b, 0x812); p814 = phy_rd(b, 0x814);
        p815 = phy_rd(b, 0x815); p429 = phy_rd(b, 0x429); p802 = phy_rd(b, 0x802);
        phy_or(b, 0x814, 0x3);
        phy_and(b, 0x815, 0xFFFC);
        phy_and(b, 0x429, 0x7FFF);
        phy_and(b, 0x802, 0xFFFC);
        phy_wr(b, 0x811, 0x01B3);
        phy_wr(b, 0x812, 0x0FB2);
    }
    bcm_wr16(b, 0x3E2, bcm_rd16(b, 0x3E2) | 0x8000);
    p35 = phy_rd(b, 0x35);
    phy_and(b, 0x35, 0xFF7F);
    m3e6 = bcm_rd16(b, D11_PHY_ACTIVE);
    m3f4 = bcm_rd16(b, 0x3F4);
    if (b->analog == 0)
        bcm_wr16(b, D11_PHY_ACTIVE, 0x0122);
    else {
        if (b->analog >= 2) phy_maskset(b, 0x03, 0xFFBF, 0x40);
        bcm_wr16(b, 0x3F4, bcm_rd16(b, 0x3F4) | 0x2000);
    }
    r60 = rad_rd(b, 0x60);
    rccval = (rcc_table[(r60 & 0x1E) >> 1] << 1) | (r60 & 1) | 0x20;

    phy_wr(b, 0x15, 0xBFAF);
    phy_wr(b, 0x2B, 0x1403);
    if (gm) phy_wr(b, 0x812, 0x00B2);
    phy_wr(b, 0x15, 0xBFA0);
    rad_or(b, 0x51, 0x0004);
    rad_wr(b, 0x52, 0);
    rad_maskset(b, 0x43, 0xFFF0, 0x9);
    phy_wr(b, 0x58, 0);
    for (i = 0; i < 16; i++) {
        phy_wr(b, 0x5A, 0x0480);
        phy_wr(b, 0x59, 0xC810);
        phy_wr(b, 0x58, 0x000D);
        if (gm) phy_wr(b, 0x812, 0x30B2);
        phy_wr(b, 0x15, 0xAFB0); bcm_udelay(b, 10);
        if (gm) phy_wr(b, 0x812, 0x30B2);
        phy_wr(b, 0x15, 0xEFB0); bcm_udelay(b, 10);
        if (gm) phy_wr(b, 0x812, 0x30B2);
        phy_wr(b, 0x15, 0xFFF0); bcm_udelay(b, 10);
        acc1 += phy_rd(b, 0x2D);
        phy_wr(b, 0x58, 0);
        if (gm) phy_wr(b, 0x812, 0x30B2);
        phy_wr(b, 0x15, 0xAFB0);
    }
    acc1 = (acc1 + 1) >> 9;
    bcm_udelay(b, 10);
    phy_wr(b, 0x58, 0);
    for (i = 0; i < 16; i++) {
        saved = (bitrev4(i) << 1) | 0x20;
        rad_wr(b, 0x78, saved);
        bcm_udelay(b, 10);
        acc2 = 0;
        for (j = 0; j < 16; j++) {
            phy_wr(b, 0x5A, 0x0D80);
            phy_wr(b, 0x59, 0xC810);
            phy_wr(b, 0x58, 0x000D);
            if (gm) phy_wr(b, 0x812, 0x30B2);
            phy_wr(b, 0x15, 0xAFB0); bcm_udelay(b, 10);
            if (gm) phy_wr(b, 0x812, 0x30B2);
            phy_wr(b, 0x15, 0xEFB0); bcm_udelay(b, 10);
            if (gm) phy_wr(b, 0x812, 0x30B3);
            phy_wr(b, 0x15, 0xFFF0); bcm_udelay(b, 10);
            acc2 += phy_rd(b, 0x2D);
            phy_wr(b, 0x58, 0);
            if (gm) phy_wr(b, 0x812, 0x30B2);
            phy_wr(b, 0x15, 0xAFB0);
        }
        acc2 = (acc2 + 1) >> 8;
        if (acc1 < acc2) { done = TRUE; break; }
    }
    phy_wr(b, 0x15, p15);
    rad_wr(b, 0x51, r51); rad_wr(b, 0x52, r52); rad_wr(b, 0x43, r43);
    phy_wr(b, 0x5A, p5a); phy_wr(b, 0x59, p59); phy_wr(b, 0x58, p58);
    bcm_wr16(b, D11_PHY_ACTIVE, m3e6);
    if (b->analog != 0) bcm_wr16(b, 0x3F4, m3f4);
    phy_wr(b, 0x35, p35);
    synthpu_war(b, b->channel);
    bcm_wr16(b, 0x3E2, bcm_rd16(b, 0x3E2) & 0x7FFF);
    if (gm) {
        phy_wr(b, 0x811, p811); phy_wr(b, 0x812, p812); phy_wr(b, 0x814, p814);
        phy_wr(b, 0x815, p815); phy_wr(b, 0x429, p429); phy_wr(b, 0x802, p802);
    }
    if (b->log) b->log("2050 calibration: acc1 %ld, acc2 %ld, %s -> %04lx\n", acc1, acc2,
                       done ? (STRPTR)"found" : (STRPTR)"table", (uint32)(done ? saved : rccval));
    return done ? saved : rccval;
}

/* ---- NRSSI ---------------------------------------------------------------- */

static int16 nrssi_read(struct bcm *b)
{
    int16 v = (phy_rd(b, 0x47F) >> 8) & 0x3F;
    if (v >= 0x20) v -= 0x40;
    return v;
}

static void nrssi_threshold_g(struct bcm *b)
{
    if (!b->gmode || !(b->boardflags & BFL_RSSI) || !b->nrssi_valid) {
        int16 v;
        phy_wr(b, 0x803, 0x20);
        v = phy_rd(b, 0x804) & 0x3F;
        if (v >= 0x20) v -= 0x40;
        phy_maskset(b, 0x48A, 0xF000, v < 3 ? 0x09EB : 0x0AED);
    } else {
        int32 diff = b->nrssi[1] - b->nrssi[0], t1, t2;
        int32 m1 = b->aci ? 0x1B - 8 : 0x1B - 13, m2 = b->aci ? 0x1B - 9 : 0x1B - 10;   /* B1/B2 thresholds */
        t1 = m1 * diff + (b->nrssi[0] << 6);
        t1 += (t1 < 0x20) ? 0x1F : 0x20;
        t1 >>= 6;
        if (t1 < -0x1F) t1 = -0x1F; else if (t1 > 0x1F) t1 = 0x1F;
        t2 = m2 * diff + (b->nrssi[0] << 6);
        t2 += (t2 < 0x20) ? 0x1F : 0x20;
        t2 >>= 6;
        if (t2 < -0x1F) t2 = -0x1F; else if (t2 > 0x1F) t2 = 0x1F;
        phy_maskset(b, 0x48A, 0xF000, ((t1 & 0x3F) << 6) | (t2 & 0x3F));
    }
}

static void nrssi_slope_g(struct bcm *b)
{
    uint16 m3e2, r7a, r52, r43, p15, p5a, p59, p58, m3e6, m3f4;
    int16 v0, v1;

    if (b->radio_rev >= 9) return;
    phy_and(b, 0x429, 0x7FFF);
    phy_and(b, 0x802, 0xFFFC);
    m3e2 = bcm_rd16(b, 0x3E2);
    bcm_wr16(b, 0x3E2, m3e2 | 0x8000);
    r7a = rad_rd(b, 0x7A); r52 = rad_rd(b, 0x52); r43 = rad_rd(b, 0x43);
    p15 = phy_rd(b, 0x15); p5a = phy_rd(b, 0x5A); p59 = phy_rd(b, 0x59); p58 = phy_rd(b, 0x58);
    m3e6 = bcm_rd16(b, D11_PHY_ACTIVE); m3f4 = bcm_rd16(b, 0x3F4);
    /* (PHY revision >= 3 extra save/restore not needed for revision 2) */
    rad_or(b, 0x7A, 0x70);
    all_gains(b, 0, 8, 0);
    rad_and(b, 0x7A, 0xF7);
    if (b->phy_rev >= 2) {
        phy_maskset(b, 0x811, 0xFFCF, 0x30);
        phy_maskset(b, 0x812, 0xFFCF, 0x10);
    }
    rad_or(b, 0x7A, 0x80);
    bcm_udelay(b, 20);
    v0 = nrssi_read(b);
    rad_and(b, 0x7A, 0x7F);
    if (b->analog >= 2) phy_maskset(b, 0x03, 0xFF9F, 0x40);
    bcm_wr16(b, 0x3F4, bcm_rd16(b, 0x3F4) | 0x2000);
    rad_or(b, 0x7A, 0x0F);
    phy_wr(b, 0x15, 0xF330);
    if (b->phy_rev >= 2) {
        phy_maskset(b, 0x812, 0xFFCF, 0x20);
        phy_maskset(b, 0x811, 0xFFCF, 0x20);
    }
    all_gains(b, 3, 0, 1);
    if (b->radio_rev == 8) rad_wr(b, 0x43, 0x1F);
    else {
        rad_maskset(b, 0x52, 0xFF0F, 0x60);
        rad_maskset(b, 0x43, 0xFFF0, 0x9);
    }
    phy_wr(b, 0x5A, 0x0480);
    phy_wr(b, 0x59, 0x0810);
    phy_wr(b, 0x58, 0x000D);
    bcm_udelay(b, 20);
    v1 = nrssi_read(b);
    b->nrssislope = (v0 == v1) ? 0x10000 : 0x400000 / (v0 - v1);
    if (v0 >= -4) {
        b->nrssi[0] = v1;
        b->nrssi[1] = v0;
        b->nrssi_valid = TRUE;
    }
    if (b->phy_rev >= 2) {
        phy_and(b, 0x812, 0xFFCF);
        phy_and(b, 0x811, 0xFFCF);
    }
    rad_wr(b, 0x7A, r7a); rad_wr(b, 0x52, r52); rad_wr(b, 0x43, r43);
    bcm_wr16(b, 0x3E2, m3e2); bcm_wr16(b, D11_PHY_ACTIVE, m3e6); bcm_wr16(b, 0x3F4, m3f4);
    phy_wr(b, 0x15, p15); phy_wr(b, 0x5A, p5a); phy_wr(b, 0x59, p59); phy_wr(b, 0x58, p58);
    synthpu_war(b, b->channel);
    phy_or(b, 0x802, 0x0003);
    original_gains(b);
    phy_or(b, 0x429, 0x8000);
    if (b->log) b->log("NRSSI: v0 %ld v1 %ld slope %08lx %s\n", (int32)v0, (int32)v1, b->nrssislope,
                       b->nrssi_valid ? (STRPTR)"saved" : (STRPTR)"not saved");
    nrssi_threshold_g(b);
}

/* ---- adjacent channel interference mitigation (spec: G PHY ACI Control), PHY rev 2 ---- */

static const uint16 aci_regs[] = { 0x401, 0x429, 0x4C0, 0x4C1, 0x33, 0x4A7, 0x4A3, 0x4A9, 0x4AA, 0x4AC, 0x493,
                                   0x4A1, 0x4A0, 0x4A2, 0x48A, 0x4A8, 0x4AB, 0x4AD, 0x4AE, 0x42B, 0x48C };
#define ACI_NREGS (sizeof(aci_regs) / sizeof(aci_regs[0]))

void bcm_gphy_aci(struct bcm *b, BOOL on)
{
    uint32 i;
    if ((phy_rd(b, 0x33) == 0x0800) == (on != 0) || b->phy_rev != 2) return;
    if (on) {
        for (i = 0; i < ACI_NREGS; i++) b->aci_save[i] = phy_rd(b, aci_regs[i]);
        phy_and(b, 0x401, ~0x1000);
        phy_maskset(b, 0x429, 0xFFFC, 0x0002);
        phy_wr(b, 0x33, 0x0800);
        phy_wr(b, 0x4A3, 0x2027);
        phy_wr(b, 0x4A9, 0x1CA8);
        phy_wr(b, 0x493, 0x287A);
        phy_wr(b, 0x4AA, 0x1CA8);
        phy_wr(b, 0x4AC, 0x287A);
        phy_maskset(b, 0x4A0, 0xFFC0, 0x001A);
        phy_wr(b, 0x4A7, 0x000D);
        phy_wr(b, 0x4C0, 0xFFFF);
        phy_wr(b, 0x4C1, 0x00A9);
        phy_maskset(b, 0x4A1, 0xC0FF, 0x1800);
        phy_maskset(b, 0x4A1, 0xFFC0, 0x0015);
        phy_maskset(b, 0x4A8, 0xCFFF, 0x1000);
        phy_maskset(b, 0x4A8, 0xF0FF, 0x0A00);
        phy_maskset(b, 0x4AB, 0xCFFF, 0x1000);
        phy_maskset(b, 0x4AB, 0xF0FF, 0x0800);
        phy_maskset(b, 0x4AB, 0xFFCF, 0x0010);
        phy_maskset(b, 0x4AB, 0xFFF0, 0x0005);
        phy_maskset(b, 0x4A8, 0xFFCF, 0x0010);
        phy_maskset(b, 0x4A8, 0xFFF0, 0x0006);
        phy_maskset(b, 0x4A2, 0xF0FF, 0x0800);
        phy_maskset(b, 0x4A0, 0xF0FF, 0x0500);
        phy_maskset(b, 0x4A2, 0xFFF0, 0x000B);
        phy_or(b, 0x48A, 0x1000);
        phy_maskset(b, 0x48A, 0x9FFF, 0x2000);
        bcm_hf_write(b, b->hostflags | 0x0800);
        phy_or(b, 0x42B, 0x0800);
        phy_maskset(b, 0x48C, 0xF0FF, 0x0200);
        phy_maskset(b, 0x4AE, 0xFF00, 0x007F);
        phy_maskset(b, 0x4AD, 0x00FF, 0x1300);
    } else {
        for (i = 0; i < ACI_NREGS; i++) phy_wr(b, aci_regs[i], b->aci_save[i]);
        bcm_hf_write(b, b->hostflags & ~0x0800);
    }
    b->aci = on;
    nrssi_slope_g(b);
}

/* ---- power control init (software power control) -------------------------- */

static void init_power_control(struct bcm *b)
{
    if (b->boardvendor == 0x14e4 && b->boardtype == 0x416) return;
    phy_wr(b, 0x28, 0x8018);
    bcm_wr16(b, D11_PHY_ACTIVE, bcm_rd16(b, D11_PHY_ACTIVE) & 0xFFDF);
    if (b->phy_type == PHYTYPE_G && !b->gmode) return;
    phy_wr(b, 0x47A, 0xC111);
    if (!b->pctl_saved) {
        uint16 bb = b->bbatt, rf = b->rfatt, tx1 = b->txctl1;
        if (b->radio_ver == 0x2050 && b->analog == 0)
            rad_maskset(b, 0x76, 0xF7, 0x84);
        else
            bcm_set_txpower(b, 0xB, b->radio_rev == 8 ? 0x1F : 9, 0);
        bcm_dummy_tx(b);
        b->pctl_reg = phy_rd(b, 0x29);
        b->pctl_saved = TRUE;
        if (b->radio_ver == 0x2050 && b->analog == 0)
            rad_and(b, 0x76, 0xFF7B);
        else
            bcm_set_txpower(b, bb, rf, tx1);
    }
    /* clear TSSI */
    shm_wr16(b, 0x58, 0x7F7F); shm_wr16(b, 0x5A, 0x7F7F);
    shm_wr16(b, 0x70, 0x7F7F); shm_wr16(b, 0x72, 0x7F7F);
}

/* ---- antennas --------------------------------------------------------------- */

void bcm_set_antenna_div(struct bcm *b, uint16 div)
{
    if (div == 0xFFFF) div = 3;
    bcm_hf_write(b, b->hostflags & ~1);
    phy_maskset(b, 0x401, 0x7E7F, (div == 2 ? 3 : div) << 7);
    if (div >= 2) phy_maskset(b, 0x42B, 0xFEFF, div == 2 ? (div << 7) : 0);
    if (div >= 2) phy_or(b, 0x48C, 0x2000); else phy_and(b, 0x48C, ~0x2000);
    if (b->phy_rev >= 2) {
        phy_or(b, 0x461, 0x0010);
        phy_maskset(b, 0x4AD, 0x00FF, 0x0015);
        if (b->phy_rev == 2) phy_wr(b, 0x427, 0x0008);
        else phy_maskset(b, 0x427, 0x00FF, 0x0008);
    }
    if (b->phy_rev >= 6) phy_wr(b, 0x49B, 0x00DC);
    if (div >= 2) bcm_hf_write(b, b->hostflags | 1);
}

void bcm_set_tx_antenna(struct bcm *b, uint16 ant)
{
    uint16 off[3] = { 0x22, 0x3A8, 0x54 }, i;
    for (i = 0; i < 3; i++)
        shm_wr16(b, off[i], (shm_rd16(b, off[i]) & ~0x03C0) | ((ant & 0xF) << 6));   /* PHY TX ctl antenna field */
}

/* ---- loopback gain and LO (local oscillator feedthrough) calibration ------------ */

static void set_bb(struct bcm *b, uint16 bb)
{
    if (b->analog == 0)      bcm_wr16(b, D11_PHY_ACTIVE, (bcm_rd16(b, D11_PHY_ACTIVE) & 0xFFF0) | bb);
    else if (b->analog == 1) phy_maskset(b, 0x60, ~0x78, (bb << 3) & 0x78);
    else                     phy_maskset(b, 0x60, ~0x3C, (bb << 2) & 0x3C);
}

static BOOL lb_poll(struct bcm *b)
{
    phy_maskset(b, 0x15, 0x0FFF, 0xA000);
    phy_or(b, 0x15, 0xF000);
    bcm_udelay(b, 20);
    return phy_rd(b, 0x2D) >= 0xDFC;
}

static void loopback_gain(struct bcm *b)
{
    uint16 s429 = phy_rd(b, 0x429), s1 = phy_rd(b, 0x1), s811 = phy_rd(b, 0x811), s812 = phy_rd(b, 0x812);
    uint16 s814 = phy_rd(b, 0x814), s815 = phy_rd(b, 0x815), s5a = phy_rd(b, 0x5A), s59 = phy_rd(b, 0x59);
    uint16 s58 = phy_rd(b, 0x58), sa = phy_rd(b, 0xA), s3 = phy_rd(b, 0x3), s80f = phy_rd(b, 0x80F);
    uint16 s810 = phy_rd(b, 0x810), s2b = phy_rd(b, 0x2B), s15 = phy_rd(b, 0x15);
    uint16 r52 = rad_rd(b, 0x52), r43 = rad_rd(b, 0x43), r7a = rad_rd(b, 0x7A);
    int32 i, j = 0, k, imax = b->radio_rev == 8 ? 0xF : 9, trsw;
    BOOL hit = FALSE;

    phy_and(b, 0x429, 0x3FFF);
    phy_or(b, 0x1, 0x8000);
    phy_or(b, 0x811, 0x0002); phy_and(b, 0x812, 0xFFFD);
    phy_or(b, 0x811, 0x0001); phy_and(b, 0x812, 0xFFFE);
    phy_or(b, 0x814, 0x0001); phy_and(b, 0x815, 0xFFFE);
    phy_or(b, 0x814, 0x0002); phy_and(b, 0x815, 0xFFFD);
    phy_or(b, 0x811, 0x000C); phy_or(b, 0x812, 0x000C);
    phy_or(b, 0x811, 0x0030); phy_maskset(b, 0x812, 0xFFCF, 0x10);
    phy_wr(b, 0x5A, 0x780);
    phy_wr(b, 0x59, 0xC810);
    phy_wr(b, 0x58, 0x000D);
    phy_or(b, 0xA, 0x2000);
    phy_or(b, 0x814, 0x4); phy_and(b, 0x815, 0xFFFB);
    phy_maskset(b, 0x3, 0xFF9F, 0x40);
    if (b->radio_rev == 8) rad_wr(b, 0x43, 0xF);
    else { rad_wr(b, 0x52, 0); rad_maskset(b, 0x43, 0xFFF0, 0x9); }
    set_bb(b, 0xB);
    phy_wr(b, 0x80F, b->phy_rev >= 3 ? 0xC020 : 0x8020);
    phy_wr(b, 0x810, 0);
    phy_maskset(b, 0x2B, 0xFFC0, 0x01);
    phy_maskset(b, 0x2B, 0xC0FF, 0x800);
    phy_or(b, 0x811, 0x100);
    phy_and(b, 0x812, 0xCFFF);
    if (b->phy_rev >= 7 && (b->boardflags & BFL_EXTLNA)) { phy_or(b, 0x811, 0x800); phy_or(b, 0x812, 0x8000); }
    rad_and(b, 0x7A, 0xF7);

    for (i = imax - 1; i >= 0 && !hit; i--)
        for (j = 0; j < 16; j++)
        {
            rad_wr(b, 0x43, i);
            phy_maskset(b, 0x812, 0xF0FF, j << 8);
            if (lb_poll(b)) { hit = TRUE; break; }
        }
    if (hit) i++;                       /* undo the loop's final decrement */
    else { i = 0; j = 15; }

    if (j >= 8)
    {
        phy_or(b, 0x812, 0x30);
        trsw = 0x1B;
        for (k = j - 8; k < 16; k++)
        {
            phy_maskset(b, 0x812, 0xF0FF, k << 8);
            trsw -= 3;
            if (lb_poll(b)) break;
        }
    }
    else trsw = 0x18;

    phy_wr(b, 0x814, s814); phy_wr(b, 0x815, s815);
    phy_wr(b, 0x5A, s5a); phy_wr(b, 0x59, s59); phy_wr(b, 0x58, s58);
    phy_wr(b, 0xA, sa); phy_wr(b, 0x3, s3); phy_wr(b, 0x80F, s80f); phy_wr(b, 0x810, s810);
    phy_wr(b, 0x2B, s2b); phy_wr(b, 0x15, s15);
    set_bb(b, b->bbatt);
    rad_wr(b, 0x52, r52); rad_wr(b, 0x43, r43); rad_wr(b, 0x7A, r7a);
    phy_wr(b, 0x811, s811 | 3);
    bcm_udelay(b, 10);
    phy_wr(b, 0x811, s811); phy_wr(b, 0x812, s812); phy_wr(b, 0x429, s429); phy_wr(b, 0x1, s1);

    b->lb_maxgain = (int16)(j * 6 - i * 4 - 11);
    b->lb_trsw = (int16)(trsw * 2);
    b->lb_valid = TRUE;
    if (b->log) b->log("loopback gain: %ld hdB (pc %ld, step %ld%s), TRSW RX gain %ld hdB\n", (int32)b->lb_maxgain,
                       i, j, hit ? (STRPTR)"" : (STRPTR)", no hit", (int32)b->lb_trsw);
}

static uint16 lo_feedthrough(struct bcm *b)
{
    uint16 v = (uint16)((b->lo_lna << 12) | (b->lo_pga << 8) | 0x10 | b->lo_trsw);
    phy_wr(b, 0x15, 0xE300);
    phy_wr(b, 0x812, v);
    bcm_udelay(b, 10);
    phy_wr(b, 0x812, v | 2);
    bcm_udelay(b, 10);
    phy_wr(b, 0x812, v | 3);
    bcm_udelay(b, 10);
    phy_wr(b, 0x15, 0xF300);
    bcm_udelay(b, 21);
    return phy_rd(b, 0x2D);
}

static void lo_gains(struct bcm *b, int32 maxg, BOOL use_trsw)
{
    int32 g = maxg < 0 ? 0 : maxg, pga;
    BOOL lod;
    b->lo_trsw = 0;
    if (use_trsw && g >= b->lb_trsw / 2) { g -= b->lb_trsw / 2; b->lo_trsw = 0x20; }
    if (g < 9) lod = FALSE;
    else { lod = TRUE; g -= 8; }
    if (g < 0) g = 0;
    if (g > 0x2D) g = 0x2D;
    pga = g / 3;
    if (pga >= 5) { pga -= 5; b->lo_lna = 2; } else b->lo_lna = 0;
    b->lo_pga = (uint16)pga;
    if (lod) rad_or(b, 0x7A, 0x8); else rad_and(b, 0x7A, 0xFFF7);
}

static void lo_adjust(struct bcm *b, int32 i, int32 q)
{
    phy_wr(b, 0x810, (uint16)(((i & 0xFF) << 8) | (q & 0xFF)));
}

static int32 iabs(int32 v) { return v < 0 ? -v : v; }

/* the LO state machine: walk the I/Q plane towards the lowest feedthrough */
static uint16 lo_search(struct bcm *b, int32 *pi, int32 *pq, int32 *maxg)
{
    static const int8 di[8] = { 1, 1, 1, 0, -1, -1, -1, 0 }, dq[8] = { 1, 0, -1, -1, -1, 0, 1, 1 };
    int32 i = *pi, q = *pq, mult = 1, rep, pass = 0;
    uint16 fmin = 0xFFFF;
    for (rep = 0; rep < 4; rep++)
    {
        lo_adjust(b, i, q);
        fmin = lo_feedthrough(b);
        while (pass < 24)
        {
            int32 bi = i, bq = q, st;
            for (st = 0; st < 8; st++)
            {
                int32 ni = i + di[st] * mult, nq = q + dq[st] * mult;
                uint16 f;
                if ((ni == i && nq == q) || iabs(ni) > 16 || iabs(nq) > 16) continue;
                lo_adjust(b, ni, nq);
                f = lo_feedthrough(b);
                if (f < fmin) { fmin = f; bi = ni; bq = nq; if (rep < 1) break; }
            }
            if (bi == i && bq == q) break;
            i = bi; q = bq;
            pass++;
        }
        if (fmin > 0x1194) *maxg -= 6;
        else if (fmin < 0x5DC) *maxg += 3;
        if (rep == 0) { if (fmin <= 0x5DC) { mult = 1; rep++; } else mult = 2; }
        else if (rep == 2) mult = 1;
        lo_gains(b, *maxg, TRUE);
    }
    *pi = i; *pq = q;
    return fmin;
}

/* G PHY LO measurement for the attenuation in use (software power control) */
static void lo_measure_g(struct bcm *b)
{
    uint16 s814 = phy_rd(b, 0x814), s815 = phy_rd(b, 0x815), s811 = phy_rd(b, 0x811), s812 = phy_rd(b, 0x812);
    uint16 s802 = phy_rd(b, 0x802), s3e = phy_rd(b, 0x3E), s429 = phy_rd(b, 0x429);
    uint16 c3f4, c3e2, r43, r7a, s15, s2a, s35, s60, s2b, r52;
    uint8 ch = b->channel;
    int32 i = 0, q = 0, maxg, lbhdb = b->lb_maxgain;

    if (b->phy_rev >= 2)
    {
        phy_and(b, 0x802, 0xFFFC);
        phy_and(b, 0x429, 0x7FFF);
        phy_or(b, 0x814, 3);
        phy_and(b, 0x815, 0xFFFC);
        phy_wr(b, 0x811, (b->phy_rev >= 7 && (b->boardflags & BFL_EXTLNA)) ? 0x933 : 0x133);
        phy_wr(b, 0x3E, 0);
    }
    c3f4 = bcm_rd16(b, 0x3F4); c3e2 = bcm_rd16(b, 0x3E2);
    r43 = rad_rd(b, 0x43); r7a = rad_rd(b, 0x7A);
    s15 = phy_rd(b, 0x15); s2a = phy_rd(b, 0x2A); s35 = phy_rd(b, 0x35); s60 = phy_rd(b, 0x60);
    s2b = phy_rd(b, 0x2B);              /* written below but not in the spec's backup list */
    r52 = rad_rd(b, 0x52) & 0xF0;       /* no TX magnification on this radio */

    bcm_wr16(b, 0x3E2, c3e2 | 0x8000);
    bcm_wr16(b, 0x3F4, c3f4 & 0xF000);
    phy_wr(b, 0x80F, 0x7F);
    phy_wr(b, 0x35, s35 & 0xFF7F);
    rad_wr(b, 0x7A, r7a & 0xFFF0);
    phy_wr(b, 0x2A, 0x8A3);
    phy_wr(b, 0x2B, 0x1003);
    if (b->phy_rev >= 2) bcm_dummy_tx(b);
    bcm_set_channel(b, 6, FALSE);
    (void)rad_rd(b, 0x51);
    phy_wr(b, 0x2F, 0);

    /* table empty, loopback gain enabled */
    b->lo_trsw = 0;
    if (lbhdb > 10)
    {
        int32 pga = (lbhdb - 10) / 6;
        b->lo_pga = (uint16)(pga >= 0x10 ? 0xF : pga);
        rad_maskset(b, 0x43, 0xFFF0, 0);
    }
    else
    {
        int32 cmp = (b->radio_ver == 0x2050 && b->radio_rev == 8) ? 0xF : 0x9, pc;
        b->lo_pga = 0;
        pc = lbhdb < cmp * 4 ? cmp * 4 : lbhdb / 2;
        pc += lbhdb < 0 ? 6 : 3;
        pc /= 4;
        rad_maskset(b, 0x43, 0xFFF0, (uint16)(pc < cmp ? pc : cmp));
    }
    set_bb(b, 2);
    rad_and(b, 0x43, 0xFF8F);           /* TX control bits off (no PAD mixer entry) */
    rad_and(b, 0x52, 0xFFF0);           /* TX bias 0 */
    phy_wr(b, 0x80F, b->phy_rev >= 3 ? 0xC078 : 0x8078);

    /* the entry for the attenuation in use */
    rad_maskset(b, 0x43, 0xFFF0, b->rfatt & 0xF);
    maxg = (int32)b->rfatt * 2 + b->bbatt / 2 + (b->lb_valid ? b->lb_maxgain : 0);
    lo_gains(b, maxg, b->lb_valid);
    set_bb(b, b->bbatt);
    lo_adjust(b, 0, 0);
    b->lo_f0 = lo_feedthrough(b);
    b->lo_f1 = lo_search(b, &i, &q, &maxg);

    /* finish */
    lo_adjust(b, i, q);
    if (b->phy_rev >= 2)
    {
        phy_wr(b, 0x15, 0xE300);
        phy_wr(b, 0x812, (b->lo_pga << 8) | 0xA0);
        bcm_udelay(b, 5);
        phy_wr(b, 0x812, (b->lo_pga << 8) | 0xA2);
        bcm_udelay(b, 2);
        phy_wr(b, 0x812, (b->lo_pga << 8) | 0xA3);
    }
    else phy_wr(b, 0x15, b->lo_pga | 0xEFA0);
    phy_wr(b, 0x2E, b->phy_rev >= 3 ? 0xC078 : 0x8078);
    phy_wr(b, 0x2F, b->phy_rev >= 2 ? 0x202 : 0x101);
    bcm_wr16(b, 0x3F4, c3f4);
    phy_wr(b, 0x15, s15); phy_wr(b, 0x2A, s2a); phy_wr(b, 0x35, s35); phy_wr(b, 0x60, s60);
    phy_wr(b, 0x2B, s2b);
    rad_wr(b, 0x43, r43); rad_wr(b, 0x7A, r7a);
    rad_maskset(b, 0x52, 0xFF0F, r52);
    bcm_wr16(b, 0x3E2, c3e2);
    if (b->phy_rev >= 2)
    {
        phy_wr(b, 0x814, s814); phy_wr(b, 0x815, s815); phy_wr(b, 0x802, s802);
        phy_wr(b, 0x811, s811); phy_wr(b, 0x812, s812); phy_wr(b, 0x3E, s3e); phy_wr(b, 0x429, s429);
    }
    bcm_set_channel(b, ch, TRUE);

    b->lo_i = (int8)i; b->lo_q = (int8)q;
    b->lo_ctl = (uint16)(((i & 0xFF) << 8) | (q & 0xFF));
    if (b->log) b->log("LO: bb %ld rf %ld -> I %ld Q %ld, feedthrough %ld -> %ld (pga %ld lna %ld trsw %02lx)\n",
                       (int32)b->bbatt, (int32)b->rfatt, i, q, (uint32)b->lo_f0, (uint32)b->lo_f1,
                       (uint32)b->lo_pga, (uint32)b->lo_lna, (uint32)b->lo_trsw);
}

/* ---- G PHY init ------------------------------------------------------------ */

void bcm_gphy_init(struct bcm *b)
{
    b6_init(b);
    if (b->gmode) aphy_init_g(b);
    phy_wr(b, 0x814, 0);
    phy_wr(b, 0x815, 0);
    if (b->phy_rev == 2) {
        phy_wr(b, 0x811, 0);
        phy_wr(b, 0x15, 0xC0);
    }
    if (b->phy_rev >= 6) {
        phy_wr(b, 0x811, 0x400);
        phy_wr(b, 0x15, 0xC0);
    }
    if (b->gmode) {
        uint16 arev = phy_rd(b, 0x400) & 0xFF;
        if (arev == 3) {
            phy_wr(b, 0x4C2, 0x1816);
            phy_wr(b, 0x4C3, 0x8606);
        } else if (arev == 4 || arev == 5) {
            phy_wr(b, 0x4C2, 0x1816);
            phy_wr(b, 0x4C3, 0x8006);
            phy_maskset(b, 0x4CC, 0x00FF, 0x1F00);
        }
        if (b->log) b->log("G PHY: internal A PHY revision %ld\n", (uint32)arev);
    }
    if (b->phy_rev >= 2 && b->gmode) phy_wr(b, 0x47E, 0x78);
    if (b->radio_rev == 8) {
        phy_or(b, 0x801, 0x80);
        phy_or(b, 0x43E, 0x4);
    }
    if (b->gmode) loopback_gain(b);
    if (b->radio_rev != 8) {
        if (b->rcc == 0xFFFF) b->rcc = radio2050_calibrate(b);
        rad_wr(b, 0x78, b->rcc);
    }
    b->lo_ctl = 0;
    if (b->radio_rev != 8) rad_and(b, 0x52, 0xFFF0);   /* TXCTL2 = 0 */
    if (b->gmode) lo_measure_g(b);
    if (b->gmode) {
        phy_wr(b, 0x810, b->lo_ctl);
        phy_wr(b, 0x80F, 0x8078);
    }
    if (!(b->boardflags & BFL_RSSI)) {
        uint16 i;
        for (i = 0; i < 64; i++) {      /* hardware NRSSI table: subtract the delta (0 for now) */
            int16 v;
            phy_wr(b, 0x803, i);
            v = phy_rd(b, 0x804) & 0x3F;
            phy_wr(b, 0x803, i);
            phy_wr(b, 0x804, v);
        }
        nrssi_threshold_g(b);
    } else if (b->gmode || b->phy_rev >= 2) {
        if (!b->nrssi_valid) nrssi_slope_g(b);
        else nrssi_threshold_g(b);
    }
    if (b->radio_rev == 8) phy_wr(b, 0x805, 0x3230);
    init_power_control(b);
    if (b->chipid == 0x4306 && b->chippkg == 2) {
        phy_and(b, 0x429, 0xBFFF);
        phy_and(b, 0x4C3, 0x7FFF);
    }
}
