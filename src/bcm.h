/*
 * AirPort Extreme (Broadcom BCM43xx, SSB bus, G PHY + 2050 radio) for AmigaOS 4.1.
 * Shared definitions for the driver modules and test tools.
 *
 * Written from the public bcm-v4 / bcm-specs hardware specifications only.
 */
#ifndef BCM_H
#define BCM_H

#include <exec/exec.h>
#include <expansion/pci.h>
#include <devices/timer.h>
#include <proto/timer.h>
#include <proto/expansion.h>

/* PCI config space */
#define BCM_BAR0_WIN        0x80
#define BCM_GPIO_IN         0xB0
#define SSB_ENUM_BASE       0x18000000

/* Backplane registers (every core) */
#define SSB_IMSTATE         0xF90
#define SSB_TMSLOW          0xF98
#define SSB_TMSHIGH         0xF9C
#define SSB_IDLOW           0xFF8
#define SSB_IDHIGH          0xFFC
#define TMSL_RESET          0x00000001
#define TMSL_CLOCK          0x00010000
#define TMSL_FGC            0x00020000
#define TMSH_SERR           0x00000001
#define TMSH_BUSY           0x00000004
#define IMS_IBE             0x00020000
#define IMS_TO              0x00040000

/* 802.11 core flags (TM State Low) */
#define D11_GMODE           0x20000000
#define D11_MACPHYCLK       0x00100000
#define D11_PHYRESET        0x00080000
#define D11_PHYCLK          0x00040000

/* ChipCommon */
#define CC_CHIPID           0x000
#define CC_CAPS             0x004
#define CC_GPIOCTL          0x06C

/* 802.11 core registers */
#define D11_DMA_RX0_CTL     0x210   /* 32-bit DMA layout (core rev < 11), RX channel 0 */
#define D11_DMA_RX0_RING    0x214
#define D11_DMA_RX0_INDEX   0x218
#define D11_DMA_RX0_STATUS  0x21C
#define D11_MACCTL          0x120
#define D11_MACCMD          0x124
#define D11_INTR            0x128
#define D11_INTRMASK        0x12C
#define D11_TPL_CTL         0x130
#define D11_TPL_DATA        0x134
#define D11_OBJCTL          0x160
#define D11_OBJDATA         0x164
#define D11_OBJDATAHI       0x166
#define D11_PIO_TX1_CTL     0x310   /* 2-byte PIO TX queue 1 (data FIFO) */
#define D11_PIO_TX1_DATA    0x312
#define D11_PIO_TX1_BUFSZ   0x314
#define D11_TXSTAT0         0x170
#define D11_TXSTAT1         0x174
#define D11_PIO_RX0_CTL     0x308
#define D11_PIO_RX0_DATA    0x30A
#define D11_PHYVER          0x3E0
#define D11_PHY_ACTIVE      0x3E6
#define D11_CHANNEL         0x3F0
#define D11_RADIO_CTL       0x3F6
#define D11_RADIO_HI        0x3F8
#define D11_RADIO_LO        0x3FA
#define D11_PHY_CTL         0x3FC
#define D11_PHY_DATA        0x3FE
#define D11_MACFILTER_CTL   0x420
#define D11_MACFILTER_DATA  0x422
#define D11_GPIO_MASK       0x49E

#define MACCTL_ENABLED      0x00000001
#define MACCTL_PSM_RUN      0x00000002
#define MACCTL_PSM_JMP0     0x00000004
#define MACCTL_IHR          0x00000400
#define MACCTL_GPOUTSEL     0x0000C000
#define MACCTL_INFRA        0x00020000
#define MACCTL_AP           0x00040000
#define MACCTL_BEACPROMISC  0x00100000
#define MACCTL_KEEP_BAD     0x00800000
#define MACCTL_PROMISC      0x01000000
#define MACCTL_HWPS         0x02000000
#define MACCTL_AWAKE        0x04000000
#define MACCTL_DISCARD_PMQ  0x40000000
#define MACCTL_AWAKE        0x04000000
#define INTR_MAC_SUSPENDED  0x00000001

#define OBJ_UCODE           0x00000000
#define OBJ_SHM             0x00010000
#define OBJ_80211           0x00020000
#define OBJ_IHR             0x00030000
#define OBJ_AUTOINC_W       0x01000000
#define OBJ_AUTOINC_R       0x02000000

/* Shared memory (byte offsets) */
#define SHM_UCODEREV        0x0000
#define SHM_SLOTTIME        0x0010
#define SHM_COREREV         0x0016
#define SHM_ACKCTS_PHYCTL   0x0022
#define SHM_RXPADOFF        0x0034
#define SHM_PHYVER          0x0050
#define SHM_PHYTYPE         0x0052
#define SHM_BEACON_PHYCTL   0x0054
#define SHM_ANTSWAP         0x005C
#define SHM_HF_LO           0x005E
#define SHM_HF_MI           0x0060
#define SHM_HF_HI           0x0062
#define SHM_RADIO_ATT       0x0064
#define SHM_PRMAXTIME       0x0074
#define SHM_CHANNEL         0x00A0
#define SHM_PRPHYCTL        0x0188

/* Host flags (v4 microcode) */
#define HF_SYMW             0x00000002
#define HF_CCKBOOST         0x00000008
#define HF_GDCW             0x00000020
#define HF_OFDMPABOOST      0x00000040
#define HF_ACPR             0x00000080
#define HF_SYNTHPUWAR       0x00040000
#define HF_PCISCW           0x00080000

/* Board flags (SPROM) */
#define BFL_BTCOEXIST       0x0001
#define BFL_PACTRL          0x0002
#define BFL_RSSI            0x0008
#define BFL_XTAL            0x0020
#define BFL_FEM             0x0800
#define BFL_EXTLNA          0x1000

/* PHY types */
#define PHYTYPE_A           0
#define PHYTYPE_B           1
#define PHYTYPE_G           2

#define BCM_RXD_N        64            /* RX descriptors (and 2K buffers) */
#define BCM_RXBUF_SZ     2048
#define BCM_RX_FRAMEOFF  30            /* RX header goes in front of the frame */

struct bcm {
    struct PCIDevice *pci;
    volatile uint8 *regs;
    struct TimerIFace *ITimer;
    void VARARGS68K (*log)(const char *fmt, ...);

    uint32 d11core, cccore, pcicore;    /* backplane core indices */
    uint32 corerev, ccrev, pcirev;
    uint32 chipid, chiprev, chippkg, cccaps;

    /* SPROM */
    uint16 sprom[64];
    uint16 boardvendor, boardtype, boardrev, boardflags;
    uint8 mac[6];
    int16 pa0b[3];
    uint8 idle_tssi;
    uint8 maxpwr_bg;
    int8 antgain_bg;

    /* PHY / radio */
    uint8 phy_type, phy_rev, analog;
    uint16 radio_ver;
    uint8 radio_rev;
    uint16 radio_manuf;
    BOOL gmode;                         /* "PHY connected": G PHY with its A part on */
    uint32 phy_writes;                  /* writes since the last read (write limit) */

    /* TX power state */
    uint16 bbatt, rfatt, txctl1, txctl2;
    uint16 lo_ctl;                      /* current LO control pair (0 until measured) */

    /* Calibration results */
    uint16 rcc;                         /* 2050 radio core calibration, 0xFFFF = not done */
    int16 lb_maxgain, lb_trsw;          /* loopback gain results (hdB) */
    BOOL lb_valid;
    int8 lo_i, lo_q;                    /* measured LO control pair */
    uint16 lo_f0, lo_f1;                /* feedthrough at 0,0 and at the result */
    uint16 lo_pga, lo_lna, lo_trsw;     /* last gain values used for measuring */
    BOOL aci;
    BOOL radio_parked;                  /* radio off while idle (bcm_radio_park) */
    uint16 park811, park812;            /* PHY 0x811/0x812 before parking */                           /* adjacent channel interference mitigation on */
    uint16 aci_save[24];
    int16 nrssi[2];
    int32 nrssislope;
    BOOL nrssi_valid;
    uint16 pctl_reg;                    /* saved power control register (PHY 0x29) */
    BOOL pctl_saved;

    uint32 hostflags;
    uint8 channel;

    /* transmit */
    uint8 tx_ant;               /* PHY TX control word antenna field (3 = auto) */
    uint16 rate_field;          /* test override for TX header 0x12 (0 = normal) */
    uint8 pio_plain;            /* test: v3-style bare PIO command writes */
    uint16 txhdr_pad;           /* test: extra bytes between TX header and PLCP */

    /* dummy transmission diagnostics */
    uint32 dummy_us, dummy_n;
    uint16 dummy_txst;

    /* PCI / bring-up state (bcm_init.c) */
    uint16 old_cmd;
    uint32 old_win;
    BOOL pci_locked, pci_touched, core_on;
    BOOL up;

    /* DMA receive (spec 802.11/DMA): set up by the caller before bcm_chip_up */
    BOOL rx_dma;
    BOOL rx_high;                       /* some DMA memory above 1 GB: needs address extension */
    uint32 *rxd;                        /* descriptor ring (little endian control, address) */
    uint32 rxd_phys;
    uint8 *rxb[BCM_RXD_N];
    uint32 rxb_phys[BCM_RXD_N];
    uint32 rx_cur, rx_skip, rx_span, rx_dmaerr;
};

/* firmware files (.fw from b43-fwcutter: 8-byte header + data) */
struct bcm_fw { uint8 *buf; uint32 size, len; };
struct bcm_fwset { struct bcm_fw ucode, pcm, iv, bsiv; };

/* ---- register access ---------------------------------------------------- */
static inline uint32 bcm_rd32(struct bcm *b, uint32 off)
{
    uint32 v;
    __asm__ volatile ("lwbrx %0,%1,%2; eieio" : "=r"(v) : "b"(b->regs), "r"(off) : "memory");
    return v;
}
static inline uint16 bcm_rd16(struct bcm *b, uint32 off)
{
    uint16 v;
    __asm__ volatile ("lhbrx %0,%1,%2; eieio" : "=r"(v) : "b"(b->regs), "r"(off) : "memory");
    return v;
}
static inline void bcm_wr32(struct bcm *b, uint32 off, uint32 v)
{
    __asm__ volatile ("stwbrx %0,%1,%2; eieio" : : "r"(v), "b"(b->regs), "r"(off) : "memory");
}
static inline void bcm_wr16(struct bcm *b, uint32 off, uint16 v)
{
    __asm__ volatile ("sthbrx %0,%1,%2; eieio" : : "r"(v), "b"(b->regs), "r"(off) : "memory");
}
static inline void bcm_udelay(struct bcm *b, uint32 us) { b->ITimer->MicroDelay(us); }

/* bcm_hw.c */
BOOL bcm_map_core(struct bcm *b, uint32 idx);
void bcm_core_disable(struct bcm *b, uint32 flags);
void bcm_core_enable(struct bcm *b, uint32 flags);
BOOL bcm_attach(struct bcm *b);         /* find cores, read SPROM; maps the 802.11 core */
uint16 bcm_shm_read16(struct bcm *b, uint32 routing, uint32 off);
uint32 bcm_shm_read32(struct bcm *b, uint32 routing, uint32 off);
void bcm_shm_write16(struct bcm *b, uint32 routing, uint32 off, uint16 v);
void bcm_shm_write32(struct bcm *b, uint32 routing, uint32 off, uint32 v);
#define shm_rd16(b, o)      bcm_shm_read16((b), OBJ_SHM, (o))
#define shm_wr16(b, o, v)   bcm_shm_write16((b), OBJ_SHM, (o), (v))
uint16 bcm_phy_read(struct bcm *b, uint16 reg);
void bcm_phy_write(struct bcm *b, uint16 reg, uint16 v);
#define phy_rd(b, r)        bcm_phy_read((b), (r))
#define phy_wr(b, r, v)     bcm_phy_write((b), (r), (v))
#define phy_and(b, r, m)    phy_wr((b), (r), phy_rd((b), (r)) & (m))
#define phy_or(b, r, s)     phy_wr((b), (r), phy_rd((b), (r)) | (s))
#define phy_maskset(b, r, m, s) phy_wr((b), (r), (phy_rd((b), (r)) & (m)) | (s))
uint16 bcm_radio_read(struct bcm *b, uint16 reg);
void bcm_radio_write(struct bcm *b, uint16 reg, uint16 v);
#define rad_rd(b, r)        bcm_radio_read((b), (r))
#define rad_wr(b, r, v)     bcm_radio_write((b), (r), (v))
#define rad_and(b, r, m)    rad_wr((b), (r), rad_rd((b), (r)) & (m))
#define rad_or(b, r, s)     rad_wr((b), (r), rad_rd((b), (r)) | (s))
#define rad_maskset(b, r, m, s) rad_wr((b), (r), (rad_rd((b), (r)) & (m)) | (s))
void bcm_ilt_write(struct bcm *b, uint16 off, uint16 v);
uint16 bcm_ilt_read(struct bcm *b, uint16 off);
void bcm_tpl_write(struct bcm *b, uint32 off, const uint8 *data, uint32 len);
void bcm_hf_write(struct bcm *b, uint32 hf);
BOOL bcm_upload_fw(struct bcm *b, const uint8 *ucode, uint32 ulen, const uint8 *pcm, uint32 plen);
BOOL bcm_upload_initvals(struct bcm *b, const uint8 *iv, uint32 count, uint32 len);
void bcm_gpio_init(struct bcm *b);
void bcm_mac_enable(struct bcm *b);
void bcm_mac_suspend(struct bcm *b);
void bcm_set_macfilter(struct bcm *b, uint16 idx, const uint8 *mac);
void bcm_dummy_tx(struct bcm *b);

/* transmit (bcm_hw.c) */
#define TXHDR_LEN           0x70    /* TX header on fw 666: spec rev-410 layout (0x68) + 8 bytes, found by sweep */
#define RATE_CCK_1M         2       /* microcode rate values, 500 kbit/s units */
#define RATE_CCK_2M         4
#define RATE_OFDM_6M        12
struct bcm_txstat { uint16 status, cookie, seq, phystat; };
uint32 bcm_build_tx(struct bcm *b, uint8 *out, const uint8 *frame, uint32 len, uint32 rate, uint16 cookie);
uint32 bcm_build_tx2(struct bcm *b, uint8 *out, const uint8 *frame, uint32 len, uint32 rate, uint32 fbrate, uint16 cookie);
int32 bcm_pio_tx(struct bcm *b, const uint8 *buf, uint32 len);
BOOL bcm_txstatus(struct bcm *b, struct bcm_txstat *st);

/* bcm_gphy.c */
void bcm_set_channel(struct bcm *b, uint8 ch, BOOL synthpu);
void bcm_radio_on(struct bcm *b);
void bcm_radio_off(struct bcm *b);
void bcm_radio_park(struct bcm *b, BOOL off);
void bcm_set_txpower(struct bcm *b, uint16 bb, uint16 rf, uint16 txctl1);
void bcm_gphy_init(struct bcm *b);
void bcm_set_antenna_div(struct bcm *b, uint16 div);
void bcm_gphy_aci(struct bcm *b, BOOL on);
void bcm_set_tx_antenna(struct bcm *b, uint16 ant);

/* bcm_init.c: bring-up shared by the device and the test tools.
   Needs IExec, IDOS and IPCI set up by the caller; logs through b->log. */
BOOL bcm_load_fwset(struct bcm *b, CONST_STRPTR dir, struct bcm_fwset *fs);
void bcm_free_fwset(struct bcm_fwset *fs);
BOOL bcm_pci_open(struct bcm *b);       /* find, lock, enable decode, attach */
void bcm_pci_close(struct bcm *b);      /* restore window/command, unlock */
BOOL bcm_chip_up(struct bcm *b, struct bcm_fwset *fs, uint32 hf_extra);  /* ends with the MAC enabled */
void bcm_chip_down(struct bcm *b);      /* radio off, PSM stopped, core in reset */
#define RXHDR_WORDS 12                  /* PIO RX header on fw 666 (len word + 11) */
int32 bcm_pio_rx(struct bcm *b, uint16 *hdr, uint8 *frame, uint32 max);   /* -1 none, <-1 error */
int32 bcm_dma_rx(struct bcm *b, uint16 *hdr, uint8 *frame, uint32 max);   /* same, DMA ring */
BOOL bcm_dma_rx_start(struct bcm *b);
void bcm_dma_rx_stop(struct bcm *b);

static inline uint16 bcm_chan_freq(uint8 ch) { return ch == 14 ? 2484 : 2407 + 5 * ch; }

#endif
