/*
 * airport.device - SANA-II driver for the AirPort Extreme card (Broadcom
 * BCM4306, G PHY + 2050 radio) in G4 Macs, for AmigaOS 4.1.
 *
 * The card is run as a "hard-MAC" style SANA-II wireless device: the driver
 * scans, authenticates (open system) and associates itself, converts between
 * Ethernet and 802.11 frames and does CCMP and TKIP in software. WPA/WPA2 key
 * negotiation is left to WirelessManager, which talks to the driver through
 * the SANA-II wireless commands and sends/receives EAPOL frames (packet type
 * 0x888E) through CMD_WRITE/CMD_READ.
 *
 * Hardware programming comes from the public bcm-v4 / bcm-specs
 * specifications and tests on the Mac mini G4. Broadcom's firmware (ucode5,
 * pcm5, b0g0initvals5, b0g0bsinitvals5 as .fw files from b43-fwcutter) is
 * not included and is loaded from DEVS:Firmware/b43.
 *
 * Environment variables (all optional, read when the unit opens):
 *   AIRPORT_DEBUG=1           write a log (RAM:airport.log unless AIRPORT_LOG is set)
 *   AIRPORT_LOG=<file>        log file
 *   AIRPORT_FIRMWARE=<dir>    firmware directory (default DEVS:Firmware/b43)
 *   AIRPORT_SSID=<name>       join this network without WirelessManager (testing)
 *   AIRPORT_RATE=<n>          fixed data rate in 500 kbit/s units (default: rate control)
 *   AIRPORT_IEFMT=<n>         S2INFO_InfoElements format, see ie_blob()
 *   AIRPORT_NOLO=1            skip the LO calibration (test)
 *   AIRPORT_GMODE=0           offer only the CCK rates when associating (default: 802.11g)
 *   AIRPORT_ACI=0             no adjacent channel interference mitigation (default on;
 *                             also switchable at run time)
 *   AIRPORT_MAXRATE=<n>       advertise OFDM rates only up to n (500 kbit/s units)
 *   AIRPORT_PIO=1             receive by PIO instead of DMA (default DMA)
 *   AIRPORT_DMAHIGH=1         test: put the RX DMA memory above 1 GB
 *   AIRPORT_ACKMAP=0          keep the microcode's ACK rate maps (test)
 *   AIRPORT_GAINFIX=1         spec TR bits around the gain dummy TX (measured worse)
 *   AIRPORT_TRACE=1           log a line per received frame for us (2000 lines)
 *   AIRPORT_TXPWR, AIRPORT_LO, AIRPORT_KEEPBAD, AIRPORT_ANT: test knobs, see runtime_knobs()
 */

#include <exec/exec.h>
#include <exec/devices.h>
#include <exec/errors.h>
#include <exec/resident.h>
#include <exec/interrupts.h>
#include <exec/exectags.h>
#include <exec/interfaces.h>
#include <exec/emulation.h>
#include <devices/sana2.h>
#include <devices/newstyle.h>
#include <devices/timer.h>
#include <dos/dos.h>
#include <dos/dostags.h>
#include <dos/var.h>
#include <expansion/pci.h>
#include <proto/exec.h>
#include <proto/dos.h>
#include <proto/expansion.h>
#include <proto/timer.h>
#include <stdarg.h>
#include <stddef.h>

#include "bcm.h"
#include "wlan_crypto.h"
#include "sana2wireless.h"

#define DEVNAME   "airport.device"
#define VERSION   0
#define REVISION  48
#define VSTRING   "airport.device 0.48 (17.12.2026)"

#define ETH_HLEN       14
#define ETH_MTU        1500
#define ETH_MAXFRAME   (ETH_HLEN + ETH_MTU)
#define MAX_BSS        64
#define MAX_IES        400
#define TICK_MS        10
#define SCAN_DWELL_MS  110
#define JOIN_TIMEOUT   300
#define BEACON_LOSS_MS 10000
#define TX_SLOTS       64
#define RC_MAX         12
#define RC_NONE        0xFF
#define TX_MAX_OUT     8

int32 _start(void) { return -1; }

/* ---------------------------------------------------------------------- */

struct Opener
{
    struct MinNode node;
    struct MinList read_list;
    struct MinList orphan_list;
    struct MinList event_list;
    struct MinList mgmt_list;
    APTR rx_copy, tx_copy;
    BOOL prom;
};

struct bss
{
    uint8 bssid[6];
    uint8 ssid[33];
    uint8 ssid_len;
    uint8 channel;
    uint16 cap, bint;
    int32 jssi;
    uint32 seen;                    /* ms */
    uint16 ies_len;
    uint8 ies[MAX_IES];
};

struct wkey
{
    BOOL set;
    uint8 type;
    struct aes128 aes;
    struct tkip tkip;
    uint64 rx_pn;
};

enum { J_IDLE, J_SCAN, J_AUTH, J_ASSOC, J_RUN };

struct AUnit
{
    struct Unit u;
    struct SignalSemaphore lock;
    struct MinList openers;
    struct MinList pending_writes;
    struct MinList scan_reqs;

    struct Task *task;
    struct MsgPort *port;
    struct Task *parent;
    int8 parent_sig;
    BOOL init_ok;
    volatile BOOL stop;

    struct bcm hw;
    struct bcm_fwset fw;
    struct Library *expbase;
    struct TimerIFace *ITimer;

    /* interrupt */
    struct Interrupt irq;
    ULONG irq_num;
    BOOL irq_installed;
    int8 irq_sig;
    volatile uint32 irq_reason, irq_dma;
    volatile uint32 irq_count;

    /* timer */
    struct MsgPort *tport;
    struct TimeRequest *treq, *dreq;      /* dreq: MicroDelay/GetUpTime base */
    BOOL timer_open, dtimer_open, timer_busy;
    uint32 now;                           /* ms since unit start */
    uint32 tick_ms;

    /* SANA-II state */
    uint8 cur_addr[6];
    BOOL configured, online;
    struct Sana2DeviceStats stats;

    /* 802.11 */
    struct bss *bsstab;
    APTR dma_mem;                       /* RX descriptor ring + buffers */
    uint32 nbss;
    BOOL scanning;
    uint32 scan_idx, scan_next, scan_start;
    uint8 scan_ssid[33], scan_ssid_len;
    uint32 scan_count;

    BOOL want;                            /* options set: join when online */
    uint8 want_ssid[33], want_ssid_len, want_bssid[6];
    BOOL want_bssid_set;
    uint8 wpa_ie[64], wpa_ie_len;
    uint32 want_enc;
    int jstate;
    uint32 jdeadline, jtries, jretry_at;
    struct bss cur;
    uint16 aid;
    uint32 last_beacon;
    int32 cur_jssi;
    uint16 last_seq;

    struct wkey ptk, gtk[4];
    uint64 tx_pn;
    uint32 mic_fail_at, tkip_hold_until;    /* TKIP countermeasures (ms) */
    /* link checks while associated: the AP's beacon timestamp and security
       IEs (a restarted or reconfigured AP has forgotten us without saying so) */
    uint64 run_tsf;
    uint32 run_sec;
    BOOL run_tsf_known, run_sec_known;
    BOOL mic_failed, tkip_hold;

    /* transmit accounting (PIO queue 1) */
    uint16 cookie;
    uint16 slot_len[TX_SLOTS];
    uint8 slot_kind[TX_SLOTS];
    uint32 out_bytes, out_frames, out_since;
    uint32 data_rate, data_fbrate;
    BOOL rc_fixed;                   /* AIRPORT_RATE given: no rate control */
    uint8 rc_n, rc_rate[RC_MAX], rc_best, rc_fb, rc_count, tx_ri, tx_fi;
    uint16 rc_prob[RC_MAX];          /* EWMA success per attempt, 0..1024 */
    uint32 rc_att[RC_MAX], rc_ok[RC_MAX], rc_tatt[RC_MAX], rc_tok[RC_MAX], rc_tt[RC_MAX], rc_last, rc_lfsr;
    uint8 slot_ri[TX_SLOTS], slot_fi[TX_SLOTS];
    uint32 tx_ok, tx_noack;
    uint8 gmode, bssid_set[6];
    uint32 tt_left, tt_total, tt_tries, tt_stamp; BOOL tt_active;
    uint32 beac_on, beac_force, bssid_idx, last_alive, d_seen_r, d_seen_d;
    uint32 d_beacons, d_tim, last_null, d_nulls; int32 d_awake; uint32 d_promisc, d_trace, d_tracen;
    uint32 d_us_small, d_us_big, d_us_rate[16], d_maxlen, d_keepbad;
    /* profile, PPC time base ticks: rx PIO (all / big frames), CCMP, deliver, tx PIO, busy */
    uint32 pf_pio, pf_pion, pf_piob, pf_piobn, pf_dec, pf_decn, pf_del, pf_deln, pf_enc, pf_encn,
           pf_txp, pf_txpn, pf_busy, pf_wakes, pf_t0, pf_rxp, pf_drain, pf_disp;
    uint32 d_good_rate[13], d_bad_rate[13], d_short_pre;
    /* AIRPORT_KEEPBAD: corrupt copy of a frame to us, diffed against its good retry */
    uint8 eb_buf[1600]; uint16 eb_len, eb_seq, eb_h3; uint8 eb_plcp; BOOL eb_valid;
    uint32 eb_pairs, eb_unmatched, eb_bins[16], eb_bits;
    uint32 d_rx, d_rxbig, d_dup, d_tx, d_txbig, d_txbig_ok, d_txbig_noack, d_lastst, d_rxfrm, d_rxbadhdr;

    uint8 iefmt;
    uint8 rxbuf[2400], txframe[2400], txbuf[2600], ethbuf[1600];
    uint16 rxhdr[RXHDR_WORDS];
};

struct ABase
{
    struct Device dev;
    BPTR seglist;
    struct SignalSemaphore lock;
};

struct ExecIFace *IExec;
struct DOSIFace *IDOS;
struct PCIIFace *IPCI;
struct MMUIFace *IMMU;
struct Library *DOSBase;
static struct ABase *abase;
static struct AUnit *aunit;
static BPTR logfh;

/* ---------------------------------------------------------------------- */
/* Helpers (no C library)                                                 */

void *memset(void *d, int c, size_t n)
{
    uint8 *p = d;
    while (n--) *p++ = (uint8)c;
    return d;
}

void *memcpy(void *d, const void *s, size_t n)
{
    uint8 *p = d;
    const uint8 *q = s;
    while (n--) *p++ = *q++;
    return d;
}

int memcmp(const void *a, const void *b, size_t n)
{
    const uint8 *p = a, *q = b;
    for (; n; n--, p++, q++) if (*p != *q) return *p - *q;
    return 0;
}

static uint32 slen(const char *s) { uint32 n = 0; while (s[n]) n++; return n; }

static void new_list(struct MinList *l)
{
    l->mlh_Head = (struct MinNode *)&l->mlh_Tail;
    l->mlh_Tail = NULL;
    l->mlh_TailPred = (struct MinNode *)&l->mlh_Head;
}

#define LIST_EMPTY(l)  ((l)->mlh_TailPred == (struct MinNode *)(l))
#define FOR_LIST(l, n, nx) for ((n) = (APTR)(l)->mlh_Head; ((nx) = (APTR)((struct MinNode *)(n))->mln_Succ); (n) = (nx))

static inline uint32 tb(void) { uint32 v; __asm__ volatile ("mftb %0" : "=r"(v)); return v; }

static void VARARGS68K logv(const char *fmt, ...)
{
    va_list ap;
    if (!logfh) return;
    va_startlinear(ap, fmt);
    IDOS->VFPrintf(logfh, fmt, va_getlinearva(ap, CONST_APTR));
    va_end(ap);
    IDOS->FFlush(logfh);
}
#define LOG(...) logv(__VA_ARGS__)

static void log_hex(const char *what, const uint8 *p, uint32 n)
{
    uint32 i;
    if (!logfh) return;
    LOG("%s (%ld):", what, n);
    for (i = 0; i < n && i < 64; i++) LOG(" %02lx", (uint32)p[i]);
    LOG("%s\n", n > 64 ? (STRPTR)" ..." : (STRPTR)"");
}

static uint32 parse_num(const char *s)
{
    uint32 v = 0;
    while (*s >= '0' && *s <= '9') v = v * 10 + (uint32)(*s++ - '0');
    return v;
}

/* "a,b,c" or "a b c", signed; returns how many numbers were read */
static int parse_list(const char *s, int32 *v, int n)
{
    int i = 0;
    while (*s && i < n)
    {
        BOOL neg = FALSE, any = FALSE;
        int32 x = 0;
        while (*s == ' ' || *s == ',') s++;
        if (*s == '-') { neg = TRUE; s++; }
        while (*s >= '0' && *s <= '9') { x = x * 10 + (*s++ - '0'); any = TRUE; }
        if (!any) break;
        v[i++] = neg ? -x : x;
    }
    return i;
}

static BOOL get_env(const char *name, char *buf, int32 size)
{
    return IDOS && IDOS->GetVar(name, buf, size, GVF_GLOBAL_ONLY) > 0;
}

static BOOL is_zero(const uint8 *a) { return !(a[0] | a[1] | a[2] | a[3] | a[4] | a[5]); }
static BOOL is_group(const uint8 *a) { return a[0] & 1; }

/* a pointer we may read (logging of caller data) */
static BOOL readable(CONST_APTR p) { return p && IExec->TypeOfMem((APTR)p) != 0; }

static uint32 now_ms(struct AUnit *u)
{
    struct TimeVal tv;
    u->ITimer->GetUpTime(&tv);
    return tv.Seconds * 1000 + tv.Microseconds / 1000;
}

static int32 jssi_dbm(int32 jssi) { return (jssi * 6) / 5 - 116; }    /* rough */

/* ---------------------------------------------------------------------- */
/* Interrupt                                                              */

#define IRQ_MASK  (0x00008000 | 0x20000000 | 0x00000800 | 0x00000200 | 0x00002000)

static int32 irq_handler(struct ExceptionContext *ctx, struct ExecBase *sysbase, struct AUnit *u)
{
    struct bcm *b = &u->hw;
    uint32 r, d;
    (void)ctx; (void)sysbase;
    if (!b->up) return 0;
    r = bcm_rd32(b, D11_INTR);
    if (r == 0xFFFFFFFF) return 0;
    r &= bcm_rd32(b, D11_INTRMASK);
    d = bcm_rd32(b, 0x20) & bcm_rd32(b, 0x24);
    if (!r && !d) return 0;
    if (r) bcm_wr32(b, D11_INTR, r);
    if (d) bcm_wr32(b, 0x20, d);
    u->irq_reason |= r;
    u->d_seen_r |= r; u->d_seen_d |= d;
    u->irq_dma |= d;
    u->irq_count++;
    IExec->Signal(u->task, 1UL << u->irq_sig);
    return 1;
}

/* ---------------------------------------------------------------------- */
/* SANA-II plumbing                                                       */

static void reply(struct IOSana2Req *req, BYTE err, ULONG wire)
{
    req->ios2_Req.io_Error = err;
    req->ios2_WireError = wire;
    IExec->ReplyMsg(&req->ios2_Req.io_Message);
}

static void fire_event(struct AUnit *u, ULONG ev)
{
    struct Opener *o, *onx;
    struct IOSana2Req *r, *rnx;
    FOR_LIST(&u->openers, o, onx)
        FOR_LIST(&o->event_list, r, rnx)
            if (r->ios2_WireError & ev)
            {
                IExec->Remove((struct Node *)r);
                reply(r, 0, ev);
            }
}

typedef BOOL (*native_copy_fn)(APTR to, APTR from, ULONG n);

/* SANA-II buffer functions are 68k unless proven native (see gmac.device) */
static BOOL buf_copy(APTR fn, APTR to, APTR from, ULONG n)
{
    if (IExec->IsNative(fn))
        return ((native_copy_fn)fn)(to, from, n) != 0;
    return IExec->EmulateTags(fn, ET_RegisterA0, to, ET_RegisterA1, from, ET_RegisterD0, n, TAG_DONE) != 0;
}

static void fill_read(struct Opener *o, struct IOSana2Req *r, uint8 *frame, uint32 len)
{
    uint16 type = (uint16)(frame[12] << 8 | frame[13]);
    BOOL raw = (r->ios2_Req.io_Flags & SANA2IOF_RAW) != 0;
    uint8 *data = raw ? frame : frame + ETH_HLEN;
    uint32 dlen = raw ? len : len - ETH_HLEN;
    BOOL bcast = (frame[0] & frame[1] & frame[2] & frame[3] & frame[4] & frame[5]) == 0xff;

    memset(r->ios2_DstAddr, 0, SANA2_MAX_ADDR_BYTES);
    memset(r->ios2_SrcAddr, 0, SANA2_MAX_ADDR_BYTES);
    memcpy(r->ios2_DstAddr, frame, 6);
    memcpy(r->ios2_SrcAddr, frame + 6, 6);
    r->ios2_PacketType = type;
    r->ios2_DataLength = dlen;
    r->ios2_Req.io_Flags &= ~(SANA2IOF_BCAST | SANA2IOF_MCAST);
    if (bcast) r->ios2_Req.io_Flags |= SANA2IOF_BCAST;
    else if (frame[0] & 1) r->ios2_Req.io_Flags |= SANA2IOF_MCAST;

    if (buf_copy(o->rx_copy, r->ios2_Data, data, dlen)) reply(r, 0, 0);
    else reply(r, S2ERR_NO_RESOURCES, S2WERR_BUFF_ERROR);
}

static void deliver(struct AUnit *u, uint8 *frame, uint32 len)
{
    uint16 type = (uint16)(frame[12] << 8 | frame[13]);
    struct Opener *o, *onx;
    struct IOSana2Req *r, *rnx;
    BOOL taken = FALSE;

    u->stats.PacketsReceived++;
    FOR_LIST(&u->openers, o, onx)
    {
        FOR_LIST(&o->read_list, r, rnx)
        {
            if (r->ios2_PacketType == type || (type <= ETH_MTU && r->ios2_PacketType <= ETH_MTU))
            {
                IExec->Remove((struct Node *)r);
                fill_read(o, r, frame, len);
                taken = TRUE;
                break;
            }
        }
    }
    if (!taken)
    {
        u->stats.UnknownTypesReceived++;
        FOR_LIST(&u->openers, o, onx)
            if (!LIST_EMPTY(&o->orphan_list))
            {
                r = (struct IOSana2Req *)o->orphan_list.mlh_Head;
                IExec->Remove((struct Node *)r);
                fill_read(o, r, frame, len);
                break;
            }
    }
}

static void fail_all_io(struct AUnit *u, BYTE err, ULONG wire)
{
    struct Opener *o, *onx;
    struct IOSana2Req *r, *rnx;
    FOR_LIST(&u->openers, o, onx)
    {
        FOR_LIST(&o->read_list, r, rnx) { IExec->Remove((struct Node *)r); reply(r, err, wire); }
        FOR_LIST(&o->orphan_list, r, rnx) { IExec->Remove((struct Node *)r); reply(r, err, wire); }
        FOR_LIST(&o->mgmt_list, r, rnx) { IExec->Remove((struct Node *)r); reply(r, err, wire); }
    }
    FOR_LIST(&u->pending_writes, r, rnx) { IExec->Remove((struct Node *)r); reply(r, err, wire); }
}

/* ---------------------------------------------------------------------- */
/* Transmit                                                               */

enum { TK_FREE, TK_MGMT, TK_DATA };

/* ---- TX rate control --------------------------------------------------
 * Per-rate success probability from the TX status (EWMA, updated every 100 ms),
 * primary = best expected throughput, fallback = most reliable slower rate.
 * One data frame in ten probes a faster rate (with the best rate as fallback).
 * The microcode tries the primary rate RC_FB_TRIES times, then the fallback. */

#define RC_FB_TRIES 3                /* SHM 0x44, set in chip_up */
static const uint8 rc_all[RC_MAX] = { 2, 4, 11, 12, 18, 22, 24, 36, 48, 72, 96, 108 };

static uint32 rc_airtime(uint32 rate)  /* us for a 1500-byte frame incl. ACK and contention */
{
    BOOL ofdm = rate != 2 && rate != 4 && rate != 11 && rate != 22;
    return (ofdm ? 170 : 870) + 24000 / rate;
}

/* Control response (ACK/CTS) rates: the microcode looks the received rate up in the
 * basic rate maps (SHM 0x1E0 OFDM, 0x220 CCK, indexed by the low 4 bits of the PLCP
 * rate/signal), which the initial values leave equal to the direct maps (0x1C0, 0x200),
 * i.e. a 54 Mbit/s frame was ACKed at 54 Mbit/s.  802.11: respond at the highest basic
 * rate <= the received rate of the same modulation, else the highest mandatory one. */
static void set_basic_maps(struct AUnit *u)
{
    static const uint8 ofdm_rate[16] = { 0,0,0,0,0,0,0,0, 96,48,24,12,108,72,36,18 };
    static const uint8 cck_rate[16]  = { 0,0,0,0,4,0,0,11,0,0,2,0,0,0,22,0 };
    struct bcm *b = &u->hw;
    BOOL basic[109];
    uint32 i, j;
    memset(basic, 0, sizeof(basic));
    basic[2] = basic[4] = basic[12] = basic[24] = basic[48] = TRUE;   /* mandatory: 1, 2, 6, 12, 24 */
    for (i = 0; i + 2 <= u->cur.ies_len; i += 2 + u->cur.ies[i + 1])
        if (u->cur.ies[i] == 1 || u->cur.ies[i] == 50)
            for (j = 0; j < u->cur.ies[i + 1] && i + 2 + j < u->cur.ies_len; j++)
            {
                uint8 r = u->cur.ies[i + 2 + j];
                if ((r & 0x80) && (r & 0x7F) <= 108) basic[r & 0x7F] = TRUE;
            }
    for (i = 0; i < 16; i++)
    {
        uint32 r = ofdm_rate[i], best = 0, bi = 0, k;
        if (r)
        {
            for (k = 0; k < 16; k++)
                if (ofdm_rate[k] && ofdm_rate[k] <= r && basic[ofdm_rate[k]] && ofdm_rate[k] > best) { best = ofdm_rate[k]; bi = k; }
            shm_wr16(b, 0x1E0 + i * 2, shm_rd16(b, 0x1C0 + bi * 2));
        }
        r = cck_rate[i]; best = 0; bi = 0;
        if (r)
        {
            for (k = 0; k < 16; k++)
                if (cck_rate[k] && cck_rate[k] <= r && basic[cck_rate[k]] && cck_rate[k] > best) { best = cck_rate[k]; bi = k; }
            shm_wr16(b, 0x220 + i * 2, shm_rd16(b, 0x200 + bi * 2));
        }
    }
    LOG("ACK rate maps: OFDM");
    for (i = 8; i < 16; i++) LOG(" %ld->%04lx", (uint32)ofdm_rate[i], (uint32)shm_rd16(b, 0x1E0 + i * 2));
    LOG(", CCK");
    for (i = 0; i < 16; i++) if (cck_rate[i]) LOG(" %ld->%04lx", (uint32)cck_rate[i], (uint32)shm_rd16(b, 0x220 + i * 2));
    LOG("\n");
}

static void rc_init(struct AUnit *u)
{
    uint32 i, j, n = 0, start = 0;
    BOOL have[RC_MAX];
    memset(have, 0, sizeof(have));
    for (i = 0; i + 2 <= u->cur.ies_len; i += 2 + u->cur.ies[i + 1])
        if (u->cur.ies[i] == 1 || u->cur.ies[i] == 50)
            for (j = 0; j < u->cur.ies[i + 1] && i + 2 + j < u->cur.ies_len; j++)
            {
                uint32 r = u->cur.ies[i + 2 + j] & 0x7F, k;
                for (k = 0; k < RC_MAX; k++) if (rc_all[k] == r) have[k] = TRUE;
            }
    for (i = 0; i < RC_MAX; i++)
    {
        uint32 r = rc_all[i];
        BOOL cck = r == 2 || r == 4 || r == 11 || r == 22;
        if (!have[i] || (!cck && !u->gmode)) continue;
        u->rc_rate[n] = r;
        u->rc_tt[n] = rc_airtime(r);
        u->rc_prob[n] = 0;
        u->rc_att[n] = u->rc_ok[n] = u->rc_tatt[n] = u->rc_tok[n] = 0;
        if (r <= 22) start = n;                     /* start at the fastest CCK rate */
        n++;
    }
    if (!n) { u->rc_rate[0] = 2; u->rc_tt[0] = rc_airtime(2); u->rc_prob[0] = 0; n = 1; }
    u->rc_n = n;
    u->rc_best = start;
    u->rc_fb = 0;
    u->rc_prob[start] = 900;                        /* a guess, replaced by the first measurement */
    u->rc_count = 0;
    u->rc_last = u->now;
    if (!u->rc_lfsr) u->rc_lfsr = 0xACE1u ^ u->now;
    LOG("rate control: %ld rates, start %ld\n", n, (uint32)u->rc_rate[start]);
}

static uint32 rc_tp(struct AUnit *u, uint32 i)
{
    if (u->rc_prob[i] < 100) return 0;              /* below ~10% is noise */
    return u->rc_prob[i] * 1000 / u->rc_tt[i];
}

static void rc_update(struct AUnit *u)
{
    uint32 i, best = 0, fb = 0, btp = 0;
    for (i = 0; i < u->rc_n; i++)
    {
        if (u->rc_att[i])
        {
            uint32 p = u->rc_ok[i] * 1024 / u->rc_att[i];
            /* first measurement replaces the guess; then 25% weight */
            u->rc_prob[i] = u->rc_tatt[i] == u->rc_att[i] ? p : (u->rc_prob[i] * 3 + p) / 4;
            u->rc_att[i] = u->rc_ok[i] = 0;
        }
        if (rc_tp(u, i) > btp) { btp = rc_tp(u, i); best = i; }
    }
    if (!btp) best = 0;                              /* nothing works: lowest rate */
    for (i = 0; i < best; i++)                       /* most reliable measured slower rate, else 1 Mbit/s */
        if (u->rc_prob[i] && u->rc_prob[i] >= u->rc_prob[fb]) fb = i;
    if (best != u->rc_best) LOG("rate control: %ld -> %ld (fallback %ld)\n", (uint32)u->rc_rate[u->rc_best],
                                (uint32)u->rc_rate[best], (uint32)u->rc_rate[fb]);
    u->rc_best = best;
    u->rc_fb = fb;
}

/* chooses u->tx_ri / u->tx_fi for the next data frame */
static void rc_pick(struct AUnit *u)
{
    if (u->rc_fixed || !u->rc_n) { u->tx_ri = u->tx_fi = RC_NONE; return; }
    if ((int32)(u->now - u->rc_last) >= 100) { rc_update(u); u->rc_last = u->now; }
    u->tx_ri = u->rc_best;
    u->tx_fi = u->rc_fb;
    if (++u->rc_count >= 10 && u->rc_best + 1 < u->rc_n)
    {
        uint32 faster = u->rc_n - 1 - u->rc_best;
        u->rc_count = 0;
        u->rc_lfsr = (u->rc_lfsr >> 1) ^ (-(u->rc_lfsr & 1) & 0xB400u);
        u->tx_ri = u->rc_best + 1 + u->rc_lfsr % faster;
        u->tx_fi = u->rc_best;
    }
}

static void rc_status(struct AUnit *u, uint32 ri, uint32 fi, uint32 tries, BOOL ack)
{
    if (ri >= u->rc_n) return;
    if (!tries) tries = 1;
    if (tries <= RC_FB_TRIES || fi >= u->rc_n)
    {
        u->rc_att[ri] += tries; u->rc_tatt[ri] += tries;
        if (ack) { u->rc_ok[ri]++; u->rc_tok[ri]++; }
    }
    else
    {
        u->rc_att[ri] += RC_FB_TRIES; u->rc_tatt[ri] += RC_FB_TRIES;
        u->rc_att[fi] += tries - RC_FB_TRIES; u->rc_tatt[fi] += tries - RC_FB_TRIES;
        if (ack) { u->rc_ok[fi]++; u->rc_tok[fi]++; }
    }
}

static void tx_status_drain(struct AUnit *u)
{
    struct bcm_txstat st;
    while (bcm_txstatus(&u->hw, &st))
    {
        uint32 s = st.cookie % TX_SLOTS;
        if (st.status & 0x0040) continue;           /* intermediate */
        if (u->slot_kind[s] != TK_FREE)
        {
            if (st.status & 2) u->last_alive = u->now;     /* the AP ACKed one of our frames */
            if (u->out_frames) u->out_frames--;
            u->out_bytes -= u->out_bytes >= u->slot_len[s] ? u->slot_len[s] : u->out_bytes;
            if (u->slot_kind[s] == TK_DATA)
            {
                rc_status(u, u->slot_ri[s], u->slot_fi[s], st.status >> 12, (st.status & 2) != 0);
                if (st.status & 2) u->tx_ok++;
                else u->tx_noack++;
                if (u->slot_len[s] > 1000)
                {
                    u->d_lastst = st.status;
                    if (st.status & 2) u->d_txbig_ok++; else u->d_txbig_noack++;
                    u->tt_tries += st.status >> 12;
                    if (u->tt_left == 0 && u->tt_active && u->d_txbig_ok + u->d_txbig_noack >= u->tt_total)
                    {
                        LOG("txtest done: rate %ld, %ld frames: ack %ld noack %ld, tries %ld (%ld.%02ld per frame)\n",
                            u->rc_fixed ? u->data_rate : (uint32)u->rc_rate[u->rc_best],
                            u->tt_total, u->d_txbig_ok, u->d_txbig_noack, u->tt_tries,
                            u->tt_tries / u->tt_total, (u->tt_tries % u->tt_total) * 100 / u->tt_total);
                        u->tt_active = FALSE;
                    }
                }
            }
            u->slot_kind[s] = TK_FREE;
        }
        u->out_since = u->now;
    }
    /* lost status: do not stall forever */
    if (u->out_frames && u->now - u->out_since > 500)
    {
        LOG("tx: %ld frames without status, resetting accounting\n", u->out_frames);
        u->out_frames = u->out_bytes = 0;
        memset(u->slot_kind, 0, sizeof(u->slot_kind));
        u->out_since = u->now;
    }
}

static BOOL tx_room(struct AUnit *u, uint32 len)
{
    uint32 room = bcm_rd16(&u->hw, D11_PIO_TX1_BUFSZ);
    if (u->out_frames >= TX_MAX_OUT) return FALSE;
    return u->out_bytes + TXHDR_LEN + 6 + len + 4 + 80 <= room;
}

/* frame: 802.11 MPDU without FCS. Returns FALSE when the queue is full. */
static BOOL tx_frame(struct AUnit *u, const uint8 *frame, uint32 len, uint32 rate, uint32 fbrate, int kind)
{
    uint32 total, s;
    uint16 cookie;
    if (!tx_room(u, len)) return FALSE;
    do { cookie = ++u->cookie; } while (cookie == 0xFFFF || cookie == 0);
    total = bcm_build_tx2(&u->hw, u->txbuf, frame, len, rate, fbrate, cookie);
    { uint32 t0 = tb(); int32 r = bcm_pio_tx(&u->hw, u->txbuf, total); u->pf_txp += tb() - t0; u->pf_txpn++; if (r < 0) return FALSE; }
    s = cookie % TX_SLOTS;
    u->slot_kind[s] = kind;
    u->slot_len[s] = total;
    u->slot_ri[s] = kind == TK_DATA ? u->tx_ri : RC_NONE;
    u->slot_fi[s] = kind == TK_DATA ? u->tx_fi : RC_NONE;
    if (kind == TK_DATA) { u->d_tx++; if (total > 1000) u->d_txbig++; }
    if (!u->out_frames) u->out_since = u->now;
    u->out_frames++;
    u->out_bytes += total;
    return TRUE;
}

static uint32 mgmt_hdr(struct AUnit *u, uint8 *f, uint8 subtype, const uint8 *da, const uint8 *bssid)
{
    f[0] = subtype << 4; f[1] = 0;
    f[2] = 0; f[3] = 0;
    memcpy(f + 4, da, 6);
    memcpy(f + 10, u->cur_addr, 6);
    memcpy(f + 16, bssid, 6);
    f[22] = 0; f[23] = 0;
    return 24;
}

static const uint8 bcast_addr[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
static const uint8 rates_ie[] = { 0x01, 0x04, 0x82, 0x84, 0x8B, 0x96 };
static const uint8 xrates_ie[] = { 0x32, 0x08, 0x0C, 0x12, 0x18, 0x24, 0x30, 0x48, 0x60, 0x6C };

static void send_probe(struct AUnit *u, const uint8 *ssid, uint32 sl)
{
    uint8 f[128];
    uint32 n = mgmt_hdr(u, f, 4, bcast_addr, bcast_addr);
    f[n++] = 0; f[n++] = sl;
    memcpy(f + n, ssid, sl); n += sl;
    memcpy(f + n, rates_ie, sizeof rates_ie); n += sizeof rates_ie;
    memcpy(f + n, xrates_ie, sizeof xrates_ie); n += sizeof xrates_ie;
    tx_frame(u, f, n, RATE_CCK_1M, RATE_CCK_1M, TK_MGMT);
}

static void send_auth(struct AUnit *u)
{
    uint8 f[64];
    uint32 n = mgmt_hdr(u, f, 11, u->cur.bssid, u->cur.bssid);
    f[n++] = 0; f[n++] = 0;     /* open system */
    f[n++] = 1; f[n++] = 0;     /* sequence 1 */
    f[n++] = 0; f[n++] = 0;     /* status */
    f[2] = 0x3A; f[3] = 0x01;   /* duration 314 us */
    tx_frame(u, f, n, RATE_CCK_1M, RATE_CCK_1M, TK_MGMT);
}

/* RSN IE for the env-var test mode: one pairwise cipher (CCMP), PSK */
static uint32 build_rsn_ie(const struct bss *s, uint8 *ie)
{
    uint32 i;
    uint8 group = 4;
    for (i = 0; i + 2 <= s->ies_len; i += 2 + s->ies[i + 1])
        if (s->ies[i] == 48 && s->ies[i + 1] >= 6) group = s->ies[i + 7];
    ie[0] = 48; ie[1] = 20;
    ie[2] = 1; ie[3] = 0;
    ie[4] = 0x00; ie[5] = 0x0F; ie[6] = 0xAC; ie[7] = group;
    ie[8] = 1; ie[9] = 0; ie[10] = 0x00; ie[11] = 0x0F; ie[12] = 0xAC; ie[13] = 4;
    ie[14] = 1; ie[15] = 0; ie[16] = 0x00; ie[17] = 0x0F; ie[18] = 0xAC; ie[19] = 2;
    ie[20] = 0; ie[21] = 0;
    return 22;
}

static BOOL bss_has_ie(const struct bss *s, uint8 id)
{
    uint32 i;
    for (i = 0; i + 2 <= s->ies_len; i += 2 + s->ies[i + 1])
        if (s->ies[i] == id) return TRUE;
    return FALSE;
}

static void send_assoc(struct AUnit *u)
{
    uint8 f[256];
    uint32 n = mgmt_hdr(u, f, 0, u->cur.bssid, u->cur.bssid);
    uint16 cap = 0x0001 | (u->cur.cap & (u->gmode ? 0x0420 : 0x0020));   /* ESS, short preamble/slot if offered */
    {
        char eb[8];
        if (get_env("AIRPORT_NOSHORTPRE", eb, sizeof(eb)) && eb[0] == '1') cap &= ~0x0020;   /* test: long preamble only */
        LOG("assoc: capabilities %04lx\n", (uint32)cap);
    }
    f[2] = 0x3A; f[3] = 0x01;
    f[n++] = cap & 0xFF; f[n++] = cap >> 8;
    f[n++] = 10; f[n++] = 0;                               /* listen interval */
    f[n++] = 0; f[n++] = u->cur.ssid_len;
    memcpy(f + n, u->cur.ssid, u->cur.ssid_len); n += u->cur.ssid_len;
    memcpy(f + n, rates_ie, sizeof rates_ie); n += sizeof rates_ie;
    /* the OFDM rates, unless AIRPORT_GMODE=0 (CCK only) */
    if (u->gmode)
    {
        /* AIRPORT_MAXRATE=<n>: advertise no OFDM rate above n (500 kbit/s units; test) */
        char eb[8];
        uint32 max = get_env("AIRPORT_MAXRATE", eb, sizeof(eb)) ? parse_num(eb) : 108, i, k = n;
        f[n++] = 0x32; f[n++] = 0;
        for (i = 2; i < sizeof xrates_ie; i++) if (xrates_ie[i] <= max) { f[n++] = xrates_ie[i]; f[k + 1]++; }
        if (!f[k + 1]) n = k;
        LOG("assoc: OFDM rates up to %ld\n", max);
    }
    if (u->wpa_ie_len)
    {
        memcpy(f + n, u->wpa_ie, u->wpa_ie_len); n += u->wpa_ie_len;
    }
    else if ((u->cur.cap & 0x10) && bss_has_ie(&u->cur, 48))
    {
        n += build_rsn_ie(&u->cur, f + n);                 /* test mode only */
    }
    log_hex("assoc req", f, n);
    tx_frame(u, f, n, RATE_CCK_1M, RATE_CCK_1M, TK_MGMT);
}

static void send_deauth(struct AUnit *u, uint8 subtype, uint16 reason)
{
    uint8 f[32];
    uint32 n = mgmt_hdr(u, f, subtype, u->cur.bssid, u->cur.bssid);
    f[n++] = reason & 0xFF; f[n++] = reason >> 8;
    tx_frame(u, f, n, RATE_CCK_1M, RATE_CCK_1M, TK_MGMT);
}

/* Ethernet frame -> 802.11 data frame (ToDS), encrypted when a key is set.
   Returns FALSE if the TX queue is full. */
static BOOL tx_data(struct AUnit *u, const uint8 *dst, uint16 type, const uint8 *data, uint32 dlen,
                    struct Opener *o, BOOL *bad)
{
    uint8 *f = u->txframe;
    uint32 n = 24;
    *bad = FALSE;
    if (!tx_room(u, 24 + 8 + 8 + dlen + 12)) return FALSE;
    f[0] = 0x08; f[1] = 0x01;                              /* data, ToDS */
    f[2] = 0; f[3] = 0;
    memcpy(f + 4, u->cur.bssid, 6);
    memcpy(f + 10, u->cur_addr, 6);
    memcpy(f + 16, dst, 6);
    f[22] = f[23] = 0;
    if (!is_group(dst)) { f[2] = 0x3A; f[3] = 0x01; }
    f[n++] = 0xAA; f[n++] = 0xAA; f[n++] = 0x03;
    f[n++] = 0; f[n++] = 0; f[n++] = 0;
    f[n++] = type >> 8; f[n++] = type & 0xFF;
    if (o) { if (!buf_copy(o->tx_copy, f + n, (APTR)data, dlen)) { *bad = TRUE; return TRUE; } }
    else memcpy(f + n, data, dlen);
    n += dlen;
    if (u->ptk.set && u->ptk.type == S2ENC_CCMP)
    { uint32 t0 = tb(); n = ccmp_encrypt(&u->ptk.aes, 0, ++u->tx_pn, f, n); u->pf_enc += tb() - t0; u->pf_encn++; }
    else if (u->ptk.set && u->ptk.type == S2ENC_TKIP)
    { uint32 t0 = tb(); n = tkip_encrypt(&u->ptk.tkip, 0, ++u->tx_pn, f, n); u->pf_enc += tb() - t0; u->pf_encn++; }
    rc_pick(u);
    if (!tx_frame(u, f, n, u->tx_ri == RC_NONE ? u->data_rate : u->rc_rate[u->tx_ri],
                  u->tx_fi == RC_NONE ? u->data_fbrate : u->rc_rate[u->tx_fi], TK_DATA)) return FALSE;
    u->stats.PacketsSent++;
    return TRUE;
}

/* ---------------------------------------------------------------------- */
/* Channel / BSS table                                                    */

static void go_channel(struct AUnit *u, uint8 ch)
{
    if (u->hw.channel == ch) return;
    bcm_mac_suspend(&u->hw);
    bcm_set_channel(&u->hw, ch, TRUE);
    bcm_mac_enable(&u->hw);
}

static struct bss *bss_find(struct AUnit *u, const uint8 *bssid)
{
    uint32 i;
    for (i = 0; i < u->nbss; i++)
        if (!memcmp(u->bsstab[i].bssid, bssid, 6)) return &u->bsstab[i];
    return NULL;
}

static void note_bss(struct AUnit *u, const uint8 *f, uint32 len, int32 jssi)
{
    struct bss *s;
    uint32 p;
    uint8 dsch = 0;
    if (len < 36) return;
    if (!(s = bss_find(u, f + 16)))
    {
        uint32 i, old = 0;
        if (u->nbss < MAX_BSS) s = &u->bsstab[u->nbss++];
        else
        {
            for (i = 1; i < MAX_BSS; i++) if (u->bsstab[i].seen < u->bsstab[old].seen) old = i;
            s = &u->bsstab[old];
        }
        memset(s, 0, sizeof(*s));
        memcpy(s->bssid, f + 16, 6);
    }
    s->bint = f[32] | (f[33] << 8);
    s->cap = f[34] | (f[35] << 8);
    s->jssi = jssi;
    s->seen = u->now;
    s->ies_len = 0;
    for (p = 36; p + 2 <= len; p += 2 + f[p + 1])
    {
        uint8 id = f[p], l = f[p + 1];
        if (p + 2 + l > len) break;
        if (id == 0 && l <= 32) { memcpy(s->ssid, f + p + 2, l); s->ssid[l] = 0; s->ssid_len = l; }
        if (id == 3 && l == 1) dsch = f[p + 2];
        if (s->ies_len + 2 + l <= MAX_IES) { memcpy(s->ies + s->ies_len, f + p, 2 + l); s->ies_len += 2 + l; }
    }
    s->channel = dsch ? dsch : u->hw.channel;
}

/* ---------------------------------------------------------------------- */
/* Tag lists for WirelessManager                                          */

/* S2INFO_InfoElements: format 0 = UWORD length (big endian) then the
   elements; 1 = the elements only. Which one WirelessManager expects is
   not documented; the log shows what it does with the results. */
static APTR ie_blob(struct AUnit *u, APTR pool, const struct bss *s)
{
    uint8 *p;
    if (u->iefmt == 1)
    {
        if (!(p = IExec->AllocPooled(pool, s->ies_len + 2))) return NULL;
        memcpy(p, s->ies, s->ies_len);
        return p;
    }
    if (!(p = IExec->AllocPooled(pool, s->ies_len + 2))) return NULL;
    p[0] = s->ies_len >> 8; p[1] = s->ies_len & 0xFF;
    memcpy(p + 2, s->ies, s->ies_len);
    return p;
}

static APTR rsn_blob(APTR pool, const struct bss *s)
{
    uint32 i;
    for (i = 0; i + 2 <= s->ies_len; i += 2 + s->ies[i + 1])
        if (s->ies[i] == 48 || (s->ies[i] == 221 && s->ies[i + 1] >= 4 && s->ies[i + 2] == 0x00 &&
                                s->ies[i + 3] == 0x50 && s->ies[i + 4] == 0xF2 && s->ies[i + 5] == 1))
        {
            uint8 *p = IExec->AllocPooled(pool, s->ies[i + 1] + 2);
            if (p) memcpy(p, s->ies + i, s->ies[i + 1] + 2);
            return p;
        }
    return NULL;
}

static struct TagItem *bss_tags(struct AUnit *u, APTR pool, const struct bss *s, BOOL withaid)
{
    struct TagItem *t = IExec->AllocPooled(pool, sizeof(struct TagItem) * 16);
    uint8 *ssid = IExec->AllocPooled(pool, 34), *bssid = IExec->AllocPooled(pool, 6);
    APTR rsn;
    uint32 n = 0;
    if (!t || !ssid || !bssid) return NULL;
    memcpy(ssid, s->ssid, s->ssid_len); ssid[s->ssid_len] = 0;
    memcpy(bssid, s->bssid, 6);
    t[n].ti_Tag = S2INFO_SSID;           t[n++].ti_Data = (Tag)ssid;
    t[n].ti_Tag = S2INFO_BSSID;          t[n++].ti_Data = (Tag)bssid;
    t[n].ti_Tag = S2INFO_Channel;        t[n++].ti_Data = s->channel;
    t[n].ti_Tag = S2INFO_BeaconInterval; t[n++].ti_Data = s->bint;
    t[n].ti_Tag = S2INFO_Capabilities;   t[n++].ti_Data = s->cap;
    t[n].ti_Tag = S2INFO_Signal;         t[n++].ti_Data = (Tag)jssi_dbm(s->jssi);
    t[n].ti_Tag = S2INFO_Noise;          t[n++].ti_Data = (Tag)-95;
    t[n].ti_Tag = S2INFO_Band;           t[n++].ti_Data = S2BAND_G;
    t[n].ti_Tag = S2INFO_PortType;       t[n++].ti_Data = (s->cap & 2) ? S2PORT_ADHOC : S2PORT_MANAGED;
    t[n].ti_Tag = S2INFO_InfoElements;   t[n++].ti_Data = (Tag)ie_blob(u, pool, s);
    if ((rsn = rsn_blob(pool, s))) { t[n].ti_Tag = S2INFO_WPAInfo; t[n++].ti_Data = (Tag)rsn; }
    if (withaid) { t[n].ti_Tag = S2INFO_AssocID; t[n++].ti_Data = u->aid; }
    t[n].ti_Tag = TAG_DONE; t[n].ti_Data = 0;
    return t;
}

static const struct TagItem *next_tag(const struct TagItem **tp)
{
    const struct TagItem *t;
    while ((t = *tp))
    {
        switch (t->ti_Tag)
        {
        case TAG_DONE: *tp = NULL; return NULL;
        case TAG_IGNORE: *tp = t + 1; break;
        case TAG_MORE: *tp = (const struct TagItem *)t->ti_Data; break;
        case TAG_SKIP: *tp = t + 1 + t->ti_Data; break;
        default: *tp = t + 1; return t;
        }
    }
    return NULL;
}

static void log_tags(const char *what, const struct TagItem *tags)
{
    const struct TagItem *t;
    if (!logfh) return;
    LOG("%s tags:\n", what);
    while ((t = next_tag(&tags)))
    {
        LOG("  %08lx = %08lx", t->ti_Tag, t->ti_Data);
        if (t->ti_Tag >= TAG_USER && t->ti_Tag <= TAG_USER + 16 && t->ti_Data > 0x1000 && readable((APTR)t->ti_Data))
        {
            const uint8 *p = (const uint8 *)t->ti_Data;
            uint32 i;
            LOG(" ->");
            for (i = 0; i < 40; i++) LOG(" %02lx", (uint32)p[i]);
        }
        LOG("\n");
    }
}

/* ---------------------------------------------------------------------- */
/* Scan                                                                   */

static void scan_channel(struct AUnit *u)
{
    uint8 ch = (uint8)(u->scan_idx + 1);
    go_channel(u, ch);
    if (u->scan_ssid_len) send_probe(u, u->scan_ssid, u->scan_ssid_len);
    send_probe(u, (const uint8 *)"", 0);
    u->scan_next = u->now + SCAN_DWELL_MS;
}

static void start_scan(struct AUnit *u)
{
    if (u->scanning) return;
    LOG("scan start\n");
    u->scanning = TRUE;
    u->scan_idx = 0;
    u->scan_start = u->now;
    scan_channel(u);
}

static void reply_networks(struct AUnit *u, struct IOSana2Req *r, uint32 since)
{
    APTR pool = r->ios2_Data;
    struct TagItem **arr;
    uint32 i, n = 0;
    if (!pool) { reply(r, S2ERR_BAD_ARGUMENT, S2WERR_NULL_POINTER); return; }
    if (!(arr = IExec->AllocPooled(pool, sizeof(APTR) * (u->nbss + 1)))) { reply(r, S2ERR_NO_RESOURCES, 0); return; }
    for (i = 0; i < u->nbss; i++)
    {
        struct bss *s = &u->bsstab[i];
        if (s->seen < since || !s->ssid_len) continue;
        if ((arr[n] = bss_tags(u, pool, s, FALSE))) n++;
    }
    arr[n] = NULL;
    r->ios2_StatData = arr;
    r->ios2_DataLength = n;
    LOG("GETNETWORKS -> %ld networks\n", n);
    reply(r, 0, 0);
}

static void join_continue(struct AUnit *u);

static void finish_scan(struct AUnit *u)
{
    struct IOSana2Req *r, *rnx;
    uint32 i;
    u->scanning = FALSE;
    u->scan_count++;
    LOG("scan done: %ld BSSs in table\n", u->nbss);
    for (i = 0; i < u->nbss; i++)
    {
        struct bss *s = &u->bsstab[i];
        if (s->seen < u->scan_start) continue;
        LOG("  %02lx:%02lx:%02lx:%02lx:%02lx:%02lx ch %2ld jssi %3ld cap %04lx \"%s\"\n",
            (uint32)s->bssid[0], (uint32)s->bssid[1], (uint32)s->bssid[2], (uint32)s->bssid[3],
            (uint32)s->bssid[4], (uint32)s->bssid[5], (uint32)s->channel, s->jssi, (uint32)s->cap, s->ssid);
    }
    FOR_LIST(&u->scan_reqs, r, rnx)
    {
        IExec->Remove((struct Node *)r);
        reply_networks(u, r, u->scan_start);
    }
    if (u->jstate == J_SCAN) join_continue(u);
}

/* ---------------------------------------------------------------------- */
/* Join                                                                   */

static void clear_keys(struct AUnit *u)
{
    memset(&u->ptk, 0, sizeof(u->ptk));
    memset(u->gtk, 0, sizeof(u->gtk));
    u->tx_pn = 0;
}

static void disconnected(struct AUnit *u, const char *why)
{
    BOOL was = u->jstate == J_RUN;
    LOG("disconnected: %s\n", why);
    u->jstate = J_IDLE;
    clear_keys(u);
    u->jretry_at = u->now + 1000;
    if (was) fire_event(u, S2EVENT_DISCONNECT);
}

static struct bss *pick_bss(struct AUnit *u)
{
    struct bss *best = NULL;
    uint32 i;
    for (i = 0; i < u->nbss; i++)
    {
        struct bss *s = &u->bsstab[i];
        if (u->now - s->seen > 15000) continue;
        if (u->want_bssid_set && memcmp(s->bssid, u->want_bssid, 6)) continue;
        if (u->want_ssid_len && (s->ssid_len != u->want_ssid_len || memcmp(s->ssid, u->want_ssid, s->ssid_len))) continue;
        if (!u->want_ssid_len && !u->want_bssid_set) continue;
        if (!best || s->jssi > best->jssi) best = s;
    }
    return best;
}

static void start_join(struct AUnit *u)
{
    u->jtries = 0;
    u->jstate = J_SCAN;
    if (!u->scanning)
    {
        struct bss *s = pick_bss(u);
        if (s && u->scan_count) { join_continue(u); return; }
        memcpy(u->scan_ssid, u->want_ssid, u->want_ssid_len);
        u->scan_ssid_len = u->want_ssid_len;
        start_scan(u);
    }
}

static void join_continue(struct AUnit *u)
{
    struct bss *s = pick_bss(u);
    if (!s)
    {
        LOG("join: \"%s\" not found, retrying\n", u->want_ssid);
        u->jstate = J_IDLE;
        u->jretry_at = u->now + 3000;
        return;
    }
    u->cur = *s;
    go_channel(u, s->channel);
    LOG("join: %02lx:%02lx:%02lx:%02lx:%02lx:%02lx channel %ld\n", (uint32)s->bssid[0], (uint32)s->bssid[1],
        (uint32)s->bssid[2], (uint32)s->bssid[3], (uint32)s->bssid[4], (uint32)s->bssid[5], (uint32)s->channel);
    clear_keys(u);
    u->jstate = J_AUTH;
    u->jtries++;
    u->jdeadline = u->now + JOIN_TIMEOUT;
    send_auth(u);
}

static void send_null(struct AUnit *u);

/* While associated, take only our own BSS's beacons: every other network's
 * beacons fill the small PIO RX FIFO, and a full-size frame for us then finds
 * no room, is dropped without an ACK, and the AP gives up on us. Scans and
 * joins still need all beacons. */
static void filter_update(struct AUnit *u)
{
    struct bcm *b = &u->hw;
    uint32 want = u->scanning || u->jstate != J_RUN || u->beac_force;
    if (u->jstate == J_RUN && memcmp(u->bssid_set, u->cur.bssid, 6))
    {
        memcpy(u->bssid_set, u->cur.bssid, 6);
        bcm_set_macfilter(b, u->bssid_idx, u->cur.bssid);
        LOG("filter: BSSID %02lx:%02lx:%02lx:%02lx:%02lx:%02lx in match slot %ld\n", (uint32)u->cur.bssid[0], (uint32)u->cur.bssid[1],
            (uint32)u->cur.bssid[2], (uint32)u->cur.bssid[3], (uint32)u->cur.bssid[4], (uint32)u->cur.bssid[5], (uint32)u->bssid_idx);
    }
    if (want != u->beac_on)
    {
        uint32 m = bcm_rd32(b, D11_MACCTL);
        bcm_wr32(b, D11_MACCTL, want ? (m | MACCTL_BEACPROMISC) : (m & ~MACCTL_BEACPROMISC));
        u->beac_on = want;
        LOG("filter: all beacons %s\n", want ? (STRPTR)"on" : (STRPTR)"off");
    }
}

static void join_tick(struct AUnit *u)
{
    filter_update(u);
    if (!u->online || !u->want) return;
    switch (u->jstate)
    {
    case J_IDLE:
        if (u->tkip_hold && (int32)(u->now - u->tkip_hold_until) < 0) break;   /* countermeasures */
        u->tkip_hold = FALSE;
        if ((int32)(u->now - u->jretry_at) >= 0) start_join(u);
        break;
    case J_AUTH:
    case J_ASSOC:
        if ((int32)(u->now - u->jdeadline) >= 0)
        {
            if (u->jtries >= 4) { LOG("join: no answer\n"); u->jstate = J_IDLE; u->jretry_at = u->now + 2000; u->scan_count = 0; }
            else
            {
                LOG("join: timeout in %s, retry\n", u->jstate == J_AUTH ? (STRPTR)"auth" : (STRPTR)"assoc");
                u->jtries++;
                u->jdeadline = u->now + JOIN_TIMEOUT;
                if (u->jstate == J_AUTH) send_auth(u); else send_assoc(u);
            }
        }
        break;
    case J_RUN:
        if (u->beac_on)
        {
            if (u->now - u->last_beacon > BEACON_LOSS_MS) disconnected(u, "beacons lost");
        }
        else
        {
            /* our beacons are not received while foreign ones are filtered:
             * keep-alive by null frames the AP must ACK */
            if (u->now - u->last_alive >= 1000 && u->now - u->last_null >= 1000) { u->last_null = u->now; send_null(u); }
            if (u->now - u->last_alive > BEACON_LOSS_MS) disconnected(u, "AP not answering");
        }
        break;
    }
}

/* ---------------------------------------------------------------------- */
/* Receive                                                                */

static void deliver_mgmt(struct AUnit *u, const uint8 *f, uint32 len)
{
    struct Opener *o, *onx;
    FOR_LIST(&u->openers, o, onx)
        if (!LIST_EMPTY(&o->mgmt_list))
        {
            struct IOSana2Req *r = (struct IOSana2Req *)o->mgmt_list.mlh_Head;
            IExec->Remove((struct Node *)r);
            if (len > r->ios2_DataLength) len = r->ios2_DataLength;
            memcpy(r->ios2_Data, f, len);
            r->ios2_DataLength = len;
            reply(r, 0, 0);
        }
}

static void send_null(struct AUnit *u)
{
    uint8 f[24];
    memset(f, 0, sizeof(f));
    f[0] = 0x48; f[1] = 0x01;                               /* null data, ToDS, PM = 0 */
    f[2] = 0x3A; f[3] = 0x01;
    memcpy(f + 4, u->cur.bssid, 6);
    memcpy(f + 10, u->cur_addr, 6);
    memcpy(f + 16, u->cur.bssid, 6);
    u->d_nulls++;
    tx_frame(u, f, 24, RATE_CCK_1M, RATE_CCK_1M, TK_MGMT);
}

/* FNV-1a over the RSN and WPA IEs of a beacon */
static uint32 sec_ies_hash(const uint8 *f, uint32 len)
{
    uint32 h = 2166136261u, i = 36, j;
    while (i + 2 <= len && i + 2 + f[i + 1] <= len)
    {
        if (f[i] == 48 || (f[i] == 221 && f[i + 1] >= 4 && f[i + 2] == 0x00 && f[i + 3] == 0x50 &&
                           f[i + 4] == 0xF2 && f[i + 5] == 1))
            for (j = 0; j < 2u + f[i + 1]; j++) h = (h ^ f[i + j]) * 16777619u;
        i += 2 + f[i + 1];
    }
    return h;
}

/* A beacon from our AP whose timestamp went backwards (the AP restarted)
   or whose security IEs changed (reconfigured) since we joined: the AP no
   longer knows us, though it may not tell us. */
static BOOL beacon_says_forgotten(struct AUnit *u, const uint8 *f, uint32 len)
{
    uint64 tsf = 0;
    uint32 i, sec = sec_ies_hash(f, len);
    for (i = 8; i-- > 0; ) tsf = (tsf << 8) | f[24 + i];
    if (u->run_tsf_known && tsf + 1000000 < u->run_tsf)
    {
        LOG("AP beacon timestamp went back from %ld s to %ld s\n", (int32)(u->run_tsf / 1000000), (int32)(tsf / 1000000));
        return TRUE;
    }
    u->run_tsf = tsf;
    u->run_tsf_known = TRUE;
    if (u->run_sec_known && sec != u->run_sec)
    {
        LOG("AP security settings changed in its beacons\n");
        return TRUE;
    }
    u->run_sec = sec;
    u->run_sec_known = TRUE;
    return FALSE;
}

static void rx_mgmt(struct AUnit *u, uint8 *f, uint32 len, int32 jssi)
{
    uint8 sub = f[0] >> 4;
    BOOL to_us = !memcmp(f + 4, u->cur_addr, 6);
    BOOL from_cur = !memcmp(f + 10, u->cur.bssid, 6);

    if (sub == 8 || sub == 5)                         /* beacon, probe response */
    {
        note_bss(u, f, len, jssi);
        if (u->jstate == J_RUN && from_cur)
        {
            u->last_beacon = u->now; u->cur_jssi = jssi;
            if (sub == 8 && len > 36 && beacon_says_forgotten(u, f, len))
            {
                send_deauth(u, 12, 3);
                disconnected(u, "AP restarted or reconfigured");
                return;
            }
            if (sub == 8 && len > 36)
            {
                /* TIM: does the AP hold frames for our AID (= thinks we sleep)? */
                uint32 i = 36;
                u->d_beacons++;
                while (i + 2 <= len && i + 2 + f[i + 1] <= len)
                {
                    if (f[i] == 5 && f[i + 1] >= 4)
                    {
                        uint32 off = f[i + 4] & 0xFE, byte = u->aid / 8;
                        if (byte >= off && byte - off < (uint32)f[i + 1] - 3 && (f[i + 5 + byte - off] & (1 << (u->aid & 7))))
                        {
                            u->d_tim++;
                            /* the AP thinks we doze: say we are awake (null data, PM = 0) */
                            if (u->now - u->last_null >= 1000) { u->last_null = u->now; send_null(u); }
                        }
                        break;
                    }
                    i += 2 + f[i + 1];
                }
            }
        }
        return;
    }
    if (!to_us) return;
    deliver_mgmt(u, f, len);
    if (!from_cur) return;
    switch (sub)
    {
    case 11:                                          /* authentication */
        if (u->jstate == J_AUTH && len >= 30)
        {
            uint16 seq = f[26] | (f[27] << 8), st = f[28] | (f[29] << 8);
            LOG("auth response: seq %ld status %ld\n", (uint32)seq, (uint32)st);
            if (seq == 2 && st == 0)
            {
                u->jstate = J_ASSOC;
                u->jtries = 1;
                u->jdeadline = u->now + JOIN_TIMEOUT;
                send_assoc(u);
            }
            else { u->jstate = J_IDLE; u->jretry_at = u->now + 3000; }
        }
        break;
    case 1: case 3:                                   /* (re)association response */
        if (u->jstate == J_ASSOC && len >= 30)
        {
            uint16 st = f[26] | (f[27] << 8);
            u->aid = (f[28] | (f[29] << 8)) & 0x3FFF;
            LOG("assoc response: status %ld aid %ld\n", (uint32)st, (uint32)u->aid);
            if (st == 0)
            {
                u->jstate = J_RUN;
                rc_init(u);
                {
                    char ebuf[8];   /* AIRPORT_ACKMAP=0: leave the microcode's maps (test) */
                    if (!(get_env("AIRPORT_ACKMAP", ebuf, sizeof(ebuf)) && ebuf[0] == '0')) set_basic_maps(u);
                }
                u->last_alive = u->now;
                u->last_beacon = u->now;
                u->last_seq = 0xFFFF;
                u->run_tsf_known = u->run_sec_known = FALSE;
                fire_event(u, S2EVENT_CONNECT);
            }
            else { u->jstate = J_IDLE; u->jretry_at = u->now + 3000; }
        }
        break;
    case 10: case 12:                                 /* disassociation, deauthentication */
        if (u->jstate >= J_AUTH)
        {
            LOG("%s from AP, reason %ld\n", sub == 12 ? (STRPTR)"deauth" : (STRPTR)"disassoc",
                len >= 26 ? (uint32)(f[24] | (f[25] << 8)) : 0UL);
            disconnected(u, "AP");
        }
        break;
    }
}

/* A TKIP frame with a good ICV and a new TSC but a bad Michael MIC: an
   attack on the key, or a broken AP. A second one within 60 s starts the
   countermeasures: leave the network and stay away for 60 s.
   (The failure report to the AP is an EAPOL-Key frame that only the
   supplicant can sign; WirelessManager does not get to send it.) */
static void tkip_mic_failure(struct AUnit *u, BOOL group)
{
    BOOL second = u->mic_failed && (u->now - u->mic_fail_at) < 60000;
    u->stats.BadData++;
    LOG("TKIP MIC failure (%s key)%s\n", group ? (STRPTR)"group" : (STRPTR)"pairwise",
        second ? (STRPTR)": second within 60 s, countermeasures for 60 s" : (STRPTR)"");
    u->mic_failed = TRUE;
    u->mic_fail_at = u->now;
    if (!second) return;
    send_deauth(u, 12, 14);                         /* reason: MIC failure */
    disconnected(u, "TKIP countermeasures");
    u->tkip_hold = TRUE;
    u->tkip_hold_until = u->now + 60000;
    u->mic_failed = FALSE;
}

static void rx_data(struct AUnit *u, uint8 *f, uint32 len)
{
    uint32 hl = 24, plen;
    uint8 *p, *e = u->ethbuf;
    uint16 seq, type;
    BOOL prot = (f[1] & 0x40) != 0;

    if (u->jstate != J_RUN) return;
    if ((f[1] & 3) != 2) return;                      /* FromDS only */
    if (memcmp(f + 10, u->cur.bssid, 6)) return;
    if (!is_group(f + 4) && memcmp(f + 4, u->cur_addr, 6)) return;
    if (is_group(f + 4) && !memcmp(f + 16, u->cur_addr, 6)) return;   /* our own broadcast */
    if (f[0] & 0x40) return;                          /* no data (null) */
    if (f[0] & 0x80) hl += 2;                         /* QoS */
    seq = f[22] | (f[23] << 8);
    if (!is_group(f + 4)) { u->d_rx++; if (len > 1000) u->d_rxbig++; }
    if (!is_group(f + 4))                             /* group frames are never retried */
    {
        if ((f[1] & 0x08) && seq == u->last_seq) { u->d_dup++; return; }  /* retry of a frame we have */
        u->last_seq = seq;
    }

    if (prot)
    {
        struct wkey *k = is_group(f + 4) ? &u->gtk[(f[hl + 3] >> 6) & 3] : &u->ptk;
        uint64 pn;
        uint32 t0;
        if (!k->set || (k->type != S2ENC_CCMP && k->type != S2ENC_TKIP)) { u->stats.BadData++; return; }
        t0 = tb();
        if (k->type == S2ENC_TKIP)
        {
            int st;
            /* one replay counter: we never negotiate QoS */
            len = tkip_decrypt(&k->tkip, f, len, (f[0] & 0x80) ? 0 : k->rx_pn, &pn, &st);
            u->pf_dec += tb() - t0; u->pf_decn++;
            if (st == TKIP_REPLAY) { u->d_dup++; return; }
            if (st == TKIP_BAD_MIC) { tkip_mic_failure(u, is_group(f + 4)); return; }
            if (!len) { u->stats.BadData++; return; }
            k->rx_pn = pn;
        }
        else
        {
            len = ccmp_decrypt(&k->aes, f, len, &pn);
            u->pf_dec += tb() - t0; u->pf_decn++;
            if (!len) { u->stats.BadData++; LOG("CCMP MIC failure\n"); return; }
            /* replay protection: the PN must increase (one counter: we never negotiate QoS) */
            if (!(f[0] & 0x80) && pn <= k->rx_pn) { u->d_dup++; return; }
            k->rx_pn = pn;
        }
    }
    if (len < hl + 8) return;
    p = f + hl;
    plen = len - hl;
    if (p[0] == 0xAA && p[1] == 0xAA && p[2] == 0x03)
    {
        type = (p[6] << 8) | p[7];
        p += 8; plen -= 8;
    }
    else return;
    if (!prot && u->ptk.set && type != 0x888E) return;    /* plaintext after keys */
    if (plen > ETH_MTU) return;
    memcpy(e, f + 4, 6);                              /* DA = A1 */
    memcpy(e + 6, f + 16, 6);                         /* SA = A3 */
    e[12] = type >> 8; e[13] = type & 0xFF;
    memcpy(e + 14, p, plen);
    if (type == 0x888E) LOG("EAPOL in, %ld bytes%s\n", plen, prot ? (STRPTR)" (protected)" : (STRPTR)"");
    { uint32 t0 = tb(); deliver(u, e, ETH_HLEN + plen); u->pf_del += tb() - t0; u->pf_deln++; }
}

/* test knobs, re-read every 10 s: AIRPORT_RATE=<rate>[,<fallback>],
 * AIRPORT_TXPWR=<bb>,<rf>,<txctl1>, AIRPORT_LO=<i>,<q> */
static void runtime_knobs(struct AUnit *u)
{
    char buf[64];
    int32 v[3];
    struct bcm *b = &u->hw;
    if (!get_env("AIRPORT_RATE", buf, sizeof(buf)))
    {
        if (u->rc_fixed) { u->rc_fixed = FALSE; LOG("knob: rate control on\n"); }
    }
    else
    {
        int n = parse_list(buf, v, 2);
        uint32 r = n >= 1 && v[0] > 0 ? (uint32)v[0] : 22, fb = n >= 2 && v[1] > 0 ? (uint32)v[1] : 4;
        if (fb > r) fb = r;
        if (r != u->data_rate || fb != u->data_fbrate || !u->rc_fixed)
        { u->data_rate = r; u->data_fbrate = fb; u->rc_fixed = TRUE; LOG("knob: data rate %ld fallback %ld (rate control off)\n", r, fb); }
    }
    if (get_env("AIRPORT_TXPWR", buf, sizeof(buf)) && parse_list(buf, v, 3) == 3 &&
        (v[0] != b->bbatt || v[1] != b->rfatt || v[2] != b->txctl1))
    {
        bcm_set_txpower(b, (uint16)(v[0] & 0xF), (uint16)(v[1] & 0xF), (uint16)(v[2] & 7));
        LOG("knob: txpower bb %ld rf %ld txctl1 %ld\n", (int32)b->bbatt, (int32)b->rfatt, (int32)b->txctl1);
    }
    {
        uint32 kb = get_env("AIRPORT_KEEPBAD", buf, sizeof(buf)) && buf[0] == '1';
        if (kb != u->d_keepbad)
        {
            uint32 m = bcm_rd32(b, D11_MACCTL);
            bcm_wr32(b, D11_MACCTL, kb ? (m | MACCTL_KEEP_BAD) : (m & ~MACCTL_KEEP_BAD));
            u->d_keepbad = kb;
            LOG("knob: keep bad frames %ld\n", kb);
        }
    }
    {
        uint32 pr = get_env("AIRPORT_PROMISC", buf, sizeof(buf)) && buf[0] == '1';
        if (pr != u->d_promisc)
        {
            uint32 m = bcm_rd32(b, D11_MACCTL);
            bcm_wr32(b, D11_MACCTL, pr ? (m | MACCTL_PROMISC) : (m & ~MACCTL_PROMISC));
            u->d_promisc = pr;
            LOG("knob: promiscuous %ld\n", pr);
        }
    }
    if (get_env("AIRPORT_ANT", buf, sizeof(buf)) && buf[0] >= '0' && buf[0] <= '3')
    {
        uint32 ant = (uint32)(buf[0] - '0');
        if (ant != b->tx_ant)
        {
            b->tx_ant = (uint8)ant;
            bcm_set_antenna_div(b, (uint16)ant);
            bcm_set_tx_antenna(b, (uint16)ant);
            LOG("knob: antenna %ld (tx + rx diversity), ackctl %04lx\n", ant, (uint32)shm_rd16(b, SHM_ACKCTS_PHYCTL));
        }
    }
    if (get_env("AIRPORT_TXTEST", buf, sizeof(buf)))
    {
        int32 t[2] = { 0, 0 };
        if (parse_list(buf, t, 2) == 2 && t[0] > 0 && (uint32)t[1] != u->tt_stamp && u->jstate == J_RUN && u->ptk.set)
        {
            u->tt_stamp = (uint32)t[1];
            u->tt_left = u->tt_total = (uint32)t[0];
            u->tt_tries = 0;
            u->d_txbig_ok = u->d_txbig_noack = 0;
            u->tt_active = TRUE;
            LOG("txtest: %ld frames of 1400 bytes at rate %ld (fallback %ld)\n", u->tt_total, u->data_rate, u->data_fbrate);
        }
    }
    u->beac_force = get_env("AIRPORT_BEACPROMISC", buf, sizeof(buf)) && buf[0] == '1';
    { BOOL t = get_env("AIRPORT_TRACE", buf, sizeof(buf)) && buf[0] == '1';
      if (t && !u->d_trace) u->d_tracen = 0;       /* re-enabling restarts the 2000 line budget */
      u->d_trace = t; }
    if (get_env("AIRPORT_AWAKE", buf, sizeof(buf)))
    {
        int32 aw = buf[0] == '1';
        if (aw != u->d_awake)
        {
            uint32 m = bcm_rd32(b, D11_MACCTL);
            bcm_wr32(b, D11_MACCTL, aw ? (m | MACCTL_AWAKE) : (m & ~MACCTL_AWAKE));
            u->d_awake = aw;
            LOG("knob: awake %ld\n", aw);
        }
    }
    {
        BOOL set = get_env("AIRPORT_ACI", buf, sizeof(buf)), aci = set && buf[0] == '1';
        if (set && aci != b->aci)
        {
            bcm_mac_suspend(b);
            bcm_gphy_aci(b, aci);
            bcm_mac_enable(b);
            LOG("knob: ACI mitigation %ld (phy 0x33 %04lx, 0x48a %04lx)\n", (uint32)b->aci, (uint32)phy_rd(b, 0x33), (uint32)phy_rd(b, 0x48A));
        }
    }
    if (get_env("AIRPORT_LO", buf, sizeof(buf)) && parse_list(buf, v, 2) == 2)
    {
        uint16 lo = (uint16)(((v[0] & 0xFF) << 8) | (v[1] & 0xFF));
        if (lo != b->lo_ctl) { b->lo_ctl = lo; phy_wr(b, 0x810, lo); LOG("knob: LO i %ld q %ld (%04lx)\n", v[0], v[1], (uint32)lo); }
    }
}

/* IEEE 802.3 CRC-32 (the 802.11 FCS), bitwise: only used on diagnostics paths */
static uint32 fcs32(const uint8 *p, uint32 n)
{
    uint32 c = 0xFFFFFFFF, k;
    while (n--) { c ^= *p++; for (k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320 & -(c & 1)); }
    return ~c;
}

static void rx_process(struct AUnit *u)
{
    uint32 n = 0;
    int32 len;
    uint32 t0 = tb(), t1;
    while (n < 64 && ((t0 = tb()), (len = (u->hw.rx_dma ? bcm_dma_rx : bcm_pio_rx)(&u->hw, u->rxhdr, u->rxbuf, sizeof(u->rxbuf))) != -1))
    {
        uint8 *f;
        uint32 flen;
        t1 = tb(); u->pf_pio += t1 - t0; u->pf_pion++;
        if (len > 1000) { u->pf_piob += t1 - t0; u->pf_piobn++; }
        n++;
        u->d_rxfrm++;
        if (len < 0) { u->stats.BadData++; u->d_rxbadhdr++; continue; }
        if (len < 6 + 10 + 4) continue;
        f = u->rxbuf + 6;                             /* skip PLCP */
        flen = (uint32)len - 6 - 4;                   /* and FCS */
        if (flen > u->d_maxlen) u->d_maxlen = flen;
        {
            /* rate histogram of every stored frame; FCS-bad ones are only there with AIRPORT_KEEPBAD */
            static const uint8 ofdm_idx[16] = { 12,12,12,12,12,12,12,12, 10,8,6,4, 11,9,7,5 };
            uint16 ps0 = u->rxhdr[2], p0 = u->rxbuf[0];
            BOOL fcsbad = (u->rxhdr[6] & 1) != 0;
            if (u->d_keepbad && !fcsbad)              /* firmware 666 does not flag FCS errors: check */
            {
                const uint8 *fc = f + flen;
                fcsbad = fcs32(f, flen) != (uint32)(fc[0] | (fc[1] << 8) | (fc[2] << 16) | ((uint32)fc[3] << 24));
            }
            uint32 ri = (ps0 & 1) ? ofdm_idx[p0 & 0xF] :
                        (p0 == 10) ? 0 : (p0 == 20) ? 1 : (p0 == 55) ? 2 : (p0 == 110) ? 3 : 12;
            if (fcsbad) u->d_bad_rate[ri]++; else u->d_good_rate[ri]++;
            if (ps0 & 0x80) u->d_short_pre++;
            if (u->d_trace && flen >= 16 && u->jstate >= J_AUTH && f[0] != 0x80 && u->d_tracen < 2000 &&
                (!memcmp(f + 4, u->cur_addr, 6) || !memcmp(f + 10, u->cur.bssid, 6) || (fcsbad && flen > 1400)))
            {
                u->d_tracen++;
                LOG("T %5ld fc %02lx%02lx a1 %02lx:%02lx:%02lx a2 %02lx:%02lx:%02lx len %4ld plcp %02lx seq %4ld ps0 %04lx h3 %04lx h4 %04lx h5 %04lx%s\n", u->now % 100000,
                    (uint32)f[0], (uint32)f[1], (uint32)f[7], (uint32)f[8], (uint32)f[9], (uint32)f[13], (uint32)f[14], (uint32)f[15],
                    flen, (uint32)p0, flen >= 24 ? (uint32)((f[22] | (f[23] << 8)) >> 4) : 0, (uint32)ps0, (uint32)u->rxhdr[3], (uint32)u->rxhdr[4], (uint32)u->rxhdr[5], fcsbad ? " BAD" : "");
            }
            if (fcsbad)
            {
                if (flen >= 24 && flen <= sizeof(u->eb_buf) && u->jstate == J_RUN &&
                    !memcmp(f + 4, u->cur_addr, 6) && !memcmp(f + 10, u->cur.bssid, 6))
                {
                    if (u->eb_valid) u->eb_unmatched++;
                    memcpy(u->eb_buf, f, flen);
                    u->eb_len = flen; u->eb_seq = f[22] | (f[23] << 8);
                    u->eb_plcp = p0; u->eb_h3 = u->rxhdr[3]; u->eb_valid = TRUE;
                }
                continue;                             /* never act on a corrupt frame */
            }
            if (u->eb_valid && flen == u->eb_len && (f[22] | (f[23] << 8)) == u->eb_seq &&
                !memcmp(f + 4, u->cur_addr, 6))
            {
                /* the good retry of the corrupt copy: where are the bit errors? */
                uint32 i, first = 0xFFFF, last = 0, nb = 0, bits = 0;
                for (i = 0; i < flen; i++)
                {
                    uint8 d = f[i] ^ u->eb_buf[i];
                    if (i == 1) d &= ~0x08;           /* the retry flag */
                    if (!d) continue;
                    if (first == 0xFFFF) first = i;
                    last = i; nb++;
                    while (d) { bits += d & 1; d >>= 1; }
                    u->eb_bins[i * 16 / flen]++;
                }
                u->eb_bits += bits; u->eb_pairs++;
                if (u->d_trace && u->d_tracen < 2000)
                {
                    u->d_tracen++;
                    LOG("E len %4ld plcp %02lx/%02lx jssi %ld/%ld: %ld bytes %ld bits differ, first %ld last %ld\n", flen,
                        (uint32)u->eb_plcp, (uint32)p0, (uint32)(u->eb_h3 & 0xFF), (uint32)(u->rxhdr[3] & 0xFF), nb, bits,
                        first == 0xFFFF ? -1 : (int32)first, last);
                }
                u->eb_valid = FALSE;
            }
        }
        if (flen >= 24 && !memcmp(f + 4, u->cur_addr, 6) && ((f[0] >> 2) & 3) == 2)
        {
            /* PLCP byte 0: OFDM rate code (low 4 bits) or CCK signal (10, 20, 55, 110) */
            uint8 p0 = u->rxbuf[0];
            uint32 ri = (p0 == 10) ? 0 : (p0 == 20) ? 1 : (p0 == 55) ? 2 : (p0 == 110) ? 3 : 4 + (p0 & 0xF) % 12;
            if (flen > 1000) { u->d_us_big++; u->d_us_rate[ri]++; } else u->d_us_small++;
        }
        switch ((f[0] >> 2) & 3)
        {
        case 0: rx_mgmt(u, f, flen, u->rxhdr[3] & 0xFF); break;
        case 2: rx_data(u, f, flen); break;
        }
    }
}

/* ---------------------------------------------------------------------- */
/* Commands                                                               */

static const UWORD supported_cmds[] = {
    CMD_READ, CMD_WRITE, CMD_FLUSH, S2_DEVICEQUERY, S2_GETSTATIONADDRESS,
    S2_CONFIGINTERFACE, S2_ADDMULTICASTADDRESS, S2_DELMULTICASTADDRESS,
    S2_MULTICAST, S2_BROADCAST, S2_TRACKTYPE, S2_UNTRACKTYPE, S2_GETTYPESTATS,
    S2_GETSPECIALSTATS, S2_GETGLOBALSTATS, S2_ONEVENT, S2_READORPHAN,
    S2_ONLINE, S2_OFFLINE, S2_ADDMULTICASTADDRESSES, S2_DELMULTICASTADDRESSES,
    S2_GETSIGNALQUALITY, S2_GETNETWORKS, S2_SETOPTIONS, S2_SETKEY, S2_GETNETWORKINFO,
    S2_READMGMT, S2_WRITEMGMT, NSCMD_DEVICEQUERY, 0
};

static BOOL try_write(struct AUnit *u, struct IOSana2Req *r)
{
    struct Opener *o = r->ios2_BufferManagement;
    BOOL bad;
    if (r->ios2_Req.io_Flags & SANA2IOF_RAW)
    {
        uint8 tmp[ETH_MAXFRAME];
        uint32 len = r->ios2_DataLength;
        if (len < ETH_HLEN || len > ETH_MAXFRAME) { reply(r, S2ERR_MTU_EXCEEDED, S2WERR_GENERIC_ERROR); return TRUE; }
        if (!buf_copy(o->tx_copy, tmp, r->ios2_Data, len)) { reply(r, S2ERR_NO_RESOURCES, S2WERR_BUFF_ERROR); return TRUE; }
        if (!tx_data(u, tmp, (tmp[12] << 8) | tmp[13], tmp + ETH_HLEN, len - ETH_HLEN, NULL, &bad)) return FALSE;
    }
    else
    {
        if (r->ios2_DataLength > ETH_MTU) { reply(r, S2ERR_MTU_EXCEEDED, S2WERR_GENERIC_ERROR); return TRUE; }
        if (r->ios2_PacketType == 0x888E) LOG("EAPOL out, %ld bytes%s\n", r->ios2_DataLength,
                                              u->ptk.set ? (STRPTR)" (protected)" : (STRPTR)"");
        if (!tx_data(u, r->ios2_DstAddr, (uint16)r->ios2_PacketType, r->ios2_Data, r->ios2_DataLength, o, &bad))
            return FALSE;
    }
    if (bad) reply(r, S2ERR_NO_RESOURCES, S2WERR_BUFF_ERROR);
    else reply(r, 0, 0);
    return TRUE;
}

static void flush_writes(struct AUnit *u)
{
    struct IOSana2Req *r;
    while (!LIST_EMPTY(&u->pending_writes))
    {
        r = (struct IOSana2Req *)u->pending_writes.mlh_Head;
        IExec->Remove((struct Node *)r);
        if (!try_write(u, r))
        {
            IExec->AddHead((struct List *)&u->pending_writes, (struct Node *)r);
            break;
        }
    }
}

static void do_write(struct AUnit *u, struct IOSana2Req *r)
{
    if (!u->configured) { reply(r, S2ERR_BAD_STATE, S2WERR_NOT_CONFIGURED); return; }
    if (!u->online) { reply(r, S2ERR_OUTOFSERVICE, S2WERR_UNIT_OFFLINE); return; }
    if (u->jstate != J_RUN) { reply(r, S2ERR_OUTOFSERVICE, S2WERR_UNIT_DISCONNECTED); return; }
    if (!LIST_EMPTY(&u->pending_writes) || !try_write(u, r))
        IExec->AddTail((struct List *)&u->pending_writes, (struct Node *)r);
}

static void go_online(struct AUnit *u)
{
    if (u->online) return;
    u->online = TRUE;
    LOG("online\n");
    fire_event(u, S2EVENT_ONLINE);
    if (u->want) { u->jstate = J_IDLE; u->jretry_at = u->now; }
}

static void go_offline(struct AUnit *u)
{
    if (!u->online) return;
    if (u->jstate == J_RUN) send_deauth(u, 12, 3);
    if (u->jstate != J_IDLE) disconnected(u, "offline");
    u->jstate = J_IDLE;
    u->online = FALSE;
    fail_all_io(u, S2ERR_OUTOFSERVICE, S2WERR_UNIT_OFFLINE);
    LOG("offline\n");
    fire_event(u, S2EVENT_OFFLINE);
}

static void set_options(struct AUnit *u, struct IOSana2Req *r)
{
    const struct TagItem *tags = r->ios2_Data, *t;
    BOOL leave = FALSE;
    log_tags("SETOPTIONS", tags);
    while ((t = next_tag(&tags)))
    {
        switch (t->ti_Tag)
        {
        case S2INFO_SSID:
            u->want_ssid_len = 0;
            if (t->ti_Data && readable((APTR)t->ti_Data))
            {
                const char *s = (const char *)t->ti_Data;
                uint32 l = slen(s);
                if (l > 32) l = 32;
                memcpy(u->want_ssid, s, l);
                u->want_ssid_len = l;
            }
            u->want_ssid[u->want_ssid_len] = 0;
            break;
        case S2INFO_BSSID:
            u->want_bssid_set = t->ti_Data && readable((APTR)t->ti_Data) && !is_zero((const uint8 *)t->ti_Data);
            if (u->want_bssid_set) memcpy(u->want_bssid, (const uint8 *)t->ti_Data, 6);
            break;
        case S2INFO_WPAInfo:
            u->wpa_ie_len = 0;
            if (t->ti_Data && readable((APTR)t->ti_Data))
            {
                const uint8 *ie = (const uint8 *)t->ti_Data;
                uint32 l = ie[1] + 2;
                if ((ie[0] == 48 || ie[0] == 221) && l <= sizeof(u->wpa_ie)) { memcpy(u->wpa_ie, ie, l); u->wpa_ie_len = l; }
            }
            break;
        case S2INFO_Encryption:
            u->want_enc = t->ti_Data;
            break;
        case S2INFO_Disassociate:
            leave = t->ti_Data != 0;
            break;
        }
    }
    if (leave)
    {
        if (u->jstate == J_RUN) send_deauth(u, 12, 3);
        if (u->jstate != J_IDLE) disconnected(u, "SETOPTIONS");
        u->want = FALSE;
    }
    else if (u->want_ssid_len || u->want_bssid_set)
    {
        BOOL same = u->jstate == J_RUN && u->cur.ssid_len == u->want_ssid_len &&
                    !memcmp(u->cur.ssid, u->want_ssid, u->want_ssid_len) &&
                    (!u->want_bssid_set || !memcmp(u->cur.bssid, u->want_bssid, 6));
        u->want = TRUE;
        if (!same)
        {
            if (u->jstate == J_RUN) { send_deauth(u, 12, 3); disconnected(u, "new options"); }
            u->jstate = J_IDLE;
            u->jretry_at = u->now;
        }
    }
    reply(r, 0, 0);
}

static void set_key(struct AUnit *u, struct IOSana2Req *r)
{
    uint32 idx = r->ios2_WireError, type = r->ios2_PacketType, len = r->ios2_DataLength;
    const uint8 *dst = r->ios2_DstAddr;
    struct wkey *k;
    /* WPA2 pairwise keys always use index 0; WirelessManager passes the AP's
     * address in DstAddr for the group key too, so the index decides */
    BOOL pairwise = idx == 0 && !is_group(dst);

    LOG("SETKEY index %ld type %ld len %ld dst %02lx:%02lx:%02lx:%02lx:%02lx:%02lx -> %s\n", idx, type, len,
        (uint32)dst[0], (uint32)dst[1], (uint32)dst[2], (uint32)dst[3], (uint32)dst[4], (uint32)dst[5],
        pairwise ? (STRPTR)"pairwise" : (STRPTR)"group");
    if (r->ios2_StatData && readable(r->ios2_StatData)) log_hex("  rx counter", r->ios2_StatData, 8);
    if (idx > 3) { reply(r, S2ERR_BAD_ARGUMENT, S2WERR_GENERIC_ERROR); return; }
    k = pairwise ? &u->ptk : &u->gtk[idx];
    memset(k, 0, sizeof(*k));
    if (type == S2ENC_NONE || len == 0) { reply(r, 0, 0); return; }
    if (!((type == S2ENC_CCMP && len >= 16) || (type == S2ENC_TKIP && len >= 32)))
    {
        LOG("  key type %ld length %ld not supported (CCMP, TKIP)\n", type, len);
        reply(r, S2ERR_NOT_SUPPORTED, S2WERR_GENERIC_ERROR);
        return;
    }
    if (type == S2ENC_TKIP) tkip_setkey(&k->tkip, r->ios2_Data, FALSE);
    else aes128_setkey(&k->aes, r->ios2_Data);
    k->type = type;
    k->set = TRUE;
    if (pairwise) u->tx_pn = 0;
    reply(r, 0, 0);
}

static void dispatch(struct AUnit *u, struct IOSana2Req *r)
{
    struct Opener *o = r->ios2_BufferManagement;
    UWORD cmd = r->ios2_Req.io_Command;

    if ((cmd >= 0xc010 && cmd <= 0xc018) || (cmd != CMD_READ && cmd != CMD_WRITE))
        LOG("cmd %04lx data %08lx len %ld stat %08lx wire %ld type %ld\n", (uint32)cmd, (uint32)r->ios2_Data,
            r->ios2_DataLength, (uint32)r->ios2_StatData, r->ios2_WireError, r->ios2_PacketType);

    if ((cmd == CMD_READ || cmd == S2_READORPHAN) && !o->rx_copy)
    { reply(r, S2ERR_BAD_STATE, S2WERR_BUFF_ERROR); return; }
    if ((cmd == CMD_WRITE || cmd == S2_BROADCAST || cmd == S2_MULTICAST) && !o->tx_copy)
    { reply(r, S2ERR_BAD_STATE, S2WERR_BUFF_ERROR); return; }

    switch (cmd)
    {
    case CMD_READ:
        if (!u->online) { reply(r, S2ERR_OUTOFSERVICE, S2WERR_UNIT_OFFLINE); break; }
        IExec->AddTail((struct List *)&o->read_list, (struct Node *)r);
        break;

    case S2_READORPHAN:
        if (!u->online) { reply(r, S2ERR_OUTOFSERVICE, S2WERR_UNIT_OFFLINE); break; }
        IExec->AddTail((struct List *)&o->orphan_list, (struct Node *)r);
        break;

    case CMD_WRITE:
        do_write(u, r);
        break;

    case S2_BROADCAST:
        memset(r->ios2_DstAddr, 0xff, 6);
        do_write(u, r);
        break;

    case S2_MULTICAST:
        if (!(r->ios2_DstAddr[0] & 1)) { reply(r, S2ERR_BAD_ADDRESS, S2WERR_BAD_MULTICAST); break; }
        do_write(u, r);
        break;

    case S2_DEVICEQUERY:
    {
        struct Sana2DeviceQuery q, *dst = r->ios2_StatData;
        if (!dst) { reply(r, S2ERR_BAD_ARGUMENT, S2WERR_BAD_STATDATA); break; }
        memset(&q, 0, sizeof(q));
        q.SizeAvailable = dst->SizeAvailable;
        q.SizeSupplied = q.SizeAvailable < sizeof(q) ? q.SizeAvailable : sizeof(q);
        q.AddrFieldSize = 48;
        q.MTU = ETH_MTU;
        q.BPS = 11000000;
        q.HardwareType = S2WireType_Ethernet;
        q.RawMTU = ETH_MAXFRAME;
        memcpy(dst, &q, q.SizeSupplied);
        reply(r, 0, 0);
        break;
    }

    case S2_GETSTATIONADDRESS:
        memset(r->ios2_SrcAddr, 0, SANA2_MAX_ADDR_BYTES);
        memset(r->ios2_DstAddr, 0, SANA2_MAX_ADDR_BYTES);
        memcpy(r->ios2_SrcAddr, u->cur_addr, 6);
        memcpy(r->ios2_DstAddr, u->hw.mac, 6);
        reply(r, 0, 0);
        break;

    case S2_CONFIGINTERFACE:
        if (u->configured) { reply(r, S2ERR_BAD_STATE, S2WERR_IS_CONFIGURED); break; }
        if (!is_zero(r->ios2_SrcAddr) && !(r->ios2_SrcAddr[0] & 1))
        {
            memcpy(u->cur_addr, r->ios2_SrcAddr, 6);
            bcm_set_macfilter(&u->hw, 0, u->cur_addr);
        }
        u->configured = TRUE;
        u->stats.Reconfigurations++;
        go_online(u);
        reply(r, 0, 0);
        break;

    case S2_ONLINE:
        if (!u->configured) { reply(r, S2ERR_BAD_STATE, S2WERR_NOT_CONFIGURED); break; }
        go_online(u);
        reply(r, 0, 0);
        break;

    case S2_OFFLINE:
        go_offline(u);
        reply(r, 0, 0);
        break;

    case S2_ADDMULTICASTADDRESS:
    case S2_ADDMULTICASTADDRESSES:
    case S2_DELMULTICASTADDRESS:
    case S2_DELMULTICASTADDRESSES:
    case S2_TRACKTYPE:
    case S2_UNTRACKTYPE:
        reply(r, 0, 0);             /* the card receives everything */
        break;

    case S2_ONEVENT:
    {
        ULONG ev = r->ios2_WireError;
        ULONG ok = S2EVENT_ERROR | S2EVENT_TX | S2EVENT_RX | S2EVENT_ONLINE | S2EVENT_OFFLINE |
                   S2EVENT_BUFF | S2EVENT_HARDWARE | S2EVENT_SOFTWARE | S2EVENT_CONNECT | S2EVENT_DISCONNECT;
        if (ev & ~ok) { reply(r, S2ERR_NOT_SUPPORTED, S2WERR_BAD_EVENT); break; }
        if ((ev & S2EVENT_ONLINE) && u->online) { reply(r, 0, S2EVENT_ONLINE); break; }
        if ((ev & S2EVENT_OFFLINE) && !u->online) { reply(r, 0, S2EVENT_OFFLINE); break; }
        if ((ev & S2EVENT_CONNECT) && u->jstate == J_RUN) { reply(r, 0, S2EVENT_CONNECT); break; }
        if ((ev & S2EVENT_DISCONNECT) && u->jstate != J_RUN) { reply(r, 0, S2EVENT_DISCONNECT); break; }
        IExec->AddTail((struct List *)&o->event_list, (struct Node *)r);
        break;
    }

    case S2_GETGLOBALSTATS:
        if (!r->ios2_StatData) { reply(r, S2ERR_BAD_ARGUMENT, S2WERR_BAD_STATDATA); break; }
        memcpy(r->ios2_StatData, &u->stats, sizeof(u->stats));
        reply(r, 0, 0);
        break;

    case S2_GETSPECIALSTATS:
    {
        struct Sana2SpecialStatHeader *h = r->ios2_StatData;
        if (!h) { reply(r, S2ERR_BAD_ARGUMENT, S2WERR_BAD_STATDATA); break; }
        h->RecordCountSupplied = 0;
        reply(r, 0, 0);
        break;
    }

    case S2_GETTYPESTATS:
        reply(r, S2ERR_BAD_STATE, S2WERR_NOT_TRACKED);
        break;

    case S2_GETSIGNALQUALITY:
    {
        struct Sana2SignalQuality *q = r->ios2_StatData;
        if (!q) { reply(r, S2ERR_BAD_ARGUMENT, S2WERR_BAD_STATDATA); break; }
        if (u->jstate != J_RUN) { reply(r, S2ERR_OUTOFSERVICE, S2WERR_UNIT_DISCONNECTED); break; }
        q->SignalLevel = jssi_dbm(u->cur_jssi);
        q->NoiseLevel = -95;
        reply(r, 0, 0);
        break;
    }

    case S2_GETNETWORKS:
        log_tags("GETNETWORKS", r->ios2_StatData);
        if (u->jstate == J_RUN || u->jstate == J_AUTH || u->jstate == J_ASSOC)
        {   /* do not leave the channel while (becoming) connected */
            reply_networks(u, r, u->now > 30000 ? u->now - 30000 : 0);
            break;
        }
        {
            const struct TagItem *tags = r->ios2_StatData, *t;
            u->scan_ssid_len = 0;
            while ((t = next_tag(&tags)))
                if (t->ti_Tag == S2INFO_SSID && t->ti_Data && readable((APTR)t->ti_Data))
                {
                    uint32 l = slen((const char *)t->ti_Data);
                    if (l > 32) l = 32;
                    memcpy(u->scan_ssid, (const char *)t->ti_Data, l);
                    u->scan_ssid_len = l;
                }
        }
        IExec->AddTail((struct List *)&u->scan_reqs, (struct Node *)r);
        start_scan(u);
        break;

    case S2_SETOPTIONS:
        set_options(u, r);
        break;

    case S2_SETKEY:
        set_key(u, r);
        break;

    case S2_GETNETWORKINFO:
    {
        struct TagItem *t;
        if (!r->ios2_Data) { reply(r, S2ERR_BAD_ARGUMENT, S2WERR_NULL_POINTER); break; }
        if (u->jstate != J_RUN) { reply(r, S2ERR_OUTOFSERVICE, S2WERR_UNIT_DISCONNECTED); break; }
        if (!(t = bss_tags(u, r->ios2_Data, &u->cur, TRUE))) { reply(r, S2ERR_NO_RESOURCES, 0); break; }
        r->ios2_StatData = t;
        reply(r, 0, 0);
        break;
    }

    case S2_READMGMT:
        IExec->AddTail((struct List *)&o->mgmt_list, (struct Node *)r);
        break;

    case S2_WRITEMGMT:
        if (r->ios2_DataLength < 24 || r->ios2_DataLength > 2300) { reply(r, S2ERR_BAD_ARGUMENT, 0); break; }
        if (!tx_frame(u, r->ios2_Data, r->ios2_DataLength, RATE_CCK_1M, RATE_CCK_1M, TK_MGMT))
            reply(r, S2ERR_NO_RESOURCES, S2WERR_GENERIC_ERROR);
        else reply(r, 0, 0);
        break;

    case CMD_FLUSH:
    {
        struct Opener *op, *onx;
        struct IOSana2Req *q, *qnx;
        FOR_LIST(&u->openers, op, onx)
        {
            FOR_LIST(&op->read_list, q, qnx) { IExec->Remove((struct Node *)q); reply(q, IOERR_ABORTED, 0); }
            FOR_LIST(&op->orphan_list, q, qnx) { IExec->Remove((struct Node *)q); reply(q, IOERR_ABORTED, 0); }
            FOR_LIST(&op->event_list, q, qnx) { IExec->Remove((struct Node *)q); reply(q, IOERR_ABORTED, 0); }
            FOR_LIST(&op->mgmt_list, q, qnx) { IExec->Remove((struct Node *)q); reply(q, IOERR_ABORTED, 0); }
        }
        reply(r, 0, 0);
        break;
    }

    case NSCMD_DEVICEQUERY:
    {
        struct IOStdReq *std = (struct IOStdReq *)r;
        struct NSDeviceQueryResult *res = std->io_Data;
        LOG("NSCMD_DEVICEQUERY io_Data %08lx io_Length %ld\n", (uint32)std->io_Data, std->io_Length);
        if (!res || (std->io_Length && std->io_Length < sizeof(*res))) { reply(r, IOERR_BADLENGTH, 0); break; }
        res->DevQueryFormat = 0;
        res->SizeAvailable = sizeof(*res);
        res->DeviceType = NSDEVTYPE_SANA2;
        res->DeviceSubType = 0;
        res->SupportedCommands = (UWORD *)supported_cmds;
        std->io_Actual = sizeof(*res);
        reply(r, 0, 0);
        break;
    }

    default:
        LOG("unsupported command %04lx\n", (uint32)cmd);
        reply(r, IOERR_NOCMD, S2WERR_GENERIC_ERROR);
        break;
    }
}

/* ---------------------------------------------------------------------- */
/* Unit process                                                           */

static uint32 virt_to_phys(APTR p)
{
    APTR stack = IExec->SuperState();
    uint32 phys = (uint32)IMMU->GetPhysicalAddress(p);
    if (stack) IExec->UserState(stack);
    return phys;
}

/* RX DMA memory: a 4K-aligned ring page, then BCM_RXD_N 2K buffers (2K-aligned,
 * so none crosses a page or a 1 GB line). Without the address extension bits
 * the card reaches only the first 1 GB (spec 802.11/DMA), and exec cannot be
 * asked for memory below a physical address: try a few blocks and keep the
 * first one that lies below 1 GB. A block above it needs the extension bits,
 * which bcm_dma_rx_start checks; without them the driver receives by PIO. */
#define DMA_SIZE  (4096 + BCM_RXD_N * BCM_RXBUF_SZ)
#define DMA_TRIES 16

static APTR dma_block(void)
{
    return IExec->AllocVecTags(DMA_SIZE, AVT_Type, MEMF_SHARED, AVT_Contiguous, TRUE, AVT_Lock, TRUE,
                               AVT_Alignment, 4096, AVT_PhysicalAlignment, 4096, AVT_ClearWithValue, 0, TAG_DONE);
}

/* physical end of the block, 0 if any part is unmapped */
static uint32 dma_block_end(APTR m)
{
    uint32 a = virt_to_phys(m), e = virt_to_phys((uint8 *)m + DMA_SIZE - 1);
    return (a && e) ? e : 0;
}

static void dma_rx_alloc(struct AUnit *u)
{
    struct bcm *b = &u->hw;
    APTR rej[DMA_TRIES], fill[32];
    uint32 nrej = 0, nfill = 0, i, end = 0;
    BOOL high = FALSE;
    char buf[8];
    uint8 *p;

    if (!IMMU && !(IMMU = (struct MMUIFace *)IExec->GetInterface((struct Library *)IExec->Data.LibBase, "mmu", 1, NULL))) return;

    if (get_env("AIRPORT_DMAHIGH", buf, sizeof(buf)) && buf[0] == '1')
    {
        /* test: small blocks always come from low memory, big ones from higher up.
         * Take 64 MB pieces until one starts above 1 GB and put the ring and the
         * buffers in it (each 4K page is looked up on its own, so it need not be
         * contiguous); the pieces below are given back. */
        APTR big = NULL;
        while (nfill < 32)
        {
            APTR m = IExec->AllocVecTags((64 << 20) + 4096, AVT_Type, MEMF_SHARED, AVT_Lock, TRUE, AVT_ClearWithValue, 0, TAG_DONE);
            if (!m) break;
            if (virt_to_phys(m) >= 0x40000000) { big = m; break; }
            fill[nfill++] = m;
        }
        LOG("RX DMA test: %ld x 64 MB below 1 GB, piece above %s\n", nfill, big ? "found" : "not found");
        if (big)
        {
            u->dma_mem = big;
            end = virt_to_phys((uint8 *)big + DMA_SIZE + 4095);
        }
    }
    else
    {
        for (i = 0; i < DMA_TRIES; i++)
        {
            if (!(u->dma_mem = dma_block())) break;
            end = dma_block_end(u->dma_mem);
            if (end && end < 0x40000000) break;              /* below 1 GB */
            if (i == DMA_TRIES - 1 || !end) break;           /* keep the last one (or give up on unmapped) */
            rej[nrej++] = u->dma_mem; u->dma_mem = NULL;
        }
    }
    while (nrej) IExec->FreeVec(rej[--nrej]);
    while (nfill) IExec->FreeVec(fill[--nfill]);
    if (!u->dma_mem) return;
    if (!end) { LOG("RX DMA: memory not mapped, using PIO\n"); goto fail; }

    p = (uint8 *)(((uint32)u->dma_mem + 4095) & ~4095UL);   /* already aligned except in the test */
    b->rxd = (uint32 *)p;
    b->rxd_phys = virt_to_phys(p);
    if (b->rxd_phys & 4095) goto fail;
    if (b->rxd_phys >= 0x40000000) high = TRUE;
    p += 4096;
    for (i = 0; i < BCM_RXD_N; i++, p += BCM_RXBUF_SZ)
    {
        b->rxb[i] = p;
        b->rxb_phys[i] = virt_to_phys(p);
        if (!b->rxb_phys[i]) goto fail;
        if (b->rxb_phys[i] >= 0x40000000) high = TRUE;
    }
    b->rx_high = high;
    LOG("RX DMA: ring %08lx (phys %08lx%s), %ld x %ld byte buffers\n", (uint32)b->rxd, b->rxd_phys,
        high ? ", above 1 GB" : "", (uint32)BCM_RXD_N, (uint32)BCM_RXBUF_SZ);
    b->rx_dma = TRUE;
    return;
fail:
    IExec->FreeVec(u->dma_mem); u->dma_mem = NULL; b->rxd = NULL;
}

static BOOL hw_start(struct AUnit *u)
{
    struct bcm *b = &u->hw;
    char buf[128];
    CONST_STRPTR fwdir = "DEVS:Firmware/b43";

    if (get_env("AIRPORT_DEBUG", buf, sizeof(buf)) && buf[0] != '0')
    {
        CONST_STRPTR name = get_env("AIRPORT_LOG", buf, sizeof(buf)) ? (CONST_STRPTR)buf : (CONST_STRPTR)"RAM:airport.log";
        BPTR fh = IDOS->Open(name, MODE_READWRITE);
        if (fh && !IDOS->ChangeFileSize(fh, 0, OFFSET_BEGINNING)) { IDOS->Close(fh); fh = IDOS->Open(name, MODE_NEWFILE); }
        logfh = fh;
    }
    LOG("%s\n", VSTRING);

    if (!(u->tport = IExec->AllocSysObjectTags(ASOT_PORT, TAG_DONE))) return FALSE;
    if (!(u->treq = IExec->AllocSysObjectTags(ASOT_IOREQUEST, ASOIOR_Size, sizeof(struct TimeRequest),
                                              ASOIOR_ReplyPort, u->tport, TAG_DONE))) return FALSE;
    if (IExec->OpenDevice(TIMERNAME, UNIT_MICROHZ, (struct IORequest *)u->treq, 0)) return FALSE;
    u->timer_open = TRUE;
    if (!(u->ITimer = (struct TimerIFace *)IExec->GetInterface((struct Library *)u->treq->Request.io_Device, "main", 1, NULL)))
        return FALSE;
    b->ITimer = u->ITimer;
    b->log = logv;

    if (get_env("AIRPORT_FIRMWARE", buf, sizeof(buf))) fwdir = buf;
    if (!bcm_load_fwset(b, fwdir, &u->fw)) { LOG("firmware not found in %s\n", fwdir); return FALSE; }

    if (!(u->expbase = IExec->OpenLibrary("expansion.library", 50))) return FALSE;
    if (!(IPCI = (struct PCIIFace *)IExec->GetInterface(u->expbase, "pci", 1, NULL))) return FALSE;
    if (!bcm_pci_open(b)) return FALSE;
    memcpy(u->cur_addr, b->mac, 6);

    u->data_rate = 22; u->data_fbrate = 4;
    if (get_env("AIRPORT_RATE", buf, sizeof(buf)) && parse_num(buf)) { u->data_rate = parse_num(buf); u->rc_fixed = TRUE; }
    if (u->data_rate < u->data_fbrate) u->data_fbrate = u->data_rate;
    u->d_awake = 1;
    u->beac_on = 1;
    u->bssid_idx = get_env("AIRPORT_BSSIDX", buf, sizeof(buf)) ? parse_num(buf) : 3;
    u->gmode = !(get_env("AIRPORT_GMODE", buf, sizeof(buf)) && buf[0] == '0');
    u->iefmt = get_env("AIRPORT_IEFMT", buf, sizeof(buf)) ? (uint8)parse_num(buf) : 0;

    b->channel = 6;
    b->lo_skip = get_env("AIRPORT_NOLO", buf, sizeof(buf)) && buf[0] == '1';
    /* spec TR bits / 0x811-0x812 around the gain dummy TX: measured worse here (76-78% vs
     * 84-85% first-try reception), so only with AIRPORT_GAINFIX=1 */
    b->gainfix = get_env("AIRPORT_GAINFIX", buf, sizeof(buf)) && buf[0] == '1';
    if (!(get_env("AIRPORT_PIO", buf, sizeof(buf)) && buf[0] == '1')) dma_rx_alloc(u);
    if (!bcm_chip_up(b, &u->fw, 0)) return FALSE;
    bcm_free_fwset(&u->fw);
    LOG("RX: %s\n", b->rx_dma ? "DMA" : "PIO");
    /* adjacent channel interference mitigation: in a crowded 2.4 GHz band it raises
     * first-attempt reception from ~60% to ~85% and lets the AP use 48/54 Mbit/s */
    if (!(get_env("AIRPORT_ACI", buf, sizeof(buf)) && buf[0] == '0'))
    {
        BOOL run = (bcm_rd32(b, D11_MACCTL) & MACCTL_ENABLED) != 0;
        if (run) bcm_mac_suspend(b);
        bcm_gphy_aci(b, TRUE);
        if (run) bcm_mac_enable(b);
        LOG("ACI mitigation on\n");
    }

    if (!(u->bsstab = IExec->AllocVecTags(sizeof(struct bss) * MAX_BSS, AVT_Type, MEMF_PRIVATE, AVT_ClearWithValue, 0, TAG_DONE)))
        return FALSE;

    /* interrupt: route the 802.11 core to PCI INTx (config 0x94, PCI core rev >= 6) */
    if ((u->irq_sig = IExec->AllocSignal(-1)) < 0) return FALSE;
    u->irq_num = b->pci->MapInterrupt();
    {
        uint32 v = b->pci->ReadConfigLong(0x94);
        LOG("IRQ %ld, PCI 0x94 = %08lx", u->irq_num, v);
        b->pci->WriteConfigLong(0x94, v | (1UL << (8 + b->d11core)));
        LOG(" -> %08lx\n", b->pci->ReadConfigLong(0x94));
    }
    if (u->irq_num && u->irq_num < 256)
    {
        u->irq.is_Node.ln_Type = NT_EXTINTERRUPT;
        u->irq.is_Node.ln_Pri = 5;
        u->irq.is_Node.ln_Name = (STRPTR)DEVNAME;
        u->irq.is_Data = u;
        u->irq.is_Code = (VOID (*)())irq_handler;
        IExec->AddIntServer(u->irq_num, &u->irq);
        u->irq_installed = TRUE;
        bcm_wr32(b, D11_INTR, IRQ_MASK);
        bcm_wr32(b, D11_INTRMASK, IRQ_MASK);
    }
    u->tick_ms = TICK_MS;

    if (get_env("AIRPORT_SSID", buf, sizeof(buf)))
    {
        uint32 l = slen(buf);
        if (l > 32) l = 32;
        memcpy(u->want_ssid, buf, l); u->want_ssid[l] = 0; u->want_ssid_len = l;
        u->want = TRUE;
        LOG("AIRPORT_SSID: will join \"%s\" when online\n", u->want_ssid);
    }
    LOG("ready\n");
    return TRUE;
}

static void hw_stop(struct AUnit *u)
{
    struct bcm *b = &u->hw;
    if (b->regs && b->core_on) bcm_wr32(b, D11_INTRMASK, 0);
    if (u->irq_installed) { IExec->RemIntServer(u->irq_num, &u->irq); u->irq_installed = FALSE; }
    if (u->irq_sig >= 0) { IExec->FreeSignal(u->irq_sig); u->irq_sig = -1; }
    bcm_chip_down(b);                               /* stops RX DMA first */
    if (u->dma_mem) { IExec->FreeVec(u->dma_mem); u->dma_mem = NULL; b->rxd = NULL; b->rx_dma = FALSE; }
    bcm_pci_close(b);
    bcm_free_fwset(&u->fw);
    if (u->bsstab) { IExec->FreeVec(u->bsstab); u->bsstab = NULL; }
    if (IPCI) { IExec->DropInterface((struct Interface *)IPCI); IPCI = NULL; }
    if (IMMU) { IExec->DropInterface((struct Interface *)IMMU); IMMU = NULL; }
    if (u->expbase) { IExec->CloseLibrary(u->expbase); u->expbase = NULL; }
    if (u->ITimer) { IExec->DropInterface((struct Interface *)u->ITimer); u->ITimer = NULL; }
    if (u->timer_open) { IExec->CloseDevice((struct IORequest *)u->treq); u->timer_open = FALSE; }
    if (u->treq) { IExec->FreeSysObject(ASOT_IOREQUEST, u->treq); u->treq = NULL; }
    if (u->tport) { IExec->FreeSysObject(ASOT_PORT, u->tport); u->tport = NULL; }
    LOG("stopped\n");
    if (u->port) { IExec->DeleteMsgPort(u->port); u->port = NULL; }
    if (logfh) { IDOS->Close(logfh); logfh = ZERO; }
}

static void timer_start(struct AUnit *u)
{
    u->treq->Request.io_Command = TR_ADDREQUEST;
    u->treq->Time.Seconds = 0;
    u->treq->Time.Microseconds = u->tick_ms * 1000;
    IExec->SendIO((struct IORequest *)u->treq);
    u->timer_busy = TRUE;
}

static void main_loop(struct AUnit *u)
{
    ULONG portsig = 1UL << u->port->mp_SigBit, irqsig = 1UL << u->irq_sig;
    ULONG tsig = 1UL << u->tport->mp_SigBit;
    uint32 start = now_ms(u), last_irqs = 0, last_report = 0;

    timer_start(u);
    for (;;)
    {
        ULONG got;
        struct IOSana2Req *r;
        uint32 tw, tp;
        if (u->pf_t0) u->pf_busy += tb() - u->pf_t0;
        got = IExec->Wait(portsig | irqsig | tsig | SIGBREAKF_CTRL_C);
        u->pf_t0 = tw = tb(); u->pf_wakes++;

        if ((got & SIGBREAKF_CTRL_C) && u->stop) break;
        IExec->ObtainSemaphore(&u->lock);
        u->now = now_ms(u) - start;

        if (got & irqsig)
        {
            uint32 reason, dma;
            IExec->Disable();
            reason = u->irq_reason;
            dma = u->irq_dma;
            u->irq_reason = u->irq_dma = 0;
            IExec->Enable();
            if (reason & 0x2000) LOG("PSM watchdog interrupt\n");
            if (u->hw.rx_dma && (dma & 0xDC00))
            {
                /* fatal DMA error (spec: underflow, descriptor protocol, PCI data/descriptor):
                 * do not let it storm, go back to PIO receive */
                struct bcm *b = &u->hw;
                LOG("RX DMA error %08lx (status %08lx), falling back to PIO\n", dma, bcm_rd32(b, D11_DMA_RX0_STATUS));
                bcm_dma_rx_stop(b);
                b->rx_dma = FALSE;
                bcm_wr32(b, D11_DMA_RX0_CTL, 0x100);
                bcm_wr32(b, 0x20, 0xFFFFFFFF);
            }
        }

        tp = tb(); rx_process(u); u->pf_rxp += tb() - tp;
        tp = tb(); tx_status_drain(u); u->pf_drain += tb() - tp;

        tp = tb();
        while ((r = (struct IOSana2Req *)IExec->GetMsg(u->port)))
            dispatch(u, r);
        u->pf_disp += tb() - tp;
        (void)tw;

        if ((got & tsig) && IExec->CheckIO((struct IORequest *)u->treq))
        {
            IExec->WaitIO((struct IORequest *)u->treq);
            u->timer_busy = FALSE;
            if (u->scanning && (int32)(u->now - u->scan_next) >= 0)
            {
                if (++u->scan_idx >= 13) finish_scan(u);
                else scan_channel(u);
            }
            join_tick(u);
            while (u->tt_left && u->jstate == J_RUN)
            {
                static uint8 junk[1400];
                BOOL bad;
                if (!tx_data(u, u->cur.bssid, 0x88B5, junk, sizeof(junk), NULL, &bad)) break;
                u->tt_left--;
            }
            if (u->now - last_report >= 10000)
            {
                last_report = u->now;
                runtime_knobs(u);
                LOG("[%ld s] irqs %ld, state %ld, tx ok %ld noack %ld, rx %ld, bad %ld\n", u->now / 1000,
                    u->irq_count, (int32)u->jstate, u->tx_ok, u->tx_noack, u->stats.PacketsReceived, u->stats.BadData);
                LOG("  rx frames %ld badhdr %ld, data to us %ld (big %ld, dup %ld); tx data %ld (big %ld: ack %ld noack %ld, last status %04lx)\n",
                    u->d_rxfrm, u->d_rxbadhdr, u->d_rx, u->d_rxbig, u->d_dup, u->d_tx, u->d_txbig, u->d_txbig_ok, u->d_txbig_noack, u->d_lastst);
                LOG("  mac: tx %ld ack %ld, rx badfcs %ld badplcp %ld goodplcp %ld data-for-us %ld acks %ld, resp timeouts %ld, ackctl %04lx, rxfifo0 overflows %ld\n",
                    (uint32)shm_rd16(&u->hw, 0xE0), (uint32)shm_rd16(&u->hw, 0xE6), (uint32)shm_rd16(&u->hw, 0x10A),
                    (uint32)shm_rd16(&u->hw, 0x10C), (uint32)shm_rd16(&u->hw, 0x110), (uint32)shm_rd16(&u->hw, 0x112),
                    (uint32)shm_rd16(&u->hw, 0x11C), (uint32)shm_rd16(&u->hw, 0x134), (uint32)shm_rd16(&u->hw, SHM_ACKCTS_PHYCTL), (uint32)shm_rd16(&u->hw, 0x13A));
                LOG("  raw intr %08lx (mask %08lx) q0 %08lx (mask %08lx) piorx %04lx ucode %ld toolong %ld tooshort %ld badhdr %ld pmq ovf %ld seen %08lx/%08lx\n",
                    bcm_rd32(&u->hw, D11_INTR), bcm_rd32(&u->hw, D11_INTRMASK), bcm_rd32(&u->hw, 0x20), bcm_rd32(&u->hw, 0x24),
                    (uint32)bcm_rd16(&u->hw, D11_PIO_RX0_CTL), (uint32)shm_rd16(&u->hw, 0x40), (uint32)shm_rd16(&u->hw, 0x104),
                    (uint32)shm_rd16(&u->hw, 0x106), (uint32)shm_rd16(&u->hw, 0x108), (uint32)shm_rd16(&u->hw, 0x142), u->d_seen_r, u->d_seen_d);
                LOG("  beacons %ld, with our AID %ld in the TIM %ld, nulls sent %ld, macctl %08lx\n", u->d_beacons, u->aid, u->d_tim,
                    u->d_nulls, bcm_rd32(&u->hw, D11_MACCTL));
                LOG("  raw to us: small %ld big %ld, max len %ld; big by PLCP: cck1 %ld cck2 %ld cck5 %ld cck11 %ld 54M %ld 48M %ld 36M %ld 24M %ld 18M %ld 12M %ld 9M %ld 6M %ld\n",
                    u->d_us_small, u->d_us_big, u->d_maxlen, u->d_us_rate[0], u->d_us_rate[1], u->d_us_rate[2], u->d_us_rate[3],
                    u->d_us_rate[4], u->d_us_rate[12], u->d_us_rate[5], u->d_us_rate[13], u->d_us_rate[6], u->d_us_rate[14], u->d_us_rate[7], u->d_us_rate[15]);
                if (u->jstate == J_RUN && !u->rc_fixed)
                {
                    uint32 i;
                    LOG("  rate control: best %ld fallback %ld;", (uint32)u->rc_rate[u->rc_best], (uint32)u->rc_rate[u->rc_fb]);
                    for (i = 0; i < u->rc_n; i++)
                        if (u->rc_tatt[i]) LOG(" %ld:%ld%%/%ld", (uint32)u->rc_rate[i], (uint32)u->rc_prob[i] * 100 / 1024, u->rc_tatt[i]);
                    LOG("\n");
                }
                if (u->eb_pairs || u->eb_unmatched)
                {
                    uint32 i;
                    LOG("  corrupt/good pairs %ld (unmatched %ld), %ld bits; errored bytes by 16th of frame:", u->eb_pairs,
                        u->eb_unmatched, u->eb_bits);
                    for (i = 0; i < 16; i++) LOG(" %ld", u->eb_bins[i]);
                    LOG("\n");
                }
                LOG("  stored by rate (good/badfcs): 1M %ld/%ld 2M %ld/%ld 5.5M %ld/%ld 11M %ld/%ld 6M %ld/%ld 9M %ld/%ld 12M %ld/%ld 18M %ld/%ld 24M %ld/%ld 36M %ld/%ld 48M %ld/%ld 54M %ld/%ld ? %ld/%ld, short preamble %ld\n",
                    u->d_good_rate[0], u->d_bad_rate[0], u->d_good_rate[1], u->d_bad_rate[1], u->d_good_rate[2], u->d_bad_rate[2],
                    u->d_good_rate[3], u->d_bad_rate[3], u->d_good_rate[4], u->d_bad_rate[4], u->d_good_rate[5], u->d_bad_rate[5],
                    u->d_good_rate[6], u->d_bad_rate[6], u->d_good_rate[7], u->d_bad_rate[7], u->d_good_rate[8], u->d_bad_rate[8],
                    u->d_good_rate[9], u->d_bad_rate[9], u->d_good_rate[10], u->d_bad_rate[10], u->d_good_rate[11], u->d_bad_rate[11],
                    u->d_good_rate[12], u->d_bad_rate[12], u->d_short_pre);
                {
                    /* time base ~41.5 MHz on the mini: ticks * 10 / 415 = us */
                    static uint32 rep_tb;
                    uint32 nowtb = tb(), el = nowtb - rep_tb;
#define US(x)  ((uint32)(((uint64)(x) * 10) / 415))
#define AVG(x, n) ((n) ? US((x) / (n)) : 0)
                    if (rep_tb)
                        LOG("  prof: busy %ld.%ld%% wakes %ld; rx proc %ld ms, txstat %ld ms, cmds %ld ms; rx pio %ld fr %ld us/fr (big %ld fr %ld us/fr); ccmp dec %ld us/fr x%ld; deliver %ld us x%ld; ccmp enc %ld us/fr x%ld; tx pio %ld us/fr x%ld; dma err %ld span %ld\n",
                            (uint32)((uint64)u->pf_busy * 100 / el), (uint32)((uint64)u->pf_busy * 1000 / el % 10), u->pf_wakes,
                            US(u->pf_rxp) / 1000, US(u->pf_drain) / 1000, US(u->pf_disp) / 1000,
                            u->pf_pion, AVG(u->pf_pio, u->pf_pion), u->pf_piobn, AVG(u->pf_piob, u->pf_piobn),
                            AVG(u->pf_dec, u->pf_decn), u->pf_decn, AVG(u->pf_del, u->pf_deln), u->pf_deln,
                            AVG(u->pf_enc, u->pf_encn), u->pf_encn, AVG(u->pf_txp, u->pf_txpn), u->pf_txpn, u->hw.rx_dmaerr, u->hw.rx_span);
#undef AVG
#undef US
                    rep_tb = nowtb;
                    u->pf_pio = u->pf_pion = u->pf_piob = u->pf_piobn = u->pf_dec = u->pf_decn = u->pf_del = u->pf_deln = 0;
                    u->pf_enc = u->pf_encn = u->pf_txp = u->pf_txpn = u->pf_busy = u->pf_wakes = 0;
                    u->pf_rxp = u->pf_drain = u->pf_disp = 0;
                }
                /* no interrupts: poll faster */
                if (u->irq_count == last_irqs && u->tick_ms != 2) { LOG("no interrupts: polling every 2 ms\n"); u->tick_ms = 2; }
                last_irqs = u->irq_count;
            }
            timer_start(u);
        }

        if (u->online && u->jstate == J_RUN) flush_writes(u);
        IExec->ReleaseSemaphore(&u->lock);
    }

    if (u->timer_busy)
    {
        IExec->AbortIO((struct IORequest *)u->treq);
        IExec->WaitIO((struct IORequest *)u->treq);
        u->timer_busy = FALSE;
    }
}

static int32 unit_proc(STRPTR args, int32 len, struct ExecBase *sysbase)
{
    struct AUnit *u = aunit;
    struct IOSana2Req *r, *rnx;
    (void)args; (void)len; (void)sysbase;

    u->irq_sig = -1;
    u->port = IExec->CreateMsgPort();
    u->init_ok = u->port && hw_start(u);
    if (!u->init_ok)
    {
        hw_stop(u);
        IExec->Forbid();
        IExec->Signal(u->parent, 1UL << u->parent_sig);
        return 0;
    }
    IExec->Signal(u->parent, 1UL << u->parent_sig);

    main_loop(u);

    IExec->ObtainSemaphore(&u->lock);
    go_offline(u);
    FOR_LIST(&u->scan_reqs, r, rnx) { IExec->Remove((struct Node *)r); reply(r, IOERR_ABORTED, 0); }
    IExec->ReleaseSemaphore(&u->lock);
    hw_stop(u);
    IExec->Forbid();
    IExec->Signal(u->parent, 1UL << u->parent_sig);
    return 0;
}

static BOOL unit_start(struct AUnit *u)
{
    BOOL ok;
    if (!DOSBase)
    {
        if (!(DOSBase = IExec->OpenLibrary("dos.library", 50))) return FALSE;
        if (!(IDOS = (struct DOSIFace *)IExec->GetInterface(DOSBase, "main", 1, NULL)))
        { IExec->CloseLibrary(DOSBase); DOSBase = NULL; return FALSE; }
    }
    /* fresh state for every session (keep list heads and the semaphore) */
    memset(&u->hw, 0, sizeof(u->hw));
    memset(&u->fw, 0, sizeof(u->fw));
    u->expbase = NULL; u->ITimer = NULL;
    u->irq_installed = FALSE; u->irq_reason = u->irq_dma = u->irq_count = 0;
    u->tport = NULL; u->treq = NULL; u->timer_open = u->timer_busy = FALSE;
    u->now = 0;
    u->configured = u->online = FALSE;
    memset(&u->stats, 0, sizeof(u->stats));
    u->bsstab = NULL; u->nbss = 0;
    u->scanning = FALSE; u->scan_count = 0;
    u->want = FALSE; u->want_ssid_len = 0; u->want_bssid_set = FALSE; u->wpa_ie_len = 0;
    u->jstate = J_IDLE; u->jretry_at = 0;
    memset(&u->cur, 0, sizeof(u->cur));
    clear_keys(u);
    u->cookie = 0; u->out_bytes = u->out_frames = 0;
    memset(u->slot_kind, 0, sizeof(u->slot_kind));
    u->tx_ok = u->tx_noack = 0;

    u->parent = IExec->FindTask(NULL);
    if ((u->parent_sig = IExec->AllocSignal(-1)) < 0) return FALSE;
    IExec->SetSignal(0, 1UL << u->parent_sig);
    u->stop = FALSE;

    u->task = (struct Task *)IDOS->CreateNewProcTags(
        NP_Entry, unit_proc,
        NP_Name, "airport.device unit 0",
        NP_Priority, 5,
        NP_StackSize, 32768,
        TAG_DONE);
    if (!u->task) { IExec->FreeSignal(u->parent_sig); return FALSE; }

    IExec->Wait(1UL << u->parent_sig);
    ok = u->init_ok;
    IExec->FreeSignal(u->parent_sig);
    if (!ok) u->task = NULL;
    return ok;
}

static void unit_stop(struct AUnit *u)
{
    if (!u->task) return;
    u->parent = IExec->FindTask(NULL);
    u->parent_sig = IExec->AllocSignal(-1);
    IExec->SetSignal(0, 1UL << u->parent_sig);
    u->stop = TRUE;
    IExec->Signal(u->task, SIGBREAKF_CTRL_C);
    IExec->Wait(1UL << u->parent_sig);
    IExec->FreeSignal(u->parent_sig);
    u->task = NULL;
}

/* ---------------------------------------------------------------------- */
/* Device interface                                                       */

static uint32 mgr_Obtain(struct DeviceManagerInterface *Self) { return ++Self->Data.RefCount; }
static uint32 mgr_Release(struct DeviceManagerInterface *Self) { return --Self->Data.RefCount; }

static BPTR do_expunge(void)
{
    BPTR seg;
    if (abase->dev.dd_Library.lib_OpenCnt)
    {
        abase->dev.dd_Library.lib_Flags |= LIBF_DELEXP;
        return ZERO;
    }
    seg = abase->seglist;
    IExec->Remove(&abase->dev.dd_Library.lib_Node);
    if (IDOS) IExec->DropInterface((struct Interface *)IDOS);
    if (DOSBase) IExec->CloseLibrary(DOSBase);
    IDOS = NULL; DOSBase = NULL;
    if (aunit) IExec->FreeVec(aunit);
    aunit = NULL;
    IExec->DeleteLibrary(&abase->dev.dd_Library);
    return seg;
}

static APTR mgr_Expunge(struct DeviceManagerInterface *Self)
{
    (void)Self;
    return (APTR)do_expunge();
}

static VOID mgr_Open(struct DeviceManagerInterface *Self, struct IORequest *ior, uint32 unitnum, uint32 flags)
{
    struct IOSana2Req *r = (struct IOSana2Req *)ior;
    struct AUnit *u;
    struct Opener *o = NULL;
    const struct TagItem *tags, *t;
    (void)Self;

    abase->dev.dd_Library.lib_OpenCnt++;
    ior->io_Error = IOERR_OPENFAIL;
    IExec->DebugPrintF("airport: Open unit %ld flags %08lx size %ld task \"%s\"\n", unitnum, flags,
        (uint32)ior->io_Message.mn_Length, IExec->FindTask(NULL)->tc_Node.ln_Name ? IExec->FindTask(NULL)->tc_Node.ln_Name : (STRPTR)"?");

    if (unitnum != 0 || ior->io_Message.mn_Length < sizeof(struct IOSana2Req))
        goto fail;

    IExec->ObtainSemaphore(&abase->lock);
    u = aunit;
    if (u->u.unit_OpenCnt && ((flags & SANA2OPF_MINE) || (u->u.unit_flags & UNITF_ACTIVE)))
    { ior->io_Error = IOERR_UNITBUSY; goto fail_locked; }

    if (!(o = IExec->AllocVecTags(sizeof(*o), AVT_Type, MEMF_SHARED, AVT_ClearWithValue, 0, TAG_DONE))) goto fail_locked;
    new_list(&o->read_list);
    new_list(&o->orphan_list);
    new_list(&o->event_list);
    new_list(&o->mgmt_list);
    o->prom = (flags & SANA2OPF_PROM) != 0;
    tags = r->ios2_BufferManagement;
    while ((t = next_tag(&tags)))
    {
        if (t->ti_Tag == S2_CopyToBuff) o->rx_copy = (APTR)t->ti_Data;
        else if (t->ti_Tag == S2_CopyFromBuff) o->tx_copy = (APTR)t->ti_Data;
    }

    if (u->u.unit_OpenCnt == 0)
    {
        new_list(&u->openers);
        new_list(&u->pending_writes);
        new_list(&u->scan_reqs);
        if (!unit_start(u)) goto fail_locked;
    }

    LOG("Open unit %ld flags %08lx size %ld task \"%s\"\n", unitnum, flags, (uint32)ior->io_Message.mn_Length,
        IExec->FindTask(NULL)->tc_Node.ln_Name ? IExec->FindTask(NULL)->tc_Node.ln_Name : (STRPTR)"?");
    log_tags("Open buffer management", r->ios2_BufferManagement);
    if (!o->rx_copy || !o->tx_copy) LOG("Open without copy functions: control only\n");
    IExec->ObtainSemaphore(&u->lock);
    IExec->AddTail((struct List *)&u->openers, (struct Node *)o);
    IExec->ReleaseSemaphore(&u->lock);

    if (flags & SANA2OPF_MINE) u->u.unit_flags |= UNITF_ACTIVE;
    u->u.unit_OpenCnt++;
    r->ios2_BufferManagement = o;
    ior->io_Unit = &u->u;
    ior->io_Error = 0;
    abase->dev.dd_Library.lib_Flags &= ~LIBF_DELEXP;
    IExec->ReleaseSemaphore(&abase->lock);
    return;

fail_locked:
    IExec->ReleaseSemaphore(&abase->lock);
fail:
    LOG("Open failed (error %ld)\n", (int32)ior->io_Error);
    IExec->DebugPrintF("airport: Open failed (error %ld)\n", (int32)ior->io_Error);
    if (o) IExec->FreeVec(o);
    ior->io_Device = (struct Device *)-1;
    ior->io_Unit = (struct Unit *)-1;
    abase->dev.dd_Library.lib_OpenCnt--;
}

static APTR mgr_Close(struct DeviceManagerInterface *Self, struct IORequest *ior)
{
    struct IOSana2Req *r = (struct IOSana2Req *)ior;
    struct AUnit *u = (struct AUnit *)ior->io_Unit;
    struct Opener *o = r->ios2_BufferManagement;
    struct IOSana2Req *q, *qnx;
    (void)Self;

    LOG("Close\n");
    IExec->ObtainSemaphore(&abase->lock);
    IExec->ObtainSemaphore(&u->lock);
    FOR_LIST(&o->read_list, q, qnx) { IExec->Remove((struct Node *)q); reply(q, IOERR_ABORTED, 0); }
    FOR_LIST(&o->orphan_list, q, qnx) { IExec->Remove((struct Node *)q); reply(q, IOERR_ABORTED, 0); }
    FOR_LIST(&o->event_list, q, qnx) { IExec->Remove((struct Node *)q); reply(q, IOERR_ABORTED, 0); }
    FOR_LIST(&o->mgmt_list, q, qnx) { IExec->Remove((struct Node *)q); reply(q, IOERR_ABORTED, 0); }
    IExec->Remove((struct Node *)o);
    IExec->ReleaseSemaphore(&u->lock);
    IExec->FreeVec(o);

    if (--u->u.unit_OpenCnt == 0)
    {
        u->u.unit_flags &= ~UNITF_ACTIVE;
        unit_stop(u);
    }
    ior->io_Device = (struct Device *)-1;
    ior->io_Unit = (struct Unit *)-1;
    IExec->ReleaseSemaphore(&abase->lock);

    if (--abase->dev.dd_Library.lib_OpenCnt == 0 && (abase->dev.dd_Library.lib_Flags & LIBF_DELEXP))
        return (APTR)do_expunge();
    return NULL;
}

static VOID mgr_BeginIO(struct DeviceManagerInterface *Self, struct IORequest *ior)
{
    struct AUnit *u = (struct AUnit *)ior->io_Unit;
    (void)Self;
    ior->io_Message.mn_Node.ln_Type = NT_MESSAGE;
    ior->io_Flags &= ~IOF_QUICK;
    IExec->PutMsg(u->port, &ior->io_Message);
}

static BOOL remove_if_in(struct MinList *l, struct IORequest *ior)
{
    struct MinNode *n, *nx;
    FOR_LIST(l, n, nx)
        if (n == (struct MinNode *)ior)
        {
            IExec->Remove((struct Node *)n);
            return TRUE;
        }
    return FALSE;
}

static VOID mgr_AbortIO(struct DeviceManagerInterface *Self, struct IORequest *ior)
{
    struct AUnit *u = (struct AUnit *)ior->io_Unit;
    struct Opener *o = ((struct IOSana2Req *)ior)->ios2_BufferManagement;
    BOOL found;
    (void)Self;

    IExec->ObtainSemaphore(&u->lock);
    IExec->Disable();
    found = remove_if_in((struct MinList *)&u->port->mp_MsgList, ior);
    IExec->Enable();
    if (!found) found = remove_if_in(&o->read_list, ior) || remove_if_in(&o->orphan_list, ior) ||
                        remove_if_in(&o->event_list, ior) || remove_if_in(&o->mgmt_list, ior) ||
                        remove_if_in(&u->pending_writes, ior) || remove_if_in(&u->scan_reqs, ior);
    if (found) reply((struct IOSana2Req *)ior, IOERR_ABORTED, 0);
    IExec->ReleaseSemaphore(&u->lock);
}

static const APTR mgr_vectors[] = {
    (APTR)mgr_Obtain,
    (APTR)mgr_Release,
    NULL,
    NULL,
    (APTR)mgr_Open,
    (APTR)mgr_Close,
    (APTR)mgr_Expunge,
    NULL,
    (APTR)mgr_BeginIO,
    (APTR)mgr_AbortIO,
    (APTR)-1
};

static const struct TagItem mgr_tags[] = {
    { MIT_Name, (Tag)"__device" },
    { MIT_VectorTable, (Tag)mgr_vectors },
    { MIT_Version, 1 },
    { TAG_DONE, 0 }
};

static const uint32 dev_interfaces[] = { (uint32)mgr_tags, 0 };

static struct Library *dev_init(struct Library *lib, BPTR seglist, struct ExecIFace *iexec)
{
    struct ABase *b = (struct ABase *)lib;

    IExec = iexec;
    abase = b;
    b->seglist = seglist;
    lib->lib_Node.ln_Type = NT_DEVICE;
    lib->lib_Node.ln_Pri = 0;
    lib->lib_Node.ln_Name = (STRPTR)DEVNAME;
    lib->lib_Flags = LIBF_SUMUSED | LIBF_CHANGED;
    lib->lib_Version = VERSION;
    lib->lib_Revision = REVISION;
    lib->lib_IdString = (STRPTR)VSTRING;
    IExec->InitSemaphore(&b->lock);

    if (!(aunit = IExec->AllocVecTags(sizeof(struct AUnit), AVT_Type, MEMF_SHARED, AVT_ClearWithValue, 0, TAG_DONE)))
        return NULL;
    IExec->InitSemaphore(&aunit->lock);
    new_list(&aunit->openers);
    new_list(&aunit->pending_writes);
    new_list(&aunit->scan_reqs);
    return lib;
}

static const struct TagItem create_tags[] = {
    { CLT_DataSize, sizeof(struct ABase) },
    { CLT_InitFunc, (Tag)dev_init },
    { CLT_Interfaces, (Tag)dev_interfaces },
    { TAG_DONE, 0 }
};

static const char __attribute__((used)) verstag[] = "$VER: " VSTRING;

const struct Resident __attribute__((used)) dev_resident = {
    RTC_MATCHWORD,
    (struct Resident *)&dev_resident,
    (APTR)(&dev_resident + 1),
    RTF_NATIVE | RTF_AUTOINIT,
    VERSION,
    NT_DEVICE,
    0,
    DEVNAME,
    VSTRING,
    (APTR)create_tags
};
