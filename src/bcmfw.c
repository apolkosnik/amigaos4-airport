/*
 * bcmfw - stage 1 test for the AirPort Extreme driver (BCM4306 class, SSB bus):
 * reset the 802.11 core, check chip access, read PHY and radio IDs, upload the
 * microcode + PCM microcode, start the PSM and see whether the firmware comes up.
 * Afterwards the core is put back into reset and the PCI state restored.
 *
 * Written from the public bcm-v4 / bcm-specs hardware specifications only.
 *
 *   bcmfw [DIR=<dir with ucode5.fw, pcm5.fw>]   (default DEVS:Firmware/b43)
 *         [NOUPLOAD/S]                           (reset + IDs only)
 */

#include <exec/exec.h>
#include <dos/dos.h>
#include <expansion/pci.h>
#include <proto/exec.h>
#include <proto/dos.h>
#include <proto/expansion.h>

struct ExecIFace *IExec;
struct Library *DOSBase;
struct DOSIFace *IDOS;
struct PCIIFace *IPCI;

static const char __attribute__((used)) verstag[] = "$VER: bcmfw 0.1 (16.12.2026)";

/* PCI config space */
#define BCM_BAR0_WIN    0x80
#define BCM_GPIO_IN     0xB0
#define SSB_ENUM_BASE   0x18000000

/* Backplane registers (every core) */
#define SSB_IMSTATE     0xF90
#define SSB_TMSLOW      0xF98
#define SSB_TMSHIGH     0xF9C
#define SSB_IDLOW       0xFF8
#define SSB_IDHIGH      0xFFC

#define TMSL_RESET      0x00000001
#define TMSL_CLOCK      0x00010000
#define TMSL_FGC        0x00020000
#define TMSH_SERR       0x00000001
#define TMSH_BUSY       0x00000004
#define IMS_IBE         0x00020000
#define IMS_TO          0x00040000

/* 802.11 core flags (TM State Low) */
#define D11_GMODE       0x20000000
#define D11_PHYRESET    0x00080000
#define D11_PHYCLK      0x00040000

/* 802.11 core registers */
#define D11_MACCTL      0x120
#define D11_INTR        0x128
#define D11_INTRMASK    0x12C
#define D11_OBJCTL      0x160
#define D11_OBJDATA     0x164
#define D11_OBJDATAHI   0x166
#define D11_TSF_CFP_REP 0x188
#define D11_TSF_CFP_START 0x18C
#define D11_PHYVER      0x3E0
#define D11_PHY_ACTIVE  0x3E6
#define D11_RADIO_CTL   0x3F6
#define D11_RADIO_HI    0x3F8
#define D11_RADIO_LO    0x3FA

#define MACCTL_PSM_RUN  0x00000002
#define MACCTL_PSM_JMP0 0x00000004
#define MACCTL_IHR      0x00000400
#define MACCTL_INFRA    0x00020000
#define INTR_MAC_SUSPENDED 0x00000001

#define OBJ_UCODE       0x00000000
#define OBJ_SHM         0x00010000
#define OBJ_IHR         0x00030000
#define OBJ_AUTOINC_W   0x01000000
#define OBJ_AUTOINC_R   0x02000000

static volatile uint8 *regs;

static inline uint32 rd32(uint32 off)
{
    uint32 v;
    __asm__ volatile ("lwbrx %0,%1,%2; eieio" : "=r"(v) : "b"(regs), "r"(off) : "memory");
    return v;
}
static inline uint16 rd16(uint32 off)
{
    uint16 v;
    __asm__ volatile ("lhbrx %0,%1,%2; eieio" : "=r"(v) : "b"(regs), "r"(off) : "memory");
    return v;
}
static inline void wr32(uint32 off, uint32 v)
{
    __asm__ volatile ("stwbrx %0,%1,%2; eieio" : : "r"(v), "b"(regs), "r"(off) : "memory");
}
static inline void wr16(uint32 off, uint16 v)
{
    __asm__ volatile ("sthbrx %0,%1,%2; eieio" : : "r"(v), "b"(regs), "r"(off) : "memory");
}

/* Short waits: the tool is not timing critical, so whole ticks are fine */
static void settle(void) { IDOS->Delay(1); }

static BOOL map_core(struct PCIDevice *d, uint32 idx)
{
    uint32 want = SSB_ENUM_BASE + idx * 0x1000, i;
    for (i = 0; i < 10; i++) {
        d->WriteConfigLong(BCM_BAR0_WIN, want);
        if (d->ReadConfigLong(BCM_BAR0_WIN) == want) return TRUE;
    }
    return FALSE;
}

static uint32 reject_bit(void)
{
    /* Sonics revision code in Core ID Low: 0 = 2.2 (reject 0x2), else 2.3 (0x4) */
    return (rd32(SSB_IDLOW) >> 28) ? 0x4 : 0x2;
}

static void core_disable(uint32 flags)
{
    uint32 tl = rd32(SSB_TMSLOW), rej = reject_bit(), i;
    if (tl & TMSL_RESET) return;
    if (tl & TMSL_CLOCK) {
        wr32(SSB_TMSLOW, tl | rej); (void)rd32(SSB_TMSLOW); settle();
        for (i = 0; i < 50 && (rd32(SSB_TMSHIGH) & TMSH_BUSY); i++) settle();
        if (rd32(SSB_IDLOW) & 0x80) {
            wr32(SSB_IMSTATE, rd32(SSB_IMSTATE) | 0x02000000); (void)rd32(SSB_IMSTATE); settle();
            for (i = 0; i < 50 && (rd32(SSB_IMSTATE) & 0x01800000); i++) settle();
        }
        wr32(SSB_TMSLOW, flags | TMSL_FGC | TMSL_CLOCK | rej | TMSL_RESET);
        (void)rd32(SSB_TMSLOW); settle();
        if (rd32(SSB_IDLOW) & 0x80)
            wr32(SSB_IMSTATE, rd32(SSB_IMSTATE) & ~0x02000000);
    }
    wr32(SSB_TMSLOW, flags | rej | TMSL_RESET);
    (void)rd32(SSB_TMSLOW); settle();
}

static void core_enable(uint32 flags)
{
    uint32 v;
    core_disable(flags);
    wr32(SSB_TMSLOW, flags | TMSL_FGC | TMSL_CLOCK | TMSL_RESET); (void)rd32(SSB_TMSLOW); settle();
    if (rd32(SSB_TMSHIGH) & TMSH_SERR) wr32(SSB_TMSHIGH, 0);
    v = rd32(SSB_IMSTATE);
    if (v & (IMS_IBE | IMS_TO)) wr32(SSB_IMSTATE, v & ~(IMS_IBE | IMS_TO));
    wr32(SSB_TMSLOW, flags | TMSL_FGC | TMSL_CLOCK); (void)rd32(SSB_TMSLOW); settle();
    wr32(SSB_TMSLOW, flags | TMSL_CLOCK); (void)rd32(SSB_TMSLOW); settle();
}

static uint16 shm_rd16(uint32 byteoff)
{
    wr32(D11_OBJCTL, OBJ_SHM | (byteoff >> 2));
    return (byteoff & 2) ? rd16(D11_OBJDATAHI) : rd16(D11_OBJDATA);
}
static uint32 shm_rd32(uint32 byteoff)
{
    wr32(D11_OBJCTL, OBJ_SHM | (byteoff >> 2));
    return rd32(D11_OBJDATA);
}
static void shm_wr32(uint32 byteoff, uint32 v)
{
    wr32(D11_OBJCTL, OBJ_SHM | (byteoff >> 2));
    wr32(D11_OBJDATA, v);
}

static void IUtility_strlcpy(char *d, CONST_STRPTR s, uint32 n)
{
    uint32 i = 0;
    while (i + 1 < n && s[i]) { d[i] = s[i]; i++; }
    d[i] = 0;
}

/* .fw file: char type, u8 version (1), u16 pad, be32 size, then data */
static uint8 *load_fw(STRPTR dir, CONST_STRPTR name, uint32 *size, char want)
{
    char path[256];
    BPTR fh;
    int64 len;
    uint8 *buf = NULL;

    IUtility_strlcpy(path, dir, sizeof path);
    IDOS->AddPart(path, name, sizeof path);
    if (!(fh = IDOS->Open(path, MODE_OLDFILE))) { IDOS->Printf("cannot open %s\n", path); return NULL; }
    len = IDOS->GetFileSize(fh);
    if (len > 8 && len < 0x40000 && (buf = IExec->AllocVecTags((uint32)len, AVT_Type, MEMF_PRIVATE, TAG_DONE))) {
        if (IDOS->Read(fh, buf, (int32)len) != (int32)len) { IExec->FreeVec(buf); buf = NULL; }
    }
    IDOS->Close(fh);
    if (!buf) { IDOS->Printf("cannot read %s\n", path); return NULL; }
    *size = ((uint32)buf[4] << 24) | ((uint32)buf[5] << 16) | ((uint32)buf[6] << 8) | buf[7];
    if (buf[0] != want || buf[1] != 1 || *size + 8 != (uint32)len || (*size & 3)) {
        IDOS->Printf("%s: bad header (type %lc ver %ld size %ld, file %ld)\n", path, (int32)buf[0], (int32)buf[1], *size, (int32)len);
        IExec->FreeVec(buf);
        return NULL;
    }
    IDOS->Printf("%s: %ld bytes\n", path, *size);
    return buf;
}

static inline uint32 be32(const uint8 *p)
{
    return ((uint32)p[0] << 24) | ((uint32)p[1] << 16) | ((uint32)p[2] << 8) | p[3];
}

enum { ARG_DIR, ARG_NOUPLOAD, ARG_COUNT };

int32 _start(STRPTR argstr, int32 arglen, struct ExecBase *sysbase)
{
    LONG args[ARG_COUNT] = { 0 };
    struct RDArgs *rda = NULL;
    struct Library *ExpBase = NULL;
    struct PCIDevice *d = NULL;
    uint8 *ucode = NULL, *pcm = NULL;
    uint32 ucode_len = 0, pcm_len = 0;
    uint16 oldcmd = 0;
    uint32 oldwin = 0, oldtl = 0, core = 0, i, v;
    BOOL touched = FALSE, enabled = FALSE;
    STRPTR dir = (STRPTR)"DEVS:Firmware/b43";
    int32 rc = RETURN_FAIL;

    (void)argstr; (void)arglen;
    IExec = (struct ExecIFace *)sysbase->MainInterface;
    IExec->Obtain();
    if (!(DOSBase = IExec->OpenLibrary("dos.library", 50))) goto out;
    if (!(IDOS = (struct DOSIFace *)IExec->GetInterface(DOSBase, "main", 1, NULL))) goto out;
    if (!(rda = IDOS->ReadArgs("DIR/K,NOUPLOAD/S", args, NULL))) { IDOS->PrintFault(IDOS->IoErr(), "bcmfw"); goto out; }
    if (args[ARG_DIR]) dir = (STRPTR)args[ARG_DIR];

    if (!args[ARG_NOUPLOAD]) {
        if (!(ucode = load_fw(dir, "ucode5.fw", &ucode_len, 'u'))) goto out;
        if (!(pcm = load_fw(dir, "pcm5.fw", &pcm_len, 'p'))) goto out;
    }

    if (!(ExpBase = IExec->OpenLibrary("expansion.library", 50)) ||
        !(IPCI = (struct PCIIFace *)IExec->GetInterface(ExpBase, "pci", 1, NULL)))
    { IDOS->Printf("no PCI interface\n"); goto out; }
    if (!(d = IPCI->FindDeviceTags(FDT_VendorID, 0x14e4, FDT_Class, 0x028000, FDT_ClassMask, 0xffff00, TAG_DONE)))
    { IDOS->Printf("no Broadcom network controller\n"); rc = RETURN_WARN; goto out; }
    if (!d->Lock(PCI_LOCK_EXCLUSIVE)) { IDOS->Printf("card is in use\n"); goto out; }
    if (!(d->ReadConfigLong(BCM_GPIO_IN) & 0x40)) { IDOS->Printf("crystal is off: not touching the card\n"); goto unlock; }
    regs = (volatile uint8 *)(d->ReadConfigLong(PCI_BASE_ADDRESS_0) & PCI_BASE_ADDRESS_MEM_MASK);
    if (!regs) { IDOS->Printf("BAR0 not assigned\n"); goto unlock; }

    oldcmd = d->ReadConfigWord(PCI_COMMAND);
    oldwin = d->ReadConfigLong(BCM_BAR0_WIN);
    touched = TRUE;
    d->WriteConfigWord(PCI_COMMAND, oldcmd | PCI_COMMAND_MEMORY);

    for (i = 0; i < 8; i++) {
        if (!map_core(d, i)) break;
        if (((rd32(SSB_IDHIGH) & 0x8ff0) >> 4) == 0x812) { core = i; break; }
    }
    if (i == 8 || !core) { IDOS->Printf("no 802.11 core found\n"); goto restore; }
    v = rd32(SSB_IDHIGH);
    oldtl = rd32(SSB_TMSLOW);
    IDOS->Printf("802.11 core %ld rev %ld, tmslow %08lx tmshigh %08lx\n", core,
        ((v & 0x7000) >> 8) | (v & 0xf), oldtl, rd32(SSB_TMSHIGH));

    /* 802.11 core reset (G mode, PHY clock on, PHY held in reset) */
    core_enable(D11_GMODE | D11_PHYCLK | D11_PHYRESET);
    enabled = TRUE;
    settle();                                           /* PLL on: >= 150 us */
    wr32(SSB_TMSLOW, rd32(SSB_TMSLOW) & ~D11_PHYRESET); /* PHY out of reset */
    (void)rd32(SSB_TMSLOW); settle();
    wr16(D11_PHY_ACTIVE, 0);
    wr32(D11_MACCTL, rd32(D11_MACCTL) | MACCTL_IHR);
    IDOS->Printf("after reset: tmslow %08lx tmshigh %08lx imstate %08lx macctl %08lx intr %08lx\n",
        rd32(SSB_TMSLOW), rd32(SSB_TMSHIGH), rd32(SSB_IMSTATE), rd32(D11_MACCTL), rd32(D11_INTR));

    /* Validate chip access */
    {
        uint32 save = shm_rd32(0), a, b;
        BOOL ok;
        shm_wr32(0, 0xAA5555AA); a = shm_rd32(0);
        shm_wr32(0, 0x55AAAA55); b = shm_rd32(0);
        shm_wr32(0, save);
        ok = (a == 0xAA5555AA && b == 0x55AAAA55);
        wr16(D11_TSF_CFP_START, 0xAAAA);
        wr32(D11_TSF_CFP_START, 0xCCCCBBBB);
        v = ((uint32)rd16(0x604) << 16) | rd16(0x606);
        wr32(D11_TSF_CFP_START, 0);
        IDOS->Printf("SHM test %s (%08lx %08lx), TSF 0x604/0x606 %08lx (want BBBBCCCC), macctl|bit31 %08lx (want 80000400), intr %08lx (want 0)\n",
            ok ? (STRPTR)"ok" : (STRPTR)"FAILED", a, b, v, rd32(D11_MACCTL) | 0x80000000, rd32(D11_INTR));
        if (!ok) goto disable;
    }

    /* PHY and radio */
    v = rd16(D11_PHYVER);
    IDOS->Printf("PHY: analog %ld type %ld rev %ld (raw %04lx)\n", v >> 12, (v >> 8) & 0xf, v & 0xf, v);
    wr16(D11_RADIO_CTL, 1); v = (uint32)rd16(D11_RADIO_HI) << 16;
    wr16(D11_RADIO_CTL, 1); v |= rd16(D11_RADIO_LO);
    IDOS->Printf("radio id %08lx: revision %ld version %04lx manufacturer %03lx\n", v, v >> 28, (v >> 12) & 0xffff, v & 0xfff);

    if (args[ARG_NOUPLOAD]) { rc = RETURN_OK; goto disable; }

    /* Microcode upload */
    wr32(D11_MACCTL, MACCTL_IHR | MACCTL_PSM_JMP0);
    wr32(D11_OBJCTL, OBJ_AUTOINC_W | OBJ_AUTOINC_R | OBJ_UCODE);
    for (i = 0; i < ucode_len; i += 4) wr32(D11_OBJDATA, be32(ucode + 8 + i));
    wr32(D11_OBJCTL, OBJ_IHR | 0x1EA);
    wr32(D11_OBJDATA, 0x4000);
    wr32(D11_OBJCTL, OBJ_IHR | 0x1EB);
    for (i = 0; i < pcm_len; i += 4) wr32(D11_OBJDATA, be32(pcm + 8 + i));
    IDOS->Printf("uploaded %ld + %ld bytes\n", ucode_len, pcm_len);

    /* Start the PSM and wait for the firmware to report in (MAC suspended) */
    wr32(D11_INTR, 0xFFFFFFFF);
    wr32(D11_MACCTL, MACCTL_INFRA | MACCTL_IHR | MACCTL_PSM_RUN);
    for (i = 0; i < 50; i++) {
        if (rd32(D11_INTR) & INTR_MAC_SUSPENDED) break;
        settle();
    }
    v = rd32(D11_INTR);
    IDOS->Printf("firmware %s after %ld ticks: intr %08lx macctl %08lx\n",
        (v & INTR_MAC_SUSPENDED) ? (STRPTR)"is up" : (STRPTR)"did NOT come up", i, v, rd32(D11_MACCTL));
    if (v & INTR_MAC_SUSPENDED) {
        uint16 rh = shm_rd16(0), rl = shm_rd16(2), date = shm_rd16(4), tm = shm_rd16(6);
        IDOS->Printf("ucode revision %ld.%ld (%04lx%04lx), built 20%02ld-%02ld-%02ld %02ld:%02ld:%02ld\n",
            (uint32)rh, (uint32)rl, (uint32)rh, (uint32)rl,
            (uint32)(date >> 12) + 0, (uint32)(date >> 8) & 0xf, (uint32)date & 0xff,
            (uint32)tm >> 11, ((uint32)tm >> 5) & 0x3f, ((uint32)tm & 0x1f) * 2);
        rc = RETURN_OK;
    }
    /* Stop the PSM again */
    wr32(D11_MACCTL, MACCTL_IHR);
    (void)rd32(D11_MACCTL);

disable:
    if (enabled) {
        wr32(D11_INTRMASK, 0);
        wr16(D11_PHY_ACTIVE, 0xF4);
        core_disable(0);
        if (oldtl & TMSL_RESET) { wr32(SSB_TMSLOW, oldtl); (void)rd32(SSB_TMSLOW); }
        IDOS->Printf("core back in reset: tmslow %08lx\n", rd32(SSB_TMSLOW));
    }
restore:
    if (touched) {
        d->WriteConfigLong(BCM_BAR0_WIN, oldwin);
        d->WriteConfigWord(PCI_COMMAND, oldcmd);
        IDOS->Printf("restored window %08lx, command %04lx\n", oldwin, (uint32)oldcmd);
    }
unlock:
    d->Unlock();
out:
    if (d) IPCI->FreeDevice(d);
    if (IPCI) IExec->DropInterface((struct Interface *)IPCI);
    if (ExpBase) IExec->CloseLibrary(ExpBase);
    if (ucode) IExec->FreeVec(ucode);
    if (pcm) IExec->FreeVec(pcm);
    if (rda) IDOS->FreeArgs(rda);
    if (IDOS) IExec->DropInterface((struct Interface *)IDOS);
    if (DOSBase) IExec->CloseLibrary(DOSBase);
    IExec->Release();
    return rc;
}
