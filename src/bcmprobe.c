/*
 * bcmprobe - read-only look at a Broadcom AirPort Extreme card (BCM43xx, SSB bus)
 * for AmigaOS 4.1 on G4 Macs.
 *
 * Written from the public bcm-v4 / bcm-specs hardware specifications only.
 *
 * What it changes, and puts back: PCI memory decoding (command register) and the
 * BAR0 backplane window (config 0x80). It never resets or enables a core.
 * Reads: each core's ID / state registers and the SPROM shadow (BAR0 + 0x1000).
 *
 *   bcmprobe [WORDS=n]   (SPROM words to dump, default 64 = 128 bytes)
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

static const char __attribute__((used)) verstag[] = "$VER: bcmprobe 0.1 (16.12.2026)";

#define BCM_BAR0_WIN    0x80        /* backplane address space 0 (config space) */
#define SSB_ENUM_BASE   0x18000000  /* core n at SSB_ENUM_BASE + n * 0x1000 */
#define SSB_IMSTATE     0xF90
#define SSB_TMSLOW      0xF98
#define SSB_TMSHIGH     0xF9C
#define SSB_IDLOW       0xFF8
#define SSB_IDHIGH      0xFFC
#define SSB_SPROM       0x1000      /* SPROM shadow (ChipCommon rev < 31) */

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

static BOOL map_core(struct PCIDevice *d, uint32 idx)
{
    uint32 want = SSB_ENUM_BASE + idx * 0x1000, i;
    for (i = 0; i < 10; i++) {
        d->WriteConfigLong(BCM_BAR0_WIN, want);
        if (d->ReadConfigLong(BCM_BAR0_WIN) == want) return TRUE;
    }
    return FALSE;
}

static const char *core_name(uint32 t)
{
    switch (t) {
    case 0x800: return "ChipCommon";
    case 0x804: return "PCI";
    case 0x806: return "Ethernet MAC";
    case 0x808: return "USB 1.1";
    case 0x80D: return "PCMCIA";
    case 0x80E: return "Internal memory";
    case 0x812: return "802.11";
    case 0x816: return "MIPS 3302";
    case 0x820: return "PCI Express";
    case 0x805: return "MIPS";
    case 0x803: return "SDRAM";
    case 0x809: return "ADSL";
    case 0x80F: return "MEMC SDRAM";
    case 0x811: return "External interface";
    case 0x817: return "USB 1.1 host";
    case 0x818: return "USB 1.1 device";
    case 0x819: return "USB 2.0 host";
    case 0x81A: return "USB 2.0 device";
    case 0x822: return "SRAM controller";
    case 0x823: return "Mini MAC/PHY";
    }
    return "?";
}

enum { ARG_WORDS, ARG_COUNT };

int32 _start(STRPTR argstr, int32 arglen, struct ExecBase *sysbase)
{
    LONG args[ARG_COUNT] = { 0 };
    struct RDArgs *rda = NULL;
    struct Library *ExpBase = NULL;
    struct PCIDevice *d = NULL;
    uint16 oldcmd = 0;
    uint32 oldwin = 0, ncores = 0, i, words = 64;
    BOOL touched = FALSE;
    int32 rc = RETURN_FAIL;

    (void)argstr; (void)arglen;
    IExec = (struct ExecIFace *)sysbase->MainInterface;
    IExec->Obtain();
    if (!(DOSBase = IExec->OpenLibrary("dos.library", 50))) goto out;
    if (!(IDOS = (struct DOSIFace *)IExec->GetInterface(DOSBase, "main", 1, NULL))) goto out;
    if (!(rda = IDOS->ReadArgs("WORDS/N", args, NULL))) { IDOS->PrintFault(IDOS->IoErr(), "bcmprobe"); goto out; }
    if (args[ARG_WORDS]) words = *(LONG *)args[ARG_WORDS];
    if (words > 256) words = 256;

    if (!(ExpBase = IExec->OpenLibrary("expansion.library", 50)) ||
        !(IPCI = (struct PCIIFace *)IExec->GetInterface(ExpBase, "pci", 1, NULL)))
    { IDOS->Printf("bcmprobe: no PCI interface\n"); goto out; }
    if (!(d = IPCI->FindDeviceTags(FDT_VendorID, 0x14e4, FDT_Class, 0x028000, FDT_ClassMask, 0xffff00, TAG_DONE)))
    { IDOS->Printf("bcmprobe: no Broadcom network controller found\n"); rc = RETURN_WARN; goto out; }

    IDOS->Printf("bcmprobe 0.1: %04lx:%04lx rev %02lx, BAR0 %08lx\n",
        (uint32)d->ReadConfigWord(PCI_VENDOR_ID), (uint32)d->ReadConfigWord(PCI_DEVICE_ID),
        (uint32)d->ReadConfigByte(PCI_REVISION_ID), d->ReadConfigLong(PCI_BASE_ADDRESS_0));

    regs = (volatile uint8 *)(d->ReadConfigLong(PCI_BASE_ADDRESS_0) & PCI_BASE_ADDRESS_MEM_MASK);
    if (!regs) { IDOS->Printf("BAR0 not assigned\n"); goto out; }
    {
        uint32 gin = d->ReadConfigLong(0xB0), gout = d->ReadConfigLong(0xB4), gen = d->ReadConfigLong(0xB8);
        IDOS->Printf("PCI GPIO in %08lx out %08lx enable %08lx: crystal %s\n", gin, gout, gen,
            (gin & 0x40) ? (STRPTR)"on" : (STRPTR)"off");
        if (!(gin & 0x40)) { IDOS->Printf("crystal is off: not touching the card\n"); rc = RETURN_WARN; goto out; }
    }
    oldcmd = d->ReadConfigWord(PCI_COMMAND);
    oldwin = d->ReadConfigLong(BCM_BAR0_WIN);
    touched = TRUE;
    d->WriteConfigWord(PCI_COMMAND, oldcmd | PCI_COMMAND_MEMORY);

    /* Core 0: ChipCommon on chips that have one */
    if (!map_core(d, 0)) { IDOS->Printf("window did not take core 0\n"); goto restore; }
    {
        uint32 idh = rd32(SSB_IDHIGH), type = (idh & 0x8ff0) >> 4;
        uint32 rev = ((idh & 0x7000) >> 8) | (idh & 0xf);
        if (type == 0x800) {
            uint32 cid = rd32(0x0), cap = rd32(0x4);
            IDOS->Printf("ChipCommon rev %ld: chip id %04lx rev %ld package %ld, cores field %ld, type %ld, caps %08lx\n",
                rev, cid & 0xffff, (cid >> 16) & 0xf, (cid >> 20) & 0xf, (cid >> 24) & 0xf, cid >> 28, cap);
            if (rev >= 4) ncores = (cid >> 24) & 0xf;
            if (!ncores) {
                switch (cid & 0xffff) {
                case 0x4306: ncores = 6; break;
                case 0x4307: case 0x4301: ncores = 5; break;
                case 0x4310: ncores = 8; break;
                case 0x4402: ncores = 3; break;
                }
            }
        } else
            IDOS->Printf("core 0 is %03lx (%s), no ChipCommon\n", type, core_name(type));
    }
    if (!ncores) {
        /* No count: fall back on the PCI device ID (4306 family) */
        ncores = 6;
        IDOS->Printf("core count unknown, assuming %ld\n", ncores);
    }

    for (i = 0; i < ncores; i++) {
        uint32 idh, idl, tl, th, im;
        if (!map_core(d, i)) { IDOS->Printf("core %ld: window did not take\n", i); continue; }
        idh = rd32(SSB_IDHIGH); idl = rd32(SSB_IDLOW);
        tl = rd32(SSB_TMSLOW); th = rd32(SSB_TMSHIGH); im = rd32(SSB_IMSTATE);
        IDOS->Printf("core %ld: %03lx %-16s rev %2ld vendor %04lx  idlow %08lx tmslow %08lx tmshigh %08lx imstate %08lx%s\n",
            i, (idh & 0x8ff0) >> 4, core_name((idh & 0x8ff0) >> 4), ((idh & 0x7000) >> 8) | (idh & 0xf), idh >> 16,
            idl, tl, th, im,
            (tl & 1) ? " [reset]" : ((tl & 0x10000) ? " [clock on]" : " [clock off]"));
    }

    /* SPROM shadow, 16-bit reads */
    IDOS->Printf("SPROM (%ld words):\n", words);
    for (i = 0; i < words; i++) {
        if (!(i & 7)) IDOS->Printf("  %03lx:", i * 2);
        IDOS->Printf(" %04lx", (uint32)rd16(SSB_SPROM + i * 2));
        if ((i & 7) == 7) IDOS->Printf("\n");
    }
    if (words & 7) IDOS->Printf("\n");
    rc = RETURN_OK;

restore:
    if (touched) {
        d->WriteConfigLong(BCM_BAR0_WIN, oldwin);
        d->WriteConfigWord(PCI_COMMAND, oldcmd);
        IDOS->Printf("restored window %08lx, command %04lx\n", oldwin, (uint32)oldcmd);
    }
out:
    if (d) IPCI->FreeDevice(d);
    if (IPCI) IExec->DropInterface((struct Interface *)IPCI);
    if (ExpBase) IExec->CloseLibrary(ExpBase);
    if (rda) IDOS->FreeArgs(rda);
    if (IDOS) IExec->DropInterface((struct Interface *)IDOS);
    if (DOSBase) IExec->CloseLibrary(DOSBase);
    IExec->Release();
    return rc;
}
