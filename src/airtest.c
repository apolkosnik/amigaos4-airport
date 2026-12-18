/*
 * airtest - exercise airport.device through SANA-II.
 *   airtest SCAN                 list networks (S2_GETNETWORKS)
 *   airtest JOIN=<ssid> [WAIT=<s>]   associate, then count EAPOL frames
 */
#include <exec/exec.h>
#include <dos/dos.h>
#include <devices/sana2.h>
#include <devices/timer.h>
#include <utility/tagitem.h>
#include <proto/exec.h>
#include <proto/dos.h>
#include "sana2wireless.h"

struct ExecIFace *IExec;
struct Library *DOSBase;
struct DOSIFace *IDOS;

static const char __attribute__((used)) verstag[] = "$VER: airtest 0.1 (16.12.2026)";

void *memset(void *d, int c, unsigned long n) { uint8 *p = d; while (n--) *p++ = (uint8)c; return d; }
void *memcpy(void *d, const void *s, unsigned long n) { uint8 *p = d; const uint8 *q = s; while (n--) *p++ = *q++; return d; }

static BOOL copy_fn(APTR to, APTR from, ULONG n) { memcpy(to, from, n); return TRUE; }

enum { ARG_SCAN, ARG_JOIN, ARG_WAIT, ARG_HOLD, ARG_OFFLINE, ARG_COUNT };

static void print_net(struct TagItem *t)
{
    CONST_STRPTR ssid = "";
    const uint8 *bssid = NULL, *ie = NULL;
    LONG ch = 0, sig = 0, cap = 0;
    for (; t && t->ti_Tag != TAG_DONE; t++)
    {
        switch (t->ti_Tag)
        {
        case S2INFO_SSID: ssid = (CONST_STRPTR)t->ti_Data; break;
        case S2INFO_BSSID: bssid = (const uint8 *)t->ti_Data; break;
        case S2INFO_Channel: ch = t->ti_Data; break;
        case S2INFO_Signal: sig = t->ti_Data; break;
        case S2INFO_Capabilities: cap = t->ti_Data; break;
        case S2INFO_WPAInfo: ie = (const uint8 *)t->ti_Data; break;
        }
    }
    if (bssid)
        IDOS->Printf("  %02lx:%02lx:%02lx:%02lx:%02lx:%02lx  ch %2ld  %4ld dBm  cap %04lx  %s  \"%s\"\n",
            (ULONG)bssid[0], (ULONG)bssid[1], (ULONG)bssid[2], (ULONG)bssid[3], (ULONG)bssid[4], (ULONG)bssid[5],
            ch, sig, cap, ie ? (ie[0] == 48 ? (STRPTR)"RSN" : (STRPTR)"WPA") : ((cap & 0x10) ? (STRPTR)"WEP" : (STRPTR)"open"), ssid);
}

int32 _start(STRPTR argstr, int32 arglen, struct ExecBase *sysbase)
{
    LONG args[ARG_COUNT] = { 0 };
    struct RDArgs *rda;
    struct MsgPort *port = NULL;
    struct IOSana2Req *req = NULL, *ev = NULL, *rd = NULL;
    struct TagItem bm[] = { { S2_CopyToBuff, (Tag)copy_fn }, { S2_CopyFromBuff, (Tag)copy_fn }, { TAG_DONE, 0 } };
    static uint8 buf[1600];
    int32 rc = RETURN_FAIL;
    BOOL open = FALSE;
    (void)argstr; (void)arglen;

    IExec = (struct ExecIFace *)sysbase->MainInterface;
    if (!(DOSBase = IExec->OpenLibrary("dos.library", 50))) return RETURN_FAIL;
    if (!(IDOS = (struct DOSIFace *)IExec->GetInterface(DOSBase, "main", 1, NULL))) return RETURN_FAIL;
    if (!(rda = IDOS->ReadArgs("SCAN/S,JOIN/K,WAIT/N,HOLD/N,OFFLINE/N", args, NULL))) { IDOS->PrintFault(IDOS->IoErr(), "airtest"); goto out; }

    if (!(port = IExec->AllocSysObjectTags(ASOT_PORT, TAG_DONE))) goto out;
    if (!(req = IExec->AllocSysObjectTags(ASOT_IOREQUEST, ASOIOR_Size, sizeof(struct IOSana2Req), ASOIOR_ReplyPort, port, TAG_DONE))) goto out;
    req->ios2_BufferManagement = bm;
    IDOS->Printf("opening airport.device (firmware load + calibration)...\n");
    if (IExec->OpenDevice("networks/airport.device", 0, (struct IORequest *)req, 0))
    { IDOS->Printf("OpenDevice failed: %ld\n", (LONG)req->ios2_Req.io_Error); goto out; }
    open = TRUE;

    if (args[ARG_OFFLINE])
    {
        /* take the interface offline for n seconds (the radio parks), then back online */
        LONG secs = *(LONG *)args[ARG_OFFLINE];
        req->ios2_Req.io_Command = S2_OFFLINE;
        IExec->DoIO((struct IORequest *)req);
        IDOS->Printf("S2_OFFLINE: %ld/%ld, waiting %ld s\n", (LONG)req->ios2_Req.io_Error, req->ios2_WireError, secs);
        IDOS->Delay(secs * 50);
        req->ios2_Req.io_Command = S2_ONLINE;
        IExec->DoIO((struct IORequest *)req);
        IDOS->Printf("S2_ONLINE: %ld/%ld\n", (LONG)req->ios2_Req.io_Error, req->ios2_WireError);
        rc = RETURN_OK;
    }

    if (args[ARG_SCAN])
    {
      ULONG pass, hold = args[ARG_HOLD] ? *(LONG *)args[ARG_HOLD] : 0;
      for (pass = 0; pass < (hold ? 2UL : 1UL); pass++)
      {
        APTR pool = IExec->AllocSysObjectTags(ASOT_MEMPOOL, ASOPOOL_Puddle, 4096, ASOPOOL_Threshold, 2048, TAG_DONE);
        struct TagItem **nets;
        ULONG i, n;
        req->ios2_Req.io_Command = S2_GETNETWORKS;
        req->ios2_Data = pool;
        req->ios2_StatData = NULL;
        IDOS->Printf("scanning...\n");
        IExec->DoIO((struct IORequest *)req);
        if (req->ios2_Req.io_Error) IDOS->Printf("GETNETWORKS error %ld/%ld\n", (LONG)req->ios2_Req.io_Error, req->ios2_WireError);
        else
        {
            nets = req->ios2_StatData;
            n = req->ios2_DataLength;
            IDOS->Printf("%ld networks:\n", n);
            for (i = 0; i < n; i++) print_net(nets[i]);
            rc = RETURN_OK;
        }
        IExec->FreeSysObject(ASOT_MEMPOOL, pool);
        if (hold && !pass)
        {
            IDOS->Printf("holding the device open for %ld s...\n", hold);
            IDOS->Delay(hold * 50);
        }
      }
    }

    if (args[ARG_JOIN])
    {
        struct TagItem opts[] = { { S2INFO_SSID, args[ARG_JOIN] }, { TAG_DONE, 0 } };
        ULONG wait = args[ARG_WAIT] ? *(LONG *)args[ARG_WAIT] : 20, t, eapol = 0;
        ULONG evsig, rdsig;

        req->ios2_Req.io_Command = S2_SETOPTIONS;
        req->ios2_Data = opts;
        IExec->DoIO((struct IORequest *)req);
        IDOS->Printf("SETOPTIONS: %ld\n", (LONG)req->ios2_Req.io_Error);

        req->ios2_Req.io_Command = S2_CONFIGINTERFACE;
        memset(req->ios2_SrcAddr, 0, sizeof(req->ios2_SrcAddr));
        IExec->DoIO((struct IORequest *)req);
        IDOS->Printf("CONFIGINTERFACE: %ld/%ld\n", (LONG)req->ios2_Req.io_Error, req->ios2_WireError);

        ev = IExec->AllocSysObjectTags(ASOT_IOREQUEST, ASOIOR_Duplicate, req, TAG_DONE);
        rd = IExec->AllocSysObjectTags(ASOT_IOREQUEST, ASOIOR_Duplicate, req, TAG_DONE);
        ev->ios2_Req.io_Command = S2_ONEVENT;
        ev->ios2_WireError = S2EVENT_CONNECT;
        IExec->SendIO((struct IORequest *)ev);
        rd->ios2_Req.io_Command = CMD_READ;
        rd->ios2_PacketType = 0x888E;
        rd->ios2_Data = buf;
        IExec->SendIO((struct IORequest *)rd);
        evsig = rdsig = 1UL << port->mp_SigBit;
        (void)rdsig;

        for (t = 0; t < wait * 10; t++)
        {
            IDOS->Delay(5);
            if (IExec->CheckIO((struct IORequest *)ev))
            {
                IExec->WaitIO((struct IORequest *)ev);
                IDOS->Printf("[%ld.%ld s] event %08lx (err %ld)\n", t / 10, t % 10, ev->ios2_WireError, (LONG)ev->ios2_Req.io_Error);
                if (ev->ios2_Req.io_Error) break;
                ev->ios2_WireError = (ev->ios2_WireError & S2EVENT_CONNECT) ? S2EVENT_DISCONNECT : S2EVENT_CONNECT;
                IExec->SendIO((struct IORequest *)ev);
            }
            if (IExec->CheckIO((struct IORequest *)rd))
            {
                IExec->WaitIO((struct IORequest *)rd);
                eapol++;
                IDOS->Printf("[%ld.%ld s] EAPOL from %02lx:%02lx:%02lx:%02lx:%02lx:%02lx, %ld bytes, type %ld key info %02lx%02lx\n",
                    t / 10, t % 10, (ULONG)rd->ios2_SrcAddr[0], (ULONG)rd->ios2_SrcAddr[1], (ULONG)rd->ios2_SrcAddr[2],
                    (ULONG)rd->ios2_SrcAddr[3], (ULONG)rd->ios2_SrcAddr[4], (ULONG)rd->ios2_SrcAddr[5],
                    rd->ios2_DataLength, (ULONG)buf[1], (ULONG)buf[5], (ULONG)buf[6]);
                rd->ios2_PacketType = 0x888E;
                IExec->SendIO((struct IORequest *)rd);
            }
            if (IDOS->CheckSignal(SIGBREAKF_CTRL_C)) break;
        }
        (void)evsig;
        IExec->AbortIO((struct IORequest *)ev); IExec->WaitIO((struct IORequest *)ev);
        IExec->AbortIO((struct IORequest *)rd); IExec->WaitIO((struct IORequest *)rd);
        IDOS->Printf("%ld EAPOL frames\n", eapol);
        rc = RETURN_OK;
    }

out:
    if (open) IExec->CloseDevice((struct IORequest *)req);
    if (ev) IExec->FreeSysObject(ASOT_IOREQUEST, ev);
    if (rd) IExec->FreeSysObject(ASOT_IOREQUEST, rd);
    if (req) IExec->FreeSysObject(ASOT_IOREQUEST, req);
    if (port) IExec->FreeSysObject(ASOT_PORT, port);
    if (rda) IDOS->FreeArgs(rda);
    IExec->DropInterface((struct Interface *)IDOS);
    IExec->CloseLibrary(DOSBase);
    return rc;
}
