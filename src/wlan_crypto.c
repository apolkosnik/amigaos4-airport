/*
 * Software CCMP (IEEE 802.11i, AES-128 in CCM mode, M = 8, L = 2) for
 * airport.device. AES follows FIPS-197; only the forward cipher is needed,
 * because CCM uses it for both the CBC-MAC and the counter mode.
 */
#include <exec/types.h>
#include "wlan_crypto.h"

static const uint8 sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static uint8 xtime(uint8 x) { return (uint8)((x << 1) ^ ((x & 0x80) ? 0x1b : 0)); }

/* Encryption T-tables: Te0[x] = (2s, s, s, 3s) as a big-endian word, s = S(x);
   Te1..Te3 are Te0 rotated right by 8, 16, 24. One table lookup then does
   SubBytes + ShiftRows + MixColumns for one byte (FIPS-197 section 5.2 in
   its usual 32-bit form). Built on first use from the S-box above. */
static uint32 Te0[256], Te1[256], Te2[256], Te3[256];
static BOOL te_ready;

static uint32 ror8(uint32 v) { return (v >> 8) | (v << 24); }

static void te_init(void)
{
    uint32 i;
    for (i = 0; i < 256; i++) {
        uint32 s = sbox[i], s2 = xtime((uint8)s), s3 = s2 ^ s;
        uint32 w = (s2 << 24) | (s << 16) | (s << 8) | s3;
        Te0[i] = w; Te1[i] = ror8(w); Te2[i] = ror8(ror8(w)); Te3[i] = ror8(ror8(ror8(w)));
    }
    te_ready = TRUE;
}

#define GETU32(p) (((uint32)(p)[0] << 24) | ((uint32)(p)[1] << 16) | ((uint32)(p)[2] << 8) | (uint32)(p)[3])
#define PUTU32(p, v) do { (p)[0] = (uint8)((v) >> 24); (p)[1] = (uint8)((v) >> 16); (p)[2] = (uint8)((v) >> 8); (p)[3] = (uint8)(v); } while (0)

void aes128_setkey(struct aes128 *a, const uint8 *key)
{
    uint8 *w = a->rk;
    uint8 rcon = 1;
    uint32 i;
    if (!te_ready) te_init();
    for (i = 0; i < 16; i++) w[i] = key[i];
    for (i = 16; i < 176; i += 4) {
        uint8 t0 = w[i - 4], t1 = w[i - 3], t2 = w[i - 2], t3 = w[i - 1];
        if ((i & 15) == 0) {
            uint8 tmp = t0;
            t0 = sbox[t1] ^ rcon; t1 = sbox[t2]; t2 = sbox[t3]; t3 = sbox[tmp];
            rcon = xtime(rcon);
        }
        w[i] = w[i - 16] ^ t0; w[i + 1] = w[i - 15] ^ t1;
        w[i + 2] = w[i - 14] ^ t2; w[i + 3] = w[i - 13] ^ t3;
    }
    for (i = 0; i < 44; i++) a->erk[i] = GETU32(w + 4 * i);
}

void aes128_encrypt(const struct aes128 *a, const uint8 *in, uint8 *out)
{
    const uint32 *rk = a->erk;
    uint32 s0, s1, s2, s3, t0, t1, t2, t3, r;
    s0 = GETU32(in) ^ rk[0]; s1 = GETU32(in + 4) ^ rk[1];
    s2 = GETU32(in + 8) ^ rk[2]; s3 = GETU32(in + 12) ^ rk[3];
    for (r = 1; r < 10; r++) {
        rk += 4;
        t0 = Te0[s0 >> 24] ^ Te1[(s1 >> 16) & 0xff] ^ Te2[(s2 >> 8) & 0xff] ^ Te3[s3 & 0xff] ^ rk[0];
        t1 = Te0[s1 >> 24] ^ Te1[(s2 >> 16) & 0xff] ^ Te2[(s3 >> 8) & 0xff] ^ Te3[s0 & 0xff] ^ rk[1];
        t2 = Te0[s2 >> 24] ^ Te1[(s3 >> 16) & 0xff] ^ Te2[(s0 >> 8) & 0xff] ^ Te3[s1 & 0xff] ^ rk[2];
        t3 = Te0[s3 >> 24] ^ Te1[(s0 >> 16) & 0xff] ^ Te2[(s1 >> 8) & 0xff] ^ Te3[s2 & 0xff] ^ rk[3];
        s0 = t0; s1 = t1; s2 = t2; s3 = t3;
    }
    rk += 4;                                          /* last round: no MixColumns */
    t0 = ((uint32)sbox[s0 >> 24] << 24) ^ ((uint32)sbox[(s1 >> 16) & 0xff] << 16) ^ ((uint32)sbox[(s2 >> 8) & 0xff] << 8) ^ sbox[s3 & 0xff] ^ rk[0];
    t1 = ((uint32)sbox[s1 >> 24] << 24) ^ ((uint32)sbox[(s2 >> 16) & 0xff] << 16) ^ ((uint32)sbox[(s3 >> 8) & 0xff] << 8) ^ sbox[s0 & 0xff] ^ rk[1];
    t2 = ((uint32)sbox[s2 >> 24] << 24) ^ ((uint32)sbox[(s3 >> 16) & 0xff] << 16) ^ ((uint32)sbox[(s0 >> 8) & 0xff] << 8) ^ sbox[s1 & 0xff] ^ rk[2];
    t3 = ((uint32)sbox[s3 >> 24] << 24) ^ ((uint32)sbox[(s0 >> 16) & 0xff] << 16) ^ ((uint32)sbox[(s1 >> 8) & 0xff] << 8) ^ sbox[s2 & 0xff] ^ rk[3];
    PUTU32(out, t0); PUTU32(out + 4, t1); PUTU32(out + 8, t2); PUTU32(out + 12, t3);
}

/* ---- CCMP ---------------------------------------------------------------- */

/* Header length of an 802.11 data frame (no FCS). */
static uint32 hdrlen(const uint8 *f)
{
    uint32 n = 24;
    if ((f[1] & 3) == 3) n += 6;            /* ToDS + FromDS: address 4 */
    if ((f[0] & 0x0C) == 0x08 && (f[0] & 0x80)) n += 2;   /* QoS data */
    return n;
}

/* Build the CCM nonce and the two AAD blocks (B1, B2) for frame f. */
static void ccmp_setup(const uint8 *f, const uint8 *pn, uint8 *nonce, uint8 *aad, uint32 *aadlen)
{
    uint32 hl = hdrlen(f), i, n = 0;
    BOOL qos = (f[0] & 0x0C) == 0x08 && (f[0] & 0x80);
    BOOL a4 = (f[1] & 3) == 3;

    nonce[0] = qos ? (f[hl - 2] & 0x0F) : 0;
    for (i = 0; i < 6; i++) nonce[1 + i] = f[10 + i];             /* A2 */
    for (i = 0; i < 6; i++) nonce[7 + i] = pn[5 - i];             /* PN5..PN0 */

    /* AAD: FC (masked), A1, A2, A3, SC (seq masked), [A4], [QC masked] */
    for (i = 0; i < 32; i++) aad[i] = 0;
    n = 2;                                                        /* length field */
    aad[n++] = (uint8)(((f[0] & 0x0C) == 0x08) ? (f[0] & 0x8F) : f[0]);
    aad[n++] = (uint8)((f[1] & 0xC7) | 0x40);
    for (i = 0; i < 18; i++) aad[n++] = f[4 + i];                 /* A1 A2 A3 */
    aad[n++] = f[22] & 0x0F; aad[n++] = 0;                         /* SC */
    if (a4) for (i = 0; i < 6; i++) aad[n++] = f[24 + i];
    if (qos) { aad[n++] = f[hl - 2] & 0x0F; aad[n++] = 0; }
    *aadlen = n - 2;
    aad[0] = 0; aad[1] = (uint8)*aadlen;
}

static void xor16(uint8 *d, const uint8 *s) { uint32 i; for (i = 0; i < 16; i++) d[i] ^= s[i]; }

/* CBC-MAC over B0, AAD and data; returns the 8-byte tag T. */
static void ccm_mac(const struct aes128 *k, const uint8 *nonce, const uint8 *aad, uint32 aadlen,
                    const uint8 *data, uint32 len, uint8 *tag)
{
    uint8 x[16], b[16];
    uint32 i, j;
    b[0] = 0x59;                                     /* Adata | M=8 | L=2 */
    for (i = 0; i < 13; i++) b[1 + i] = nonce[i];
    b[14] = (uint8)(len >> 8); b[15] = (uint8)len;
    aes128_encrypt(k, b, x);
    for (i = 0; i < aadlen + 2; i += 16) {           /* aad already has its 2-byte length */
        for (j = 0; j < 16; j++) b[j] = (i + j < aadlen + 2) ? aad[i + j] : 0;
        xor16(x, b);
        aes128_encrypt(k, x, x);
    }
    for (i = 0; i < len; i += 16) {
        for (j = 0; j < 16; j++) b[j] = (i + j < len) ? data[i + j] : 0;
        xor16(x, b);
        aes128_encrypt(k, x, x);
    }
    for (i = 0; i < 8; i++) tag[i] = x[i];
}

/* Counter mode: data ^= E(A_i), i from 1; s0 = E(A_0). */
static void ccm_ctr(const struct aes128 *k, const uint8 *nonce, uint8 *data, uint32 len, uint8 *s0)
{
    uint8 a[16], s[16];
    uint32 i, j, ctr = 0;
    a[0] = 0x01;                                     /* L - 1 */
    for (i = 0; i < 13; i++) a[1 + i] = nonce[i];
    a[14] = 0; a[15] = 0;
    aes128_encrypt(k, a, s0);
    for (i = 0; i < len; i += 16) {
        ctr++;
        a[14] = (uint8)(ctr >> 8); a[15] = (uint8)ctr;
        aes128_encrypt(k, a, s);
        for (j = 0; j < 16 && i + j < len; j++) data[i + j] ^= s[j];
    }
}

/* f: frame header (hl bytes) followed by plaintext of plen bytes, with room
   for 8 more (CCMP header) + 8 (MIC). The Protected bit is set, the body is
   shifted to make room for the CCMP header. Returns the new frame length. */
uint32 ccmp_encrypt(const struct aes128 *k, uint8 keyid, uint64 pn64, uint8 *f, uint32 flen)
{
    uint32 hl = hdrlen(f), plen = flen - hl, i, aadlen;
    uint8 pn[6], nonce[13], aad[32], tag[8], s0[16];
    uint8 *body = f + hl + 8;

    for (i = 0; i < 6; i++) pn[i] = (uint8)(pn64 >> (8 * i));
    for (i = plen; i-- > 0; ) body[i] = f[hl + i];        /* move up by 8 */
    f[1] |= 0x40;
    f[hl] = pn[0]; f[hl + 1] = pn[1]; f[hl + 2] = 0; f[hl + 3] = (uint8)(0x20 | (keyid << 6));
    f[hl + 4] = pn[2]; f[hl + 5] = pn[3]; f[hl + 6] = pn[4]; f[hl + 7] = pn[5];

    ccmp_setup(f, pn, nonce, aad, &aadlen);
    ccm_mac(k, nonce, aad, aadlen, body, plen, tag);
    ccm_ctr(k, nonce, body, plen, s0);
    for (i = 0; i < 8; i++) body[plen + i] = tag[i] ^ s0[i];
    return hl + 8 + plen + 8;
}

/* In-place decrypt of a protected frame (no FCS). On success the CCMP header
   and MIC are removed, *pn64 gets the frame's PN and the new length is
   returned; 0 on a bad MIC or a malformed frame. */
uint32 ccmp_decrypt(const struct aes128 *k, uint8 *f, uint32 flen, uint64 *pn64)
{
    uint32 hl = hdrlen(f), i, aadlen, clen;
    uint8 pn[6], nonce[13], aad[32], tag[8], s0[16];
    uint8 *body;

    if (flen < hl + 16 || !(f[hl + 3] & 0x20)) return 0;
    pn[0] = f[hl]; pn[1] = f[hl + 1]; pn[2] = f[hl + 4]; pn[3] = f[hl + 5]; pn[4] = f[hl + 6]; pn[5] = f[hl + 7];
    *pn64 = 0;
    for (i = 6; i-- > 0; ) *pn64 = (*pn64 << 8) | pn[i];
    body = f + hl + 8;
    clen = flen - hl - 16;

    ccmp_setup(f, pn, nonce, aad, &aadlen);
    ccm_ctr(k, nonce, body, clen, s0);
    ccm_mac(k, nonce, aad, aadlen, body, clen, tag);
    for (i = 0; i < 8; i++)
        if ((uint8)(tag[i] ^ s0[i]) != body[clen + i]) return 0;
    for (i = 0; i < clen; i++) f[hl + i] = body[i];             /* drop CCMP header */
    f[1] &= ~0x40;
    return hl + clen;
}
