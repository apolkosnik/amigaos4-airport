/* Software AES-128 / CCMP for airport.device */
#ifndef WLAN_CRYPTO_H
#define WLAN_CRYPTO_H
#include <exec/types.h>
struct aes128 { uint8 rk[176]; uint32 erk[44]; };
void aes128_setkey(struct aes128 *a, const uint8 *key);
void aes128_encrypt(const struct aes128 *a, const uint8 *in, uint8 *out);
uint32 ccmp_encrypt(const struct aes128 *k, uint8 keyid, uint64 pn64, uint8 *f, uint32 flen);
uint32 ccmp_decrypt(const struct aes128 *k, uint8 *f, uint32 flen, uint64 *pn64);

/* TKIP: key = TK (16), MIC key authenticator->supplicant (8), supplicant->authenticator (8) */
struct tkip
{
    uint8 tk[16], txmic[8], rxmic[8];
    uint16 tx_p1k[5], rx_p1k[5];        /* phase 1 caches */
    uint8 tx_ta[6], rx_ta[6];
    uint32 tx_iv32, rx_iv32;
    BOOL tx_ok, rx_ok;
};
enum { TKIP_OK, TKIP_BAD, TKIP_BAD_ICV, TKIP_REPLAY, TKIP_BAD_MIC };
void tkip_setkey(struct tkip *k, const uint8 *key, BOOL authenticator_tx);
uint32 tkip_encrypt(struct tkip *k, uint8 keyid, uint64 tsc, uint8 *f, uint32 flen);
uint32 tkip_decrypt(struct tkip *k, uint8 *f, uint32 flen, uint64 last_tsc, uint64 *tsc, int *status);
uint32 tkip_check_mic(const struct tkip *k, const uint8 *f, uint32 flen);
/* WEP: key 5 or 13 bytes */
uint32 wep_encrypt(const uint8 *key, uint32 klen, uint8 keyid, uint32 iv, uint8 *f, uint32 flen);
uint32 wep_decrypt(const uint8 *key, uint32 klen, uint8 *f, uint32 flen);
void michael_mic(const uint8 *key, const uint8 *data, uint32 len, uint8 *mic);
#endif
