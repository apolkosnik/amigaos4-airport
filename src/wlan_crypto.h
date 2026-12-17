/* Software AES-128 / CCMP for airport.device */
#ifndef WLAN_CRYPTO_H
#define WLAN_CRYPTO_H
#include <exec/types.h>
struct aes128 { uint8 rk[176]; uint32 erk[44]; };
void aes128_setkey(struct aes128 *a, const uint8 *key);
void aes128_encrypt(const struct aes128 *a, const uint8 *in, uint8 *out);
uint32 ccmp_encrypt(const struct aes128 *k, uint8 keyid, uint64 pn64, uint8 *f, uint32 flen);
uint32 ccmp_decrypt(const struct aes128 *k, uint8 *f, uint32 flen, uint64 *pn64);
#endif
