#ifndef IOT_ASCON_AEAD128_H
#define IOT_ASCON_AEAD128_H
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
/* SP 800-232; key/nonce/tag are 16 bytes each. Output ct||tag. */
void ascon_aead128_encrypt(const uint8_t key[16], const uint8_t nonce[16],
                           const uint8_t *ad, size_t adlen,
                           const uint8_t *pt, size_t ptlen, uint8_t *out);
/* Returns false and zeroes plaintext on an authentication failure. */
bool ascon_aead128_decrypt(const uint8_t key[16], const uint8_t nonce[16],
                           const uint8_t *ad, size_t adlen,
                           const uint8_t *ct_and_tag, size_t clen, uint8_t *pt);
#endif
