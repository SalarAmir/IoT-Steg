/* Portable, educational NIST SP 800-232 Ascon-AEAD128 implementation.
 * Algorithm matches the reference ascon-c/pyascon implementations.
 * Not side-channel hardened. Do not use a public demonstration KEK in production.
 */
#include "ascon_aead128.h"
#include <string.h>

typedef struct { uint64_t s[5]; } state_t;
static uint64_t rotr(uint64_t a, int n) { return (a >> n) | (a << (64-n)); }
static uint64_t load64(const uint8_t *p) {
    uint64_t x = 0;
    for (int i=0;i<8;i++) x |= ((uint64_t)p[i] << (8*i));
    return x;
}
static void store64(uint8_t *p, uint64_t x) {
    for (int i=0;i<8;i++) p[i] = (uint8_t)(x >> (8*i));
}
static void perm(state_t *st, int rounds) {
    uint64_t *s=st->s;
    for (int r=12-rounds;r<12;r++) {
        s[2] ^= (uint8_t)(0xf0 - 0x10*r + r);
        s[0] ^= s[4]; s[4] ^= s[3]; s[2] ^= s[1];
        uint64_t t[5];
        for (int i=0;i<5;i++) t[i] = (~s[i]) & s[(i+1)%5];
        for (int i=0;i<5;i++) s[i] ^= t[(i+1)%5];
        s[1] ^= s[0]; s[0] ^= s[4]; s[3] ^= s[2]; s[2] = ~s[2];
        s[0] ^= rotr(s[0],19) ^ rotr(s[0],28);
        s[1] ^= rotr(s[1],61) ^ rotr(s[1],39);
        s[2] ^= rotr(s[2], 1) ^ rotr(s[2], 6);
        s[3] ^= rotr(s[3],10) ^ rotr(s[3],17);
        s[4] ^= rotr(s[4], 7) ^ rotr(s[4],41);
    }
}
static void init(state_t *s, const uint8_t key[16], const uint8_t nonce[16],
                 const uint8_t *ad, size_t adlen) {
    /* Little-endian IV: 0x00001000808c0001 */
    s->s[0] = UINT64_C(0x00001000808c0001);
    s->s[1] = load64(key); s->s[2] = load64(key+8);
    s->s[3] = load64(nonce); s->s[4] = load64(nonce+8);
    perm(s,12);
    s->s[3] ^= load64(key); s->s[4] ^= load64(key+8);
    if (adlen) {
        while (adlen >= 16) {
            s->s[0] ^= load64(ad); s->s[1] ^= load64(ad+8);
            perm(s,8); ad+=16; adlen-=16;
        }
        uint8_t block[16] = {0};
        memcpy(block, ad, adlen);
        block[adlen] = 1;
        s->s[0] ^= load64(block); s->s[1] ^= load64(block+8);
        perm(s,8);
    }
    s->s[4] ^= UINT64_C(0x8000000000000000);
}
static void get_tag(state_t *s, const uint8_t key[16], uint8_t tag[16]) {
    s->s[2] ^= load64(key); s->s[3] ^= load64(key+8);
    perm(s,12);
    s->s[3] ^= load64(key); s->s[4] ^= load64(key+8);
    store64(tag, s->s[3]); store64(tag+8, s->s[4]);
}
void ascon_aead128_encrypt(const uint8_t key[16], const uint8_t nonce[16],
                           const uint8_t *ad, size_t adlen,
                           const uint8_t *pt, size_t ptlen, uint8_t *out) {
    state_t s; init(&s,key,nonce,ad,adlen);
    size_t orig=ptlen;
    while (ptlen >= 16) {
        s.s[0] ^= load64(pt); s.s[1] ^= load64(pt+8);
        store64(out,s.s[0]); store64(out+8,s.s[1]);
        perm(&s,8); pt+=16; out+=16; ptlen-=16;
    }
    uint8_t block[16]={0};
    if (ptlen) memcpy(block,pt,ptlen);
    block[ptlen]=1;
    s.s[0] ^= load64(block); s.s[1] ^= load64(block+8);
    store64(block,s.s[0]); store64(block+8,s.s[1]);
    if (ptlen) memcpy(out,block,ptlen);
    get_tag(&s,key,out+ptlen);
    (void)orig;
}
bool ascon_aead128_decrypt(const uint8_t key[16], const uint8_t nonce[16],
                           const uint8_t *ad, size_t adlen,
                           const uint8_t *ct, size_t clen, uint8_t *pt) {
    if (clen < 16) return false;
    const size_t plen=clen-16;
    const size_t original_plen=plen;
    state_t s; init(&s,key,nonce,ad,adlen);
    size_t remaining=plen;
    const uint8_t *p=ct;
    uint8_t *dst=pt;
    while (remaining >= 16) {
        uint64_t c0=load64(p),c1=load64(p+8);
        store64(dst,s.s[0]^c0); store64(dst+8,s.s[1]^c1);
        s.s[0]=c0; s.s[1]=c1;
        perm(&s,8); p+=16; dst+=16; remaining-=16;
    }
    uint8_t statebytes[16];
    store64(statebytes,s.s[0]); store64(statebytes+8,s.s[1]);
    for (size_t i=0;i<remaining;i++) {
        dst[i]=statebytes[i]^p[i];
        statebytes[i]=p[i];
    }
    statebytes[remaining] ^= 1;
    s.s[0]=load64(statebytes); s.s[1]=load64(statebytes+8);
    uint8_t tag[16]; get_tag(&s,key,tag);
    uint8_t diff=0;
    for (int i=0;i<16;i++) diff |= tag[i] ^ ct[plen+i];
    if (diff) {
        if (pt && original_plen) memset(pt,0,original_plen);
        return false;
    }
    return true;
}
