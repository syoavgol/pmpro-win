#include "crypto1.h"
#include <stdio.h>
#include <stdlib.h>
int main(void){
    uint64_t K = 0xa0b1c2d3e4f5ULL;
    uint32_t V = 0x6f8a1c3d;            /* data fed during the 32 clocks (uid^nt) */
    Crypto1State s; cr1_init(&s, K);
    uint32_t ks = cr1_word(&s, V, 0);   /* 32 keystream bits */
    printf("key=%012llx  fed=%08x  ks=%08x\n", (unsigned long long)K, V, ks);

    uint32_t n=0;
    uint64_t *cands = cr1_lfsr_recovery32(ks, V, &n);
    printf("candidates: %u\n", n);
    int direct=0, viaroll=0;
    for (uint32_t i=0;i<n;i++){
        if (cands[i]==K) direct=1;
        Crypto1State cs; cr1_init(&cs, cands[i]);
        cr1_rollback_word(&cs, V, 0);
        if (cr1_state_to_key(&cs)==K) viaroll=1;
    }
    printf("K found directly: %s   via rollback: %s\n", direct?"YES":"no", viaroll?"YES":"no");
    free(cands);

    /* ---- mfkey32 synthetic reader-auth self-test ---- */
    uint32_t uid = 0x739e7062u;
    uint32_t nt0 = 0x11223344u, nr0 = 0x55667788u;
    uint32_t nt1 = 0x99aabbccu, nr1 = 0x12345678u;
    Crypto1State m0, m1;
    cr1_init(&m0, K);
    cr1_word(&m0, uid ^ nt0, 0);
    uint32_t nr0_enc = 0;
    for (int i = 0; i < 32; i++) {
        uint8_t pt = (uint8_t)((nr0 >> (i ^ 24)) & 1);
        uint8_t ks = cr1_bit(&m0, pt, 0);
        nr0_enc |= (uint32_t)(pt ^ ks) << (i ^ 24);
    }
    uint32_t ar0_enc = cr1_prng_successor(nt0, 64) ^ cr1_word(&m0, 0, 0);

    cr1_init(&m1, K);
    cr1_word(&m1, uid ^ nt1, 0);
    uint32_t nr1_enc = 0;
    for (int i = 0; i < 32; i++) {
        uint8_t pt = (uint8_t)((nr1 >> (i ^ 24)) & 1);
        uint8_t ks = cr1_bit(&m1, pt, 0);
        nr1_enc |= (uint32_t)(pt ^ ks) << (i ^ 24);
    }
    uint32_t ar1_enc = cr1_prng_successor(nt1, 64) ^ cr1_word(&m1, 0, 0);

    uint64_t mk_found = 0;
    int mk_ok = cr1_mfkey32(uid, nt0, nr0_enc, ar0_enc, nt1, nr1_enc, ar1_enc, &mk_found);
    printf("mfkey32: ok=%d recovered=%012llx expected=%012llx\n",
           mk_ok, (unsigned long long)mk_found, (unsigned long long)K);

    int pass = (direct || viaroll) && mk_ok && (mk_found == K);
    printf("\n%s\n", pass ? "*** RECOVERY SELF-TEST PASS ***" : "recovery FAILED");
    return !pass;
}
