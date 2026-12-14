/* Times libshrincs (formally verified C, portable SHA-256) WOTS+C verification: the 514-byte core of
 * every SHRINCS stateful signature. usage: bench_wotsc [min_seconds_per_sample] [samples] */
#include "shrincs.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec * 1e-9; }
static int cmpd(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return (x > y) - (x < y); }

int main(int argc, char **argv) {
    double min_s = argc > 1 ? atof(argv[1]) : 0.3;
    int samples = argc > 2 ? atoi(argv[2]) : 11;
    uint8_t sk[16], pks[16], msg[32], sig[SHRINCS_WOTS_SIG_BYTES], pk[16], pk2[16];
    for (int i = 0; i < 16; i++) { sk[i] = (uint8_t)(i + 1); pks[i] = (uint8_t)(0x40 + i); }
    for (int i = 0; i < 32; i++) msg[i] = (uint8_t)(3 * i + 7);
    shrincs_wots_c_pubkey_gen(pk, sk, pks, 254, 1, false, 1);
    if (shrincs_wots_c_sign(sig, msg, sk, pks, 254, 1, false, 1) != SHRINCS_OK) return 1;
    if (shrincs_wots_c_pubkey_from_sig(pk2, sig, msg, pks, 254, 1) != SHRINCS_OK || memcmp(pk, pk2, 16)) return 1;
    long iters = 1;
    for (;;) {
        double t0 = now();
        for (long i = 0; i < iters; i++) shrincs_wots_c_pubkey_from_sig(pk2, sig, msg, pks, 254, 1);
        if (now() - t0 >= min_s) break;
        iters *= 2;
    }
    double *v = malloc(sizeof(double) * samples);
    for (int s = 0; s < samples; s++) {
        double t0 = now();
        for (long i = 0; i < iters; i++) shrincs_wots_c_pubkey_from_sig(pk2, sig, msg, pks, 254, 1);
        v[s] = (now() - t0) / iters * 1e6;
    }
    qsort(v, samples, sizeof(double), cmpd);
    printf("{\"kind\":\"libshrincs_wots_c_pubkey_from_sig\",\"iters\":%ld,\"samples\":%d,\"us_min\":%.3f,\"us_median\":%.3f,\"us_max\":%.3f,\"ok\":%d}\n",
           iters, samples, v[0], v[samples / 2], v[samples - 1], memcmp(pk, pk2, 16) == 0);
    return 0;
}
