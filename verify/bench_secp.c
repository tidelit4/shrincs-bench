/* BIP-340 Schnorr verification timing with libsecp256k1 (schnorrsig + extrakeys modules).
 * Reports (a) secp256k1_schnorrsig_verify alone and (b) x-only pubkey parse + verify, which is what a
 * validating node pays per Taproot key-path input (Core parses the 32-byte output key, then verifies).
 * 64 distinct keys/messages are cycled so no single input stays hot.
 * usage: bench_secp [min_seconds_per_sample] [samples]
 */
#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define N 64
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec * 1e-9; }
static int cmpd(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return (x > y) - (x < y); }

int main(int argc, char **argv) {
    double min_s = argc > 1 ? atof(argv[1]) : 0.3;
    int samples = argc > 2 ? atoi(argv[2]) : 11;
    secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    unsigned char seckey[N][32], msg[N][32], sig[N][64], xser[N][32];
    secp256k1_xonly_pubkey xpk[N];
    for (int i = 0; i < N; i++) {
        secp256k1_keypair kp;
        for (int j = 0; j < 32; j++) { seckey[i][j] = (unsigned char)(i * 7 + j + 1); msg[i][j] = (unsigned char)(i * 13 + j * 3); }
        if (!secp256k1_keypair_create(ctx, &kp, seckey[i])) return 1;
        if (!secp256k1_schnorrsig_sign32(ctx, sig[i], msg[i], &kp, NULL)) return 1;
        secp256k1_keypair_xonly_pub(ctx, &xpk[i], NULL, &kp);
        secp256k1_xonly_pubkey_serialize(ctx, xser[i], &xpk[i]);
        if (!secp256k1_schnorrsig_verify(ctx, sig[i], msg[i], 32, &xpk[i])) return 1;
    }
    const char *names[2] = {"schnorrsig_verify", "xonly_parse_plus_verify"};
    for (int mode = 0; mode < 2; mode++) {
        long iters = N;
        int ok = 1;
        for (;;) {
            double t0 = now();
            for (long i = 0; i < iters; i++) {
                int k = (int)(i % N);
                if (mode == 0) ok &= secp256k1_schnorrsig_verify(ctx, sig[k], msg[k], 32, &xpk[k]);
                else { secp256k1_xonly_pubkey p; ok &= secp256k1_xonly_pubkey_parse(ctx, &p, xser[k]); ok &= secp256k1_schnorrsig_verify(ctx, sig[k], msg[k], 32, &p); }
            }
            if (now() - t0 >= min_s) break;
            iters *= 2;
        }
        double *v = malloc(sizeof(double) * samples);
        for (int s = 0; s < samples; s++) {
            double t0 = now();
            for (long i = 0; i < iters; i++) {
                int k = (int)(i % N);
                if (mode == 0) ok &= secp256k1_schnorrsig_verify(ctx, sig[k], msg[k], 32, &xpk[k]);
                else { secp256k1_xonly_pubkey p; ok &= secp256k1_xonly_pubkey_parse(ctx, &p, xser[k]); ok &= secp256k1_schnorrsig_verify(ctx, sig[k], msg[k], 32, &p); }
            }
            v[s] = (now() - t0) / iters * 1e6;
        }
        qsort(v, samples, sizeof(double), cmpd);
        printf("{\"kind\":\"%s\",\"iters\":%ld,\"samples\":%d,\"us_min\":%.3f,\"us_median\":%.3f,\"us_max\":%.3f,\"ok\":%d}\n",
               names[mode], iters, samples, v[0], v[samples / 2], v[samples - 1], ok);
        free(v);
    }
    secp256k1_context_destroy(ctx);
    return 0;
}
