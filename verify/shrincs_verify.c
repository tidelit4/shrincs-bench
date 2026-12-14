/* Native C port of the SHRINCS *verifier* (shrincs-bip impl/shrincs.py: shrincs_verify and the functions
 * it calls), used only to time verification. SHA-256 comes from OpenSSL (SHA-NI when the CPU has it;
 * run with OPENSSL_ia32cap=":~0x20000000" to force the non-SHA-NI code path).
 * The tweakable hashes precompute the first block pk_seed||zeros(48) once per public key (midstate).
 *
 * usage: shrincs_verify sigs.txt [min_seconds_per_sample] [samples]
 *   sigs.txt lines: kind msg_hex ctx_hex pubkey_hex sig_hex  (written by gen_and_count.py)
 * Every signature must verify, and a copy with one flipped byte must not; otherwise exit 1.
 * Output: one JSON object per line.
 */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/sha.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define FXMSS_HEIGHT 255
#define FXMSS_INDEX_BITS 64
#define WC_COUNT 32          /* WOTS+C chains */
#define WC_SUM 240           /* WOTS+C constant sum */
#define WT_COUNT1 32
#define WT_COUNT2 3
#define WT_COUNT 35
#define WT_CHECKSUM_MAX 480
#define XMSS_H 9
#define LAYERS 5
#define FORS_H 13
#define FORS_K 10
#define FORS_DIGEST 17
#define TREE_IDX_BYTES 5
#define LEAF_IDX_BYTES 2
#define FORS_SIG (16 * FORS_K * (FORS_H + 1))      /* 2240 */
#define XMSS_SIG (WT_COUNT * 16 + 16 * XMSS_H)      /* 704 */
#define HT_SIG (LAYERS * XMSS_SIG)                  /* 3520 */
#define SPHX_SIG (16 + FORS_SIG + HT_SIG)           /* 5776 */
#define SL_SIG (1 + SPHX_SIG)                       /* 5777 */
#define SF_MIN (1 + 16 + 1 + 2 + WC_COUNT * 16 + 16)
#define SF_MAX (1 + 16 + 8 + 2 + WC_COUNT * 16 + 16 * FXMSS_HEIGHT)

static SHA256_CTX MID;            /* state after pk_seed || zeros(48) */
static const uint8_t *PKSEED;
static uint64_t NCOMP;            /* compressions actually performed (midstate excluded) */

static void adrs(uint8_t a[22], uint8_t h, uint64_t idx, uint8_t type, uint32_t w1, uint32_t w2, uint32_t w3) {
    a[0] = h;
    for (int i = 0; i < 8; i++) a[1 + i] = (uint8_t)(idx >> (56 - 8 * i));
    a[9] = type;
    uint32_t w[3] = {w1, w2, w3};
    for (int k = 0; k < 3; k++)
        for (int i = 0; i < 4; i++) a[10 + 4 * k + i] = (uint8_t)(w[k] >> (24 - 8 * i));
}

static void thash(uint8_t out[16], const uint8_t *a, size_t alen, const uint8_t *m1, size_t l1,
                  const uint8_t *m2, size_t l2) {
    SHA256_CTX c = MID;
    uint8_t d[32];
    SHA256_Update(&c, a, alen);
    SHA256_Update(&c, m1, l1);
    if (l2) SHA256_Update(&c, m2, l2);
    SHA256_Final(d, &c);
    NCOMP += (64 + alen + l1 + l2 + 9 + 63) / 64 - 1;
    memcpy(out, d, 16);
}

static void sha(uint8_t out[32], const uint8_t *m, size_t len) {
    SHA256(m, len, out);
    NCOMP += (len + 9 + 63) / 64;
}

static void base_2b(const uint8_t *x, size_t xlen, int b, int out_len, int *out) {
    size_t j = 0; int bits = 0; uint64_t total = 0;
    for (int o = 0; o < out_len; o++) {
        while (bits < b) { total = (total << 8) + (j < xlen ? x[j] : 0); j++; bits += 8; }
        bits -= b;
        out[o] = (int)(total >> bits);
        total &= ((uint64_t)1 << bits) - 1;
    }
}

/* ---------------- stateless (SLH-DSA-like) path ---------------- */
static void wots_tw_pk_from_sig(uint8_t out[16], const uint8_t *sig, const uint8_t msg[16], uint8_t layer,
                                uint64_t tree, uint32_t kp) {
    int idx[WT_COUNT];
    base_2b(msg, 16, 4, WT_COUNT1, idx);
    int sum = 0;
    for (int i = 0; i < WT_COUNT1; i++) sum += idx[i];
    int cs = WT_CHECKSUM_MAX - sum;
    for (int i = 0; i < WT_COUNT2; i++) idx[WT_COUNT1 + WT_COUNT2 - 1 - i] = (cs >> (4 * i)) % 16;
    uint8_t tips[WT_COUNT * 16], a[22];
    for (int i = 0; i < WT_COUNT; i++) {
        uint8_t node[16];
        memcpy(node, sig + 16 * i, 16);
        for (int j = idx[i]; j < 15; j++) {
            adrs(a, layer, tree, 0, kp, (uint32_t)i, (uint32_t)j);
            thash(node, a, 22, node, 16, NULL, 0);
        }
        memcpy(tips + 16 * i, node, 16);
    }
    adrs(a, layer, tree, 1, kp, 0, 0);
    thash(out, a, 22, tips, sizeof tips, NULL, 0);
}

static void xmss_pk_from_sig(uint8_t node[16], uint32_t kp, const uint8_t *sig, const uint8_t msg[16],
                             uint8_t layer, uint64_t tree) {
    uint8_t a[22];
    wots_tw_pk_from_sig(node, sig, msg, layer, tree, kp);
    const uint8_t *auth = sig + WT_COUNT * 16;
    for (int k = 0; k < XMSS_H; k++) {
        adrs(a, layer, tree, 2, 0, (uint32_t)(k + 1), kp >> (k + 1));
        if ((kp >> k) & 1) thash(node, a, 22, auth + 16 * k, 16, node, 16);
        else thash(node, a, 22, node, 16, auth + 16 * k, 16);
    }
}

static void fors_pk_from_sig(uint8_t out[16], const uint8_t *sig, const uint8_t dig[FORS_DIGEST], uint64_t tree,
                             uint32_t kp) {
    int idx[FORS_K];
    base_2b(dig, FORS_DIGEST, FORS_H, FORS_K, idx);
    uint8_t roots[FORS_K * 16], a[22];
    for (int i = 0; i < FORS_K; i++) {
        const uint8_t *s = sig + i * 16 * (FORS_H + 1);
        uint32_t ti = (uint32_t)(i * (1 << FORS_H) + idx[i]);
        uint8_t node[16];
        adrs(a, 0, tree, 3, kp, 0, ti);
        thash(node, a, 22, s, 16, NULL, 0);
        for (int j = 0; j < FORS_H; j++) {
            adrs(a, 0, tree, 3, kp, (uint32_t)(j + 1), ti >> (j + 1));
            const uint8_t *sib = s + 16 * (j + 1);
            if ((ti >> j) & 1) thash(node, a, 22, sib, 16, node, 16);
            else thash(node, a, 22, node, 16, sib, 16);
        }
        memcpy(roots + 16 * i, node, 16);
    }
    adrs(a, 0, tree, 4, kp, 0, 0);
    thash(out, a, 22, roots, sizeof roots, NULL, 0);
}

static uint8_t BUF[1 << 16];

static int slh_verify(const uint8_t *m, size_t mlen, const uint8_t *sig, size_t slen, const uint8_t *ctx,
                      size_t clen, const uint8_t *pk_seed, const uint8_t *sl_root) {
    if (slen != SPHX_SIG) return 0;
    /* contextualized message */
    size_t cl = 0;
    BUF[cl++] = 0; BUF[cl++] = (uint8_t)clen; memcpy(BUF + cl, ctx, clen); cl += clen;
    memcpy(BUF + cl, m, mlen); cl += mlen;
    const uint8_t *R = sig;
    /* H_msg_sl = sha256(R + pk_seed + sha256(R + pk_seed + sl_root + M) + zeros(4)) */
    static uint8_t tmp[1 << 16];
    size_t t = 0;
    memcpy(tmp, R, 16); memcpy(tmp + 16, pk_seed, 16); memcpy(tmp + 32, sl_root, 16); memcpy(tmp + 48, BUF, cl);
    t = 48 + cl;
    uint8_t inner[32], dig[32], o2[68];
    sha(inner, tmp, t);
    memcpy(o2, R, 16); memcpy(o2 + 16, pk_seed, 16); memcpy(o2 + 32, inner, 32); memset(o2 + 64, 0, 4);
    sha(dig, o2, 68);
    uint64_t tree = 0;
    for (int i = 0; i < TREE_IDX_BYTES; i++) tree = (tree << 8) | dig[FORS_DIGEST + i];
    tree &= (((uint64_t)1) << (XMSS_H * (LAYERS - 1))) - 1;
    uint32_t leaf = ((uint32_t)dig[FORS_DIGEST + TREE_IDX_BYTES] << 8 | dig[FORS_DIGEST + TREE_IDX_BYTES + 1]) % (1u << XMSS_H);
    uint8_t node[16];
    fors_pk_from_sig(node, sig + 16, dig, tree, leaf);
    const uint8_t *ht = sig + 16 + FORS_SIG;
    for (int j = 0; j < LAYERS; j++) {
        uint8_t nxt[16];
        xmss_pk_from_sig(nxt, leaf, ht + j * XMSS_SIG, node, (uint8_t)j, tree);
        memcpy(node, nxt, 16);
        leaf = (uint32_t)(tree % (1u << XMSS_H));
        tree >>= XMSS_H;
    }
    return memcmp(node, sl_root, 16) == 0;
}

/* ---------------- stateful (FXMSS / WOTS+C) path ---------------- */
static int shrincs_verify(const uint8_t *msg, size_t mlen, const uint8_t *sig, size_t slen, const uint8_t *ctx,
                          size_t clen, const uint8_t *pk) {
    if (clen > 255 || slen == 0) return 0;
    const uint8_t *pk_seed = pk, *sl_root = pk + 16, *sf_root = pk + 32;
    { /* midstate pk_seed || zeros(48): rebuilt on every call, as a block validator must per input */
        uint8_t blk[64] = {0};
        memcpy(blk, pk_seed, 16);
        SHA256_Init(&MID); SHA256_Update(&MID, blk, 64);
        PKSEED = pk_seed;
        NCOMP += 1;
    }
    uint8_t ind = sig[0];
    if (ind == FXMSS_HEIGHT) {
        static uint8_t m2[1 << 16];
        memcpy(m2, sf_root, 16); memcpy(m2 + 16, msg, mlen);
        return slh_verify(m2, 16 + mlen, sig + 1, slen - 1, ctx, clen, pk_seed, sl_root);
    }
    if (slen < SF_MIN || slen > SF_MAX) return 0;
    const uint8_t *R = sig + 1;
    int h = ind, depth = FXMSS_HEIGHT - h;
    int isz = ((depth < FXMSS_INDEX_BITS ? depth : FXMSS_INDEX_BITS) + 7) / 8;
    uint64_t li = 0;
    for (int i = 0; i < isz; i++) li = (li << 8) | sig[17 + i];
    if (depth < FXMSS_INDEX_BITS && li >= ((uint64_t)1 << depth)) return 0;
    const uint8_t *fx = sig + 17 + isz;
    size_t fxlen = slen - 17 - isz;
    if (fxlen != (size_t)(2 + WC_COUNT * 16 + depth * 16)) return 0;
    /* bound message and H_msg_sf */
    size_t bl = 0;
    BUF[bl++] = 0; BUF[bl++] = (uint8_t)clen; memcpy(BUF + bl, ctx, clen); bl += clen;
    memcpy(BUF + bl, sl_root, 16); bl += 16; memcpy(BUF + bl, msg, mlen); bl += mlen;
    uint8_t leaf9[9];
    leaf9[0] = (uint8_t)h;
    for (int i = 0; i < 8; i++) leaf9[1 + i] = (uint8_t)(li >> (56 - 8 * i));
    static uint8_t tmp[1 << 16];
    memcpy(tmp, R, 16); memcpy(tmp + 16, pk_seed, 16); memcpy(tmp + 32, sf_root, 16); memcpy(tmp + 48, leaf9, 9);
    memcpy(tmp + 57, BUF, bl);
    uint8_t inner[32], dig[32], o2[73];
    sha(inner, tmp, 57 + bl);
    memcpy(o2, R, 16); memcpy(o2 + 16, pk_seed, 16); memcpy(o2 + 32, inner, 32); memcpy(o2 + 64, leaf9, 9);
    sha(dig, o2, 73);
    /* WOTS+C: H_grind, constant-sum check, chains, T_sf */
    uint8_t a[22], g[16], gin[42];
    adrs(a, (uint8_t)h, li, 22, 0, 0, 0);
    memcpy(gin, a, 10); memcpy(gin + 10, dig, 32);
    uint8_t tail[10] = {0};
    tail[8] = fx[0]; tail[9] = fx[1];
    thash(g, gin, 42, tail, 10, NULL, 0);
    int idx[WC_COUNT], sum = 0;
    base_2b(g, 16, 4, WC_COUNT, idx);
    for (int i = 0; i < WC_COUNT; i++) sum += idx[i];
    if (sum != WC_SUM) return 0;
    uint8_t tips[WC_COUNT * 16], node[16];
    for (int i = 0; i < WC_COUNT; i++) {
        memcpy(node, fx + 2 + 16 * i, 16);
        for (int j = idx[i]; j < 15; j++) {
            adrs(a, (uint8_t)h, li, 16, 0, (uint32_t)i, (uint32_t)j);
            thash(node, a, 22, node, 16, NULL, 0);
        }
        memcpy(tips + 16 * i, node, 16);
    }
    adrs(a, (uint8_t)h, li, 17, 0, 0, 0);
    thash(node, a, 22, tips, sizeof tips, NULL, 0);
    const uint8_t *auth = fx + 2 + WC_COUNT * 16;
    for (int lv = 0; lv < depth; lv++) {
        uint64_t anc = lv < 64 ? (li >> lv) : 0;
        adrs(a, (uint8_t)(h + lv + 1), anc >> 1, 18, 0, 0, 0);
        if ((anc & 1) == 0) thash(node, a, 22, node, 16, auth + 16 * lv, 16);
        else thash(node, a, 22, auth + 16 * lv, 16, node, 16);
    }
    return memcmp(node, sf_root, 16) == 0;
}

/* ---------------- harness ---------------- */
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec * 1e-9; }
static int cmpd(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return (x > y) - (x < y); }
static size_t unhex(const char *s, uint8_t *out) {
    size_t n = strlen(s) / 2;
    for (size_t i = 0; i < n; i++) { unsigned v; sscanf(s + 2 * i, "%2x", &v); out[i] = (uint8_t)v; }
    return n;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s sigs.txt [min_s] [samples]\n", argv[0]); return 2; }
    double min_s = argc > 2 ? atof(argv[2]) : 0.2;
    int samples = argc > 3 ? atoi(argv[3]) : 11;
    FILE *f = fopen(argv[1], "r");
    if (!f) { perror("open"); return 2; }
    static char line[1 << 16];
    int fails = 0;
    while (fgets(line, sizeof line, f)) {
        char kind[64], mh[512], ch[600], ph[200], sh[20000];
        if (sscanf(line, "%63s %511s %599s %199s %19999s", kind, mh, ch, ph, sh) < 5) {
            /* empty ctx: sscanf would mis-assign; handle "kind msg  pk sig" (ctx empty) */
            ch[0] = 0;
            if (sscanf(line, "%63s %511s %199s %19999s", kind, mh, ph, sh) != 4) continue;
        }
        uint8_t msg[256], ctx[256], pk[64], sig[8192];
        if (ch[0] == '-') ch[0] = 0;
        size_t ml = unhex(mh, msg), cl = unhex(ch, ctx), pl = unhex(ph, pk), sl = unhex(sh, sig);
        if (pl != 48) { fprintf(stderr, "bad pk len\n"); return 1; }
        PKSEED = NULL;
        NCOMP = 0;
        int ok = shrincs_verify(msg, ml, sig, sl, ctx, cl, pk);
        uint64_t ncomp = NCOMP;
        sig[sl / 2] ^= 1;
        int bad = shrincs_verify(msg, ml, sig, sl, ctx, cl, pk);
        sig[sl / 2] ^= 1;
        if (!ok || bad) { printf("{\"kind\":\"%s\",\"error\":\"ok=%d bad=%d\"}\n", kind, ok, bad); fails++; continue; }
        /* calibrate iteration count */
        long iters = 1;
        for (;;) {
            double t0 = now();
            for (long i = 0; i < iters; i++) ok &= shrincs_verify(msg, ml, sig, sl, ctx, cl, pk);
            if (now() - t0 >= min_s) break;
            iters *= 2;
        }
        double *v = malloc(sizeof(double) * samples);
        for (int s = 0; s < samples; s++) {
            double t0 = now();
            for (long i = 0; i < iters; i++) ok &= shrincs_verify(msg, ml, sig, sl, ctx, cl, pk);
            v[s] = (now() - t0) / iters * 1e6;
        }
        qsort(v, samples, sizeof(double), cmpd);
        printf("{\"kind\":\"%s\",\"sig_bytes\":%zu,\"compressions_midstate\":%llu,\"iters\":%ld,\"samples\":%d,"
               "\"us_min\":%.3f,\"us_median\":%.3f,\"us_max\":%.3f,\"ok\":%d}\n",
               kind, sl, (unsigned long long)ncomp, iters, samples, v[0], v[samples / 2], v[samples - 1], ok);
        free(v);
        fflush(stdout);
    }
    /* SHA-256 microbenchmarks on this machine: (1) one tweakable F call from midstate, (2) bulk compression */
    {
        uint8_t blk[64] = {1}, a[22] = {0}, node[16] = {2};
        SHA256_Init(&MID); SHA256_Update(&MID, blk, 64);
        long iters = 1 << 20;
        double best = 1e9;
        for (int s = 0; s < samples; s++) {
            double t0 = now();
            for (long i = 0; i < iters; i++) thash(node, a, 22, node, 16, NULL, 0);
            double dt = (now() - t0) / iters * 1e9;
            if (dt < best) best = dt;
        }
        static uint8_t big[1 << 20];
        uint8_t d[32];
        double bestb = 1e9;
        for (int s = 0; s < samples; s++) {
            double t0 = now();
            for (int r = 0; r < 64; r++) { big[0] = (uint8_t)r; SHA256(big, sizeof big, d); }
            double dt = (now() - t0) / (64.0 * (sizeof big / 64)) * 1e9;
            if (dt < bestb) bestb = dt;
        }
        printf("{\"kind\":\"sha256_micro\",\"ns_per_tweak_F_call_min\":%.2f,\"ns_per_bulk_compression_min\":%.2f,\"chk\":%d}\n",
               best, bestb, node[0] ^ d[0]);
    }
    return fails ? 1 : 0;
}
