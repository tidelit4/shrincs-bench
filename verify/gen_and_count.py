#!/usr/bin/env python3
"""Generate real SHRINCS signatures with the shrincs-bip reference implementation, count the SHA-256
compressions its verifier performs, time the reference verifier, and derive the stateless cost
distribution (exact, from the scheme parameters).

usage: gen_and_count.py <path-to-shrincs-bip-checkout> <out-dir> [n_stateless]

Writes:
  sigs.txt     one line per signature: kind msg_hex ctx_hex pubkey_hex sig_hex   (input to the C verifier)
  counts.json  per-signature compression counts (naive = as the reference hashes; midstate = the first
               64-byte block pk_seed||zeros(48) precomputed once, as optimised verifiers do), python
               verify times, exact stateless distribution and grinding quantiles, Core emulation targets.
"""
import json, math, os, statistics, sys, time

ref, out = sys.argv[1], sys.argv[2]
n_sl = int(sys.argv[3]) if len(sys.argv) > 3 else 6
sys.path.insert(0, ref)
from impl import shrincs as S  # noqa: E402

os.makedirs(out, exist_ok=True)

# ---- compression counter -------------------------------------------------------------------
_orig_sha256 = S.sha256
CNT = {"calls": 0, "naive": 0, "midstate": 0, "bytes": 0}
COUNTING = [False]


def counting_sha256(message):
    if COUNTING[0]:
        n = len(message)
        c = (n + 9 + 63) // 64
        CNT["calls"] += 1
        CNT["naive"] += c
        CNT["bytes"] += n
        # tweakable hashes start with pk_seed(16) || zeros(48): one precomputable block
        if n >= 64 and bytes(message[16:64]) == bytes(48):
            CNT["midstate"] += c - 1
        else:
            CNT["midstate"] += c
    return _orig_sha256(message)


S.sha256 = counting_sha256


def count_verify(msg, sig, ctx, pk):
    for k in CNT:
        CNT[k] = 0
    COUNTING[0] = True
    ok = S.shrincs_verify(msg, sig, ctx, pk)
    COUNTING[0] = False
    return ok, dict(CNT)


def time_verify(msg, sig, ctx, pk, reps=5):
    ts = []
    for _ in range(reps):
        t = time.perf_counter()
        ok = S.shrincs_verify(msg, sig, ctx, pk)
        ts.append(time.perf_counter() - t)
        assert ok
    return statistics.median(ts)


rows, results = [], []
ctx = b""


def keypair(tag, shape, depth):
    seed = _orig_sha256(tag + b"1") + _orig_sha256(tag + b"2")
    kp = S.shrincs_keygen(seed[:48], bytes([shape, depth]))
    assert not isinstance(kp, S.Err)
    return kp


def add(kind, msg, sig, pk):
    ok, cnt = count_verify(msg, sig, ctx, pk)
    assert ok, kind
    # one corrupted copy must be rejected (sanity)
    bad = bytearray(sig); bad[len(bad) // 2] ^= 1
    assert not S.shrincs_verify(msg, bytes(bad), ctx, pk)
    tv = time_verify(msg, sig, ctx, pk, reps=3 if len(sig) > 1000 else 5)
    rows.append(f"{kind} {msg.hex()} {ctx.hex() or '-'} {pk.hex()} {sig.hex()}")
    results.append({"kind": kind, "sig_bytes": len(sig), "counts": cnt, "py_verify_s": tv})
    print(kind, len(sig), cnt, f"py {tv*1e3:.1f} ms", flush=True)


t0 = time.time()
# stateful, shallowest leaf (548 B): unbalanced tree, first signature
sk, pk = keypair(b"bench-uxmss-8", S.FXMSS_SHAPE_UNBALANCED, 8)
for i in range(3):
    msg = _orig_sha256(b"msg-sf-%d" % i)
    sig = S.shrincs_sign(msg, ctx, sk, i, None)
    add(f"sf_depth{i+1}", msg, sig, pk)
# balanced depth 8 (all leaves at depth 8)
sk, pk = keypair(b"bench-bxmss-8", S.FXMSS_SHAPE_BALANCED, 8)
msg = _orig_sha256(b"msg-bx8")
add("sf_bal8", msg, S.shrincs_sign(msg, ctx, sk, 0, None), pk)
# stateful, deepest leaf the format allows (unbalanced depth 255, last leaf): 4,619 B, signer-chosen worst
sk, pk = keypair(b"bench-uxmss-255", S.FXMSS_SHAPE_UNBALANCED, 255)
msg = _orig_sha256(b"msg-sf-deep")
sig = S.shrincs_sign(msg, ctx, sk, 255, None)
add("sf_depth255", msg, sig, pk)
print("stateful done", round(time.time() - t0, 1), "s", flush=True)
# stateless (5,777 B), several random signatures
sk, pk = keypair(b"bench-sl", S.FXMSS_SHAPE_UNBALANCED, 8)
for i in range(n_sl):
    msg = _orig_sha256(b"msg-sl-%d" % i)
    sig = S.shrincs_sign(msg, ctx, sk, None, _orig_sha256(b"rand-%d" % i)[:16])
    add(f"sl_{i}", msg, sig, pk)
print("stateless done", round(time.time() - t0, 1), "s", flush=True)

# ---- exact stateless cost distribution -----------------------------------------------------
W = 2 ** S.WOTS_TW_CHAIN_BITS
L1, L2 = S.WOTS_TW_CHAIN_COUNT1, S.WOTS_TW_CHAIN_COUNT2
# distribution of c = sum(15 - a_i) over L1 uniform digits
dist = [1]
for _ in range(L1):
    nd = [0] * (len(dist) + W - 1)
    for s, p in enumerate(dist):
        if p:
            for d in range(W):
                nd[s + d] += p
    dist = nd
tot = W ** L1


def wots_steps(c):
    steps = c
    for i in range(L2):
        steps += (W - 1) - ((c >> (S.WOTS_TW_CHAIN_BITS * i)) % W)
    return steps


layer = {}
for c, p in enumerate(dist):
    if p:
        k = wots_steps(c)
        layer[k] = layer.get(k, 0) + p
# convolve SPHX_LAYER_COUNT layers
agg = {0: 1}
for _ in range(S.SPHX_LAYER_COUNT):
    nagg = {}
    for a, pa in agg.items():
        for b, pb in layer.items():
            nagg[a + b] = nagg.get(a + b, 0) + pa * pb
    agg = nagg
den = tot ** S.SPHX_LAYER_COUNT
keys = sorted(agg)
mean_steps = sum(k * p for k, p in agg.items()) / den
max_steps = max(keys)
layer_max = max(layer)


def quantile_upper(tail_prob):
    """smallest k with P(steps >= k) <= tail_prob ... returns k where P(steps >= k) first drops <= tail"""
    acc = 0
    for k in reversed(keys):
        acc += agg[k]
        if acc / den > tail_prob:
            return k
    return keys[0]


# fixed (message-independent) work of stateless verify, counted from the reference structure
fors_calls = S.SPHX_FORS_COUNT * (1 + S.SPHX_FORS_HEIGHT)
def comps(n): return (n + 9 + 63) // 64
F_len = 64 + 22 + 16; H_len = 64 + 22 + 32
Tk_len = 64 + 22 + 16 * S.SPHX_FORS_COUNT
Tsl_len = 64 + 22 + S.WOTS_TW_CHAINS_SIZE


def sl_compressions(steps, mid):
    m = 1 if mid else 0
    fixed = fors_calls * (comps(F_len) - m)  # F and H both 2 naive / 1 midstate at these sizes
    assert comps(F_len) == comps(H_len)
    fixed += comps(Tk_len) - m
    fixed += S.SPHX_LAYER_COUNT * ((comps(Tsl_len) - m) + S.SPHX_XMSS_HEIGHT * (comps(H_len) - m))
    return fixed + steps * (comps(F_len) - m)


# H_msg_sl compressions depend on message length; take them from a measured signature
sl_meas = [r for r in results if r["kind"].startswith("sl_")]
# calibrate: measured naive - formula(steps) must be constant (= H_msg cost); derive steps from midstate-naive
grind = {}
for g in (0, 10, 20, 30, 40, 64):
    k = quantile_upper(2.0 ** -g) if g > 0 else int(round(mean_steps))
    grind[str(g)] = {"wots_steps": k,
                     "naive": sl_compressions(k, False),
                     "midstate": sl_compressions(k, True)}
hard = {"wots_steps": max_steps, "naive": sl_compressions(max_steps, False),
        "midstate": sl_compressions(max_steps, True)}
# check the formula against the measured signatures: naive - midstate == number of tweakable calls
check = []
for r in sl_meas:
    c = r["counts"]
    tweak_calls = c["naive"] - c["midstate"]
    steps = tweak_calls - fors_calls - 1 - S.SPHX_LAYER_COUNT * (1 + S.SPHX_XMSS_HEIGHT)
    pred_naive = sl_compressions(steps, False)
    check.append({"kind": r["kind"], "steps": steps, "measured_naive": c["naive"], "formula_naive": pred_naive,
                  "hmsg_extra": c["naive"] - pred_naive})
hmsg_extra = check[0]["hmsg_extra"] if check else 0
for d in list(grind.values()) + [hard]:
    d["naive"] += hmsg_extra
    d["midstate"] += hmsg_extra

sf = {r["kind"]: r for r in results if r["kind"].startswith("sf_")}
summary = {
    "ref_commit": os.environ.get("SHRINCS_BIP_COMMIT", "?"),
    "results": results,
    "stateless_layer_steps_max": layer_max,
    "stateless_steps_mean": mean_steps,
    "stateless_steps_hard_max": max_steps,
    "stateless_formula_check": check,
    "stateless_grind_quantiles": grind,
    "stateless_hard_bound": hard,
    "core_emulation_targets": {
        # naive compressions = what the reference does; used for the Core hash-equivalent emulation
        "stateful_548": sf["sf_depth1"]["counts"]["naive"],
        "stateful_4619": sf["sf_depth255"]["counts"]["naive"],
        "stateless_5777_grind40": grind["40"]["naive"],
        "stateless_5777_hard": hard["naive"],
    },
    "elapsed_s": round(time.time() - t0, 1),
}
open(os.path.join(out, "sigs.txt"), "w").write("\n".join(rows) + "\n")
json.dump(summary, open(os.path.join(out, "counts.json"), "w"), indent=1)
print(json.dumps({k: summary[k] for k in ("stateless_steps_mean", "stateless_steps_hard_max",
                                          "stateless_grind_quantiles", "stateless_hard_bound",
                                          "stateless_formula_check", "core_emulation_targets")}, indent=1))
