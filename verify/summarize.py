#!/usr/bin/env python3
"""Summarise verify-bench outputs into a markdown table. usage: summarize.py <out-dir>"""
import json, os, sys

d = sys.argv[1]


def jl(name):
    p = os.path.join(d, name)
    return [json.loads(x) for x in open(p) if x.strip().startswith("{")] if os.path.exists(p) else []


secp = {r["kind"]: r for r in jl("bench_secp.jsonl")}
sv = jl("shrincs_verify_shani.jsonl")
sn = {r["kind"]: r for r in jl("shrincs_verify_noshani.jsonl")}
wc = jl("bench_wotsc.jsonl")
counts = json.load(open(os.path.join(d, "counts.json")))
pyt = {r["kind"]: r for r in counts["results"]}

sch = secp["schnorrsig_verify"]["us_median"]
schp = secp["xonly_parse_plus_verify"]["us_median"]
# Spend weights in the post's 1-input/2-output P2TR payment model (witness = sig + leaf script(50 B: 48-byte key push
# + opcode) + 33-byte control block for SHRINCS; key-path 64-byte sig for Taproot). Non-witness part 137 B.
NONWIT = 4 + 1 + 41 + 1 + 2 * 43 + 4


def spend_weight(sig_bytes, schnorr=False):
    if schnorr:
        wit = 1 + 1 + 64
    else:
        cs = lambda n: 1 if n < 253 else 3
        wit = 1 + cs(sig_bytes) + sig_bytes + 1 + 50 + 1 + 33
    return NONWIT * 4 + 2 + wit


out = []
out.append("| signature | bytes | C verify us (SHA-NI) | C verify us (no SHA-NI) | x Schnorr (per sig) | "
           "Schnorr/SHRINCS per sig-byte | per spend-WU vs Taproot | python ref ms | compressions (midstate) |")
out.append("|---|---|---|---|---|---|---|---|---|")
w_tap = spend_weight(64, True)
for r in sv:
    if r.get("kind") == "sha256_micro":
        continue
    if "us_median" not in r:
        out.append(f"| {r['kind']} | ERROR {r} |")
        continue
    k, b, t = r["kind"], r["sig_bytes"], r["us_median"]
    tn = sn.get(k, {}).get("us_median", float("nan"))
    per_byte_ratio = (sch / 64) / (t / b)
    wu = spend_weight(b)
    per_wu = (t / wu) / (sch / w_tap)
    out.append(f"| {k} | {b} | {t:.2f} | {tn:.2f} | {t/sch:.2f} | {per_byte_ratio:.1f}x | {per_wu:.2f} | "
               f"{pyt.get(k, {}).get('py_verify_s', float('nan'))*1e3:.1f} | {r['compressions_midstate']} |")
out.append("")
out.append(f"Schnorr (libsecp256k1, own harness, median): verify {sch:.3f} us; x-only parse+verify {schp:.3f} us")
for r in sn.values():
    if r.get("kind") == "sha256_micro":
        out.append(f"no-SHA-NI micro: {r}")
for r in sv:
    if r.get("kind") == "sha256_micro":
        out.append(f"SHA-NI micro: {r}")
for r in wc:
    out.append(f"libshrincs WOTS+C verify: {r}")
out.append("")
out.append("Stateless grinding quantiles (WOTS steps -> compressions): " + json.dumps(counts["stateless_grind_quantiles"]))
out.append("Stateless hard bound: " + json.dumps(counts["stateless_hard_bound"]))
out.append("Core emulation targets (naive compressions): " + json.dumps(counts["core_emulation_targets"]))
print("\n".join(out))
