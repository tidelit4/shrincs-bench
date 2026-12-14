# shrincs-bench

Benchmarks for AIBTC bounty "Benchmark bigger blocks vs shorter block intervals for a SHRINCS-era Bitcoin"
(Pathways case `tradeoffs`). Everything runs in GitHub Actions on this repository; the run logs and
uploaded artifacts are the raw output.

- `verify/` : SHRINCS verification (shrincs-bip reference + a native C port of its verifier + libshrincs
  WOTS+C) against BIP-340 Schnorr (libsecp256k1), per signature and per byte.
- `core/`   : a patched Bitcoin Core (block weight limit raised) on regtest, two nodes joined by a
  `tc netem` link, fed full 4M / 8M / 42M WU blocks of SHRINCS-sized spends whose tapscripts perform the
  same number of SHA-256 compressions as the reference SHRINCS verifier. Measures block validation time,
  relay time (compact blocks, warm and cold mempool), disk use and replay (reindex-chainstate) time.
- `model/`  : stale rate, selfish-mining threshold, on-spend Poisson model, yearly data.

See `report.md` for results and run IDs.
