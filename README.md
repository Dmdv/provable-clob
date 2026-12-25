# Provable CLOB

[![CI](https://github.com/Dmdv/provable-clob/actions/workflows/ci.yml/badge.svg)](https://github.com/Dmdv/provable-clob/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![no_std core](https://img.shields.io/badge/clob--core-no__std-informational.svg)](crates/clob-core)

A bounded, deterministic `#![no_std]` Rust limit-order matching kernel and a reproducible cross-prover zkVM benchmark built around it. The benchmark measures proving latency, verification latency, proof size and peak RSS across **`a16z/jolt`**, **`LayerZero-Labs/nullstar`** and **`a16z/binary-jolt`**, and runs verifier tamper-rejection sanity checks on each (not a formal soundness evaluation).

> [!WARNING]
> **Research & Non-ZK Scope Note**
> - `LayerZero-Labs/nullstar` and `a16z/binary-jolt` are experimental, unaudited research prototypes and are **NOT zero-knowledge**. `a16z/jolt` is built without its `zk` feature; upstream has that mode, but it was not measured here. Guest inputs, advice and memory contents are not hidden.
> - Upstream has not admitted the `nullstar` proof kind used here (`e2e::verify` refuses it: `kind 1 is not admitted`). All `nullstar` numbers use upstream's test-only `e2e::verify_unadmitted` path.
> - All fixtures are **100% synthetic, deterministic and public**. Do not deploy in production or supply private trading data.

## Model & Scope

**Each proof covers one self-contained batch that starts from an empty book.** `prev_state_root` (`[0x11; 32]` in every fixture) is a chaining tag mixed into the output digests, **not** an authenticated pre-state snapshot, and resting orders do not carry over to the next batch. Proving a persistent book is not modeled.

| In scope | Not modeled |
| --- | --- |
| Resting limit orders and cancels, FIFO price-time priority, self-trade prevention | Market, IOC, FOK, post-only and modify orders |
| One 256-tick price window and at most 1,024 resting orders; anything beyond is a counted reject | Unbounded price range or depth |
| Hashed fills and a flat-hash book root | Accounts, balances, margin, settlement, order signatures, Merkle membership proofs |
| `fee_bps` as a fraction of `16,384` (`>> 14`, not decimal basis points), charged only with `feature = "fee-mul"` and otherwise ignored (every fee is `0`) | Fee tiers, maker/taker schedules |

`total_fee` accumulates with saturating `u64` addition, and `reject_count` also counts makers removed by `CancelResting`. See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#scope-stateless-single-batch-model--non-goals) for the full list.

## Architecture Overview

```mermaid
flowchart LR
    CLI["clob-cli (Synthetic Order-Flow Fixtures)"] --> CORE["clob-core (#![no_std] Flat-Slab Matching Kernel, mul=0, div_rem=0)"]
    CLI --> REF["clob-ref (Independent std Reference & Model Checks)"]
    CORE --> G1["clob-guest (RV64IMAC, Single-Site Hash + Zero-MUL __wrap_memset)"]
    CORE --> G2["clob-binary-jolt-guest (SDK-Free RV64I + Xkeccak Strict)"]
    G1 --> JOLT["a16z/jolt (BN254 Dory CPU)"]
    G1 --> NULL["LayerZero-Labs/nullstar (GF 2^128 WHIR / Flock / Checked-Stores)"]
    G2 --> BJ["a16z/binary-jolt (GF 2^128 WHIR, 1-Cycle KECCAKF_XOR)"]
    JOLT --> OUT["Identical 96-Byte BatchOutput + 5 Tamper Negative Controls"]
    NULL --> OUT
    BJ --> OUT
    REF --> OUT
```

All three provers execute the same `clob-core::execute_batch_slab` batch function on identical deterministic order batches and produce bit-for-bit identical 96-byte `BatchOutput` commitments (`state_root`, `fill_digest`, `ending_seq`, `fill_count`, `reject_count`, `total_fee`), cross-checked against `clob-ref` and 5 CLOB tamper negative controls.

## Headline 3-Prover End-to-End Stack Results (`N = 1,024` Balanced Orders, Single Host: Apple M3 Ultra)

Medians of 5 measured fresh processes per row (`RAYON_NUM_THREADS=16`, Keccak-256 commitments, `mul = 0, div_rem = 0, ell = 0`). End-to-end adds tracing or Keccak-call discovery and witness generation to `prove_ms`; one-time preprocessing is excluded.

| Prover & hash path | `guest_steps` | `active_rows` | `padded_rows` | `prove_ms` (orders/s) | End-to-end ms (orders/s) | µs / padded row | `verify_ms` | `proof_bytes` | Peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`a16z/jolt` Dory** (`708e6a05`, inline) | 549,632 | 1,488,411 | `2^21` | 4,910.9 (209) | 4,946.8 (207) | 2.34 | 36.69 | **91,075** | 1,364.7 MiB |
| **`LayerZero-Labs/nullstar` WHIR** (`dc9b4942`, inline) | 549,632 | 1,313,596 | `2^21` | 465.5 (2,200) | 555.3 (1,844) | 0.222 | 9.05 | 252,886 | 1,018.0 MiB |
| **`LayerZero-Labs/nullstar` WHIR** (`--checked-stores`) | 578,424 | 591,600 | `2^20` | 309.6 (3,307) | 403.0 (2,541) | 0.295 | 9.89 | 245,654 | 541.4 MiB |
| **`a16z/binary-jolt` WHIR** (`dc577ca4`, `rv64i_xkeccak`) | 496,813 | 496,813 | `2^19` | **103.5 (9,894)** | **119.2 (8,593)** | **0.197** | **1.54** | 268,984 | **313.3 MiB** |

`a16z/jolt` is fastest at `T = 24` (4,091.1 ms, 250 orders/s prove-only). The guest ELFs at the current revision execute up to 9.5% fewer steps than the ones measured here and pad to the same `2^n` for every published row except the `N = 85/86` cliff pair; [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md#2-reproducible-guest-elf-manifest--campaign-provenance) §2 lists both sets.

The three stacks do not offer the same security, so compare proof sizes and timings with this table in view:

| Stack | Assumption class | Level stated upstream at the pin | Status |
| --- | --- | --- | --- |
| `a16z/jolt` Dory | Pairing-based (BN254); not post-quantum | Fiat–Shamir: every priced per-challenge loss far below `2^-128` on BN254 (`\|C\| ≈ 2^254`). Curve: no level stated upstream (BN254 is estimated near 100 bits after Kim–Barbulescu 2016 tower-NFS) | Non-ZK build (`zk` feature off) |
| `nullstar` WHIR, rate 1/4 | Hash-based, Johnson regime, classical random-oracle model | At most `2^-128` per query for each challenge (grinding included); upstream also reports ~`2^-96.8` single-proof interactive union-bound error without grinding for its worst admitted layout; no aggregate, end-to-end or post-quantum claim | Not admitted; analysis incomplete |
| `binary-jolt` WHIR, rate 1/2 | Hash-based, Johnson regime, classical adversary | At least 127.133 bits average-case; the shared Keccak-f permutation step has no certified level | Unaudited; quantum adversaries not treated |

### Key Engineering Findings

- **End-to-end stack gap, not a prover ranking.** At `N = 1,024`, `a16z/binary-jolt` proves `47.4×` faster than `a16z/jolt` Dory (`41.5×` end-to-end) and `3.0×` faster than `nullstar --checked-stores` (`3.4×` end-to-end). Those ratios mix the prover with:
  - the guest binary: `-9.6%` steps in the measured ELFs, mostly bounds checks in order decoding that the current revision removes (`1.4%` at the current revision); the SDK-free raw input path itself accounts for a minor share;
  - the Keccak path: a 1-cycle `KECCAKF_XOR` against 54 active checked-store rows (55-row template) plus 118 guest steps, or a 3,043-row static inline template (~3,131 active rows);
  - the WHIR code rate: 1/2 in `binary-jolt` against 1/4 in `nullstar`;
  - the padding margin: `binary-jolt` sits only `5.2%` below `2^19`. In the matched `2^18` bucket at `N = 256` the prove-only gap to `nullstar --checked-stores` is `2.23×`, and per padded row at `N = 1,024` it is `1.12×–1.50×` across the two `nullstar` rows.
- **Proof size.** `a16z/jolt` Dory proofs are the smallest (`91,075 B`, `2.70×–2.95×` below the WHIR proofs), but they rest on a pairing assumption with a lower commonly estimated curve level (~100 bits) and no post-quantum security, while the WHIR stacks are hash-based.
- **Inline hashes.** BLAKE3 beats Keccak-256 on `nullstar` by `1.07×` inside the same `2^17` bucket (`N = 64`) and by `1.39×` at `N = 1,024`, where dropping from `2^21` to `2^20` rows provides most of the gain. SHA-256 is slower than Keccak-256 at `N = 1,024` for a different reason: it absorbs 64 bytes per compression against Keccak's 136, which costs more rows per byte.
- **Dedicated Keccak advice.** `nullstar --checked-stores` (`0x0200200b`) needs **~18× fewer rows per Keccak call like-for-like**: 54 active advice rows (55-row static template) plus 118 extra guest steps (`172` total) against ~3,131 active inline rows. Over the whole trace that is `2.22×` fewer active rows, one `2^n` bucket less, `1.88×` less RSS and `1.50×` faster proving (`1.38×` end-to-end).
- **RV64 compiler pitfall.** The prebuilt `compiler-builtins` `memset` executes one `MULHU` per call of 16 bytes or more, because LLVM lowers its shift/OR byte splat to a multiply. That alone activates `nullstar`'s M-lane (`ell = 8`), which costs `+13.6%–16.8%` proof bytes and `+17%–25%` verify time in the `fee-mul` ablation. A 39-instruction RV64I `__wrap_memset` plus single-site Keccak dispatch (`r_pool: 43,841 -> 3,138`, `w_f: 16 -> 14`) keeps every RV64IMAC guest except the `fee-mul` ablation at `mul = 0, div_rem = 0, ell = 0`.

See **[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)** for scope, memory layout, wire framing, ISA details and tamper checks, and **[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md)** for full tables, what differs across the stacks, ablations, thread scaling and campaign provenance.

## Repository Layout

- [`crates/clob-core`](crates/clob-core) — `#![no_std]` deterministic matching kernel: fixed integer ticks/lots, flat bounded slab (`mul = 0, div_rem = 0`), FIFO price-time priority, self-trade prevention (`CancelIncoming` / `CancelResting`), checked overflow guards, `#![no_std]` `PureKeccak256` / `PureSha256` / `PureBlake3`, and optional `alloc` `BTreeMap` / `fee-mul` / `per-order-commit` features.
- [`crates/clob-ref`](crates/clob-ref) — Independent `std` reference matcher (zero shared matching code with `clob-core`), synthetic deterministic generators (`resting`, `balanced`, `sweeping`), differential parity tests against `sha3` / `sha2` / `blake3`, and omitted-order / STP / overflow model checks.
- [`crates/clob-cli`](crates/clob-cli) — Deterministic synthetic fixture generator (`--hash keccak256|sha256|blake3`, emitting `input.bin`, `batch.raw`, `trusted_advice.bin`, `expected_output.bin`).
- [`guests/clob-guest`](guests/clob-guest) — 8 `#![no_std]` RV64IMAC guests (`clob_slab`, `clob_slab_feemul`, `clob_slab_perorder`, `clob_btreemap`, `clob_trusted`, `clob_slab_sha256`, `clob_slab_blake3`, `clob_slab_keccak_advice`) with single-site hash dispatch and zero-`MUL` RV64I `__wrap_memset`.
- [`guests/clob-binary-jolt-guest`](guests/clob-binary-jolt-guest) — SDK-free `#![no_std]` pure RV64I + `Xkeccak` guest (`clob_slab_bj`, `12,632 B`, `DecodeMode::Strict`, 1-cycle `KECCAKF_XOR`) for `a16z/binary-jolt`.
- [`prover/jolt-runner`](prover/jolt-runner), [`prover/nullstar-runner`](prover/nullstar-runner), [`prover/binary-jolt-runner`](prover/binary-jolt-runner) — Fresh-process proving, verification, profiling, input-framing validation, and 5-control CLOB tamper harnesses.
- [`scripts/`](scripts) — [`verify-all.sh`](scripts/verify-all.sh), [`setup-provers.sh`](scripts/setup-provers.sh), [`build-guests.sh`](scripts/build-guests.sh), [`build-binary-jolt-guest.sh`](scripts/build-binary-jolt-guest.sh), the tracked [`guest-elf-manifest.tsv`](scripts/guest-elf-manifest.tsv), and one benchmark script per prover: [`run-nullstar-benchmarks.sh`](scripts/run-nullstar-benchmarks.sh), [`run-jolt-benchmarks.sh`](scripts/run-jolt-benchmarks.sh), [`run-binary-jolt-benchmarks.sh`](scripts/run-binary-jolt-benchmarks.sh).
- [`benchmarks/data/`](benchmarks/data) — Raw JSONL for all 422 fresh processes (349 measured, 71 warmup, 2 check), with a field schema and a `jq` one-liner that recomputes the medians.

## Quickstart & Reproduction

Prerequisites: Rust `1.99.1` with `rustfmt`, `clippy`, `rust-src`, and target `riscv64imac-unknown-none-elf` (plus Rust `1.95.0` with `clippy` for `nullstar-runner`), and `jq` for the benchmark scripts.

```bash
# 1. Checks that need no third_party/ prover checkouts: fmt, clippy -D warnings, native & reference
#    tests, and byte-for-byte parity of all 9 guest ELFs with scripts/guest-elf-manifest.tsv.
#    "Offline" refers to the provers: Cargo still uses its registry and git cache for clob-guest.
./scripts/verify-all.sh --offline

# 2. Clone pinned upstream provers into third_party/{jolt,nullstar,binary-jolt}
./scripts/setup-provers.sh

# 3. Full verification including unit tests and clippy across all 3 prover runners
./scripts/verify-all.sh --with-provers

# 4. Build the guests and run the benchmark suites (raw JSONL goes to bench-out/<prover>/logs/)
./scripts/build-guests.sh
./scripts/build-binary-jolt-guest.sh
./scripts/run-nullstar-benchmarks.sh
./scripts/run-jolt-benchmarks.sh
./scripts/run-binary-jolt-benchmarks.sh
```

CI runs step 1 on Linux `x86_64`; the manifest it checks was recorded on macOS `arm64`. The prover runners (step 3) are not compiled in CI.

## Pinned Upstream Provers & Attribution

Upstream provers are cloned locally into `third_party/` by `./scripts/setup-provers.sh` and never vendored into this repository:

- [`a16z/jolt`](https://github.com/a16z/jolt) (`MIT OR Apache-2.0`, pinned `708e6a0519e372065b0f504e31c85fb7fe5b5bba`)
- [`LayerZero-Labs/nullstar`](https://github.com/LayerZero-Labs/nullstar) (`MIT OR Apache-2.0`, pinned `dc9b4942992c6928fee1c070b0f29a86042e6918`)
- [`a16z/binary-jolt`](https://github.com/a16z/binary-jolt) (`MIT OR Apache-2.0`, pinned `dc577ca4626586df17e26b4b92b4792a91643758`)

The runners link four more upstream revisions transitively. Two of them are declared as moving branches, here and in the upstream manifests, so the tracked `Cargo.lock` files are what pins them; every script builds with `--locked`:

| Transitive dependency | Locked commit | Declared as | Used by |
| --- | --- | --- | --- |
| [`a16z/arkworks-algebra`](https://github.com/a16z/arkworks-algebra) | `c9058afa3a01cbe76edf59ae919e6ab6629d2e6f` | branch `dev/twist-shout` | all 3 runners, `clob-guest` |
| [`a16z/jolt`](https://github.com/a16z/jolt) | `853ab6046d25580d841d7cd7e934d0b0322ebd94` | branch `extension-points` | `binary-jolt-runner` |
| [`a16z/jolt`](https://github.com/a16z/jolt) | `92688c2d4618a84e2012cc72c1c46fc2bb1b587b` | `rev` | `nullstar-runner` |
| [`LayerZero-Labs/ZeroOS`](https://github.com/LayerZero-Labs/ZeroOS) | `c572b88a643474317e4b0c7e53ac722a98a0e050` | `rev` | `jolt-runner`, `clob-guest` |

## License

Dual-licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT), at your option.
