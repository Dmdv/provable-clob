# Provable CLOB

[![CI](https://github.com/Dmdv/provable-clob/actions/workflows/ci.yml/badge.svg)](https://github.com/Dmdv/provable-clob/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![no_std core](https://img.shields.io/badge/clob--core-no__std-informational.svg)](crates/clob-core)

A bounded, deterministic `#![no_std]` Rust limit-order matching kernel and a reproducible cross-prover zkVM benchmark built around it. The benchmark measures proving latency, verification latency, proof size and peak RSS across **`a16z/jolt`**, **`LayerZero-Labs/nullstar`** and **`a16z/binary-jolt`**, and runs verifier tamper-rejection sanity checks on each (not a formal soundness evaluation). Together they cover five stacks and three families of polynomial commitments: pairing-based (Dory), lattice-based (Akita, on both `jolt` and `nullstar`) and hash-based (binary WHIR).

<p align="center">
  <a href="docs/BENCHMARKS.md">
    <img src="docs/assets/provable-clob-v030-overview.png" alt="Provable CLOB v0.3.0 — 5-stack RISC-V zkVM benchmark overview: cold vs. authenticated warm Pareto frontier, Campaign D medians, 2-batch chain, and Rust 1.101.0 Shout ROM results" width="100%" />
  </a>
</p>

> [!WARNING]
> **Research & Non-ZK Scope Note**
> - `LayerZero-Labs/nullstar` and `a16z/binary-jolt` are experimental, unaudited research prototypes and are **NOT zero-knowledge**. `a16z/jolt` is built without its `zk` feature; upstream has that mode for the Dory backend, but it was not measured here. Its Akita backend has no zero-knowledge mode. Guest inputs, advice and memory contents are not hidden.
> - The lattice stacks are experimental too: upstream states concrete Module-SIS estimates but no end-to-end security bound for either, and Akita makes no security claim for the binary-source route that `nullstar` uses.
> - Upstream has not admitted the `nullstar` proof kind used here (`e2e::verify` refuses it: `kind 1 is not admitted`). All `nullstar` numbers use upstream's test-only `e2e::verify_unadmitted` path.
> - All fixtures are **100% synthetic, deterministic and public**. Do not deploy in production or supply private trading data.

## Model & Scope

**Each proof covers one batch, in one of two models:**

- **Stateless** (`CLOB` input). The batch starts from an empty book, and `prev_state_root` is only a chaining tag mixed into the output digests. Campaigns A, B and C measure this model.
- **Warm** (`CLBW` input, new in v0.3.0). The input also carries the canonical snapshot of the previous book. The guest rebuilds the book from it and panics unless the snapshot is well formed and hashes to `prev_state_root`, the previous batch's `state_root`. Resting orders carry over to the next batch, and a verifier links two proofs by comparing these two public values. It also has to insist on a warm guest for every batch after the first, because the stateless guests never open `prev_state_root`. Campaign D measures this model.

A warm batch reloads and rehashes the whole book, so its extra cost grows with the number of resting orders. Proofs are not aggregated.

| In scope | Not modeled |
| --- | --- |
| Resting limit orders and cancels, FIFO price-time priority, self-trade prevention | Market, IOC, FOK, post-only and modify orders |
| One 256-tick price window and at most 1,024 resting orders; anything beyond is a counted reject | Unbounded price range or depth |
| Hashed fills, a flat-hash book root and an authenticated pre-state snapshot | Accounts, balances, margin, settlement, order signatures, Merkle membership proofs |
| `fee_bps` as a fraction of `16,384` (`>> 14`, not decimal basis points), charged only with `feature = "fee-mul"` and otherwise ignored (every fee is `0`) | Fee tiers, maker/taker schedules |

`total_fee` accumulates with saturating `u64` addition, and `reject_count` also counts makers removed by `CancelResting`. See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#scope-state-model--non-goals) for the full list.

## Architecture Overview

```mermaid
flowchart LR
    CLI["clob-cli (Synthetic Order-Flow Fixtures)"] --> CORE["clob-core (#![no_std] Flat-Slab Matching Kernel, mul=0, div_rem=0)"]
    CLI --> REF["clob-ref (Independent std Reference & Model Checks)"]
    CORE --> G1["clob-guest (RV64IMAC, Stateless + Warm, Single-Site Hash + Zero-MUL __wrap_memset)"]
    CORE --> G2["clob-binary-jolt-guest (Stateless + Warm, SDK-Free RV64I + Xkeccak Strict)"]
    G1 --> JOLT["a16z/jolt (BN254 Dory CPU)"]
    G1 --> JAKITA["a16z/jolt (Akita Lattice CPU, 128-bit Prime Field)"]
    G1 --> NULL["LayerZero-Labs/nullstar (GF 2^128 WHIR / Akita / Flock, Checked-Stores)"]
    G2 --> BJ["a16z/binary-jolt (GF 2^128 WHIR, 1-Cycle KECCAKF_XOR)"]
    JOLT --> OUT["Identical 96-Byte BatchOutput + 5 Tamper Controls (+ 2 Pre-State Controls if Warm)"]
    JAKITA --> OUT
    NULL --> OUT
    BJ --> OUT
    REF --> OUT
```

All stacks execute the same `clob-core` batch function (`execute_batch_slab`, or `execute_warm_batch_slab` for a warm input) on identical deterministic order batches and produce bit-for-bit identical 96-byte `BatchOutput` commitments (`state_root`, `fill_digest`, `ending_seq`, `fill_count`, `reject_count`, `total_fee`), cross-checked against `clob-ref` and 5 CLOB tamper negative controls, plus 2 pre-state controls for warm inputs.

## Headline Results: 5 Stacks, 3 Commitment Families (`N = 1,024` Balanced Orders, Apple M3 Ultra)

Campaign C: medians of 3 measured fresh processes per row and thread count (`T` is `RAYON_NUM_THREADS`), Keccak-256 commitments, stateless batches on the v0.2.0 guest ELFs. The current ELFs take the same guest steps to within 0.1%, and campaign D repeats most of these conditions on them. End-to-end covers tracing or Keccak-call discovery, witness generation, proving and verification; one-time preprocessing is excluded.

| Stack | Commitment family | `prove_ms`, `T = 16` (orders/s) | `prove_ms`, `T = 32` (orders/s) | End-to-end ms, `T = 16` (orders/s) | End-to-end ms, `T = 32` (orders/s) | `verify_ms` (`T = 16` / `32`) | `proof_bytes` | Peak RSS, MiB (`T = 16` / `32`) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `a16z/jolt` Dory | Pairing | 4,806.8 (213) | 4,206.4 (243) | 4,878.5 (210) | 4,279.6 (239) | 35.94 / 36.82 | 91,075 | 996.7 / 1,308.4 |
| `a16z/jolt` Akita | Lattice | 938.6 (1,091) | 1,190.4 (860) | 982.3 (1,042) | 1,237.3 (828) | 7.64 / 10.45 | 95,188 | 971.9 / 945.1 |
| `nullstar` Akita, inline Keccak | Lattice | 1,057.3 (969) | 1,476.7 (693) | 1,148.3 (892) | 1,581.2 (648) | 7.97 / 10.91 | 116,813 | 2,249.5 / 2,355.6 |
| `nullstar` Akita, `--checked-stores` | Lattice | 957.6 (1,069) | 1,411.4 (726) | 1,050.4 (975) | 1,514.7 (676) | 8.99 / 10.26 | 124,942 | 2,096.2 / 2,167.6 |
| `nullstar` WHIR, inline Keccak | Hash | 365.7 (2,800) | 500.7 (2,045) | 458.9 (2,231) | 602.4 (1,700) | 8.59 / 10.61 | 252,021 | 1,024.7 / 1,062.3 |
| `nullstar` WHIR, `--checked-stores` | Hash | 252.6 (4,054) | 369.1 (2,774) | 350.9 (2,918) | 473.7 (2,162) | 9.44 / 10.50 | 245,077 | 532.4 / 574.4 |
| `a16z/binary-jolt` WHIR | Hash | 96.3 (10,633) | 136.7 (7,491) | 113.9 (8,993) | 156.8 (6,532) | 1.51 / 1.50 | 268,920 | 307.3 / 399.5 |

```mermaid
xychart-beta
    title "End-to-End Orders/s at N=1,024 (Campaign C, M3 Ultra): bars T=16, line T=32"
    x-axis ["jolt Dory", "jolt Akita", "nullstar Akita", "nullstar Akita chk", "nullstar WHIR", "nullstar WHIR chk", "binary-jolt"]
    y-axis "Orders / sec" 0 --> 9000
    bar [210, 1042, 892, 975, 2231, 2918, 8993]
    line [239, 828, 648, 676, 1700, 2162, 6532]
```

Both thread counts are shown because they favor different stacks on this 24P + 8E host. Going from `T = 16` to `T = 32`, Dory proves in `12.5%` less time, while every other stack takes `26.8%`–`47.4%` longer. The host also carried other work worth about 5 of its 32 cores, which competes with a 32-thread prover but leaves room for a 16-thread one. [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md#3-campaign-c-5-stacks-on-the-v020-guest-elfs-16-and-32-threads) §3 has `N = 64` and `256`, ranges, stage breakdowns, thread sweeps, hash comparisons and a reconciliation with the earlier campaigns.

The stacks do not offer the same security, so compare proof sizes and timings with this table in view:

| Stack | Assumption class | Level stated upstream at the pin | Status |
| --- | --- | --- | --- |
| `a16z/jolt` Dory | Pairing-based (BN254); not post-quantum | Fiat–Shamir: every priced per-challenge loss far below `2^-128` on BN254 (`\|C\| ≈ 2^254`). Curve: no level stated upstream (BN254 is estimated near 100 bits after Kim–Barbulescu 2016 tower-NFS) | Non-ZK build (`zk` feature off) |
| `a16z/jolt` Akita | Lattice-based (Module-SIS, 128-bit prime field), classical random-oracle model | Every Module-SIS instance at an ADPS16 quantum Core-SVP estimate of at least 169 bits; Fiat–Shamir targets 128 bits per query. Upstream: not an end-to-end bound, classical or quantum | No ZK mode; not formally audited |
| `nullstar` Akita / LaBinius | Lattice-based (Module-SIS, binary-source opening), classical random-oracle model | Every induced Module-SIS instance at 169 modeled quantum bits or more (lowest 169.3), ring treated as unstructured; at most `2^-128` per query for each challenge. For Jolt-guest proofs like these, upstream gives only a proof sketch of a conditional composition theorem | Not admitted; upstream Akita makes no security claim for this route |
| `nullstar` WHIR, rate 1/4 | Hash-based, Johnson regime, classical random-oracle model | At most `2^-128` per query for each challenge (grinding included); upstream also reports ~`2^-96.8` single-proof interactive union-bound error without grinding for its worst admitted layout; no aggregate, end-to-end or post-quantum claim | Not admitted; analysis incomplete |
| `binary-jolt` WHIR, rate 1/2 | Hash-based, Johnson regime, classical adversary | At least 127.133 bits average-case; the shared Keccak-f permutation step has no certified level | Unaudited; quantum adversaries not treated |

### Key Engineering Findings

All ratios in the first four findings are from campaign C and move with the thread count, so each one names it.

- **Akita backend against Dory backend on the same trace.** At `N = 1,024`, `a16z/jolt` proves `5.12×` faster with Akita than with Dory at `T = 16` and `3.53×` faster at `T = 32` (end-to-end `4.97×` and `3.46×`), for a proof `4.5%` larger. At `N = 64` the gain is `2.02×` at `T = 32`. Three things change together between the two builds: the commitment scheme, the field (254-bit BN254 scalars to a 128-bit prime, which speeds up every sumcheck) and the committed layout (fused increment columns instead of separate `RdInc` and `RamInc`). Proving is timed as one stage, so the speedup is not the commitment scheme's alone.
- **Lattice against hash on the same trace.** At `N = 1,024`, `nullstar` Akita proofs are `1.96×`–`2.16×` smaller than WHIR proofs, but take `2.89×`–`3.79×` as long to prove at `T = 16` and `2.95×`–`3.82×` at `T = 32`. At `N = 64` they are `1.7×` smaller and take `6.0×`–`6.2×` as long (`T = 32`). Akita needs about 2 GiB of memory at every batch size, and planning its schedule took 17.3–38.9 s per trace size, measured with five planners running at once outside the idle gate. A planner running alone is no faster. The scripts cache the plan.
- **End-to-end stack gap, not a prover ranking.** At `N = 1,024`, `a16z/binary-jolt` proves `49.91×` faster than `a16z/jolt` Dory at `T = 16` (`30.77×` at `T = 32`), `9.75×` faster than `a16z/jolt` Akita (`8.71×`) and `2.62×` faster than `nullstar` WHIR with `--checked-stores` (`2.70×`). Those ratios mix the prover with:
  - the Keccak path: a 1-cycle `KECCAKF_XOR` against 54 active checked-store rows (55-row template) plus 118 guest steps, or a 3,043-row static inline template (~3,131 active rows);
  - the WHIR code rate: 1/2 in `binary-jolt` against 1/4 in `nullstar`;
  - the padding margin: `binary-jolt` sits only `6.4%` below `2^19`. In the matched `2^18` bucket at `N = 256` the prove-only gap to `nullstar` WHIR with `--checked-stores` is `1.98×` at `T = 32`;
  - the guest binary, by now a minor share: `1.4%` fewer steps than `clob_slab`.
- **Proof size.** Proof bytes do not depend on the thread count. Dory (`91,075 B`) and `a16z/jolt` Akita (`95,188 B`) proofs are close, and the WHIR proofs are `2.69×`–`2.95×` as large as Dory's. Dory is the only one that rests on a pairing assumption, with a lower commonly estimated curve level (~100 bits) and no post-quantum security.

The remaining findings come from the ablations of campaigns A and B, at `T = 16` on earlier guest ELFs:

- **Inline hashes.** BLAKE3 beats Keccak-256 on `nullstar` by `1.07×` inside the same `2^17` bucket (`N = 64`) and by `1.39×` at `N = 1,024`, where dropping from `2^21` to `2^20` rows provides most of the gain. SHA-256 is slower than Keccak-256 at `N = 1,024` for a different reason: it absorbs 64 bytes per compression against Keccak's 136, which costs more rows per byte.
- **Dedicated Keccak advice.** `nullstar --checked-stores` (`0x0200200b`) needs **~18× fewer rows per Keccak call like-for-like**: 54 active advice rows (55-row static template) plus 118 extra guest steps (`172` total) against ~3,131 active inline rows. Over the whole trace that is `2.22×` fewer active rows, one `2^n` bucket less, `1.88×` less RSS and `1.50×` faster proving (`1.38×` end-to-end).
- **RV64 compiler pitfall.** The prebuilt `compiler-builtins` `memset` executes one `MULHU` per call of 16 bytes or more, because LLVM lowers its shift/OR byte splat to a multiply. That alone activates `nullstar`'s M-lane (`ell = 8`), which costs `+13.6%–16.8%` proof bytes and `+17%–25%` verify time in the `fee-mul` ablation. A 39-instruction RV64I `__wrap_memset` plus single-site Keccak dispatch (`r_pool: 43,841 -> 3,138`, `w_f: 16 -> 14`) keeps every RV64IMAC guest except the `fee-mul` ablation at `mul = 0, div_rem = 0, ell = 0`.

See **[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)** for scope, memory layout, wire framing, ISA details and tamper checks, and **[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md)** for full tables, what differs across the stacks, ablations, thread scaling and campaign provenance.

## Warm Books: Authenticated State Continuity (Campaign D)

New in v0.3.0: a batch can continue the book of the previous one. The guest hashes the snapshot it is given, compares the digest with `prev_state_root`, rebuilds the book, and only then matches orders. The table compares 1,024 orders on an empty book with the next 1,024 orders on an authenticated book of 79 resting orders (`T = 16`, medians of 3 fresh processes, current guest ELFs):

| Stack | Cold: `prove_ms` (orders/s) | Warm: `prove_ms` (orders/s) | Warm / cold, `T = 16` | Warm / cold, `T = 32` | `padded_rows`, cold -> warm | Warm `proof_bytes` |
| --- | ---: | ---: | ---: | ---: | --- | ---: |
| `a16z/jolt` Dory | 4,768.6 (215) | 5,042.4 (203) | `1.06×` | `1.04×` | `2^21` | 91,075 |
| `a16z/jolt` Akita | 881.6 (1,161) | 939.4 (1,090) | `1.07×` | `1.05×` | `2^21` | 95,253 |
| `nullstar` Akita, inline Keccak | 1,045.3 (980) | 1,052.6 (973) | `1.01×` | `1.03×` | `2^21` | 116,839 |
| `nullstar` Akita, `--checked-stores` | 869.7 (1,177) | 887.3 (1,154) | `1.02×` | `1.01×` | `2^20` | 124,937 |
| `nullstar` WHIR, inline Keccak | 346.4 (2,956) | 357.5 (2,864) | `1.03×` | `1.01×` | `2^21` | 252,727 |
| `nullstar` WHIR, `--checked-stores` | 238.8 (4,289) | 245.8 (4,166) | `1.03×` | `1.00×` | `2^20` | 246,502 |
| `a16z/binary-jolt` WHIR | 96.8 (10,582) | 129.1 (7,931) | `1.33×` | `1.26×` | `2^19` -> `2^20` | 281,744 |

- **Inside one padded trace size, state continuity costs `1.00×`–`1.07×` in proving time.** The warm batch has 11%–12% more active rows, but six of the seven stacks do not leave their `2^n` bucket.
- **`binary-jolt` pays for the bucket, not for the hash.** Its cold batch fills 93.6% of `2^19`, so the warm one doubles the padded trace: `1.33×` the time and `1.9×` the memory. It is still the fastest stack.
- **The cost follows the depth of the book.** Restoring one resting order and committing to it again takes about 1,600 active rows with inline Keccak, 560 with `--checked-stores` and 410 with the `binary-jolt` port.
- **A two-batch chain is proved end to end** on `a16z/jolt` Akita, `nullstar` Akita and `binary-jolt`. The public `state_root` of the first proof equals the public `prev_state_root` of the second.
- **Two new tamper controls** flip one bit of a snapshot order and one of `prev_state_root`. The guest rejects both on every stack.
- **`rustc 1.101.0` and `#[optimize(size)]` do not speed up proving.** The new compiler ties with 1.99.1. The stabilized attribute barely changes the program, because LLVM inlines the marked functions into callers compiled for speed. A global `-Os` cuts ELFs by up to 35% but executes 1.5%–18.7% more steps. Median proving times of all four builds are within about 3% of each other. The guests are pinned to `1.101.0` at `-Copt-level=3`.

[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md#10-campaign-d-authenticated-warm-books--guest-compiler-ablation) §10 has `N = 256`, `T = 32`, end-to-end times, the restore cost by book depth, the chain, and all four guest builds.

## Repository Layout

- [`crates/clob-core`](crates/clob-core) — `#![no_std]` deterministic matching kernel: fixed integer ticks/lots, flat bounded slab (`mul = 0, div_rem = 0`), FIFO price-time priority, self-trade prevention (`CancelIncoming` / `CancelResting`), checked overflow guards, authenticated warm-book execution with canonical snapshot export, `#![no_std]` `PureKeccak256` / `PureSha256` / `PureBlake3`, and optional `alloc` `BTreeMap` / `fee-mul` / `per-order-commit` / `opt-size-cold` features.
- [`crates/clob-ref`](crates/clob-ref) — Independent `std` reference matcher (zero shared matching code with `clob-core`), synthetic deterministic generators (`resting`, `balanced`, `sweeping`), differential parity tests against `sha3` / `sha2` / `blake3`, omitted-order / STP / overflow model checks, and multi-batch chain and pre-state tamper tests.
- [`crates/clob-cli`](crates/clob-cli) — Deterministic synthetic fixture generator (`--hash keccak256|sha256|blake3`, emitting `input.bin`, `batch.raw`, `trusted_advice.bin`, `expected_output.bin`). `generate-chain` writes a stateless batch, its book snapshot, and the warm batch that continues it.
- [`guests/clob-guest`](guests/clob-guest) — 10 `#![no_std]` RV64IMAC guests (`clob_slab`, `clob_slab_feemul`, `clob_slab_perorder`, `clob_btreemap`, `clob_trusted`, `clob_slab_sha256`, `clob_slab_blake3`, `clob_slab_keccak_advice`, `clob_slab_warm`, `clob_slab_warm_keccak_advice`) with single-site hash dispatch and zero-`MUL` RV64I `__wrap_memset`.
- [`guests/clob-binary-jolt-guest`](guests/clob-binary-jolt-guest) — 2 SDK-free `#![no_std]` pure RV64I + `Xkeccak` guests (`clob_slab_bj`, `12,696 B`, and `clob_slab_warm_bj`, `15,592 B`; `DecodeMode::Strict`, 1-cycle `KECCAKF_XOR`) for `a16z/binary-jolt`.
- [`prover/jolt-runner`](prover/jolt-runner) (Dory), [`prover/jolt-akita-runner`](prover/jolt-akita-runner) (Akita), [`prover/nullstar-runner`](prover/nullstar-runner) (WHIR, Akita, flock), [`prover/binary-jolt-runner`](prover/binary-jolt-runner) (WHIR) — Fresh-process proving, verification, profiling, and CLOB tamper harnesses (5 verifier controls, plus 2 pre-state controls for warm inputs). They share their input-framing checks in [`prover/shared`](prover/shared).
- [`scripts/`](scripts) — [`verify-all.sh`](scripts/verify-all.sh), [`setup-provers.sh`](scripts/setup-provers.sh), [`build-guests.sh`](scripts/build-guests.sh), [`build-binary-jolt-guest.sh`](scripts/build-binary-jolt-guest.sh), [`guest-rustc-wrapper.sh`](scripts/guest-rustc-wrapper.sh) (host-independent crate IDs), the tracked [`guest-elf-manifest.tsv`](scripts/guest-elf-manifest.tsv), with its checker [`check-guest-elfs.sh`](scripts/check-guest-elfs.sh), the cross-stack [`run-campaign-c.sh`](scripts/run-campaign-c.sh) and [`run-campaign-d.sh`](scripts/run-campaign-d.sh), and one benchmark script per runner: [`run-nullstar-benchmarks.sh`](scripts/run-nullstar-benchmarks.sh), [`run-jolt-benchmarks.sh`](scripts/run-jolt-benchmarks.sh), [`run-jolt-akita-benchmarks.sh`](scripts/run-jolt-akita-benchmarks.sh), [`run-binary-jolt-benchmarks.sh`](scripts/run-binary-jolt-benchmarks.sh).
- [`benchmarks/data/`](benchmarks/data) — Raw JSONL for all 963 fresh proving processes (742 measured, 202 warmup, 10 plan, 9 check) and 71 step-count rows, with a field schema and a `jq` one-liner that recomputes the medians.

## Quickstart & Reproduction

Prerequisites: Rust `1.101.0` with `rustfmt`, `clippy`, `rust-src`, and target `riscv64imac-unknown-none-elf` (plus Rust `1.95.0` with `clippy` for `nullstar-runner`), and `jq` for the benchmark scripts. The compiler ablation of campaign D also needs Rust `1.99.1` with the same target and `rust-src`, and `llvm-objdump`.

```bash
# 1. Checks that need no third_party/ prover checkouts: fmt, clippy -D warnings, native & reference
#    tests, and byte-for-byte parity of all 12 guest ELFs with scripts/guest-elf-manifest.tsv.
#    "Offline" refers to the provers: Cargo still uses its registry and git cache for clob-guest.
./scripts/verify-all.sh --offline

# 2. Clone pinned upstream provers into third_party/{jolt,nullstar,binary-jolt}
./scripts/setup-provers.sh

# 3. Full verification including unit tests and clippy across all 4 prover runners
./scripts/verify-all.sh --with-provers

# 4. Build the guests and measure all five stacks (raw JSONL goes to bench-out/campaign-c/)
./scripts/build-guests.sh
./scripts/build-binary-jolt-guest.sh
./scripts/run-campaign-c.sh --samples 3 --min-idle 70

# 5. Compare warm and cold books and the four guest builds (bench-out/campaign-d/)
./scripts/run-campaign-d.sh --samples 3 --min-idle 75

# 6. Prove a batch on top of an authenticated book, with all tamper controls. The JSON result is the
#    last line: the upstream tracer prints a note whenever a tampered input makes the guest panic.
./target/release/clob-cli generate-chain --workload balanced --warmup-orders 256 --orders 1024 \
  --out target/chain
./target/binary-jolt/release/binary-jolt-runner --guest target/guest-artifacts/clob_slab_warm_bj \
  --fixture target/chain/batch1 --expected-output target/chain/batch1/expected_output.bin \
  --run-negatives

# 7. Or run one prover's own suite (raw JSONL goes to bench-out/<prover>/logs/)
./scripts/run-jolt-akita-benchmarks.sh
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

The runners link seven more upstream revisions transitively. Two of them are declared as moving branches, here and in the upstream manifests, so the tracked `Cargo.lock` files are what pins them; every script builds with `--locked`:

| Transitive dependency | Locked commit | Declared as | Used by |
| --- | --- | --- | --- |
| [`a16z/arkworks-algebra`](https://github.com/a16z/arkworks-algebra) | `c9058afa3a01cbe76edf59ae919e6ab6629d2e6f` | branch `dev/twist-shout` | all 4 runners, `clob-guest` |
| [`LayerZero-Labs/akita`](https://github.com/LayerZero-Labs/akita) | `d50f700fb1a292395a717cef0e6f437c7ce2cdb1` | `rev` | `jolt-akita-runner` |
| [`LayerZero-Labs/akita`](https://github.com/LayerZero-Labs/akita) | `90af197f0671d5ddbfaa531597d8a8b66048734e` | `rev` (branch `experimental`) | `nullstar-runner` |
| [`a16z/jolt`](https://github.com/a16z/jolt) | `853ab6046d25580d841d7cd7e934d0b0322ebd94` | branch `extension-points` | `binary-jolt-runner` |
| [`a16z/jolt`](https://github.com/a16z/jolt) | `92688c2d4618a84e2012cc72c1c46fc2bb1b587b` | `rev` | `nullstar-runner` |
| [`a16z/jolt`](https://github.com/a16z/jolt) | `1976ced1bb8777af51c706c9c2fee15b3de5a10a` | `rev` | `nullstar-runner` (through Akita) |
| [`LayerZero-Labs/ZeroOS`](https://github.com/LayerZero-Labs/ZeroOS) | `c572b88a643474317e4b0c7e53ac722a98a0e050` | `rev` | `jolt-runner`, `clob-guest` |

## License

Dual-licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT), at your option.
