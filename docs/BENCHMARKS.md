# Benchmarks — `provable-clob`

> [!WARNING]
> **Research & Non-ZK Scope Note**
> `LayerZero-Labs/nullstar` and `a16z/binary-jolt` are experimental, unaudited research prototypes and are **NOT zero-knowledge**; `a16z/jolt` is built without its `zk` feature (upstream has one for the Dory backend; it was not measured here), and its Akita backend has no zero-knowledge mode. Guest inputs, advice, and memory contents are not hidden. Upstream has not admitted the `nullstar` proof kind used here: its public `e2e::verify` refuses it (`kind 1 is not admitted`), whichever commitment backend made the proof, so every `nullstar` number uses the test-only `e2e::verify_unadmitted` path. All results below use **100% synthetic, deterministic, public order-flow fixtures**.

All tables separate `guest_steps`, `active_rows`, `padded_rows (2^n)`, `n`, `ell`, `mul`, `div_rem`, `preprocess_ms`, `prove_ms`, `verify_ms`, `proof_bytes`, `peak_rss_bytes`, and `proof_sha256` rather than collapsing metrics into a single `cycles/order` number. The raw JSONL behind every table is in [`benchmarks/data/`](../benchmarks/data).

In campaigns A, B and C every proof covers one self-contained batch executed from an empty book. Campaign D ([§10](#10-campaign-d-authenticated-warm-books--guest-compiler-ablation)) also proves batches on top of an authenticated book; see [Scope, State Model & Non-Goals](ARCHITECTURE.md#scope-state-model--non-goals).

---

## 1. Hardware, Toolchains, Pinned Provers & Measurement Protocol

| Parameter | Value |
| --- | --- |
| **Host Machine** | Apple Mac Studio, Apple M3 Ultra (32 CPU cores: 24P + 8E, 80-core GPU), 512 GiB unified RAM (`549,755,813,888 B`), macOS Darwin 27.2.0 `arm64` (`FEAT_AES=1`, `FEAT_PMULL=1`) |
| **Guest Compiler** | `rustc 1.101.0` (LLVM 23.1.8) for the current manifest and campaign D, `rustc 1.99.1` (LLVM 23.1.1) for campaigns A, B and C; `riscv64imac-unknown-none-elf`, `CARGO_PROFILE_RELEASE_TRIM_PATHS=all`, `lto="fat"`, `codegen-units=1` (pure `no_std`, no musl cross-compiler) |
| **Prover 1 (`a16z/jolt`)** | `a16z/jolt@708e6a0519e372065b0f504e31c85fb7fe5b5bba`, `rustc 1.101.0` in campaign D and `1.99.1` before, `RUSTFLAGS="-C target-cpu=native"`, prime-field BN254 Dory CPU (`ProgramPreprocessingMode::Full`, built without the `zk` feature) |
| **Prover 1b (`a16z/jolt` Akita)** | Same checkout and toolchain, separate binary (`jolt-akita-runner`, Cargo feature `akita`): 128-bit prime field `Prime128Offset6A23801F`, `JoltBackend::optimized()` on the CPU, full-program mode, trace chunk profile `w1r0` (upstream default), dense catalogs `w8r2`, `LayerZero-Labs/akita@d50f700fb1a292395a717cef0e6f437c7ce2cdb1` |
| **Prover 2 (`nullstar`)** | `LayerZero-Labs/nullstar@dc9b4942992c6928fee1c070b0f29a86042e6918`, `rustc 1.95.0`, `RUSTFLAGS="-C target-cpu=native"`, `RoomAllocator`, Binary WHIR (`whir-quarter` / `whir-per-role`), `flock` & `akita` (LaBinius binary-source opening, `LayerZero-Labs/akita@90af197f0671d5ddbfaa531597d8a8b66048734e`, branch `experimental`), `Module::KeccakCheckedStore` / `Module::KeccakGkrCheckedStore` |
| **Prover 3 (`binary-jolt`)** | `a16z/binary-jolt@dc577ca4626586df17e26b4b92b4792a91643758`, `rustc 1.101.0` in campaign D and `1.99.1` before, `RUSTFLAGS="-C target-cpu=native"`, `Configuration::RV64I.with(Addon::Xkeccak)`, `DecodeMode::Strict`, `ProgramMode::Public`, `DescriptorPolicy::release()`, Binary WHIR (`WhirBits`) |
| **Runner Build Profile** | All 4 runners: `lto = "thin"`, `codegen-units = 16`. That matches upstream `nullstar`. Upstream `a16z/jolt` and `a16z/binary-jolt` release profiles use `lto = "fat"`, so those two may run faster under their own profile; the difference was not measured. |
| **Transitive Git Pins (`Cargo.lock`, `--locked`)** | `a16z/arkworks-algebra@c9058afa3a01cbe76edf59ae919e6ab6629d2e6f` (branch `dev/twist-shout`), `a16z/jolt@853ab6046d25580d841d7cd7e934d0b0322ebd94` (branch `extension-points`), `a16z/jolt@92688c2d4618a84e2012cc72c1c46fc2bb1b587b`, `a16z/jolt@1976ced1bb8777af51c706c9c2fee15b3de5a10a`, the two `LayerZero-Labs/akita` revisions above, `LayerZero-Labs/ZeroOS@c572b88a643474317e4b0c7e53ac722a98a0e050` |
| **Guest `MemoryConfig`** | RV64IMAC: `max_input_size=65536`, `max_output_size=4096`, `max_trusted_advice_size=4096`, `max_untrusted_advice_size=4096` (`262144` for `clob_slab_keccak_advice` and `clob_slab_warm_keccak_advice`: `512` Keccak-f advice slots of `512 B`, a fail-closed ceiling chosen to keep `L = 17` and fixed-size GKR at `512` slots; balanced `N = 1,024` uses `244` cold / `274` warm calls, while dense `> 512`-call batches require inline Keccak or `binary-jolt`), `stack_size=131072`, `heap_size=524288` (`L = 17`). RV64I (`clob_slab_bj`, `clob_slab_warm_bj`): `max_input_size=65536`, `max_output_size=4096`, `stack_size=131072`, `heap_size=0`. |
| **Measurement Protocol** | Every benchmark point runs **fresh OS processes** (`1` warmup + `5` measured processes, strictly alternating across compared conditions; `1` warmup + `3` measured for the `jolt` Dory thread sweep and for all of campaigns C and D, which also gate on host load, see §3 and §10). Reported timings and RSS (`getrusage(RUSAGE_SELF).ru_maxrss`) are medians over measured runs with `[min..max]` ranges for `prove_ms`. `preprocess_ms` and `witness_ms` are timed separately from `prove_ms` and `verify_ms`. |
| **Derived Metrics** | Ratios and prove-only orders/s are computed from the displayed medians and rounded once. End-to-end figures sum the unrounded stage medians and are rounded once; they include verification in campaigns C and D (§3, §10) and leave it out in §4.4. Starting every figure from unrounded medians changes it by at most 1 in the last digit. |

**Single-host caveat.** Every number comes from one Apple Silicon machine. The binary-field provers use its carry-less multiply (`FEAT_PMULL`), while BN254 arithmetic has no comparable hardware support there. Expect different ratios on other CPUs.

### Security & Assumption Classes

The five stacks are different security products. These are upstream's own statements at the pinned commits; nothing here was independently analyzed.

| Stack | Assumption class | Level stated upstream | Not covered |
| --- | --- | --- | --- |
| `a16z/jolt` Dory | Pairing-based polynomial commitment over BN254 | Fiat–Shamir: on BN254 (`\|C\| ≈ 2^254`), every priced per-challenge loss is far below `2^-128` (`0` grinding bits). Curve: no security level stated upstream; external literature estimates BN254 near 100 bits after Kim–Barbulescu (2016) extended tower-NFS attacks. | Post-quantum security (discrete-log assumptions); the `zk` feature is off |
| `a16z/jolt` Akita | Lattice-based: Module-SIS over a 128-bit prime field; Fiat–Shamir in the classical random-oracle model | Module-SIS: the planner admits an instance only if its ADPS16 quantum Core-SVP estimate is at least 169 bits, the cost of the ML-DSA-65 forgery attack (NIST category 3). Fiat–Shamir and challenge spaces separately target 128 bits per random-oracle query, with proof of work where the 128-bit field needs it. | An end-to-end bound: upstream Akita calls these "statements about two concrete models, not an end-to-end security bound, classical or quantum". The estimate does not price attacks on ring or module structure or the loss of the reduction; there is no QROM analysis. Akita "is not yet a formally audited production release". No zero-knowledge mode: `akita` with `zk` is a compile error |
| `nullstar` Akita / LaBinius | Lattice-based: Module-SIS with a binary-source opening; classical random-oracle model | Every induced Module-SIS instance at 169 modeled quantum bits or more (the lowest, 169.3, on rows from `2^27` to `2^31` carriers); each Fiat–Shamir challenge at most `2^-128` per query, grinding included; about `2^-96.8` single-proof interactive union-bound error without grinding for the worst admitted layout | The estimator treats the ring as unstructured. Binary-source extraction and binary-root composition are proved for up to `2^26` carriers. The composition theorem (`thm:pcs`) is stated for upstream's base execution argument at `17 <= n <= 24`. The runs here have `n = 17..21` but are Jolt-guest (`kind 1`) proofs, for which upstream gives a proof sketch of a conditional theorem (`thm:k1-slots`); the `--checked-stores` Keccak circuit has only a conditional binding argument. Upstream describes the binary-root composition as "reviewed only by AI agents" and says that the base theorem "still awaits independent human review". **Upstream Akita makes no security claim for this route.** No aggregate, end-to-end or QROM claim; proof kind not admitted |
| `nullstar` WHIR, rate 1/4 | Hash-based (Keccak-256 Merkle), Johnson list-decoding regime, classical random-oracle model | At most `2^-128` per query for each challenge, grinding included (WHIR schedules derived at 129 bits, certified at 128 per site); upstream also reports (not gated) about `2^-96.8` single-proof interactive union-bound error without grinding for its worst admitted layout (`2^30` cycles, largest M/pair tables, two BitZ projections; `~2^-97.8` with one) | No aggregate, end-to-end, QROM or post-quantum claim; "security analysis is incomplete"; proof kind not admitted |
| `a16z/binary-jolt` WHIR, rate 1/2 | Hash-based, Johnson regime, classical adversary | At most `2^-128` per query after grinding and at least 127.133 bits average-case for an admitted single proof | The step from independent oracles to one shared Keccak-f permutation has no certified level; quantum adversaries are not treated |

---

## 2. Reproducible Guest ELF Manifest & Campaign Provenance

### 2.1 Current Manifest

The 12 guest ELFs at the current revision, built with `rustc 1.101.0`, as tracked in [`scripts/guest-elf-manifest.tsv`](../scripts/guest-elf-manifest.tsv). The manifest was recorded on macOS `arm64`, and CI rebuilds all 12 on Linux `x86_64` and requires identical bytes (`./scripts/verify-all.sh --offline`):

| Guest Binary | Target / Features | Hash Backend | `elf_len` (B) | `image_size` (B) | `w_f` | `r_pool` | `elf_sha256` |
| --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| `clob_slab` | `riscv64imac` (`guest`) | Keccak-256 inline (`KECCAK256_ABSORB_PERMUTE_INLINE`) | 28,832 | 24,488 | 14 | 3,138 | `69ff3765e3e8bb3394448cec4c21a4a6d7b0bac4fd3d064a593ece7e536f3953` |
| `clob_slab_feemul` | `riscv64imac` (`guest,fee-mul`) | Keccak-256 inline | 28,784 | 24,440 | 14 | 3,138 | `e310d71eadf0c6807eb36f2a9c71d2208e1e7d2e53626228f57090d63d591cb6` |
| `clob_slab_perorder` | `riscv64imac` (`guest,per-order-commit`) | Keccak-256 inline | 28,768 | 24,424 | 14 | 3,138 | `7246a4103fe4812d8ff0bb4ce64f9ff865ade340a3d1dc049c866afe1339809c` |
| `clob_btreemap` | `riscv64imac` (`guest,alloc`) | Keccak-256 inline | 41,808 | 37,464 | 15 | 3,138 | `a92f518bf3a8492a6469e9025fa248a5574f7e0d0d34c7c148ddd21507948884` |
| `clob_trusted` | `riscv64imac` (`guest`) | Keccak-256 inline + 64 B trusted seed (`C_T`) | 30,400 | 26,056 | 14 | 3,138 | `c844d1052e7e7c42eddb7cc1f5824fe21eafad48b5d32e844af582c0ea187b76` |
| `clob_slab_sha256` | `riscv64imac` (`guest`) | SHA-256 inline (`SHA256_INIT_INLINE` + `SHA256_INLINE`) | 29,696 | 25,352 | 14 | 3,705 | `7a9b557d01a339a8c4bbf6d71743599d542e41a6f111a5803bb668bde4992c63` |
| `clob_slab_blake3` | `riscv64imac` (`guest`) | BLAKE3 inline (`BLAKE3_INLINE`, standard chunking) | 30,400 | 26,056 | 14 | 622 | `0d221852d3a0a6fbc4bc92e3c06788abd181f5091d26801045ee600439ebe018` |
| `clob_slab_keccak_advice` | `riscv64imac` (`guest`) | `nullstar` read-only Keccak-f (`0x0200200b`) | 29,168 | 24,824 | 14 | 61 | `0a4e06cf9083b4c6bd331581ea2d6b9c876ea83b3a155005b54eec4d54e44f45` |
| `clob_slab_warm` | `riscv64imac` (`guest`) | Keccak-256 inline, authenticated pre-state | 30,800 | 26,456 | 14 | 3,138 | `c5d00c096d907c02fe04c2597a768528e8df0373b06de06d60ee87ac8b85ae8e` |
| `clob_slab_warm_keccak_advice` | `riscv64imac` (`guest`) | `nullstar` read-only Keccak-f, authenticated pre-state | 31,120 | 26,776 | 14 | 61 | `52f6bf00a326f9c375f07359f39268c2fe3917d6fca8981d64a67c43c27daff3` |
| `clob_slab_bj` | Pure `rv64i_xkeccak` (SDK-free) | `binary-jolt` 1-cycle `KECCAKF_XOR` (`funct7=0x61`) | 12,696 | — | — | — | `d0351b00e5a283d88a23754e06b9cdbbbf111188e8bbc0191f8bca88acf1df95` |
| `clob_slab_warm_bj` | Pure `rv64i_xkeccak` (SDK-free) | `binary-jolt` `KECCAKF_XOR`, authenticated pre-state | 15,592 | — | — | — | `35485c7fdb46e13ac118c1f37e867145298dbb7cc35dca4cb7e3d7c3828537e1` |

### 2.2 Trace Parity With the Measured ELFs

The campaign A and B timings (§4–§7) were measured on earlier builds of the same guests (§2.3); campaign C (§3) used the v0.2.0 builds, the right-hand side of this table. Between the two, `execute_batch` checks the batch length once, before touching the book, and with that bound established LLVM drops the per-field bounds checks from order decoding. `--trace-only` runs of both sets on the same fixtures show fewer guest steps and otherwise unchanged proving parameters:

| Guest | Fixture | `guest_steps` (A/B -> v0.2.0) | Delta | `active_rows` (A/B -> v0.2.0) | `padded_rows` | `mul` / `div_rem` / `ell` |
| --- | --- | --- | ---: | --- | ---: | --- |
| `clob_slab` | `balanced-64` | 49,937 -> 46,630 | -6.6% | 100,033 -> 96,726 | `2^17` | 0 / 0 / 0 |
| `clob_slab` | `balanced-1024` | 549,632 -> 497,273 | -9.5% | 1,313,596 -> 1,261,237 | `2^21` | 0 / 0 / 0 |
| `clob_slab_sha256` | `balanced-1024-sha256` | 560,550 -> 510,018 | -9.0% | 1,525,528 -> 1,474,996 | `2^21` | 0 / 0 / 0 |
| `clob_slab_blake3` | `balanced-1024-blake3` | 602,261 -> 555,550 | -7.8% | 939,281 -> 892,570 | `2^20` | 0 / 0 / 0 |
| `clob_slab_keccak_advice` | `balanced-1024` | 578,424 -> 526,065 | -9.1% | 591,600 -> 539,241 | `2^20` | 0 / 0 / 0 |
| `clob_btreemap` | `balanced-1024` | 1,281,322 -> 1,225,811 | -4.3% | 2,045,286 -> 1,989,775 | `2^21` | 0 / 0 / 0 |
| `clob_slab_perorder` | `balanced-1024-perorder` | 1,318,217 -> 1,264,931 | -4.0% | 5,288,325 -> 5,235,039 | `2^23` | 0 / 0 / 0 |
| `clob_slab_feemul` | `balanced-1024` | 567,047 -> 513,237 | -9.5% | 1,331,011 -> 1,277,201 | `2^21` | 3,330 / 0 / 8 |
| `clob_trusted` | `balanced-64-trusted` | 50,652 -> 46,970 | -7.3% | 103,879 -> 100,197 | `2^17` | 0 / 0 / 0 |
| `clob_slab_bj` | `balanced-64` | 47,062 -> 46,671 | -0.8% | 47,062 -> 46,671 | `2^16` | 0 / 0 / 0 (no M decode) |
| `clob_slab_bj` | `balanced-1024` | 496,813 -> 490,502 | -1.3% | 496,813 -> 490,502 | `2^19` | 0 / 0 / 0 (no M decode) |

In every row `padded_rows`, `n`, `w_f`, `r_pool`, `mul`, `div_rem` and `ell` are identical, active rows fall by exactly the number of guest steps saved, and outputs match the native matcher. `clob_slab_bj` reports `0` unaligned accesses; the RV64IMAC reference tracer aborts on any misaligned access, so its completed traces have none either.

**From v0.2.0 to the current ELFs.** v0.3.0 adds the warm code, a shared runtime for the `binary-jolt` guests, `rustc 1.101.0` and host-independent crate IDs, so all nine stateless ELFs have new digests. They still execute the same work. On the 11 rows above, `guest_steps` changes by `-404` (`clob_slab_blake3`), `-258` (`clob_btreemap`), `-2` (`clob_slab`, `clob_slab_keccak_advice`, `clob_slab_perorder`, `clob_slab_feemul`, `clob_trusted`), `0` (`clob_slab_sha256`) and `+1` (`clob_slab_bj`), and `padded_rows`, `w_f`, `r_pool`, `mul`, `div_rem` and `ell` do not change. Campaign C therefore still describes the current stateless guests, apart from its digests.

The padded trace size sets the `2^n` bucket and is unchanged for every published row except the `N = 85/86` cliff pair; inside a single bucket, proving time still varied by up to `16%` (`nullstar`) and `30%` (`a16z/jolt`) with active rows in the published runs, so the v0.2.0 and current ELFs are expected to prove slightly faster than campaigns A and B show. Campaign C measures the v0.2.0 ELFs directly for the headline conditions, at `T = 16` and `T = 32`; the ablations of §5–§7 were not repeated. Each set of ELFs produces different `proof_sha256` values, since the proven program differs, and the `2^17 -> 2^18` padding cliff of §6.1 moves from `N = 85/86` to `N = 87/88` (`130,842 -> 131,468` active rows).

### 2.3 Benchmark Campaigns

| Campaign | Raw log | Processes | Tables | Guest ELFs (`elf_sha256` prefix) |
| --- | --- | ---: | --- | --- |
| **D** | [`campaign-d-warm-vs-cold.jsonl`](../benchmarks/data/campaign-d-warm-vs-cold.jsonl) | 229 | §10.1 | current manifest (§2.1) |
| **D** | [`campaign-d-restore-cost.jsonl`](../benchmarks/data/campaign-d-restore-cost.jsonl) | 15 (counts only) | §10.2 | current manifest (§2.1) |
| **D** | [`campaign-d-chain.jsonl`](../benchmarks/data/campaign-d-chain.jsonl) | 24 | §10.3 | current manifest (§2.1) |
| **D** | [`campaign-d-rom-ablation.jsonl`](../benchmarks/data/campaign-d-rom-ablation.jsonl) | 56 (counts only) | §10.4 | builds `A`–`D` (§10.4); `B` is the current manifest |
| **D** | [`campaign-d-ablation-prove.jsonl`](../benchmarks/data/campaign-d-ablation-prove.jsonl) | 128 | §10.5 | builds `A`–`D` (§10.4); `B` is the current manifest |
| **D** | [`campaign-d-negatives.jsonl`](../benchmarks/data/campaign-d-negatives.jsonl) | 5 | §10.6 | current manifest (§2.1) |
| **C** | [`campaign-c-jolt-akita.jsonl`](../benchmarks/data/campaign-c-jolt-akita.jsonl) | 36 | §3 | v0.2.0 manifest (§3) |
| **C** | [`campaign-c-nullstar-akita.jsonl`](../benchmarks/data/campaign-c-nullstar-akita.jsonl) | 41 | §3 | v0.2.0 manifest (§3) |
| **C** | [`campaign-c-matched-headline.jsonl`](../benchmarks/data/campaign-c-matched-headline.jsonl) | 48 | §3 | v0.2.0 manifest (§3) |
| **C** | [`campaign-c-t16-headline.jsonl`](../benchmarks/data/campaign-c-t16-headline.jsonl) | 28 | §3.1 | v0.2.0 manifest (§3) |
| **C** | [`campaign-c-negatives.jsonl`](../benchmarks/data/campaign-c-negatives.jsonl) | 2 | §3.6 | v0.2.0 manifest (§3) |
| **A** | [`nullstar_campaign_a.jsonl`](../benchmarks/data/nullstar_campaign_a.jsonl) | 224 | §6, `nullstar` rows of §7 | `clob_slab` `83c514828324a38d`, `clob_slab_feemul` `c8b11d065a4bc454`, `clob_slab_perorder` `6e937b5d2a9c2e76`, `clob_btreemap` `cf4df095f476471b`, `clob_trusted` `8d935d18c1638df1` |
| **B** | [`jolt_dory_benchmarks.jsonl`](../benchmarks/data/jolt_dory_benchmarks.jsonl) | 66 | §4, §5.2, `a16z/jolt` row of §7 | `clob_slab` `0dab2c764cc9954e`, `clob_slab_sha256` `2bd5a59ccc69765f`, `clob_slab_blake3` `5d3e2a4621878532` |
| **B** | [`binary_jolt_benchmarks.jsonl`](../benchmarks/data/binary_jolt_benchmarks.jsonl) | 42 | §4, `a16z/binary-jolt` row of §7 | `clob_slab_bj` `9834798e43d094b9` |
| **B** | [`nullstar_hash_ablation.jsonl`](../benchmarks/data/nullstar_hash_ablation.jsonl) | 90 | §4, §5.1 | `clob_slab` `0dab2c764cc9954e`, `clob_slab_sha256` `2bd5a59ccc69765f`, `clob_slab_blake3` `5d3e2a4621878532`, `clob_slab_keccak_advice` `943e08731fee4977` |

- **Campaign D is the only one measured on the ELFs this revision builds**, together with the three other guest builds of its ablation. The scripts of campaigns C and D refuse to start if a guest ELF differs from `scripts/guest-elf-manifest.tsv`; campaign C ran against the manifest of v0.2.0, whose guests take the same steps (§2.2). Campaigns A and B predate the stripped ELFs and stay published for the ablations, which they alone cover.
- **Do not compare timings across tables.** The same nominal condition (`clob_slab`, `balanced-1024`, inline Keccak, WHIR quarter, `T = 16`) has a median `prove_ms` of `371.3` in the scaling run (§6.1), `465.5` in the hash comparison (§4.3) and `473.2` in the fee-`MUL` pair (§6.3), a spread of up to `27.44%` between independent macOS runs. Speedups are valid only between rows that were measured alternately in the same experiment.
- **Campaign A and B builds of a guest are equivalent for proving.** `clob_slab` has the same `elf_len`, `guest_steps`, `active_rows` and `proof_sha256` in both, although the file digests differ.
- **Campaign A and B digests are host-specific.** Those ELFs still carried symbol names and a linker version string that depend on the checkout path and host toolchain. Rebuilding the campaign B sources on Linux `x86_64` gave identical `.text`, `.rodata`, `.data` and `.tdata` sections but different file digests. Builds since v0.2.0 strip both. Their digests still depended on the host triple through Cargo's crate metadata, without a visible effect until v0.3.0 replaced it; see [Host-Independent Guest ELFs](ARCHITECTURE.md#44-host-independent-guest-elfs).

---

## 3. Campaign C: 5 Stacks on the v0.2.0 Guest ELFs (16 and 32 Threads)

This is the main cross-stack comparison of this repository, for stateless batches. All five stacks ran on the guest ELFs of v0.2.0, which take the same guest steps as the current ones (§2.2), on identical batches, interleaved on one host:

| Guest | Stacks | `elf_sha256` |
| --- | --- | --- |
| `clob_slab` | `a16z/jolt` Dory and Akita, `nullstar` inline Keccak (WHIR and Akita) | `988b3552d42ea730a52a7c7f3629cf8c31513eb8fb658638ba61028a296fb572` |
| `clob_slab_keccak_advice` | `nullstar --checked-stores` (WHIR and Akita) | `4e4bd96005f148675503d234c3ec593066f2e6486b71eff7c810cf286d468fee` |
| `clob_slab_bj` | `a16z/binary-jolt` | `2ac896618eaedb2e128fdd658800003f22225d1ae2d6fe6ebd49fc3751edace9` |
| `clob_slab_sha256`, `clob_slab_blake3` | `a16z/jolt` Akita hash comparison (§3.5) | `925983e0bf0e1e02b21f3966ddbc02c5005cbe3367e07c8a1ba0e66e78ddc82e`, `f0e10f6e03a20640a40bf175558d744bf7bfc0c5773eb8f88099cfeb8a002ac1` |

- **Protocol.** Each condition has 1 warmup and 3 measured fresh processes. Within a table, one iteration runs every condition once before the next iteration starts. The `T = 16` and `T = 32` headline tables come from two separate blocks; only the sweeps of §3.4 alternate thread counts.
- **Host load.** A process counts only if the CPU was at least 70% idle in the second before it and the second after it; otherwise it was repeated, whatever its timing. That happened 3 times. The `T = 32` headline, `a16z/jolt` sweep and hash rows saw 73%–90% idle (mean 84.0%), the `T = 16` headline rows 74%–93% (mean 83.0%) and the `nullstar` Akita sweep 75%–82% (mean 78.1%). An earlier pass without this gate was discarded because other work on the host left as little as 0% idle; its proofs were bit-identical.
- **What that means at 32 threads.** 73%–90% idle on 32 cores is background work worth 3 to 9 cores, about 5 on average. At `T = 32` the prover competes with that work for cores; at `T = 16` there are enough free cores for both. The thread sweeps therefore cannot fully separate a prover's own thread scaling from contention on this host, and a quiet host may show better `T = 32` timings than these tables.
- **End-to-end** means `trace or call discovery + witness + prove + verify` for every stack. One-time preprocessing is listed separately. §4.4 uses the older definition without verification.
- **Timer boundary at the wire.** Both `a16z/jolt` runners prove to and verify from an in-memory proof object, so `prove_ms` leaves out its serialization and `verify_ms` its decoding. The `nullstar` and `binary-jolt` provers return serialized bytes and their verifiers read them, so both timers include that work.
- **Three samples** give a median and a range but no confidence interval. The same `a16z/jolt` Akita condition (`balanced-256`, `T = 32`) appears in three blocks with medians of 800.2, 880.6 and 886.6 ms, so treat differences near 10% as noise.

### 3.1 `N = 1,024` Balanced Orders

With `RAYON_NUM_THREADS=16`:

| Stack | Family | `guest_steps` | `active_rows` | `padded_rows` | `prove_ms` med `[min..max]` | Prove-only orders/s | End-to-end ms | End-to-end orders/s | `verify_ms` | `proof_bytes` | Peak RSS (MiB) | `proof_sha256` (first 16 hex) |
| --- | --- | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `a16z/jolt` Dory | Pairing | 497,273 | 1,436,052 | `2^21` | 4,806.8 `[4,716.9..4,863.7]` | 213 | 4,878.5 | 210 | 35.94 | 91,075 | 996.7 | `d1bca142f9d4648e` |
| `a16z/jolt` Akita | Lattice | 497,273 | 1,436,052 | `2^21` | 938.6 `[854.3..949.0]` | 1,091 | 982.3 | 1,042 | 7.64 | 95,188 | 971.9 | `76ca5da2cd40a6b2` |
| `nullstar` Akita, inline Keccak | Lattice | 497,273 | 1,261,237 | `2^21` | 1,057.3 `[1,015.9..1,091.0]` | 969 | 1,148.3 | 892 | 7.97 | 116,813 | 2,249.5 | `85d7a722005bd87e` |
| `nullstar` Akita, `--checked-stores` | Lattice | 526,065 | 539,241 | `2^20` | 957.6 `[896.0..997.3]` | 1,069 | 1,050.4 | 975 | 8.99 | 124,942 | 2,096.2 | `0c242ff152d9bcc4` |
| `nullstar` WHIR, inline Keccak | Hash | 497,273 | 1,261,237 | `2^21` | 365.7 `[350.6..406.3]` | 2,800 | 458.9 | 2,231 | 8.59 | 252,021 | 1,024.7 | `c208b00e3d71a0e1` |
| `nullstar` WHIR, `--checked-stores` | Hash | 526,065 | 539,241 | `2^20` | 252.6 `[240.6..253.4]` | 4,054 | 350.9 | 2,918 | 9.44 | 245,077 | 532.4 | `f023f433a8349615` |
| `a16z/binary-jolt` WHIR | Hash | 490,502 | 490,502 | `2^19` | 96.3 `[95.8..104.5]` | 10,633 | 113.9 | 8,993 | 1.51 | 268,920 | 307.3 | `8f872de6ad6baf96` |

With `RAYON_NUM_THREADS=32`:

| Stack | Family | `guest_steps` | `active_rows` | `padded_rows` | `prove_ms` med `[min..max]` | Prove-only orders/s | End-to-end ms | End-to-end orders/s | `verify_ms` | `proof_bytes` | Peak RSS (MiB) | `proof_sha256` (first 16 hex) |
| --- | --- | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `a16z/jolt` Dory | Pairing | 497,273 | 1,436,052 | `2^21` | 4,206.4 `[4,109.1..4,235.4]` | 243 | 4,279.6 | 239 | 36.82 | 91,075 | 1,308.4 | `d1bca142f9d4648e` |
| `a16z/jolt` Akita | Lattice | 497,273 | 1,436,052 | `2^21` | 1,190.4 `[1,174.5..1,221.4]` | 860 | 1,237.3 | 828 | 10.45 | 95,188 | 945.1 | `76ca5da2cd40a6b2` |
| `nullstar` Akita, inline Keccak | Lattice | 497,273 | 1,261,237 | `2^21` | 1,476.7 `[1,446.5..1,485.2]` | 693 | 1,581.2 | 648 | 10.91 | 116,813 | 2,355.6 | `85d7a722005bd87e` |
| `nullstar` Akita, `--checked-stores` | Lattice | 526,065 | 539,241 | `2^20` | 1,411.4 `[1,374.2..1,444.3]` | 726 | 1,514.7 | 676 | 10.26 | 124,942 | 2,167.6 | `0c242ff152d9bcc4` |
| `nullstar` WHIR, inline Keccak | Hash | 497,273 | 1,261,237 | `2^21` | 500.7 `[483.9..500.9]` | 2,045 | 602.4 | 1,700 | 10.61 | 252,021 | 1,062.3 | `c208b00e3d71a0e1` |
| `nullstar` WHIR, `--checked-stores` | Hash | 526,065 | 539,241 | `2^20` | 369.1 `[365.4..369.9]` | 2,774 | 473.7 | 2,162 | 10.50 | 245,077 | 574.4 | `f023f433a8349615` |
| `a16z/binary-jolt` WHIR | Hash | 490,502 | 490,502 | `2^19` | 136.7 `[132.3..148.0]` | 7,491 | 156.8 | 6,532 | 1.50 | 268,920 | 399.5 | `8f872de6ad6baf96` |

`a16z/jolt` Dory rows do not record guest steps; their `guest_steps` value is the one its Akita runner counted on the identical ELF and batch.

Cross-stack ratios depend on the thread count, because the stacks do not scale alike on this 24P + 8E host:

| `prove_ms` ratio at `N = 1,024` | `T = 16` | `T = 32` |
| --- | ---: | ---: |
| `a16z/jolt` Dory / `a16z/jolt` Akita | `5.12×` | `3.53×` |
| `nullstar` Akita, inline Keccak / `nullstar` WHIR, inline Keccak | `2.89×` | `2.95×` |
| `nullstar` Akita, `--checked-stores` / `nullstar` WHIR, `--checked-stores` | `3.79×` | `3.82×` |
| `a16z/jolt` Dory / `a16z/binary-jolt` WHIR | `49.91×` | `30.77×` |
| `a16z/jolt` Akita / `a16z/binary-jolt` WHIR | `9.75×` | `8.71×` |
| `nullstar` WHIR, `--checked-stores` / `a16z/binary-jolt` WHIR | `2.62×` | `2.70×` |
| `a16z/jolt` Akita / `nullstar` WHIR, `--checked-stores` | `3.72×` | `3.23×` |

Where the time goes at `T = 32`:

| Stack | One-time `preprocess_ms` | Trace / discovery ms | `witness_ms` | `prove_ms` | `verify_ms` | End-to-end ms | µs / padded row |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `a16z/jolt` Dory | 1,898.6 | 36.3 | 0.003 | 4,206.4 | 36.82 | 4,279.6 | 2.01 |
| `a16z/jolt` Akita | 160.8 | 36.5 | 0.004 | 1,190.4 | 10.45 | 1,237.3 | 0.568 |
| `nullstar` Akita, inline Keccak | 162.0 | — | 93.6 | 1,476.7 | 10.91 | 1,581.2 | 0.704 |
| `nullstar` Akita, `--checked-stores` | 141.0 | 29.4 | 63.6 | 1,411.4 | 10.26 | 1,514.7 | 1.35 |
| `nullstar` WHIR, inline Keccak | 17.7 | — | 91.1 | 500.7 | 10.61 | 602.4 | 0.239 |
| `nullstar` WHIR, `--checked-stores` | 7.3 | 29.1 | 64.9 | 369.1 | 10.50 | 473.7 | 0.352 |
| `a16z/binary-jolt` WHIR | 1.2 | 14.9 | 3.7 | 136.7 | 1.50 | 156.8 | 0.261 |

- **Akita backend against Dory backend on the same trace.** `a16z/jolt` proves the same trace of the same ELF in both builds. With Akita, proving is `5.12×` faster at `T = 16` and `3.53×` at `T = 32` (end-to-end `4.97×` and `3.46×`), verification is `4.70×` and `3.52×` faster, and the proof is `4.5%` larger. Three things change together between the two builds: the commitment scheme (Dory to Akita), the proof system's field (254-bit BN254 scalars to the 128-bit `Prime128Offset6A23801F`, which speeds up every sumcheck) and the committed layout (fused increment columns instead of separate `RdInc` and `RamInc` polynomials). The runner times proving as one stage, so the speedup cannot be attributed to the commitment scheme alone.
- **How that gain grows.** At `T = 32` it is `2.02×` at `N = 64`, `2.46×` at `N = 256` and `3.53×` at `N = 1,024`. The last step is not trace size alone: `2^21` rows is also the first size at which upstream switches Akita's trace opening to a setup-offloaded schedule (`RECURSIVE_TRACE_LOG_T_CUTOVER = 21`).
- **Lattice against hash on the same trace.** `nullstar` changes only the commitment backend. At `N = 1,024` with inline Keccak, Akita proofs are `2.16×` smaller than WHIR proofs, but proving takes `2.89×` as long at `T = 16` and `2.95×` at `T = 32`, with `2.22×` the memory at `T = 32`. With `--checked-stores` the factors are `1.96×`, `3.79×`, `3.82×` and `3.77×`. Small batches are much worse for Akita: at `N = 64` and `T = 32` its proofs are `1.69×`–`1.70×` smaller and take `6.03×`–`6.24×` as long.
- **Dedicated Keccak advice pays off less under Akita.** At `T = 32`, halving the padded trace speeds `nullstar` up by `1.36×` on WHIR, but shows no gain outside the noise on Akita (`1.05×`). At `T = 16` the factors are `1.45×` and `1.10×`.
- **`binary-jolt` is the fastest prover at both thread counts.** At `T = 16` it is `49.91×` ahead of `a16z/jolt` Dory, `9.75×` ahead of `a16z/jolt` Akita and `2.62×` ahead of `nullstar` WHIR with `--checked-stores`; at `T = 32` the factors are `30.77×`, `8.71×` and `2.70×`. It also has the largest proofs. Its trace fills 93.6% of `2^19`, which leaves 6.4% before the padded size doubles. The confounders listed in §4 apply here as well, except that the guest step gap is down to `1.4%`.

### 3.2 `N = 256` Balanced Orders (`T = 32`)

| Stack | Family | `guest_steps` | `active_rows` | `padded_rows` | `prove_ms` med `[min..max]` | Prove-only orders/s | End-to-end ms | End-to-end orders/s | `verify_ms` | `proof_bytes` | Peak RSS (MiB) | `proof_sha256` (first 16 hex) |
| --- | --- | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `a16z/jolt` Dory | Pairing | 136,981 | 371,553 | `2^19` | 2,182.1 `[2,120.6..2,211.2]` | 117 | 2,227.8 | 115 | 33.55 | 86,743 | 605.1 | `ee2cf91a300189fb` |
| `a16z/jolt` Akita | Lattice | 136,981 | 371,553 | `2^19` | 886.6 `[841.1..888.4]` | 289 | 907.7 | 282 | 8.29 | 93,840 | 563.2 | `8bfad6770933c488` |
| `nullstar` Akita, inline Keccak | Lattice | 136,981 | 324,841 | `2^19` | 1,266.6 `[1,248.8..1,305.1]` | 202 | 1,316.2 | 194 | 9.46 | 121,238 | 1,982.7 | `98de77f89c023832` |
| `nullstar` Akita, `--checked-stores` | Lattice | 144,061 | 147,301 | `2^18` | 1,076.6 `[1,003.5..1,115.5]` | 238 | 1,124.8 | 228 | 10.71 | 122,138 | 2,022.1 | `b6d68168fc7422b1` |
| `nullstar` WHIR, inline Keccak | Hash | 136,981 | 324,841 | `2^19` | 282.8 `[276.0..286.2]` | 905 | 330.1 | 775 | 9.76 | 234,108 | 363.2 | `1ea5c18addadbf31` |
| `nullstar` WHIR, `--checked-stores` | Hash | 144,061 | 147,301 | `2^18` | 226.5 `[222.2..230.2]` | 1,130 | 273.8 | 935 | 9.86 | 213,042 | 218.4 | `c1b434971c44164c` |
| `a16z/binary-jolt` WHIR | Hash | 135,631 | 135,631 | `2^18` | 114.5 `[109.4..119.9]` | 2,236 | 127.3 | 2,011 | 1.33 | 255,152 | 296.6 | `0e6f114f29525f17` |

### 3.3 `N = 64` Balanced Orders (`T = 32`)

| Stack | Family | `guest_steps` | `active_rows` | `padded_rows` | `prove_ms` med `[min..max]` | Prove-only orders/s | End-to-end ms | End-to-end orders/s | `verify_ms` | `proof_bytes` | Peak RSS (MiB) | `proof_sha256` (first 16 hex) |
| --- | --- | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `a16z/jolt` Dory | Pairing | 46,630 | 110,074 | `2^17` | 1,324.6 `[1,318.9..1,344.6]` | 48 | 1,361.0 | 47 | 30.29 | 82,411 | 302.7 | `e4d46e388f87a75c` |
| `a16z/jolt` Akita | Lattice | 46,630 | 110,074 | `2^17` | 656.0 `[644.3..664.7]` | 98 | 668.4 | 96 | 6.40 | 92,738 | 433.8 | `2ab2c40a51298e40` |
| `nullstar` Akita, inline Keccak | Lattice | 46,630 | 96,726 | `2^17` | 1,022.9 `[936.9..1,054.1]` | 63 | 1,052.9 | 61 | 10.86 | 118,453 | 1,958.2 | `0af4e9c3983fce0d` |
| `nullstar` Akita, `--checked-stores` | Lattice | 48,518 | 49,382 | `2^17` | 1,040.3 `[1,013.1..1,072.0]` | 62 | 1,074.4 | 60 | 10.11 | 120,890 | 1,950.8 | `fea3c5fb3046d095` |
| `nullstar` WHIR, inline Keccak | Hash | 46,630 | 96,726 | `2^17` | 169.7 `[166.2..177.9]` | 377 | 198.1 | 323 | 8.70 | 201,435 | 153.0 | `4ad44a2877cb3548` |
| `nullstar` WHIR, `--checked-stores` | Hash | 48,518 | 49,382 | `2^17` | 166.7 `[165.0..188.5]` | 384 | 200.6 | 319 | 9.72 | 204,002 | 132.1 | `49ef273413e208b7` |
| `a16z/binary-jolt` WHIR | Hash | 46,671 | 46,671 | `2^16` | 81.4 `[79.8..88.1]` | 786 | 88.6 | 722 | 1.20 | 226,368 | 121.7 | `e2dcbce4085ee25f` |

### 3.4 Akita Thread Scaling (`balanced-256`)

`a16z/jolt` Akita, `clob_slab`:

| Threads | `active_rows` | `padded_rows` | `prove_ms` med `[min..max]` | Prove-only orders/s | End-to-end ms | End-to-end orders/s | `verify_ms` | `proof_bytes` | Peak RSS (MiB) |
| --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `T = 16` | 371,553 | `2^19` | 471.0 `[466.7..594.5]` | 544 | 489.5 | 523 | 6.22 | 93,840 | 481.6 |
| `T = 24` | 371,553 | `2^19` | 690.0 `[688.7..695.8]` | 371 | 709.2 | 361 | 6.87 | 93,840 | 518.8 |
| `T = 32` | 371,553 | `2^19` | 800.2 `[769.8..865.2]` | 320 | 821.1 | 312 | 8.17 | 93,840 | 554.2 |

`nullstar` Akita, `clob_slab_keccak_advice` with `--checked-stores`:

| Threads | `active_rows` | `padded_rows` | `prove_ms` med `[min..max]` | Prove-only orders/s | End-to-end ms | End-to-end orders/s | `verify_ms` | `proof_bytes` | Peak RSS (MiB) |
| --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `T = 16` | 147,301 | `2^18` | 680.1 `[656.7..686.8]` | 376 | 723.1 | 354 | 9.86 | 122,138 | 1,932.2 |
| `T = 24` | 147,301 | `2^18` | 835.1 `[821.8..881.0]` | 307 | 880.9 | 291 | 10.40 | 122,138 | 1,967.2 |
| `T = 32` | 147,301 | `2^18` | 1,025.6 `[1,019.2..1,107.8]` | 250 | 1,072.9 | 239 | 10.73 | 122,138 | 2,017.3 |

Of these three thread counts, 16 is the fastest for both. `a16z/jolt` Akita is `46.5%` slower at `T = 24` and `69.9%` slower at `T = 32`; `nullstar` Akita is `22.8%` and `50.8%` slower. The binary-field WHIR provers behave the same way in §7, and Dory does not. Contention with other work on the host may account for part of the slowdown at `T = 32`, as described above. The cause was not investigated, and thread counts below 16 were not measured.

### 3.5 `a16z/jolt` Akita: Inline Hash Comparison (`balanced-256`, `T = 32`)

| Inline hash | `active_rows` | `padded_rows` | `prove_ms` med `[min..max]` | Prove-only orders/s | End-to-end ms | End-to-end orders/s | `verify_ms` | `proof_bytes` | Peak RSS (MiB) |
| --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Keccak-256 | 371,553 | `2^19` | 880.6 `[746.2..902.2]` | 291 | 901.0 | 284 | 8.20 | 93,840 | 560.4 |
| SHA-256 | 431,349 | `2^19` | 870.4 `[860.8..883.1]` | 294 | 893.1 | 287 | 8.41 | 93,892 | 590.0 |
| BLAKE3 | 295,373 | `2^19` | 759.1 `[719.7..759.7]` | 337 | 780.2 | 328 | 8.31 | 93,800 | 543.3 |

All three pad to `2^19`, so only the active rows differ. BLAKE3 has the lowest median, `1.16×` ahead of Keccak-256, but the two ranges overlap. SHA-256 and Keccak-256 cannot be told apart here, although SHA-256 has `16.1%` more active rows.

### 3.6 Determinism & Tamper Controls

- **Determinism.** The 155 processes cover 23 distinct statements (guest, batch and backend), and each statement has exactly one `proof_sha256`. That includes both Akita stacks at every thread count measured: nothing in these proofs depends on fresh randomness or on the number of threads.
- **`a16z/jolt` Akita** (`clob_slab`, `balanced-64`): the verifier rejected all 5 CLOB tamper controls and one more on a decoded proof claim, then accepted the honest proof again. The four statement controls (state root, fill digest, order sequence, panic flag) failed with `ProofOfWorkRejected` at `Stage1Tau`, the flipped proof byte with `FinalOpeningVerificationFailed`, and the changed claim with `StageClaimOutputMismatch`.
- **`nullstar` Akita** (`clob_slab_keccak_advice`, `balanced-64`, `--checked-stores`): all 5 controls were rejected, the honest proof was accepted again, and the public `e2e::verify` refused the proof with `kind 1 is not admitted`.
- **What campaign C did not repeat.** It ran the controls only for these two new stacks. Those of `a16z/jolt` Dory, `nullstar` WHIR and `binary-jolt` come from campaigns A and B, on earlier guest ELFs (§8.1). The controls of `nullstar` Akita with inline Keccak passed in a local run whose row is not in `campaign-c-negatives.jsonl`.

The statement controls stop at the first proof-of-work check, because the changed statement changes the transcript. They show that the statement is bound, not that the later checks would catch it; see [Verifier Tamper-Rejection Sanity Checks](ARCHITECTURE.md#5-verifier-tamper-rejection-sanity-checks--model-checks).

### 3.7 `nullstar` Akita: Key Derivation

Before its first proof, `nullstar` plans the Akita schedule for the trace size. At the pinned commit that is by far the longest step:

| `n` | 17 | 18 | 19 | 20 | 21 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Key derivation with planning (s) | 38.9 | 32.1 | 25.7 | 20.3 | 17.3 |

These are single runs from the start of the campaign: five planners at once, 32 threads each, outside the idle gate. That contention did not inflate them: two later runs of one planner alone took 39.7 s at `n = 17` and 17.6 s at `n = 21`, within 3% of the table (they are not in the raw logs). Without the cache described next, a process plans twice, once for the prover key and once for the verifier key, which took 79.0 s and 34.8 s in those two runs. The plan depends only on the trace size, so the scripts keep it in upstream's `BINARY_SOURCE_CATALOG_CACHE`. Every measured process read it from there, and median preprocessing took 140–204 ms. Proofs are byte-identical either way. Peak RSS is about 2 GiB at every size (1,958 MiB at `N = 64`, where WHIR needs 153 MiB), so most of it does not depend on the trace.

### 3.8 Reconciliation With Campaigns A and B (`N = 1,024`, `prove_ms`)

Campaign B's main table (§4.3) used 16 threads and campaign C's first headline used 32, so their figures differ for reasons that have nothing to do with the guest ELFs. At equal thread counts:

| Stack | `T = 16`: B | `T = 16`: C | Change | `T = 32`: A/B | `T = 32`: C | Change |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `a16z/jolt` Dory | 4,910.9 | 4,806.8 | `-2.1%` | 4,509.1 | 4,206.4 | `-6.7%` |
| `a16z/jolt` Akita | — | 938.6 | — | — | 1,190.4 | — |
| `nullstar` Akita, inline Keccak | — | 1,057.3 | — | — | 1,476.7 | — |
| `nullstar` Akita, `--checked-stores` | — | 957.6 | — | — | 1,411.4 | — |
| `nullstar` WHIR, inline Keccak | 465.5 | 365.7 | `-21.4%` | 677.3 | 500.7 | `-26.1%` |
| `nullstar` WHIR, `--checked-stores` | 309.6 | 252.6 | `-18.4%` | — | 369.1 | — |
| `a16z/binary-jolt` WHIR | 103.5 | 96.3 | `-7.0%` | 145.0 | 136.7 | `-5.7%` |

The `T = 16` column of campaign B is §4.3. The `T = 32` column is the sweep of §7: campaign B for `a16z/jolt` Dory and `binary-jolt`, campaign A for `nullstar`. A dash means that the stack was not measured there.

- **`binary-jolt`: `103.5 ms` in campaign B and `136.7 ms` in campaign C is the step from 16 to 32 threads**, not a regression. At equal thread counts campaign C is the faster one both times: `5.7%` below campaign B's `145.0 ms` at `T = 32`, and `96.3 ms` against `103.5 ms` at `T = 16`.
- **End-to-end figures also differ in definition.** Campaign C adds `verify_ms`, which §4.4 leaves out. For `binary-jolt` that is `1.54 ms` on top of campaign B's `119.2 ms`; for Dory it is `36.69 ms` on top of `4,946.8 ms`.
- **The rest is ELFs and host conditions**, which these campaigns cannot separate: the v0.2.0 ELFs execute fewer guest steps (§2.2), and only campaign C gated on host load.

---

## 4. Campaign B: 3-Prover Stack Comparison (Keccak-256, `RAYON_NUM_THREADS=16`)

This is the earlier comparison on pre-strip guest ELFs at `T = 16`. For the v0.2.0 ELFs and both lattice backends see §3; §3.8 reconciles the two.

All rows per order count execute the identical `clob-core::execute_batch_slab` logic on deterministic `balanced` synthetic batches and emit bit-for-bit identical 96-byte `BatchOutput` commitments verified against `clob-ref` and `sha3::Keccak256`. Every row has `mul = 0`, `div_rem = 0`, and `ell = 0`. The rows compare whole stacks: guest binary, input ABI, Keccak mechanism, commitment parameters and prover all change together.

### What Differs Across Stacks (`N = 1,024`)

| Variable | `a16z/jolt` Dory | `nullstar` inline | `nullstar --checked-stores` | `a16z/binary-jolt` |
| --- | --- | --- | --- | --- |
| Guest binary | `clob_slab` (Jolt SDK, RV64IMAC) | `clob_slab` (same ELF) | `clob_slab_keccak_advice` (Jolt SDK, RV64IMAC) | `clob_slab_bj` (SDK-free, RV64I) |
| Input path | Postcard `&[u8]` through `#[jolt::provable]` | same | same | Raw batch read in place at `0x7FFE_0000` |
| Guest steps | 549,632 | 549,632 | 578,424 | 496,813 (`-9.6%` vs. `clob_slab`) |
| Cost of one Keccak-f call | 3,043-row static inline template | same template, 3,131 active rows on top of the guest step | 55-row advice template plus 118 guest steps | 1 cycle (`KECCAKF_XOR`) |
| Commitment and code rate | Dory, no code rate | WHIR, rate 1/4 | WHIR, rate 1/4 | WHIR, rate 1/2 |
| Padded bucket (occupancy) | `2^21` (71.0%) | `2^21` (62.6%) | `2^20` (56.4%) | `2^19` (94.8%) |

- **Padding margin.** `binary-jolt` at `N = 1,024` has only `5.2%` headroom below `2^19`; with the step count of `clob_slab` it would pad to `2^20`. On `nullstar`, crossing one boundary costs `+35.1%` prove time (§6.1). In the matched `2^18` bucket at `N = 256`, the prove-only gap between `binary-jolt` and `nullstar --checked-stores` is `2.23×`, against `3.0×` at `N = 1,024`.
- **Code rate.** Rate 1/2 commits to a shorter codeword than rate 1/4, which moves work from the prover to the proof: `binary-jolt` proofs are larger than `nullstar`'s at a smaller trace.
- **Guest steps.** Most of the `9.6%` step gap was bounds checking in order decoding, not the input path: between the v0.2.0 ELFs (§2.2) it is `1.4%` (`497,273` vs. `490,502`).

> **Step vs. active-row accounting:** `a16z/jolt` Dory and `nullstar` execute the exact same `clob_slab` ELF (`guest_steps = 49,937 / 150,063 / 549,632`), while Jolt's virtual-instruction expansion produces `1.13×–1.14×` more active rows than `nullstar` on the same binary (`1.138×` at `N = 256`). `binary-jolt` runs the SDK-free `clob_slab_bj` ELF with 1-cycle `KECCAKF_XOR` (`guest_steps == active_rows`).

```mermaid
xychart-beta
    title "End-to-End Throughput at N=1,024 Balanced Orders (Keccak-256, M3 Ultra, T=16)"
    x-axis ["jolt Dory", "nullstar inline", "nullstar checked", "binary-jolt"]
    y-axis "Orders / sec" 0 --> 9500
    bar [207, 1844, 2541, 8593]
```

### 4.1 `N = 64` Balanced Orders (`16` Keccak-f Permutations)

| Prover & Hash Path | `guest_steps` | `active_rows` | `padded_rows` (`2^n`) | `n` | `preprocess_ms` | `prove_ms` med `[min..max]` | `verify_ms` | `proof_bytes` | `peak_rss_bytes` | `proof_sha256` (first 16 hex) |
| --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | --- |
| `a16z/jolt` Dory (`keccak256_inline`) | 49,937 | 113,381 | 131,072 | 17 | 557.6 | 1,240.4 `[1228.9..1274.4]` | 31.28 | **82,411** | 262,586,368 | `b0726c2098361bbb` |
| `nullstar` WHIR (`keccak256_inline`) | 49,937 | 100,033 | 131,072 | 17 | 15.7 | 121.8 `[119.9..125.9]` | 8.24 | 200,345 | 135,921,664 | `bb222e52aff495e3` |
| `nullstar` WHIR (`--checked-stores`) | 51,825 | 52,689 | 131,072 | 17 | 6.7 | 105.3 `[104.4..120.4]` | 8.86 | 203,426 | **120,750,080** | `d341ad267988ebe1` |
| `a16z/binary-jolt` WHIR (`rv64i_xkeccak`) | **47,062** | **47,062** | **65,536** | **16** | **1.2** | **59.8** `[58.4..61.0]` | **1.24** | 227,616 | 122,208,256 | `5eecb8214ce16a5d` |

### 4.2 `N = 256` Balanced Orders (`60` Keccak-f Permutations)

| Prover & Hash Path | `guest_steps` | `active_rows` | `padded_rows` (`2^n`) | `n` | `preprocess_ms` | `prove_ms` med `[min..max]` | `verify_ms` | `proof_bytes` | `peak_rss_bytes` | `proof_sha256` (first 16 hex) |
| --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | --- |
| `a16z/jolt` Dory (`keccak256_inline`) | 150,063 | 384,635 | 524,288 | 19 | 1,054.9 | 2,363.6 `[2269.2..2630.5]` | 34.18 | **86,743** | 552,042,496 | `9929ed8cdec4fbc1` |
| `nullstar` WHIR (`keccak256_inline`) | 150,063 | 337,923 | 524,288 | 19 | 15.5 | 223.9 `[208.8..248.6]` | 9.21 | 233,756 | 344,227,840 | `0123a3ab8946f655` |
| `nullstar` WHIR (`--checked-stores`) | 157,143 | 160,383 | 262,144 | 18 | 6.7 | 169.8 `[148.4..179.3]` | 8.99 | 212,083 | **199,573,504** | `81a9e6b90310b164` |
| `a16z/binary-jolt` WHIR (`rv64i_xkeccak`) | **137,179** | **137,179** | **262,144** | **18** | **1.2** | **76.1** `[73.5..79.0]` | **1.43** | 255,760 | 227,426,304 | `fbd72b61e1517fa6` |

### 4.3 `N = 1,024` Balanced Orders (`244` Keccak-f Permutations)

| Prover & Hash Path | `guest_steps` | `active_rows` | `padded_rows` (`2^n`) | `n` | `preprocess_ms` | `prove_ms` med `[min..max]` | Prove-only orders/s | `verify_ms` | `proof_bytes` | `peak_rss_bytes` | `proof_sha256` (first 16 hex) |
| --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | --- |
| `a16z/jolt` Dory (`keccak256_inline`) | 549,632 | 1,488,411 | 2,097,152 | 21 | 1,967.3 | 4,910.9 `[4852.3..5108.0]` (`4,091.1` @ `T=24`) | 209 (`250` @ `T=24`) | 36.69 | **91,075** | 1,430,978,560 | `dbaf5c457871ebe9` |
| `nullstar` WHIR (`keccak256_inline`) | 549,632 | 1,313,596 | 2,097,152 | 21 | 15.5 | 465.5 `[439.5..489.2]` | 2,200 | 9.05 | 252,886 | 1,067,466,752 | `b97319dcda28f155` |
| `nullstar` WHIR (`--checked-stores`) | 578,424 | 591,600 | 1,048,576 | 20 | 6.7 | 309.6 `[290.1..319.9]` | 3,307 | 9.89 | 245,654 | 567,721,984 | `5bc8b56592e13516` |
| `a16z/binary-jolt` WHIR (`rv64i_xkeccak`) | **496,813** | **496,813** | **524,288** | **19** | **1.2** | **103.5** `[96.5..109.7]` | **9,894** | **1.54** | 268,984 | **328,548,352** | `302048d71008438d` |

> **`binary-jolt` `N = 8` (`3` Keccak-f calls):** `guest_steps = 20,247`, `padded_rows = 32,768` (`n = 15`), `preprocess_ms = 1.1 ms`, `prove_ms = 45.1 ms [43.7..49.5]`, `verify_ms = 1.11 ms`, `proof_bytes = 212,752 B`, `peak_rss_bytes = 78,266,368 B` (`74.6 MiB`), `proof_sha256 = a14ed02216a151fa...`.

### 4.4 End-to-End Boundary Breakdown (`N = 1,024`, `T = 16`)

`prove_ms` does not cover the same work in every runner, so prove-only throughput flatters the stacks that build their witness beforehand. This table adds up every per-batch stage; one-time preprocessing is excluded.

| Prover & Hash Path | Trace / discovery ms | `witness_ms` | `prove_ms` | End-to-end ms | Prove-only orders/s | End-to-end orders/s | µs / padded row |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `a16z/jolt` Dory (`keccak256_inline`) | 35.9 | 0.003 | 4,910.9 | 4,946.8 | 209 | 207 | 2.34 |
| `nullstar` WHIR (`keccak256_inline`) | — | 89.8 | 465.5 | 555.3 | 2,200 | 1,844 | 0.222 |
| `nullstar` WHIR (`--checked-stores`) | 31.4 | 62.0 | 309.6 | 403.0 | 3,307 | 2,541 | 0.295 |
| `a16z/binary-jolt` WHIR (`rv64i_xkeccak`) | 12.5 | 3.1 | 103.5 | 119.2 | 9,894 | 8,593 | 0.197 |

- `a16z/jolt`: the runner times only the construction of the witness backend. The `0.003 ms` indicates that Jolt materializes the witness lazily, inside `prove_ms`.
- `nullstar`: `witness_ms` includes guest execution. With `--checked-stores`, a separate discovery run first collects the Keccak calls.
- `binary-jolt`: tracing and witness construction both finish before `prove_ms` starts.
- On this boundary `binary-jolt` is `41.5×` faster than Jolt Dory (prove-only `47.4×`) and `3.4×` faster than `nullstar --checked-stores` (prove-only `3.0×`), and `--checked-stores` beats inline Keccak by `1.38×` (prove-only `1.50×`).
- Per padded row, `prove_ms` differs by only `1.12×–1.50×` between `binary-jolt` and the two `nullstar` rows. The rest of the gap is trace size.

---

## 5. Hash-Family & Dedicated Keccak Advice Comparison

Inline hash paths (`keccak256_inline`, `sha256_inline`, `blake3_inline`) and dedicated advice paths (`keccak256_checked`, `keccak256_gkr_checked`) are separated below. All guests run at `w_f = 14`, `L = 17`, `ell = 0`, `mul = 0`, `div_rem = 0`, `RAYON_NUM_THREADS=16`, paired alternating (`1` warmup + `5` measured fresh processes).

### 5.1 `LayerZero-Labs/nullstar@dc9b4942` (WHIR Quarter, Full Mode)

| Workload | Hash Path (Inline vs. Dedicated Advice) | `guest_steps` | `active_rows` | `padded_rows` (`2^n`) | `n` | Keccak Calls (`pad`) | `prove_ms` med `[min..max]` | `verify_ms` | `proof_bytes` (`k_lane`) | `peak_rss` (MiB) | `proof_sha256` (first 16 hex) |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- | ---: | --- | ---: | --- |
| `balanced-64` | `sha256_inline` | 50,351 | 111,774 | 131,072 | 17 | — | 115.7 `[109.7..139.2]` | 8.44 | 201,018 (0) | 136.5 | `2ddd148c3436ea94` |
| `balanced-64` | `keccak256_inline` | 49,937 | 100,033 | 131,072 | 17 | — | 121.8 `[119.9..125.9]` | 8.24 | 200,345 (0) | 129.6 | `bb222e52aff495e3` |
| `balanced-64` | `blake3_inline` | 54,740 | 75,650 | 131,072 | 17 | — | 113.6 `[107.3..122.3]` | 8.33 | 201,371 (0) | 124.6 | `dcda1f454d68d6a5` |
| `balanced-64` | `keccak256_checked` (dedicated advice) | 51,825 | **52,689** | 131,072 | 17 | 16 (16) | **105.3** `[104.4..120.4]` | 8.86 | 203,426 (2,344) | **115.2** | `d341ad267988ebe1` |
| `balanced-64` | `keccak256_gkr_checked` (dedicated advice) | 51,825 | **52,689** | 131,072 | 17 | 16 (512) | 107.5 `[101.7..117.1]` | 8.75 | 234,067 (33,818) | 116.5 | `5ccff2e35ecb3838` |
| `balanced-256` | `sha256_inline` | 152,386 | 387,068 | 524,288 | 19 | — | 248.2 `[222.7..284.2]` | 8.67 | 233,883 (0) | 329.0 | `d7b121352d9687c4` |
| `balanced-256` | `keccak256_inline` | 150,063 | 337,923 | 524,288 | 19 | — | 223.9 `[208.8..248.6]` | 9.21 | 233,756 (0) | 328.3 | `0123a3ab8946f655` |
| `balanced-256` | `blake3_inline` | 163,802 | 244,982 | **262,144** | **18** | — | 196.5 `[158.7..215.8]` | 8.57 | **209,993** (0) | 206.3 | `6e9c9e2836a4b04b` |
| `balanced-256` | `keccak256_checked` (dedicated advice) | 157,143 | **160,383** | **262,144** | **18** | 60 (64) | **169.8** `[148.4..179.3]` | 8.99 | 212,083 (2,443) | **190.3** | `81a9e6b90310b164` |
| `balanced-256` | `keccak256_gkr_checked` (dedicated advice) | 157,143 | **160,383** | **262,144** | **18** | 60 (512) | 184.7 `[152.4..199.8]` | 9.13 | 244,162 (33,818) | 191.2 | `6b2f0f0169237deb` |
| `balanced-1024` | `sha256_inline` | 560,550 | 1,525,528 | 2,097,152 | 21 | — | 506.5 `[472.6..515.4]` | 9.07 | 252,310 (0) | 1,040.3 | `aa01f0cd599dac3d` |
| `balanced-1024` | `keccak256_inline` | 549,632 | 1,313,596 | 2,097,152 | 21 | — | 465.5 `[439.5..489.2]` | 9.05 | 252,886 (0) | 1,018.0 | `b97319dcda28f155` |
| `balanced-1024` | `blake3_inline` | 602,261 | 939,281 | **1,048,576** | **20** | — | 334.2 `[320.9..368.9]` | 9.00 | **243,241** (0) | 593.8 | `bd680369048e3fc7` |
| `balanced-1024` | `keccak256_checked` (dedicated advice) | 578,424 | **591,600** | **1,048,576** | **20** | 244 (256) | 309.6 `[290.1..319.9]` | 9.89 | 245,654 (2,540) | **541.4** | `5bc8b56592e13516` |
| `balanced-1024` | `keccak256_gkr_checked` (dedicated advice) | 578,424 | **591,600** | **1,048,576** | **20** | 244 (512) | **308.2** `[297.2..328.7]` | 9.44 | 276,866 (33,818) | 547.5 | `74d5783598f3220e` |

### 5.2 `a16z/jolt@708e6a05` Prime-Field CPU (Dory BN254, Full Mode, `T=16`)

| Workload | Inline Hash Path | `active_rows` | `padded_rows` (`2^n`) | `n` | `preprocess_ms` | `prove_ms` med `[min..max]` | `verify_ms` | `proof_bytes` | `peak_rss` (MiB) | `proof_sha256` (first 16 hex) |
| --- | --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | --- |
| `balanced-64` | `sha256_inline` | 127,876 | 131,072 | 17 | 564.0 | 1,352.1 `[1338.5..1370.8]` | 31.67 | 82,411 | 272.5 | `7849c0039fc12664` |
| `balanced-64` | `keccak256_inline` | 113,381 | 131,072 | 17 | 557.6 | 1,240.4 `[1228.9..1274.4]` | 31.28 | 82,411 | 250.4 | `b0726c2098361bbb` |
| `balanced-64` | `blake3_inline` | **92,951** | 131,072 | 17 | 562.1 | **1,145.2** `[1117.1..1169.7]` | 30.83 | 82,411 | **224.6** | `fce3fc74e1fff34a` |
| `balanced-256` | `sha256_inline` | 443,984 | 524,288 | 19 | 1,038.4 | 2,522.7 `[2446.7..3530.7]` | 33.37 | 86,743 | 556.7 | `73396752af0b7381` |
| `balanced-256` | `keccak256_inline` | 384,635 | 524,288 | 19 | 1,054.9 | 2,363.6 `[2269.2..2630.5]` | 34.18 | 86,743 | 526.5 | `9929ed8cdec4fbc1` |
| `balanced-256` | `blake3_inline` | **307,154** | 524,288 | 19 | 1,024.1 | **1,997.1** `[1985.2..2394.3]` | 33.72 | 86,743 | **491.9** | `bc31638e4ad4cde8` |
| `balanced-1024` | `sha256_inline` | 1,741,819 | 2,097,152 | 21 | 1,997.4 | 5,355.5 `[5257.8..6407.1]` | 36.17 | 91,075 | 1,428.4 | `4aaa5af85bb3a8da` |
| `balanced-1024` | `keccak256_inline` | 1,488,411 | 2,097,152 | 21 | 1,967.3 | 4,910.9 `[4852.3..5108.0]` | 36.69 | 91,075 | 1,364.7 | `dbaf5c457871ebe9` |
| `balanced-1024` | `blake3_inline` | **1,179,708** | 2,097,152 | 21 | 1,965.2 | **4,117.3** `[4100.0..4153.4]` | 36.68 | 91,075 | **1,051.7** | `5e18c92578ccc38c` |

### Row Accounting per Hash Call (`nullstar` Full-Program Mode)

Three different numbers describe the cost of one Keccak-f call, and they are not interchangeable:

| Hash path | Static template rows | Active rows per call beyond the guest step | Extra guest steps per call | Rows per absorbed byte |
| --- | ---: | ---: | ---: | ---: |
| `keccak256_inline` | 3,043 | 3,131 | 0 (baseline) | 23.0 (136 B) |
| `keccak256_checked` | 55 | 54 | 118 | 1.3 (136 B) |
| `sha256_inline` | 1,900 (first block 1,864) | 1,863 (first block 1,835) | — | 29.1 (64 B) |
| `blake3_inline` | 648 | 615 | — | 9.6 (64 B) |

*Static template rows* are the length of the inline's expansion in ROM at the pinned commits. *Active rows* are measured: `active_rows - guest_steps` divided by the number of calls. For Keccak it is the same integer at `N = 64`, `256` and `1,024` (`16`, `60` and `244` calls), so inline Keccak adds `244 × 3,131 = 763,964` rows at `N = 1,024`.

- **Why SHA-256 loses to Keccak-256 on bulk CLOB streams:** SHA-256 is cheaper per block but absorbs `64` bytes per compression against Keccak's `136`, so it needs `29.1` rows per byte against `23.0`. That gives `16.1%–17.0%` more active rows at `N = 1,024` across `nullstar` and Jolt.
- **Why BLAKE3 wins among pure inline hashes:** Standard chunked BLAKE3 cuts active rows by `28.5%` vs. Keccak-256 (`38.4%` vs. SHA-256) on `nullstar` at `N = 1,024`. Inside one bucket the effect is small: `1.07×` faster than Keccak at `N = 64`, where both pad to `2^17`. The `1.39×` at `N = 1,024` (`1.52×` vs. SHA-256) includes dropping a full `2^n` bucket (`n = 21 -> 20`), which also saves `41.7%` peak RSS. On Jolt Dory both stay at `n = 21`, and BLAKE3 is still `1.19×` faster than Keccak and `1.30×` faster than SHA-256.
- **Dedicated Keccak-f advice (`nullstar --checked-stores`):** `0x0200200b` keeps bit-for-bit Ethereum Keccak-256 outputs. Like-for-like on measured active rows, one call costs `54 + 118 = 172` rows (`55`-row static template) instead of `~3,131`, or **`~18×` fewer** (`18.2×`); counting the advice rows alone would overstate this, because the guest also spends 118 more steps per call to absorb the block and copy the result. Over the whole trace, active rows fall `2.22×`, `r_pool` shrinks from `3,138` to `61`, padded rows halve (`2^21 -> 2^20`), RSS falls `1.88×`, proving is `1.50×` faster, and proofs are `7,232 B` smaller (the `2,540 B` Keccak lane costs less than going from `n = 20` to `21`).

---

## 6. CLOB Microarchitecture & Prover Ablations (`nullstar`)

All ablations in this section use `LayerZero-Labs/nullstar@dc9b4942`, Jolt inline Keccak-256 (`KECCAK256_ABSORB_PERMUTE_INLINE`), `RAYON_NUM_THREADS=16`, WHIR quarter (`full` mode unless stated), and paired alternating fresh OS processes (`1` warmup + `5` measured). All rows come from campaign A (§2.3).

### 6.1 Order-Count Scaling (`N ∈ {8, 64, 256, 1024}`) & Bisected `2^17 -> 2^18` Padding Cliff

Declared input capacity: `max_input_size = 65,536 B`. Wire framing: `64 B` header + `32 B × N` orders (`raw_bytes`), plus `2–3 B` Postcard `&[u8]` varint length prefix (`input_bin_bytes`, max `32,835 B <= 65,536 B`).

| `N` | `raw_bytes` / `input_bin_bytes` | `guest_steps` | `active_rows` (`halt+1`) | `padded_rows` (`2^n`) | `n` | `ell` | `mul` | `div_rem` | `prove_ms` med `[min..max]` | `verify_ms` | `proof_bytes` | `peak_rss_bytes` | `proof_sha256` (first 16 hex) |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | --- |
| 8 | 320 / 322 | 20,232 | 29,625 | 131,072 | 17 | 0 | 0 | 0 | 86.7 `[82.2..90.8]` | 7.69 | 201,051 | 121,536,512 | `7c6aa84d8481e72f` |
| 64 | 2,112 / 2,114 | 49,937 | 100,033 | 131,072 | 17 | 0 | 0 | 0 | 99.9 `[94.0..103.0]` | 7.46 | 200,345 | 134,250,496 | `bb222e52aff495e3` |
| 256 | 8,256 / 8,258 | 150,063 | 337,923 | 524,288 | 19 | 0 | 0 | 0 | 182.7 `[180.5..187.8]` | 8.07 | 233,756 | 334,708,736 | `0123a3ab8946f655` |
| 1,024 | 32,832 / 32,835 | 549,632 | 1,313,596 | 2,097,152 | 21 | 0 | 0 | 0 | 371.3 `[368.2..378.7]` | 8.57 | 252,886 | 1,084,817,408 | `b97319dcda28f155` |

Full 64-hex `proof_sha256` digests (`6/6` fresh processes identical for each `N`):
- `N = 8`: `7c6aa84d8481e72f403ed8319a73e6a09d9484d7b62a01589dbcddc4f8375ab5`
- `N = 64`: `bb222e52aff495e3d74fed996f18522a62c6779d039cc9d4e8e555802ad3f23b`
- `N = 256`: `0123a3ab8946f655a9e8c13a6d7626f044d3fb2fa3a0dadf04559763698b6736`
- `N = 1024`: `b97319dcda28f155152202d486f97c2a5a3c7376c2f4e9ce499bc717b9edd93f`

Trace monotonicity across the bisected `2^17 -> 2^18` padding cliff (`N = 84..87`; `N = 84` and `87` are trace-only runs without a row in the raw log):
- `N = 84`: `guest_steps = 61,317`, `active_rows = 130,199` (`99.3%` of `2^17`), `n = 17`
- `N = 85`: `guest_steps = 62,034`, `active_rows = 130,916` (`99.9%` of `2^17`), `n = 17`
- `N = 86`: `guest_steps = 62,610`, `active_rows = 131,492` (`+576` rows = `+0.44%`, `420` rows over `2^17`), `n = 18`
- `N = 87`: `guest_steps = 63,314`, `active_rows = 135,327`, `n = 18`

| Condition | `guest_steps` | `active_rows` | `padded_rows` | `n` | `prove_ms` med `[min..max]` | `verify_ms` | `proof_bytes` | `peak_rss_bytes` | `proof_sha256` (first 16 hex) |
| --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | --- |
| `N = 85 (n=17)` | 62,034 | 130,916 | 131,072 | 17 | 99.0 `[96.2..104.4]` | 7.63 | 200,954 | 139,952,128 | `20e2c52f8082ede5` |
| `N = 86 (n=18)` | 62,610 | 131,492 | 262,144 | 18 | 133.7 `[128.9..134.3]` | 7.87 | 209,672 | 205,570,048 | `9352b6176d881989` |
| **Cliff Delta** | `+0.93%` | `+0.44%` | **`2.00×`** | `+1` | **`+35.1%`** | `+3.1%` | `+8,718 B` | **`+46.9%`** | `6/6` deterministic |

### 6.2 Flat Bounded Slab (`clob_slab`) vs. `BTreeMap` (`clob_btreemap`)

Bit-for-bit identical `BatchOutput` on identical order flow (`ell = 0, mul = 0, div_rem = 0`):

| Workload | Book | `guest_steps` | `active_rows` | `padded_rows` | `n` | `prove_ms` med `[min..max]` | `verify_ms` | `proof_bytes` | `peak_rss_bytes` | `proof_sha256` (first 16 hex) |
| --- | --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | --- |
| `resting-1024` | `clob_slab` | 521,213 | 981,470 | 1,048,576 | 20 | 279.3 `[275.8..283.8]` | 8.25 | 242,407 | 630,292,480 | `580cd9d82b47a60f` |
| `resting-1024` | `clob_btreemap` | 1,263,768 | 1,724,025 | 2,097,152 | 21 | 411.9 `[404.0..425.6]` | 9.00 | 251,783 | 1,122,107,392 | `ef828c202f8d2521` |
| **Ratio (`btree/slab`)** | | **`2.42×`** | **`1.76×`** | **`2.00×`** | `+1` | **`1.47×`** | `1.09×` | `+9,376 B` | **`1.78×`** | |
| `sweeping-256` | `clob_slab` | 162,226 | 406,444 | 524,288 | 19 | 189.1 `[183.3..202.0]` | 8.20 | 233,563 | 344,457,216 | `7a9b8f6f96a2c21b` |
| `sweeping-256` | `clob_btreemap` | 314,149 | 558,367 | 1,048,576 | 20 | 247.6 `[245.7..255.8]` | 8.59 | 243,193 | 577,191,936 | `5b3865948e097007` |
| **Ratio (`btree/slab`)** | | **`1.94×`** | **`1.37×`** | **`2.00×`** | `+1` | **`1.31×`** | `1.05×` | `+9,630 B` | **`1.68×`** | |
| `sweeping-1024` | `clob_slab` | 591,137 | 1,549,223 | 2,097,152 | 21 | 410.6 `[398.5..416.7]` | 8.78 | 252,758 | 1,093,910,528 | `01fe21ac1fa98019` |
| `sweeping-1024` | `clob_btreemap` | 1,407,520 | 2,365,606 | 4,194,304 | 22 | 603.6 `[595.2..611.4]` | 9.07 | 262,771 | 2,205,122,560 | `66b0987aff1510e6` |
| **Ratio (`btree/slab`)** | | **`2.38×`** | **`1.53×`** | **`2.00×`** | `+1` | **`1.47×`** | `1.03×` | `+10,013 B` | **`2.02×`** | |
| `balanced-1024` | `clob_slab` | 549,632 | 1,313,596 | 2,097,152 | 21 | 464.8 `[403.2..515.8]` | 9.08 | 252,886 | 1,075,494,912 | `b97319dcda28f155` |
| `balanced-1024` | `clob_btreemap` | 1,281,322 | 2,045,286 | 2,097,152 | 21 | 563.7 `[499.0..603.6]` | 10.12 | 252,389 | 1,301,790,720 | `c6f2e54a8f089ef9` |
| **Ratio (`btree/slab`)** | | **`2.33×`** | **`1.56×`** | `1.00×` (masked) | `0` | `1.21×` | `1.11×` | `-497 B` | `1.21×` | |

> **Power-of-two bucket masking:** On `balanced-1024`, inline Keccak adds a shared floor of `244 × 3,131 = 763,964` rows, so both backends land inside `n = 21` (`1.21×` wall delta despite `2.33×` fewer guest instructions). Whenever `BTreeMap` crosses a `2^n` boundary (`resting-1024`, `sweeping-256`, `sweeping-1024`), flat-slab cuts padded rows `2.00×`, peak RSS `1.68×–2.02×`, and proving time `1.31×–1.47×`.

### 6.3 `mul = 0` (`ell = 0`) vs. Widening `u128` Fee `MUL` (`ell > 0, div_rem = 0`)

Enabling `feature = "fee-mul"` computes `(u128(qty) * u128(price) * u128(fee_bps)) >> 14` (`MUL`/`MULHU` pairs, zero `DIV`/`REM`), activating `nullstar`'s single M table (`ell = 8`) and, at `N = 1,024`, design-C `MUL`/`MULHU` pair table (`lp = 12`):

| Workload | Variant | `guest_steps` | `active_rows` | `padded_rows` | `n` | `ell` (`lp`) | `mul` | `div_rem` | `prove_ms` med `[min..max]` | `verify_ms` | `proof_bytes` | `peak_rss_bytes` | `proof_sha256` (first 16 hex) |
| --- | --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | --- | ---: | ---: | ---: | --- |
| `balanced-64` | `clob_slab` (`mul=0`) | 49,937 | 100,033 | 131,072 | 17 | 0 (0) | 0 | 0 | 147.1 `[128.4..161.1]` | 9.00 | 200,345 | 138,248,192 | `bb222e52aff495e3` |
| `balanced-64` | `clob_slab_feemul` | 50,578 | 100,674 | 131,072 | 17 | 8 (0) | 132 | 0 | 183.2 `[172.9..198.0]` | 10.57 | 227,598 | 143,556,608 | `b75503c3eba6034a` |
| **Ratio (`feemul/mul0`)** | | `1.01×` | `1.01×` | `1.00×` | `0` | `+8` | `+132` | `0` | **`1.25×`** | **`1.17×`** | **`+27,253 B`** (`+13.6%`) | `1.04×` | |
| `balanced-1024` | `clob_slab` (`mul=0`) | 549,632 | 1,313,596 | 2,097,152 | 21 | 0 (0) | 0 | 0 | 473.2 `[454.3..507.1]` | 9.53 | 252,886 | 1,071,316,992 | `b97319dcda28f155` |
| `balanced-1024` | `clob_slab_feemul` | 567,047 | 1,331,011 | 2,097,152 | 21 | 8 (12) | 3,330 | 0 | 515.4 `[463.6..568.9]` | 11.88 | 295,492 | 1,079,132,160 | `7c9b4fe152847860` |
| **Ratio (`feemul/mul0`)** | | `1.03×` | `1.01×` | `1.00×` | `0` | `+8 (+12)` | `+3,330` | `0` | **`1.09×`** | **`1.25×`** | **`+42,606 B`** (`+16.8%`) | `1.01×` | |

> **BitZ M-lane grinding sensitivity:** Beyond deterministic structural overhead (`+26.6–41.6 KiB` proof bytes, i.e. `+27,253 B` to `+42,606 B`, `+17%–25%` verify time), activating `ell > 0` adds a statement-seeded BitZ PoW grinding stage with high geometric variance across statement digests. Across three measured `clob_slab_feemul` ELF digests at `balanced-64 (n = 17)`, proving time spanned **`183.2 ms` (`1.25×`), `266.2 ms` (`2.59×`), and `554.1 ms` (`5.06×`)**, and `1.09×–1.95×` at `N = 1,024`. The published log contains the first of the three; the other two come from earlier builds whose raw rows are not published. Keeping the default core at `mul = 0, div_rem = 0, ell = 0` eliminates both the fixed proof/verify overhead and the grinding tail.

### 6.4 Batch vs. Per-Order Keccak-256 Commitment (Jolt Inline)

| Workload | Commitment | `guest_steps` | `active_rows` | `padded_rows` | `n` | `prove_ms` med `[min..max]` | `verify_ms` | `proof_bytes` | `peak_rss_bytes` | `proof_sha256` (first 16 hex) |
| --- | --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | --- |
| `balanced-64` | `batch_commit` | 49,937 | 100,033 | 131,072 | 17 | 108.1 `[104.9..113.1]` | 7.93 | 200,345 | 135,692,288 | `bb222e52aff495e3` |
| `balanced-64` | `perorder_commit` | 97,756 | 348,236 | 524,288 | 19 | 196.3 `[190.1..199.0]` | 8.34 | 234,620 | 347,242,496 | `5a1f60457ee3d444` |
| **Ratio (`perorder/batch`)** | | **`1.96×`** | **`3.48×`** | **`4.00×`** | `+2` | **`1.82×`** | `1.05×` | `+34,275 B` | **`2.56×`** | |
| `balanced-256` | `batch_commit` | 150,063 | 337,923 | 524,288 | 19 | 228.0 `[216.6..288.8]` | 9.00 | 233,756 | 344,899,584 | `0123a3ab8946f655` |
| `balanced-256` | `perorder_commit` | 342,290 | 1,331,686 | 2,097,152 | 21 | 443.3 `[427.6..503.9]` | 9.70 | 252,342 | 1,077,657,600 | `105a48f38cd59f1b` |
| **Ratio (`perorder/batch`)** | | **`2.28×`** | **`3.94×`** | **`4.00×`** | `+2` | **`1.94×`** | `1.08×` | `+18,586 B` | **`3.12×`** | |
| `balanced-1024` | `batch_commit` | 549,632 | 1,313,596 | 2,097,152 | 21 | 469.3 `[415.0..575.9]` | 9.81 | 252,886 | 1,079,459,840 | `b97319dcda28f155` |
| `balanced-1024` | `perorder_commit` | 1,318,217 | 5,288,325 | 8,388,608 | 23 | 1,301.4 `[1137.1..1474.9]` | 10.05 | 285,310 | 3,974,856,704 | `e1a4ce3883236939` |
| **Ratio (`perorder/batch`)** | | **`2.40×`** | **`4.03×`** | **`4.00×`** | `+2` | **`2.77×`** | `1.02×` | `+32,424 B` | **`3.68×`** | |

### 6.5 PCS Backend Comparison (`whir-quarter`, `whir-per-role`, `flock`) & Upstream `corpus` Parity

| Mode & Workload | PCS Backend | `guest_steps` | `active_rows` | `padded_rows` | `n` | `prove_ms` med `[min..max]` | `verify_ms` | `proof_bytes` | `peak_rss_bytes` | `proof_sha256` (first 16 hex) |
| --- | --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | --- |
| Full `balanced-256` | `whir-quarter` | 150,063 | 337,923 | 524,288 | 19 | 189.6 `[186.0..190.2]` | 8.11 | **233,756** | 336,936,960 | `0123a3ab8946f655` |
| Full `balanced-256` | `flock` | 150,063 | 337,923 | 524,288 | 19 | **145.8** `[144.8..154.1]` | **7.16** | 274,227 | 339,689,472 | `e86449f81415faf2` |
| Full `balanced-1024` | `whir-quarter` | 549,632 | 1,313,596 | 2,097,152 | 21 | 375.8 `[364.8..405.1]` | 8.69 | **252,886** | 1,076,183,040 | `b97319dcda28f155` |
| Full `balanced-1024` | `flock` | 549,632 | 1,313,596 | 2,097,152 | 21 | **354.3** `[339.4..721.6]` | **7.51** | 256,475 | 1,069,940,736 | `be1c7fff641e3fc1` |
| Committed+`C_T` `balanced-64` | `whir-quarter` | 50,652 | 103,879 | 131,072 | 17 | **369.8** `[206.0..558.7]` | 12.14 | 470,611 | 153,632,768 | `8081892a790e8d56` |
| Committed+`C_T` `balanced-64` | `whir-per-role` | 50,652 | 103,879 | 131,072 | 17 | 437.4 `[296.0..663.6]` | **12.07** | **380,116** (`-19.2%`) | 164,020,224 | `56669e528598c601` |
| Committed+`C_T` `balanced-64` | `flock` | 50,652 | 103,879 | 131,072 | 17 | 374.7 `[333.9..460.2]` | 12.36 | 636,710 (`+67.5%` vs. per-role) | 156,237,824 | `8521dbcb9297da03` |

- **Upstream `nullstar` `corpus` cross-check (`i1-corpus/v4`, `CORPUS_NEG=v`):**
  - These two runs use upstream's own driver and are not part of the logged processes.
  - `clob_slab` (`balanced-64`, `full`, 1 slot): `verdict = "proved"`, `49,937` steps, `200,345 B`, `narg_sha256 = bb222e52aff495e3d74fed996f18522a62c6779d039cc9d4e8e555802ad3f23b` (bit-for-bit identical to `nullstar-runner`), all built-in negatives rejected.
  - `clob_trusted` (`balanced-64-trusted`, 2 slots: trace + 64 B `C_T`): `verdict = "proved"`, `50,652` steps, `333,179 B`, `narg_sha256 = 31cc4a0a7404653feee17f692539b4220ca5caccd83a52f018ab4c2f0a36da77`, all 3 `C_T` tamper checks rejected.

---

## 7. 3-Way M3 Ultra Heterogeneous Thread Scaling (`24P + 8E` Cores)

Campaigns A and B, on earlier guest ELFs. §3.4 has the same sweep for both Akita stacks, and §3.8 sets these medians against campaign C. Of the `T = 32` medians below, the `nullstar` WHIR one at `balanced-1024` (`677.3 ms`, campaign A) differs most: campaign C measured `500.7 ms` for the same condition, 26% lower, on the current ELF and with a gate on host load.

Alternating fresh processes across `RAYON_NUM_THREADS ∈ {16, 24, 32}` (`1` warmup + `5` measured for `nullstar` and `binary-jolt`; `1` warmup + `3` measured for `jolt` Dory). Every prover produced bit-for-bit identical `proof_sha256` across all thread counts.

| Prover & Workload (Keccak-256) | `T = 16` med `[min..max]` | `T = 24` med `[min..max]` | `T = 32` med `[min..max]` | Optimal Threads on M3 Ultra |
| --- | --- | --- | --- | --- |
| `LayerZero-Labs/nullstar` WHIR (`balanced-256`, `n=19`) | **236.6 ms** `[219.2..355.0]` | 319.2 ms `[287.0..402.5]` (`+35%`) | 424.5 ms `[378.6..457.6]` (`+79%`) | **`T = 16`** |
| `LayerZero-Labs/nullstar` WHIR (`balanced-1024`, `n=21`) | **447.9 ms** `[400.1..528.4]` | 534.1 ms `[445.8..786.3]` (`+19%`) | 677.3 ms `[521.2..874.5]` (`+51%`) | **`T = 16`** |
| `a16z/binary-jolt` WHIR (`balanced-1024`, `n=19`) | **101.8 ms** `[97.7..108.0]` | 130.2 ms `[124.1..135.9]` (`+28%`) | 145.0 ms `[132.7..155.2]` (`+42%`) | **`T = 16`** |
| `a16z/jolt` Dory BN254 (`balanced-1024`, `n=21`) | 4,885.3 ms `[4861.6..4959.5]` | **4,091.1 ms** `[4054.5..4107.4]` (`-16%`) | 4,509.1 ms `[4301.4..4550.9]` (`+10%` vs. `T=24`) | **`T = 24`** (all 24 P-cores) |

Both binary-field WHIR provers are fastest at `T = 16` and `42%–79%` slower on all 32 cores. Dory keeps improving up to the 24 performance cores and then loses `10.2%` once Rayon also schedules onto the 8 efficiency cores.

**Hypothesis, not a measurement:** the binary-field provers may be limited by memory bandwidth, cache coherence traffic, or the synchronization overhead of splitting a job of roughly 100–500 ms across more threads, while Dory's elliptic-curve MSMs and 256-bit sumchecks are more compute-bound. No hardware performance counters were collected, and the binary provers already slow down at `T = 24`, a count the performance cores alone could host.

---

## 8. Verifier Tamper-Rejection Sanity Checks & Related Work

### 8.1 Determinism & Tamper Rejection

- **Determinism (campaigns A and B; §3.6 covers campaign C):** **422/422** fresh processes (`198` cross-prover/hash runs + `224` microarchitecture/PCS runs, 73 conditions) produced bit-for-bit identical `proof_sha256` per condition (`max_unique_sha = 1`), including across thread counts `{16, 24, 32}` and between `nullstar-runner` and upstream `corpus`.
- **Tamper rejection (campaigns A and B):** every verifier rejected all 5 CLOB tamper controls (`mutated_state_root`, `mutated_fill_digest`, `mutated_order_seq`, `corrupted_proof_byte`, `flipped_panic_flag`) and accepted the honest proof again afterwards: `nullstar` on all 5 hash paths, plus the committed `C_T` tamper and the public `verify` refusal; `a16z/jolt` on all 3 inline hash paths; `a16z/binary-jolt` at `N ∈ {64, 256, 1024}`.
- **What this shows:** the verifiers bind the public inputs, outputs and panic flag, and reject a proof with one flipped bit. It is not evidence about soundness error; see [Security & Assumption Classes](#security--assumption-classes).

### 8.2 Related Work

[`SkymanOne/zk-orderbook`](https://github.com/SkymanOne/zk-orderbook) also proves order matching in a zkVM and publishes per-order figures for RISC Zero. Its numbers cannot be compared with the ones here. It runs a different order schema on a `std` guest with heap allocation, on `rv32im` rather than RV64; its cost unit is RISC Zero cycles, which include paging and accelerator accounting, whereas this repository reports raw guest steps, active rows and padded rows separately; its proofs can be zero-knowledge, and these are not; and the hardware and proof systems differ. A meaningful comparison would need the same batch semantics implemented on both sides and end-to-end time measured on one host.

---

## 9. Reproduction Commands

The benchmark scripts need `jq` and the pinned toolchains. Each writes its raw JSONL to `bench-out/<prover>/logs/` in the format of [`benchmarks/data/`](../benchmarks/data), where the published logs and a `jq` one-liner for recomputing medians live.

```bash
# Checks without third_party/ prover checkouts: fmt, clippy (-D warnings), native/ref differential tests,
# and guest ELF parity with scripts/guest-elf-manifest.tsv ("offline" from the provers: Cargo still
# uses its registry and git cache for clob-guest)
./scripts/verify-all.sh --offline

# Clone pinned a16z/jolt, LayerZero-Labs/nullstar, and a16z/binary-jolt into third_party/
./scripts/setup-provers.sh

# Run the offline suite plus per-runner unit tests and clippy (-D warnings) across all 4 prover runners
./scripts/verify-all.sh --with-provers

# Build the 10 RV64IMAC guests and the 2 RV64I + Xkeccak guests
./scripts/build-guests.sh
./scripts/build-binary-jolt-guest.sh

# Campaign C (§3): all 5 stacks on stateless batches at 16 and 32 threads, 155 processes. --min-idle
# repeats any process that ran while other work loaded the host; raw rows go to bench-out/campaign-c/
./scripts/run-campaign-c.sh --samples 3 --min-idle 70

# Campaign D (§10): warm against cold books on all 5 stacks, and guest builds A-D. Needs rustc 1.99.1
# for build A and llvm-objdump; --blocks selects a part of it. Raw rows go to bench-out/campaign-d/
./scripts/run-campaign-d.sh --samples 3 --min-idle 75

# a16z/jolt Akita on its own: order-count scaling, threads, hashes and tamper controls (37 processes)
./scripts/run-jolt-akita-benchmarks.sh

# LayerZero-Labs/nullstar on one commitment backend only (38 processes)
./scripts/run-nullstar-benchmarks.sh --pcs akita

# LayerZero-Labs/nullstar: §4, §5.1, §6 and §7 rows (314 processes)
./scripts/run-nullstar-benchmarks.sh

# a16z/jolt Dory: §4, §5.2 and §7 rows (66 processes)
./scripts/run-jolt-benchmarks.sh

# a16z/binary-jolt: §4 and §7 rows (42 processes)
./scripts/run-binary-jolt-benchmarks.sh
```

Results from the current revision have the step counts of §2.2 and their own proof digests; `padded_rows` and the relative costs are what should match the published tables.

---

## 10. Campaign D: Authenticated Warm Books & Guest Compiler Ablation

Campaign D answers two questions: what it costs to prove a batch on top of an [authenticated book](ARCHITECTURE.md#authenticated-state-continuity-batch_k---batch_k1) instead of an empty one, and whether `rustc 1.101.0`, which stabilized `#[optimize(size)]`, gives guests a smaller program table or faster proofs.

- **Guests.** The ELFs of §2.1, plus three more builds of the same sources for the ablation (§10.4). The `a16z/jolt` and `binary-jolt` runners were built with `rustc 1.101.0`, `nullstar-runner` with `1.95.0`.
- **Warm workload.** 256 `balanced` orders run on an empty book and leave 79 resting orders, a snapshot of 1,992 bytes. The warm batch is the next 256 or 1,024 orders of the same stream, on top of that book. The cold batch is the first 256 or 1,024 orders of the stream on an empty book, as in campaign C.
- **Protocol.** As in campaign C: 1 warmup and 3 measured fresh processes per condition, compared conditions alternating inside every iteration, and end-to-end times that include verification. The idle gate is stricter: at least 75% idle before and after each process. About 30 processes were repeated for that reason, and the accepted ones saw 75%–96% idle (mean 86.4%).
- **Noise.** The cold rows repeat 21 conditions of campaign C. Their medians differ by `-9.2%` to `+7.8%`, so read differences below 10% as ties.

### 10.1 Warm Against Cold Books

| Warm / cold `prove_ms` | `N = 256`, `T = 16` | `N = 256`, `T = 32` | `N = 1,024`, `T = 16` | `N = 1,024`, `T = 32` | `padded_rows`, `N = 256` | `padded_rows`, `N = 1,024` |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| `a16z/jolt` Dory | `1.37×` | `1.29×` | `1.06×` | `1.04×` | **`2^19` -> `2^20`** | `2^21` |
| `a16z/jolt` Akita | `1.15×` | `1.17×` | `1.07×` | `1.05×` | **`2^19` -> `2^20`** | `2^21` |
| `nullstar` Akita, inline Keccak | `1.02×` | `1.01×` | `1.01×` | `1.03×` | `2^19` | `2^21` |
| `nullstar` Akita, `--checked-stores` | `1.04×` | `0.97×` | `1.02×` | `1.01×` | `2^18` | `2^20` |
| `nullstar` WHIR, inline Keccak | `1.10×` | `1.08×` | `1.03×` | `1.01×` | `2^19` | `2^21` |
| `nullstar` WHIR, `--checked-stores` | `1.06×` | `0.96×` | `1.03×` | `1.00×` | `2^18` | `2^20` |
| `a16z/binary-jolt` WHIR | `1.02×` | `0.96×` | `1.33×` | `1.26×` | `2^18` | **`2^19` -> `2^20`** |

- **Within one padded size, an authenticated book is cheap.** At `N = 1,024` six of the seven stacks stay in their `2^n` bucket and prove the warm batch in `1.00×`–`1.07×` the time of the cold one, although it has 11%–12% more active rows. Verification time and proof size barely move.
- **Crossing into the next bucket is what costs.** `binary-jolt` fills 93.6% of `2^19` with the cold batch of 1,024 orders. The warm batch needs 551,898 rows, pads to `2^20`, and takes `1.33×` (`T = 16`) and `1.26×` (`T = 32`) as long with `1.9×` the memory. `a16z/jolt` crosses at `N = 256`, where 530,702 active rows miss `2^19` by 1.2%: `1.37×` and `1.29×` with Dory, `1.15×` and `1.17×` with Akita.
- **The ranking of the stacks does not change.** `binary-jolt` still proves the warm batch of 1,024 orders `1.90×` faster than `nullstar` WHIR with `--checked-stores` and `7.28×` faster than `a16z/jolt` Akita at `T = 16`.
- **These ratios are not the price of authentication alone.** The two batches hold different orders: at `N = 1,024` the warm one has 565 fills, 28 of them against restored orders, and leaves 329 orders resting; the cold one has 555 fills and leaves 260. In `clob_slab` steps, warm minus cold is 44,233 at `N = 256` (`+32.3%`) and 52,951 at `N = 1,024` (`+10.6%`). An empty batch already costs 41,789 more steps on the restored book than on an empty one (§10.2). That part does not grow with the batch, so its share shrinks as batches get larger.

`N = 1,024`, `T = 16`:

| Stack | Book | `active_rows` | `padded_rows` | `prove_ms` med `[min..max]` | Prove-only orders/s | End-to-end ms | End-to-end orders/s | `verify_ms` | `proof_bytes` | Peak RSS (MiB) |
| --- | --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `a16z/jolt` Dory | Cold | 1,436,050 | `2^21` | 4,768.6 `[4,758.0..4,821.5]` | 215 | 4,849.7 | 211 | 35.83 | 91,075 | 1,250.1 |
|  | Warm | 1,600,401 | `2^21` | 5,042.4 `[5,028.2..5,054.3]` | 203 | 5,116.0 | 200 | 35.77 | 91,075 | 1,400.5 |
| `a16z/jolt` Akita | Cold | 1,436,050 | `2^21` | 881.6 `[880.1..886.7]` | 1,161 | 924.4 | 1,108 | 7.40 | 95,243 | 954.7 |
|  | Warm | 1,600,401 | `2^21` | 939.4 `[932.0..960.1]` | 1,090 | 985.1 | 1,039 | 7.66 | 95,253 | 1,046.4 |
| `nullstar` Akita, inline Keccak | Cold | 1,261,235 | `2^21` | 1,045.3 `[1,009.3..1,050.7]` | 980 | 1,135.8 | 902 | 8.95 | 116,833 | 2,247.4 |
|  | Warm | 1,408,116 | `2^21` | 1,052.6 `[1,012.6..1,075.8]` | 973 | 1,150.3 | 890 | 8.51 | 116,839 | 2,241.9 |
| `nullstar` Akita, `--checked-stores` | Cold | 539,239 | `2^20` | 869.7 `[849.8..870.5]` | 1,177 | 960.9 | 1,066 | 8.70 | 124,934 | 2,089.0 |
|  | Warm | 597,350 | `2^20` | 887.3 `[862.3..896.4]` | 1,154 | 987.2 | 1,037 | 8.51 | 124,937 | 2,093.1 |
| `nullstar` WHIR, inline Keccak | Cold | 1,261,235 | `2^21` | 346.4 `[343.6..346.7]` | 2,956 | 436.4 | 2,347 | 8.81 | 252,566 | 1,017.5 |
|  | Warm | 1,408,116 | `2^21` | 357.5 `[348.1..357.8]` | 2,864 | 451.5 | 2,268 | 8.80 | 252,727 | 1,031.2 |
| `nullstar` WHIR, `--checked-stores` | Cold | 539,239 | `2^20` | 238.8 `[237.2..243.4]` | 4,289 | 332.7 | 3,078 | 8.77 | 245,683 | 544.9 |
|  | Warm | 597,350 | `2^20` | 245.8 `[236.9..248.7]` | 4,166 | 344.7 | 2,970 | 9.25 | 246,502 | 542.9 |
| `a16z/binary-jolt` WHIR | Cold | 490,503 | `2^19` | 96.8 `[94.6..100.7]` | 10,582 | 113.9 | 8,989 | 1.52 | 267,736 | 306.5 |
|  | Warm | 551,898 | `2^20` | 129.1 `[122.0..135.1]` | 7,931 | 155.1 | 6,602 | 1.59 | 281,744 | 578.0 |

`N = 1,024`, `T = 32`:

| Stack | Book | `active_rows` | `padded_rows` | `prove_ms` med `[min..max]` | Prove-only orders/s | End-to-end ms | End-to-end orders/s | `verify_ms` | `proof_bytes` | Peak RSS (MiB) |
| --- | --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `a16z/jolt` Dory | Cold | 1,436,050 | `2^21` | 4,156.5 `[4,114.5..4,167.8]` | 246 | 4,227.4 | 242 | 36.75 | 91,075 | 1,302.9 |
|  | Warm | 1,600,401 | `2^21` | 4,308.1 `[4,305.7..4,366.6]` | 238 | 4,388.1 | 233 | 37.41 | 91,075 | 1,460.4 |
| `a16z/jolt` Akita | Cold | 1,436,050 | `2^21` | 1,229.5 `[1,224.6..1,286.0]` | 833 | 1,277.1 | 802 | 10.82 | 95,243 | 939.3 |
|  | Warm | 1,600,401 | `2^21` | 1,288.2 `[1,275.4..1,303.8]` | 795 | 1,338.5 | 765 | 10.37 | 95,253 | 997.9 |
| `nullstar` Akita, inline Keccak | Cold | 1,261,235 | `2^21` | 1,430.7 `[1,417.1..1,487.1]` | 716 | 1,533.5 | 668 | 10.10 | 116,833 | 2,331.3 |
|  | Warm | 1,408,116 | `2^21` | 1,478.2 `[1,423.2..1,580.4]` | 693 | 1,585.8 | 646 | 10.10 | 116,839 | 2,343.6 |
| `nullstar` Akita, `--checked-stores` | Cold | 539,239 | `2^20` | 1,406.7 `[1,365.1..1,523.6]` | 728 | 1,508.9 | 679 | 10.29 | 124,934 | 2,229.3 |
|  | Warm | 597,350 | `2^20` | 1,427.2 `[1,413.3..1,467.9]` | 717 | 1,540.9 | 665 | 10.51 | 124,937 | 2,172.0 |
| `nullstar` WHIR, inline Keccak | Cold | 1,261,235 | `2^21` | 490.1 `[478.3..513.0]` | 2,089 | 591.5 | 1,731 | 10.25 | 252,566 | 1,053.5 |
|  | Warm | 1,408,116 | `2^21` | 497.2 `[494.6..503.4]` | 2,060 | 604.1 | 1,695 | 9.95 | 252,727 | 1,062.4 |
| `nullstar` WHIR, `--checked-stores` | Cold | 539,239 | `2^20` | 380.1 `[379.2..388.5]` | 2,694 | 486.2 | 2,106 | 10.27 | 245,683 | 576.0 |
|  | Warm | 597,350 | `2^20` | 380.4 `[366.0..407.8]` | 2,692 | 486.9 | 2,103 | 10.07 | 246,502 | 583.2 |
| `a16z/binary-jolt` WHIR | Cold | 490,503 | `2^19` | 142.0 `[139.6..150.7]` | 7,212 | 161.1 | 6,358 | 1.51 | 267,736 | 400.6 |
|  | Warm | 551,898 | `2^20` | 178.8 `[167.8..185.6]` | 5,728 | 207.3 | 4,939 | 1.57 | 281,744 | 773.4 |

`N = 256`, `T = 16`:

| Stack | Book | `active_rows` | `padded_rows` | `prove_ms` med `[min..max]` | Prove-only orders/s | End-to-end ms | End-to-end orders/s | `verify_ms` | `proof_bytes` | Peak RSS (MiB) |
| --- | --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `a16z/jolt` Dory | Cold | 371,551 | `2^19` | 2,279.9 `[2,261.5..2,310.6]` | 112 | 2,328.7 | 110 | 33.57 | 86,743 | 534.1 |
|  | Warm | 530,702 | `2^20` | 3,121.0 `[3,102.6..3,150.1]` | 82 | 3,173.8 | 81 | 34.20 | 87,613 | 559.1 |
| `a16z/jolt` Akita | Cold | 371,551 | `2^19` | 491.2 `[485.6..492.0]` | 521 | 510.7 | 501 | 6.69 | 93,877 | 482.1 |
|  | Warm | 530,702 | `2^20` | 565.7 `[547.8..574.2]` | 453 | 588.6 | 435 | 6.99 | 94,788 | 591.5 |
| `nullstar` Akita, inline Keccak | Cold | 324,839 | `2^19` | 711.7 `[701.6..748.1]` | 360 | 748.9 | 342 | 8.01 | 121,251 | 1,917.4 |
|  | Warm | 469,264 | `2^19` | 728.6 `[710.5..753.3]` | 351 | 771.7 | 332 | 8.27 | 121,274 | 1,920.5 |
| `nullstar` Akita, `--checked-stores` | Cold | 147,299 | `2^18` | 580.7 `[572.8..622.8]` | 441 | 619.9 | 413 | 8.82 | 122,138 | 1,946.1 |
|  | Warm | 197,036 | `2^18` | 602.3 `[601.9..614.9]` | 425 | 647.1 | 396 | 8.98 | 122,237 | 1,955.7 |
| `nullstar` WHIR, inline Keccak | Cold | 324,839 | `2^19` | 178.9 `[175.8..181.9]` | 1,431 | 216.4 | 1,183 | 8.25 | 234,364 | 323.1 |
|  | Warm | 469,264 | `2^19` | 196.6 `[185.2..197.9]` | 1,302 | 241.4 | 1,060 | 8.26 | 233,500 | 341.1 |
| `nullstar` WHIR, `--checked-stores` | Cold | 147,299 | `2^18` | 133.4 `[130.3..137.1]` | 1,919 | 173.9 | 1,472 | 8.27 | 212,210 | 185.3 |
|  | Warm | 197,036 | `2^18` | 141.2 `[139.7..143.1]` | 1,813 | 185.4 | 1,380 | 8.71 | 212,033 | 197.3 |
| `a16z/binary-jolt` WHIR | Cold | 135,632 | `2^18` | 77.0 `[75.0..78.1]` | 3,325 | 85.5 | 2,995 | 1.35 | 254,960 | 215.1 |
|  | Warm | 177,036 | `2^18` | 78.2 `[77.8..79.4]` | 3,274 | 88.5 | 2,891 | 1.26 | 256,144 | 216.7 |

`N = 256`, `T = 32`:

| Stack | Book | `active_rows` | `padded_rows` | `prove_ms` med `[min..max]` | Prove-only orders/s | End-to-end ms | End-to-end orders/s | `verify_ms` | `proof_bytes` | Peak RSS (MiB) |
| --- | --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `a16z/jolt` Dory | Cold | 371,551 | `2^19` | 2,124.6 `[2,104.9..2,196.6]` | 120 | 2,169.8 | 118 | 33.56 | 86,743 | 619.8 |
|  | Warm | 530,702 | `2^20` | 2,746.3 `[2,729.4..2,774.2]` | 93 | 2,797.4 | 92 | 34.33 | 87,613 | 777.0 |
| `a16z/jolt` Akita | Cold | 371,551 | `2^19` | 810.0 `[809.3..814.7]` | 316 | 830.7 | 308 | 7.97 | 93,877 | 556.0 |
|  | Warm | 530,702 | `2^20` | 948.6 `[947.1..1,076.6]` | 270 | 973.0 | 263 | 8.95 | 94,788 | 689.3 |
| `nullstar` Akita, inline Keccak | Cold | 324,839 | `2^19` | 1,291.6 `[1,262.5..1,291.9]` | 198 | 1,340.3 | 191 | 9.80 | 121,251 | 1,984.3 |
|  | Warm | 469,264 | `2^19` | 1,304.1 `[1,244.2..1,334.2]` | 196 | 1,354.7 | 189 | 9.44 | 121,274 | 1,987.8 |
| `nullstar` Akita, `--checked-stores` | Cold | 147,299 | `2^18` | 1,160.8 `[1,090.5..1,168.4]` | 221 | 1,207.8 | 212 | 10.12 | 122,138 | 2,022.1 |
|  | Warm | 197,036 | `2^18` | 1,129.0 `[1,126.9..1,161.6]` | 227 | 1,181.3 | 217 | 10.44 | 122,237 | 2,035.2 |
| `nullstar` WHIR, inline Keccak | Cold | 324,839 | `2^19` | 274.2 `[269.4..322.0]` | 934 | 320.4 | 799 | 9.71 | 234,364 | 358.3 |
|  | Warm | 469,264 | `2^19` | 295.3 `[277.9..349.3]` | 867 | 345.9 | 740 | 9.82 | 233,500 | 369.7 |
| `nullstar` WHIR, `--checked-stores` | Cold | 147,299 | `2^18` | 236.9 `[211.9..243.5]` | 1,081 | 284.6 | 899 | 10.21 | 212,210 | 214.5 |
|  | Warm | 197,036 | `2^18` | 226.3 `[220.9..249.4]` | 1,131 | 278.6 | 919 | 9.86 | 212,033 | 230.2 |
| `a16z/binary-jolt` WHIR | Cold | 135,632 | `2^18` | 118.1 `[106.0..122.8]` | 2,168 | 130.2 | 1,966 | 1.41 | 254,960 | 304.0 |
|  | Warm | 177,036 | `2^18` | 113.1 `[102.2..123.4]` | 2,264 | 125.0 | 2,048 | 1.42 | 256,144 | 305.0 |

### 10.2 What Restoring a Book Costs

An empty batch isolates the fixed part: decode the snapshot, hash it, check every record, rebuild the slab and the ID table, and hash the unchanged book into the new `state_root`. These are exact counts, not timings.

| Restored book | Resting orders | Snapshot bytes | Inline Keccak (`clob_slab_warm`): `guest_steps` / `active_rows` | `--checked-stores` (`clob_slab_warm_keccak_advice`): `guest_steps` / `active_rows` | `binary-jolt` (`clob_slab_warm_bj`): `guest_steps` / `active_rows` |
| --- | ---: | ---: | ---: | ---: | ---: |
| None (stateless guest) | 0 | — | 16,234 / 22,496 | 16,470 / 16,578 | 16,810 / 16,810 |
| After 256 `balanced` orders | 79 | 1,992 | 58,023 / 155,084 | 61,681 / 63,355 | 51,935 / 51,935 |
| After 256 `resting` orders | 206 | 5,040 | 125,188 / 366,275 | 134,274 / 138,432 | 108,240 / 108,240 |
| After 1024 `balanced` orders | 260 | 6,336 | 145,961 / 443,406 | 157,171 / 162,301 | 124,608 / 124,608 |
| After 1024 `resting` orders | 820 | 19,776 | 429,517 / 1,346,900 | 464,091 / 479,913 | 358,965 / 358,965 |
| **Per resting order** (79 to 820) | | | **501 / 1,608** | **543 / 562** | **414 / 414** |

The cost is linear in the number of resting orders. Each order costs roughly 400–550 guest steps, and with inline Keccak another 1,100 rows for its share of two hash passes. That is why `--checked-stores` and the `binary-jolt` port handle deep books in about a third and a quarter of the rows. At 820 resting orders the inline-Keccak guest needs 1,346,900 active rows for a batch without a single order, more than on the whole cold batch of 1,024 orders (1,261,235).

### 10.3 A Proven Two-Batch Chain (`T = 16`)

Both batches of one chain, proved back to back: batch 0 is the stateless batch of 256 orders, and batch 1 continues it with 1,024 orders on the warm guest.

| Stack | Proof | Orders | `active_rows` | `padded_rows` | `prove_ms` med `[min..max]` | End-to-end ms | `verify_ms` | `proof_bytes` |
| --- | --- | ---: | ---: | ---: | --- | ---: | ---: | ---: |
| `a16z/jolt` Akita | batch 0, cold | 256 | 371,551 | `2^19` | 468.7 `[460.3..477.2]` | 486.2 | 6.37 | 93,877 |
|  | batch 1, warm | 1,024 | 1,600,401 | `2^21` | 913.9 `[904.4..915.9]` | 957.8 | 7.23 | 95,253 |
| | **Both** | **1,280** | | | **1,382.6** `[1,364.7..1,393.1]` | **1,444.0** (886 orders/s) | **13.35** | **189,130** |
| `nullstar` Akita, `--checked-stores` | batch 0, cold | 256 | 147,299 | `2^18` | 577.0 `[574.8..578.4]` | 616.2 | 8.99 | 122,138 |
|  | batch 1, warm | 1,024 | 597,350 | `2^20` | 903.7 `[871.8..929.5]` | 1,001.2 | 8.68 | 124,937 |
| | **Both** | **1,280** | | | **1,478.4** `[1,450.2..1,506.5]` | **1,614.7** (793 orders/s) | **17.74** | **247,075** |
| `a16z/binary-jolt` WHIR | batch 0, cold | 256 | 135,632 | `2^18` | 77.8 `[73.6..79.3]` | 86.2 | 1.40 | 254,960 |
|  | batch 1, warm | 1,024 | 551,898 | `2^20` | 119.0 `[116.8..123.8]` | 144.2 | 1.57 | 281,744 |
| | **Both** | **1,280** | | | **194.5** `[192.6..203.1]` | **228.3** (5,607 orders/s) | **2.97** | **536,704** |

"Both" is the median over iterations of the summed pair. In every iteration, and on all three stacks, the public `state_root` of proof 0 (`17934881654afe61…`) equals the public `prev_state_root` of proof 1, and both proofs commit to the same final root (`421c1e442687f1ad…`). `run-campaign-d.sh` fails if any pair does not link.

### 10.4 Guest Builds: Program Table and Executed Steps

| Build | Toolchain | Flags |
| --- | --- | --- |
| `A` | `rustc 1.99.1` (LLVM 23.1.1) | `-Copt-level=3`, the settings of v0.2.0 |
| `B` | `rustc 1.101.0` (LLVM 23.1.8) | `-Copt-level=3`, **the tracked manifest** |
| `C` | `rustc 1.101.0` | As `B`, with `opt-size-cold`: `#[optimize(size)]` on setup, decoding, snapshot loading, commitment and cancel code, `#[optimize(speed)]` on the matching loop |
| `D` | `rustc 1.101.0` | `-Copt-level=s` for everything |

| Guest | Build | `elf_len` | `.text` bytes | Static M opcodes | `r_pool` | `j_g` | `w_f` | `guest_steps`, `N = 256` | `guest_steps`, `N = 1,024` | vs. `B` | `padded_rows` |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `clob_slab` | `A` | 28,624 | 20,924 | 22 | 3,138 | 10,462 | 14 | 136,981 | 497,273 | `+0.00%` | `2^19` / `2^21` |
|  | `B` | 28,832 | 21,152 | 22 | 3,138 | 10,575 | 14 | 136,979 | 497,271 | — | `2^19` / `2^21` |
|  | `C` | 28,816 | 21,136 | 22 | 3,138 | 10,568 | 14 | 139,183 | 503,498 | `+1.25%` | `2^19` / `2^21` |
|  | `D` | 23,520 | 15,732 | 20 | 3,138 | 7,866 | 14 | 139,292 | 507,471 | `+2.05%` | `2^19` / `2^21` |
| `clob_slab_warm` | `A` | 30,544 | 22,780 | 22 | 3,138 | 11,389 | 14 | 181,893 | 552,943 | `+0.49%` | `2^19` / `2^21` |
|  | `B` | 30,800 | 23,052 | 22 | 3,138 | 11,525 | 14 | 181,212 | 550,222 | — | `2^19` / `2^21` |
|  | `C` | 30,656 | 22,824 | 22 | 3,138 | 11,411 | 14 | 180,293 | 542,386 | `-1.42%` | `2^19` / `2^21` |
|  | `D` | 25,312 | 17,448 | 20 | 3,138 | 8,723 | 14 | 183,925 | 560,668 | `+1.90%` | `2^19` / `2^21` |
| `clob_slab_keccak_advice` | `A` | 28,944 | 21,240 | 22 | 61 | 10,620 | 14 | 144,061 | 526,065 | `+0.00%` | `2^18` / `2^20` |
|  | `B` | 29,168 | 21,468 | 22 | 61 | 10,733 | 14 | 144,059 | 526,063 | — | `2^18` / `2^20` |
|  | `C` | 29,152 | 21,452 | 22 | 61 | 10,726 | 14 | 146,263 | 532,290 | `+1.18%` | `2^18` / `2^20` |
|  | `D` | 23,568 | 15,768 | 20 | 61 | 7,883 | **13** | 153,092 | 563,591 | `+7.13%` | `2^18` / `2^20` |
| `clob_slab_warm_keccak_advice` | `A` | 30,864 | 23,096 | 22 | 61 | 11,547 | 14 | 192,749 | 585,275 | `+0.47%` | `2^18` / `2^20` |
|  | `B` | 31,120 | 23,368 | 22 | 61 | 11,683 | 14 | 192,068 | 582,554 | — | `2^18` / `2^20` |
|  | `C` | 30,992 | 23,140 | 22 | 61 | 11,569 | 14 | 191,149 | 574,718 | `-1.35%` | `2^18` / `2^20` |
|  | `D` | 25,360 | 17,480 | 20 | 61 | 8,740 | 14 | 205,085 | 623,688 | `+7.06%` | `2^18` / `2^20` |
| `clob_btreemap` | `A` | 41,744 | 32,552 | 22 | 3,138 | 16,275 | 15 | 285,888 | 1,225,811 | `+0.02%` | `2^19` / `2^21` |
|  | `B` | 41,808 | 32,644 | 22 | 3,138 | 16,322 | 15 | 285,174 | 1,225,553 | — | `2^19` / `2^21` |
|  | `C` | 41,856 | 32,696 | 22 | 3,138 | 16,347 | 15 | 288,687 | 1,236,762 | `+0.91%` | `2^19` / `2^21` |
|  | `D` | 39,056 | 29,576 | 20 | 3,138 | 14,787 | 15 | 338,617 | 1,443,609 | `+17.79%` | **`2^20`** / **`2^22`** |
| `clob_slab_bj` | `A` | 12,632 | 11,820 | 0 | — | — | — | 135,631 | 490,502 | `-0.00%` | `2^18` / `2^19` |
|  | `B` | 12,696 | 11,884 | 0 | — | — | — | 135,632 | 490,503 | — | `2^18` / `2^19` |
|  | `C` | 12,696 | 11,884 | 0 | — | — | — | 136,451 | 491,279 | `+0.16%` | `2^18` / `2^19` |
|  | `D` | 8,200 | 7,388 | 0 | — | — | — | 141,239 | 511,450 | `+4.27%` | `2^18` / `2^19` |
| `clob_slab_warm_bj` | `A` | 15,416 | 14,608 | 0 | — | — | — | 177,883 | 555,853 | `+0.72%` | `2^18` / `2^20` |
|  | `B` | 15,592 | 14,784 | 0 | — | — | — | 177,036 | 551,898 | — | `2^18` / `2^20` |
|  | `C` | 15,000 | 14,180 | 0 | — | — | — | 177,442 | 553,760 | `+0.34%` | `2^18` / `2^20` |
|  | `D` | 10,648 | 9,832 | 0 | — | — | — | 181,775 | 574,223 | `+4.05%` | `2^18` / `2^20` |

`j_g` counts the guest's own rows in `nullstar`'s program table and `r_pool` the rows of its instruction templates; in every row `w_f = ⌈log2(j_g + r_pool)⌉`. Steps are for the cold fixtures on stateless guests and the warm fixtures of §10.1 on warm ones. Bold marks a change of `w_f` or of the padded size against `B`. All `nullstar` rows ran in full-program mode with `mul = 0`, `div_rem = 0` and `ell = 0`.

- **`B` against `A`: a tie.** The new compiler emits 0.3%–1.2% more `.text`. Executed steps change by at most 2 on the stateless slab guests and fall by up to 0.7% on the others. No table width or padded size changes.
- **`C`: the attribute hardly reaches the code it marks.** The RV64IMAC guests shrink by 16–144 bytes or grow (`clob_btreemap`), and steps move by `-1.4%` to `+1.6%`: slightly fewer on the warm RV64IMAC guests, slightly more on all others. Almost every marked function has a single call site. LLVM inlines it into a caller that is compiled for speed, and the attribute goes with the function that disappears.
- **`D`: a smaller program, more steps.** ELFs shrink by 7%–35%, steps grow by 1.5%–18.7%, and `clob_btreemap` spills into the next padded size. `w_f` falls once, from 14 to 13 for `clob_slab_keccak_advice`.
- **Why `w_f` hardly moves.** With inline Keccak, `r_pool` is fixed at 3,138 rows of the Keccak template, so `w_f = 13` would need `j_g <= 5,054`. The smallest guest, `clob_slab` in build `D`, has 7,866. `r_pool` itself is the same in all four builds.
- **"Zero RV64M" means executed.** Every RV64IMAC guest contains 20 to 22 M-extension instructions in runtime code (allocation and formatting) that never runs, in every build including v0.2.0. The `binary-jolt` guests contain none, because their target has no M extension.

### 10.5 Guest Builds: Proving Time (`N = 1,024`, `T = 16`)

`prove_ms`, medians with ranges. Cold batch, stateless guests:

| Stack | `A` | `B` | `C` | `D` | `A` / `B` | `C` / `B` | `D` / `B` |
| --- | --- | --- | --- | --- | ---: | ---: | ---: |
| `a16z/jolt` Akita | 867.5 `[865.8..892.8]` | 868.7 `[865.1..938.1]` | 890.0 `[879.8..896.0]` | 891.3 `[886.3..915.6]` | `1.00×` | `1.02×` | `1.03×` |
| `nullstar` WHIR, `--checked-stores` | 239.3 `[237.2..245.6]` | 236.8 `[232.8..239.0]` | 235.4 `[235.2..243.1]` | 232.5 `[230.3..240.3]` | `1.01×` | `0.99×` | `0.98×` |
| `nullstar` Akita, `--checked-stores` | 877.2 `[851.5..897.4]` | 874.7 `[873.9..884.1]` | 885.0 `[869.4..907.3]` | 897.3 `[841.7..898.4]` | `1.00×` | `1.01×` | `1.03×` |
| `a16z/binary-jolt` WHIR | 98.0 `[96.3..98.2]` | 97.6 `[95.5..100.6]` | 98.3 `[96.6..99.0]` | 98.5 `[95.7..113.1]` | `1.00×` | `1.01×` | `1.01×` |

Warm batch, warm guests:

| Stack | `A` | `B` | `C` | `D` | `A` / `B` | `C` / `B` | `D` / `B` |
| --- | --- | --- | --- | --- | ---: | ---: | ---: |
| `a16z/jolt` Akita | 929.8 `[908.8..939.1]` | 919.8 `[905.5..922.8]` | 922.7 `[905.8..932.7]` | 937.8 `[914.9..938.3]` | `1.01×` | `1.00×` | `1.02×` |
| `nullstar` WHIR, `--checked-stores` | 246.2 `[239.4..247.1]` | 241.5 `[240.2..243.3]` | 244.7 `[243.3..257.6]` | 248.8 `[246.2..252.6]` | `1.02×` | `1.01×` | `1.03×` |
| `nullstar` Akita, `--checked-stores` | 880.6 `[851.1..929.8]` | 885.8 `[844.8..887.7]` | 875.9 `[870.2..888.3]` | 905.6 `[901.1..909.8]` | `0.99×` | `0.99×` | `1.02×` |
| `a16z/binary-jolt` WHIR | 119.3 `[117.5..128.8]` | 120.0 `[119.6..125.4]` | 123.4 `[120.3..124.7]` | 122.7 `[120.5..124.9]` | `0.99×` | `1.03×` | `1.02×` |

- **All four builds tie.** Every median is within about 3% of build `B` on its stack, which is inside the noise of this host. `A` against `B` is `0.99×`–`1.02×` with overlapping ranges everywhere.
- **If anything, `-Os` is slower.** On the warm batch, the range of `D` lies entirely above that of `B` on both `nullstar` stacks (`+3.0%` with WHIR, `+2.2%` with Akita), where `D` also executes 7.1% more steps. The narrower table of `clob_slab_keccak_advice` (`w_f = 13`) brings no measurable gain on the cold batch.
- **Nothing else moves either.** Between builds, median `verify_ms` stays within 0.3 ms and `proof_bytes` within 1%.
- **Decision.** The guests are pinned to build `B`. `rustc 1.101.0` ties with `1.99.1` in proving time, and executes at most one step more and up to 0.7% fewer. `opt-size-cold` stays off, because it changes neither `r_pool` nor `w_f` and adds steps to all four stateless guests measured.

### 10.6 Tamper Controls on a Warm Input

All four runners proved a warm batch of 64 orders and then ran the 5 verifier controls and both pre-state controls of [Verifier Tamper-Rejection Sanity Checks](ARCHITECTURE.md#5-verifier-tamper-rejection-sanity-checks--model-checks): `jolt-runner` (Dory), `jolt-akita-runner`, `nullstar-runner` (Akita and WHIR, `--checked-stores`) and `binary-jolt-runner`. All 35 controls, and the extra proof-claim control of `jolt-akita-runner`, were rejected. Every honest proof was accepted again, and `nullstar`'s public `verify` refused both of its proofs with `kind 1 is not admitted`.

For the two pre-state controls the runners execute the guest again on the tampered input, and it halts with the panic flag set and no output. Such a run can itself be proved and verified, so a verifier has to insist on `panic = false`.

**Determinism.** The 386 proving processes cover 57 distinct statements (guest ELF, input, backend and Keccak path), and each has exactly one `proof_sha256`, across thread counts and experiments.

---

## Appendix A: Standalone `crates/jolt-metal` Field Microbenchmark (`a16z/jolt@708e6a05`)

> **This does not measure CLOB proving.** At the pinned commit `crates/jolt-metal` has no reverse dependencies in the Jolt workspace and is not wired into `jolt-prover`. The numbers below are for an isolated field inner product and say nothing about end-to-end GPU proving.

- **Test suite:** `cd third_party/jolt && cargo +1.99.1 test -p jolt-metal` passes **31/31 real Metal GPU tests** on M3 Ultra (`9` unit + `4` `ext2` + `3` `fp128` + `4` `fp128_accum` + `3` `fp64` + `8` `runtime` tests in `3.7 s`).
- **Field throughput (`cd third_party/jolt && cargo +1.99.1 bench -p jolt-metal --bench field --quick`, `Prime128Offset6A23801F` `inner_product` at `2^22 = 4,194,304` elements):**

| Variant | Median Time | Throughput | Speedup vs. 32-Core CPU |
| --- | ---: | ---: | ---: |
| `gpu_partials` (Metal GPU kernel only) | **198.35 µs** | **21.15 Gelem/s** | **`10.54×`** |
| `gpu_complete_wall` (submission + GPU + readback + CPU partial sum) | **409.66 µs** | **10.24 Gelem/s** | **`5.10×`** |
| `cpu_complete_wall` (M3 Ultra 32-core Rayon + `asm` multiply) | 2.0905 ms | 2.01 Gelem/s | `1.00×` |
