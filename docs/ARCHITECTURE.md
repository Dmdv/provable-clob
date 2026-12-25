# Architecture — `provable-clob`

> [!WARNING]
> **Research & Non-ZK Scope Note**
> `LayerZero-Labs/nullstar` and `a16z/binary-jolt` are experimental, unaudited research prototypes and are **NOT zero-knowledge**; `a16z/jolt` is built without its `zk` feature (upstream has one; it was not measured here). All fixtures are synthetic, deterministic, and public.

## Scope, Stateless Single-Batch Model & Non-Goals

`clob-core` is a bounded matching kernel, sized to make a useful zkVM workload: branchy integer code over linked lists plus hashing. It is not an exchange.

**Stateless single-batch model.** `execute_batch_slab` and `execute_batch_btreemap` decode one batch, start from an empty book and commit to the result. Every proof therefore states: "this batch, executed from an empty book, yields this output".

- `prev_state_root` is a chaining tag. It is mixed into `state_root` and `fill_digest` but never opened or compared with a book, so it does not authenticate a pre-state. Fixtures use the constant `[0x11; 32]`.
- Resting orders left by one batch do not exist in the next. The cost of loading, authenticating and updating a persistent book is not measured.
- `state_root` is a flat hash over a header and the resting orders in canonical order. It supports no membership proofs and costs `O(book)` per batch.

**Bounds and semantics.**

| Property | Behavior |
| --- | --- |
| Order types | Resting limit and cancel only: no market, IOC, FOK, post-only or modify |
| Price range | One 256-tick window per batch (`base_tick + 0..=255`); prices outside it are rejected, not clamped |
| Depth | 1,024 resting orders; a further resting order is rejected as `BookFull` |
| Fees | `fee_bps` is a fraction of `16,384` (`>> 14`), not decimal basis points. Without `feature = "fee-mul"` it is range-checked, then ignored, and every fee is `0`. |
| `total_fee` | Saturating `u64` sum. Each fill's fee is exact (`< 2^60`); 17 or more maximum-notional fills at the maximum rate pin the total at `u64::MAX`, identically in `SlabBook`, `BTreeBook` and `clob-ref`. |
| `reject_count` | Counts rejected commands and each maker removed under `CancelResting`, even though the taker proceeds |
| Order-ID table | Weak shift-XOR mixer with linear probing, and tombstones are never compacted. That is acceptable only because the table is rebuilt for every batch; adversarial IDs still degrade probes to `O(n)`. |

**Non-goals:** accounts, balances, margin, settlement, order signatures (a cancel is authorized by the `trader_id` in the batch), data availability, and privacy.

**Input framing is the host's job.** No guest receives the public input length. The `JoltDevice` input window is memory-mapped and zero-filled up to `max_input_size`, so a guest cannot tell a truncated tail from zero bytes, and it does not look past the batch its header describes. Anyone who verifies a proof must check the public input bytes first: exactly `64 + 32 × order_count` raw bytes for `clob_slab_bj`, or the same payload behind a minimal Postcard length prefix with nothing after it for the RV64IMAC guests. All three runners do this before tracing.

## 1. System & Verification Pipeline

Every benchmark workload is generated deterministically from a fixed seed, executed across both a `#![no_std]` guest matching core (`clob-core`) and an independent `std` oracle (`clob-ref`), proved in fresh OS processes, and checked for verifier rejection of tampered statements and proofs:

```mermaid
flowchart TD
    GEN["clob-cli generate (SplitMix64 PRNG -> batch.raw + input.bin + expected_output.bin)"]
    GEN --> REF["clob-ref (Independent Vec Scan + sha3/sha2/blake3 Oracle)"]
    GEN --> CORE["clob-core (execute_batch_slab / execute_batch_btreemap)"]
    REF --> PARITY["Native Differential Parity Check (Slab == BTreeMap == Ref)"]
    CORE --> PARITY
    GEN --> G_RV64IMAC["clob-guest (RV64IMAC ELF, 8 Variants)"]
    GEN --> G_RV64I["clob-binary-jolt-guest (Pure RV64I + Xkeccak ELF)"]
    G_RV64IMAC --> P_JOLT["jolt-runner (a16z/jolt BN254 Dory)"]
    G_RV64IMAC --> P_NULL["nullstar-runner (nullstar WHIR / Flock / Checked-Stores)"]
    G_RV64I --> P_BJ["binary-jolt-runner (binary-jolt Strict / Release WHIR)"]
    P_JOLT --> VER["Verify Proof + Output Parity + 5 CLOB Tamper Controls + Honest Re-Verify"]
    P_NULL --> VER
    P_BJ --> VER
```

## 2. Deterministic Flat-Slab CLOB Design

`clob-core::SlabBook` eliminates dynamic allocation, pointer chasing, and RV64M multiply/divide instructions by packing all state into fixed power-of-two arrays indexed purely with shifts and bitmasks:

```mermaid
flowchart LR
    WIRE["Wire Batch: BatchHeader (64 B) + OrderCmd[N] (32 B, offset = 64 + (i << 5))"]
    WIRE --> ID["IdSlot[2048] (8 B, mask & 0x7FF, shift-XOR hash)"]
    WIRE --> BMAP["Occupancy Bitmaps: bid_bitmap[4] / ask_bitmap[4] (256 bits, shift-only msb64/lsb64)"]
    BMAP --> LVL["PriceLevel[256] bids & asks (8 B, << 3: head, tail, count)"]
    LVL --> SLAB["OrderNode[1024] (32 B, << 5: doubly-linked FIFO queue + free_stack[1024])"]
    ID --> SLAB
    SLAB --> HASH["Pluggable BatchHasher (Keccak-256 / SHA-256 / BLAKE3 / Checked-Stores / Xkeccak)"]
    HASH --> OUT["BatchOutput (96 B): state_root (32 B) | fill_digest (32 B) | meta (32 B)"]
```

### Slab vs. `BTreeMap` Layout Comparison

| Property | `SlabBook` (`clob-core` default) | `BTreeBook` (`feature = "alloc"`) |
| --- | --- | --- |
| Heap allocations | `0` (`#![no_std]`) | Dynamic `BTreeMap` nodes + `VecDeque` buffers |
| Order storage | `[OrderNode; 1024]`, `32 B` stride (`i << 5`), 1-based handles (`0 = NONE`) | Heap `VecDeque<RestingOrder>` per active price level |
| Price indexing | `[PriceLevel; 256]`, `8 B` stride (`t << 3`), `[u64; 4]` bitmaps | `BTreeMap<u32, VecDeque<RestingOrder>>` |
| Order-ID lookup | `[IdSlot; 2048]`, `8 B` stride, linear probing with `(id ^ (id >> 11) ^ (id >> 5)) & 0x7FF` | `BTreeMap<u32, (Side, u32)>` |
| Best-price lookup | Shift-only `msb64` / `lsb64` over 4-word bitmaps (no `MUL` from `leading_zeros` / `trailing_zeros` lowering) | Tree rightmost / leftmost traversal |
| Initialization | Single zero-fill (`memset`) | Empty root pointers; allocates on demand |
| Default RV64M ops | `mul = 0`, `div_rem = 0` | `mul = 0`, `div_rem = 0` (when linked with `__wrap_memset`) |

Compile-time assertions in [`crates/clob-core/src/slab.rs`](../crates/clob-core/src/slab.rs) enforce `size_of::<OrderNode>() == 32`, `size_of::<PriceLevel>() == 8`, `size_of::<IdSlot>() == 8`, `NUM_TICKS == 256`, `MAX_ORDERS.is_power_of_two()` and `ID_TABLE_CAP.is_power_of_two()` (currently `MAX_ORDERS = 1024` and `ID_TABLE_CAP = 2048`).

## 3. Wire Format, Overflow Bounds & Self-Trade Prevention

### Binary Wire Layout ([`crates/clob-core/src/wire.rs`](../crates/clob-core/src/wire.rs))

- **`BatchHeader` (64 bytes, little-endian):** `magic ("CLOB", 4 B)`, `version (u16 = 1)`, `flags (u16; bit 0 = per-order commit)`, `base_tick (u32)`, `order_count (u32)`, `start_seq (u64)`, `fee_bps (u64)`, `prev_state_root ([u8; 32])`.
- **`OrderCmd` (32 bytes, little-endian, stride `1 << 5`):** `seq (u64)`, `order_id (u32)`, `trader_id (u32)`, `price_tick (u32)`, `kind (u8: 0=Limit, 1=Cancel)`, `side (u8: 0=Bid, 1=Ask)`, `stp (u8: 0=CancelIncoming, 1=CancelResting)`, `reserved (u8 = 0)`, `qty_lots (u64)`.
- **`FillRecord` (48 bytes, little-endian, hashed into `fill_digest`):** `seq (u64)`, `maker_order_id (u32)`, `taker_order_id (u32)`, `maker_trader_id (u32)`, `taker_trader_id (u32)`, `exec_price (u32)`, `pad (u32 = 0)`, `fill_qty (u64)`, `fee (u64)`.
- **`BatchOutput` (96 bytes = 3 × `[u8; 32]`):** `state_root [0..32]`, `fill_digest [32..64]`, `ending_seq [64..72]`, `fill_count [72..80]`, `reject_count [80..88]`, `total_fee [88..96]`.

### Arithmetic Bounds & Deterministic Rejection

| Constant / Rule | Value / Semantics | Rationale |
| --- | --- | --- |
| `MAX_ORDER_QTY` | `1 << 40` (`1,099,511,627,776` lots) | Prevents intermediate overflow under widening `fee-mul` |
| `MAX_PRICE_TICK` | `(1 << 20) - 1` (`1,048,575`) | Upper bound of valid price tick |
| `MAX_BASE_TICK` | `(1 << 20) - 256` (`1,048,320`) | Guarantees `base_tick + 0..=255 <= MAX_PRICE_TICK` (half-open offsets `0..256`) |
| `MAX_FEE_BPS` | `16_384` (`1 << 14`, 100% under `>> 14`) | Power-of-two denominator avoids `DIV`/`REM`; not decimal basis points |
| `compute_fill_fee` (`fee-mul`) | `(u128(qty) * u128(price) * u128(fee_bps)) >> 14` | Product `< 2^74` (zero `u128` overflow); shifted fee `< 2^60` (exact `u64`, zero `DIV`/`REM`); `total_fee` sums with `saturating_add` |
| Self-trade prevention | `CancelIncoming` (reject taker, keep maker) or `CancelResting` (pop maker, continue matching) | Deterministic `RejectReason::SelfTradePrevented` accounting |
| Invalid commands | Sequence gap, `order_id == 0 / u32::MAX`, `trader_id == 0`, nonzero `reserved`, out-of-range price/qty, duplicate ID, full book, unauthorized cancel | Increment `reject_count` without panicking; only malformed outer batch framing returns `DecodeError`, before any hashing or book mutation |

## 4. zkVM Compiler & ISA Engineering Notes

### 4.1 Zero-`MUL` `__wrap_memset` and Shift-Only Bit-Scan

`a16z/jolt@708e6a05` wraps `memcpy` and `memmove` (`-Clink-arg=--wrap=memcpy`, `-Clink-arg=--wrap=memmove`) with word-aligned RV64I routines, but leaves `memset` unwrapped. The `compiler-builtins` source of `mem::memset` splats the fill byte with shifts and ORs, yet LLVM lowers that splat in the prebuilt `riscv64imac-unknown-none-elf` library to a multiply, so each call of 16 bytes or more executes one `MULHU` by `0x1_0101_0100`:

```text
lui   a5, 0x10101      # a5 = 0x1010_1000
slli  a5, a5, 0x4
slli  a6, a1, 0x38     # fill byte in the top 8 bits
addi  a5, a5, 0x100    # a5 = 0x1_0101_0100
mulhu a5, a6, a5       # low 32 bits: byte repeated 4 times
slli  a6, a5, 0x20
or    a5, a6, a5       # full 64-bit splat
```

Without `Zbb`, LLVM also lowers `u64::trailing_zeros` to a De Bruijn `MUL` plus table lookup, and `u64::leading_zeros` to a bit smear plus SWAR popcount that ends in a `MUL` by `0x0101_0101_0101_0101`.

A guest with no multiplication of its own then still executes RV64M instructions. Linking the current `clob_slab` without `--wrap=memset` runs only 4 `MULHU` at `N = 64` and 5 at `N = 1,024`, and that is enough to activate `nullstar`'s M-lane (`ell = 8`). In the `fee-mul` ablation the M-lane adds `+13.6%–16.8%` proof bytes, `+17%–25%` verify latency, and `1.25×–5.06×` BitZ grinding latency sensitivity at `n = 17`. A 39-instruction RV64I shift/OR `__wrap_memset` in [`guests/clob-guest/src/lib.rs`](../guests/clob-guest/src/lib.rs) (linked with `-Clink-arg=--wrap=memset`) and shift-only `msb64`/`lsb64` remove every RV64M instruction (`mul = 0, div_rem = 0, ell = 0`) from all guests except `clob_slab_feemul`, which multiplies on purpose.

### 4.2 Single-Site `#[inline(never)]` Hash Dispatch (`r_pool` & `w_f`)

Inlining `jolt_inlines_keccak256::keccak256_absorb_permute` across multiple call sites duplicates its `3,043`-row static virtual-instruction template (`~3,131` active rows per executed call in `nullstar` full-program mode), inflating `nullstar`'s static ROM pool from `r_pool = 3,138` to `43,841` and pushing program width `w_f` from `14` to `16` (exceeding `nullstar`'s `w_f <= 15` full-program threshold and forcing committed-program mode). Routing all sponge absorptions through a single `#[inline(never)]` wrapper restores `r_pool = 3,138` and `w_f = 14` (`15` for `clob_btreemap`), keeping all 8 RV64IMAC guests inside full-program mode. The same single-site pattern is used for `JoltSha256Backend`, `JoltBlake3Backend`, and `NullstarCheckedKeccak256` (`0x0200200b`, `r_pool = 61`).

The SHA-256 and BLAKE3 inlines access their `[u32; N]` operands with `LD`/`SD`, which need 8-byte alignment, while a `u32` array only guarantees 4. The hashers are `#[repr(C, align(8))]`, so their calls reach the inline directly and the alignment check compiles away. A caller that passes operands aligned to 4 bytes goes through aligned stack copies to the same single inline site.

### 4.3 SDK-Free Pure RV64I + `Xkeccak` Guest (`a16z/binary-jolt`)

`a16z/binary-jolt@dc577ca4` under `DecodeMode::Strict` and `DescriptorPolicy::release()` rejects compressed (`C`), atomic (`A`), and CSR instructions emitted by standard `riscv64imac` Jolt ELFs, and defines its 1-cycle vectorized-port `KECCAKF_XOR` precompile at `opcode = 0x0b, funct3 = 1, funct7 = 0x61` (`x10 = state_ptr`, `x11 = block_ptr`) rather than Jolt's `funct7 = 0x01`.

[`guests/clob-binary-jolt-guest`](../guests/clob-binary-jolt-guest) builds `clob-core` directly as a `12,632 B` SDK-free `#![no_std]` binary (`-Zbuild-std=core`, `-C target-feature=-m,-zmmul,-a,-c,-zca,-zaamo,-zalrsc,-f,-d,-zicsr`, `--no-relax`, `--nmagic`) with pure RV64I alignment-safe `memset`/`memcpy`/`memmove`, reading `batch.raw` at `INPUT_START = 0x7FFE_0000`, writing 12 aligned `u64` words to `OUTPUT_START = 0x7FFF_0000`, and halting cleanly via `jolt.success` (`.insn i 0x5B, 3, x0, x0, 0`). Execution incurs `0` unaligned memory accesses and `0` RV64M instructions.

### 4.4 Host-Independent Guest ELFs

Guest builds are reproducible across hosts and checkout directories, which takes three measures beyond a pinned toolchain and `trim-paths`:

- Symbols are stripped, because v0 symbol names embed crate IDs, and Cargo derives those from the absolute path of any path dependency outside the workspace root. Upstream `a16z/jolt` keeps symbols so its ELF loader can inspect RISC-V `$d`/`$x` mapping symbols when data sits inside `.text`; stripping is safe for these guests because the `medium` code model places constant pools in `.rodata` and inline assembly uses `.insn` rather than `.word` (leaving zero `$d` symbols in `.text`).
- `.comment` is discarded, because it records the source path of the LLD build shipped with each host's toolchain.
- The build runs from a staged workspace that contains `clob-core`, so its path is hashed relative to the root. Otherwise the crate IDs still decide the order of generic functions, and `clob_btreemap` came out with one of two `.text` layouts depending on the checkout directory.

`verify-all.sh` compares every rebuilt ELF with [`scripts/guest-elf-manifest.tsv`](../scripts/guest-elf-manifest.tsv).

## 5. Verifier Tamper-Rejection Sanity Checks & Model Checks

All three prover harnesses (`jolt-runner`, `nullstar-runner`, `binary-jolt-runner`) run 5 CLOB-specific tamper checks against verified proofs, plus honest original re-verification. Each check flips one bit. Together they show that the verifier binds the public inputs, outputs and panic flag, and that it rejects a damaged proof. They say nothing about soundness error; [`docs/BENCHMARKS.md`](BENCHMARKS.md#security--assumption-classes) lists what upstream states about that.

For `nullstar`, tampered statements rebuild consistent `RamPublic` and `AdvicePublic` objects, so derived-input checks pass and the PIOP/PCS verifier itself has to reject the statement. For `corrupted_proof_byte`, `jolt-runner` records a `rejection_stage`: `deserialize` if the damaged bytes no longer decode, or `verifier` if they decode and the verifier refuses them. In the published runs all three hash paths decoded and failed at a sumcheck claim check.

| Control | Mutation | Expected | Verified Result (All 3 Provers) |
| --- | --- | --- | --- |
| `mutated_state_root` | Flip bit 0 of `outputs[0]` (`state_root`) | rejected | **rejected** |
| `mutated_fill_digest` | Flip bit 0 of `outputs[32]` (`fill_digest`) | rejected | **rejected** |
| `mutated_order_seq` | Flip bit 0 of order 0 `seq` in public inputs | rejected | **rejected** |
| `corrupted_proof_byte` | Flip bit 0 at midpoint of serialized proof | rejected | **rejected** |
| `flipped_panic_flag` | Invert `panic` flag (`false -> true`) | rejected | **rejected** |
| `corrupted_trusted_advice_ct` | Flip bit 0 at midpoint of `C_T` (`nullstar` committed+trusted) | rejected | **rejected** (`C_T's digest differs`) |
| `public_verify_refusal` | Call public `e2e::verify` on `nullstar` proof | refused | **refused** (`kind 1 is not admitted`) |
| `honest_original_reverify` | Re-verify unmodified proof & statement | accepted | **accepted** |

Independent `clob-ref` unit tests additionally verify omitted-order detection (sequence gap and dense renumbering both alter `ending_seq` and `state_root`), STP `CancelIncoming` / `CancelResting`, out-of-range quantity/tick/fee rejection, unauthorized cancel rejection, and high-notional `u128` fee-mul boundary parity (`qty = 2^40, tick = 10_000 / 2^20 - 1, fee_bps = 16_384`).
