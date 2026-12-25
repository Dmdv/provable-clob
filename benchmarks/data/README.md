# Raw Benchmark Logs

One JSON object per line, one line per fresh OS process, as printed by the prover runners plus labels added by the benchmark scripts. Every published median, range and ratio in [`docs/BENCHMARKS.md`](../../docs/BENCHMARKS.md) derives from these 577 fresh processes: 422 in campaigns A and B (349 measured, 71 warmup, 2 check) and 155 in campaign C (111 measured, 37 warmup, 5 plan, 2 check).

| File | Campaign | Rows | Condition groups | Used in `docs/BENCHMARKS.md` |
| --- | --- | ---: | ---: | --- |
| [`campaign-c-jolt-akita.jsonl`](campaign-c-jolt-akita.jsonl) | C | 36 | 9 | §3 |
| [`campaign-c-nullstar-akita.jsonl`](campaign-c-nullstar-akita.jsonl) | C | 41 | 9 | §3 |
| [`campaign-c-matched-headline.jsonl`](campaign-c-matched-headline.jsonl) | C | 48 | 12 | §3 |
| [`campaign-c-t16-headline.jsonl`](campaign-c-t16-headline.jsonl) | C | 28 | 7 | §3.1, §3.8 |
| [`campaign-c-negatives.jsonl`](campaign-c-negatives.jsonl) | C | 2 | 2 | §3.6 |
| [`nullstar_campaign_a.jsonl`](nullstar_campaign_a.jsonl) | A | 224 | 39 | §6, `nullstar` rows of §7 |
| [`jolt_dory_benchmarks.jsonl`](jolt_dory_benchmarks.jsonl) | B | 66 | 12 | §4, §5.2, `a16z/jolt` row of §7 |
| [`binary_jolt_benchmarks.jsonl`](binary_jolt_benchmarks.jsonl) | B | 42 | 7 | §4, `a16z/binary-jolt` row of §7 |
| [`nullstar_hash_ablation.jsonl`](nullstar_hash_ablation.jsonl) | B | 90 | 15 | §4, §5.1 |

The campaigns ran at different times on the same host with different guest ELF builds. Compare timings inside one `experiment`, not across campaigns.

**Guest ELFs.** Every campaign C row was measured on an ELF listed in [`scripts/guest-elf-manifest.tsv`](../../scripts/guest-elf-manifest.tsv), so its `elf_sha256` can be rebuilt from this revision. Campaigns A and B used earlier builds with other digests.

**Campaign C files.** The rows of `headline_N64`, `headline_N256` and `headline_N1024` (32 threads) are spread over three files by stack, but the processes ran interleaved: all 7 conditions once per iteration. Join them on `experiment` and `iteration`. `headline_N1024_T16` (16 threads) is a separate block in a file of its own. In `campaign-c-nullstar-akita.jsonl` the last 12 rows are the thread sweep `nullstar_akita_threads_N256`.

**Order of measurement.** `headline_N1024_T16`, `nullstar_akita_threads_N256` and the `a16z/jolt` Akita row of `campaign-c-negatives.jsonl` were measured after the other campaign C rows, on the same guest ELFs, prover pins and host. Proof digests of statements that occur in both parts are identical.

## Fields

| Field | Meaning |
| --- | --- |
| `experiment`, `condition` | Table block and compared variant. Campaign A names carry an `ablationN_` prefix that `scripts/run-nullstar-benchmarks.sh` no longer uses. |
| `iteration` | `warmup` (excluded from medians), `rep1`..`rep5` (`rep1`..`rep3` for the `a16z/jolt` Dory thread sweep and all of campaign C), `check` (tamper-control runs), or `plan` (first `nullstar` Akita process per trace size, which plans the schedule; five ran at once, outside the idle gate, and are excluded from medians) |
| `guest`, `fixture`, `elf_len`, `elf_sha256` | Guest binary and synthetic input batch |
| `guest_steps`, `active_rows`, `padded_rows`, `n` | Executed guest instructions, trace rows, padded trace length `2^n` (`a16z/jolt` Dory rows omit `guest_steps`) |
| `mul`, `div_rem`, `ell`, `lp`, `w_f` | `nullstar` executed RV64M counts, M-table widths and program width |
| `trace_ms`, `trace_adapt_ms`, `keccak_discovery_ms` | Work before witness generation: `a16z/jolt` trace, `a16z/binary-jolt` trace, `nullstar` Keccak call discovery |
| `preprocess_ms`, `witness_ms`, `prove_ms`, `verify_ms` | Separately timed stages in milliseconds |
| `proof_bytes`, `proof_sha256`, `peak_rss_bytes` | Serialized proof size, its digest, and `getrusage` high-water RSS before tamper controls run |
| `verified`, `native_parity`, `order_count`, `threads` | Campaign C, same names for all runners. `native_parity` repeats `outputs_match_native`. A runner prints a row only after its verifier accepted the proof, which `verified` records. |
| `host_idle_before_pct`, `host_idle_after_pct` | Campaign C: idle share of the host CPU in the second before and after the process. Processes with either value below 70 were repeated and are not in the log. |
| `total_e2e_ms` | `a16z/jolt` Akita: `trace_ms + witness_ms + prove_ms + verify_ms`; excludes `preprocess_ms` |
| `chunk_profile`, `trace_chunk_profile` | `a16z/jolt` Akita: geometry (chunks x levels) of the dense auxiliary catalogs and of the one-hot trace commitment |
| `prover_key_ms`, `keys_ms`, `catalog_cache` | `nullstar`: key derivation. For Akita, `catalog_cache` tells whether the schedule was `planned` in this process or read from the planner cache (`hit`). |
| `outputs_match_native`, `outputs_match_tracer`, `steps_match_tracer` | Parity with the native matcher and the reference tracer; `null` means not checked |
| `negatives`, `negatives_all_passed` | Tamper-control results when that process ran them, otherwise `null` |

## Recomputing Medians

```bash
jq -s -r '
  def median: sort | if length % 2 == 1 then .[(length - 1) / 2]
                     else (.[length / 2 - 1] + .[length / 2]) / 2 end;
  map(select(.iteration | startswith("rep")))
  | group_by([.experiment, .condition])[]
  | [.[0].experiment, .[0].condition, length, (map(.prove_ms) | median)]
  | @tsv' benchmarks/data/binary_jolt_benchmarks.jsonl
```
