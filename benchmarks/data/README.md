# Raw Benchmark Logs

One JSON object per line, one line per fresh OS process, exactly as printed by the prover runners plus three labels (`experiment`, `condition`, `iteration`). Every published median, range and ratio in [`docs/BENCHMARKS.md`](../../docs/BENCHMARKS.md) derives from these 422 fresh processes (349 measured, 71 warmup, 2 check).

| File | Campaign | Rows | Condition groups | Used in `docs/BENCHMARKS.md` |
| --- | --- | ---: | ---: | --- |
| [`nullstar_campaign_a.jsonl`](nullstar_campaign_a.jsonl) | A | 224 | 39 | §5, `nullstar` rows of §6 |
| [`jolt_dory_benchmarks.jsonl`](jolt_dory_benchmarks.jsonl) | B | 66 | 12 | §3, §4.2, `a16z/jolt` row of §6 |
| [`binary_jolt_benchmarks.jsonl`](binary_jolt_benchmarks.jsonl) | B | 42 | 7 | §3, `a16z/binary-jolt` row of §6 |
| [`nullstar_hash_ablation.jsonl`](nullstar_hash_ablation.jsonl) | B | 90 | 15 | §3, §4.1 |

The campaigns ran at different times on the same host with different guest ELF builds. Compare timings inside one `experiment`, not across files.

## Fields

| Field | Meaning |
| --- | --- |
| `experiment`, `condition` | Table block and compared variant. Campaign A names carry an `ablationN_` prefix that `scripts/run-nullstar-benchmarks.sh` no longer uses. |
| `iteration` | `warmup` (excluded from medians), `rep1`..`rep5` (`rep1`..`rep3` for the `a16z/jolt` thread sweep), or `check` (tamper-control runs) |
| `guest`, `fixture`, `elf_len`, `elf_sha256` | Guest binary and synthetic input batch |
| `guest_steps`, `active_rows`, `padded_rows`, `n` | Executed guest instructions, trace rows, padded trace length `2^n` (`a16z/jolt` rows omit `guest_steps`) |
| `mul`, `div_rem`, `ell`, `lp`, `w_f` | `nullstar` executed RV64M counts, M-table widths and program width |
| `trace_ms`, `trace_adapt_ms`, `keccak_discovery_ms` | Work before witness generation: `a16z/jolt` trace, `a16z/binary-jolt` trace, `nullstar` Keccak call discovery |
| `preprocess_ms`, `witness_ms`, `prove_ms`, `verify_ms` | Separately timed stages in milliseconds |
| `proof_bytes`, `proof_sha256`, `peak_rss_bytes` | Serialized proof size, its digest, and `getrusage` high-water RSS before tamper controls run |
| `outputs_match_native`, `outputs_match_tracer`, `steps_match_tracer` | Parity with the native matcher and the reference tracer; `null` means not checked |
| `negatives`, `negatives_all_passed` | Tamper-control results when that process ran them, otherwise `null` |

## Recomputing Medians

```bash
jq -s -r '
  def median: sort | if length % 2 == 1 then .[(length - 1) / 2]
                     else (.[length / 2 - 1] + .[length / 2]) / 2 end;
  map(select(.iteration != "warmup" and .iteration != "check"))
  | group_by([.experiment, .condition])[]
  | [.[0].experiment, .[0].condition, length, (map(.prove_ms) | median)]
  | @tsv' benchmarks/data/binary_jolt_benchmarks.jsonl
```
