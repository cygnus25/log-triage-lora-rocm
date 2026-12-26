---
language:
  - en
license: apache-2.0
tags:
  - cybersecurity
  - soc-log-triage
  - lora
  - rocm
  - amd-mi300x
  - windows-evtx
  - sysmon
base_model: Qwen/Qwen2.5-7B-Instruct
datasets:
  - logpai/loghub
  - OTRF/Security-Datasets
  - NextronSystems/evtx-baseline
  - sbousseaden/EVTX-ATTACK-SAMPLES
---

# Model Card: `log-triage-lora-rocm` (`Qwen2.5-7B-Instruct` `bfloat16` LoRA)

## Model Summary
Prompt-masked native `bfloat16` LoRA adapters (`r=16`, `alpha=32`, `40.4M` trainable parameters) fine-tuned on `Qwen/Qwen2.5-7B-Instruct` using **1x AMD Instinct MI300X (`191.7 GB` HBM3, `ROCm 10.2`)** for structured JSON SOC log triage and MITRE ATT&CK tagging across real public Windows and Linux telemetry.

- **Base model & license:** `Qwen/Qwen2.5-7B-Instruct` (Apache 2.0)
- **Software stack:** `rocm/pytorch:latest` (`torch 2.15.0+rocm10.2.0`, `transformers 5.27.1`, `peft 0.22.0`)
- **Training cost:** `v3.1` (`124.7s` / `$0.069`), `v3.2` (`134.6s` / `$0.0744`) at `$1.99/GPU/hr`

## Intended Use & Out-of-Scope Use
- **Intended use:** Research on shortcut-leak auditing, cross-dataset generalization, and low-cost `bfloat16` LoRA fine-tuning on real security telemetry.
- **Out-of-scope use:** Do not deploy as an autonomous Tier-1 alert blocker on live enterprise SIEM traffic. All training/evaluation datasets come from public lab hosts rather than corporate production telemetry, and registry EventID generalization remains weak.

## Shortcut-Leak Audit & Data Provenance (`v1 -> v3.2`)
1. **v1 (leaky, retired):** Included a `Source:` header that leaked the ground-truth label (`100.0%` MITRE exact).
2. **v2 (format shortcut, retired):** Removed `Source:` and split `OTRF` by `.zip` (`99.7%` F1 on mixed data), but flagged **`350/350` benign Win2022 AD Sysmon logs as malicious (`100.0%` FPR)** because all Windows logs in v2 training were malicious.
3. **v3 (host-OS-disjoint benign + scrubbing):** Added `NextronSystems/evtx-baseline` `v0.8.5` (`win10_client` train -> `win2022_ad` eval), dropped `Hostname`/`Computer`/`User`/`Domain`/`UtcTime`, scrubbed lab host/domain strings (`theshire.local`, `mordordc`, `workstation*`), and globally deduplicated `OTRF` `.zip` archives. Cut Win2022 FPR `100.0% -> 7.71%`.
4. **v3.1 (strict 4-way EventID match):** Scanned `Sysmon`, `Security.evtx`, and `PowerShell%4Operational.evtx` and restricted evaluation to the exact EventIDs present in all 4 buckets (`{1, 10, 11, 12, 13, 4688}`).
5. **v3.2 (multi-dataset):** Added a disjoint 50% `.evtx` file split of `EVTX-ATTACK-SAMPLES` (`1,071` training rows) to test whether source diversity improved cross-dataset recall.

## Quantitative Evaluation Summary (`100.0%` Valid JSON Across All Slices)

| Adapter Version | Test Slice | `n` | Acc | F1 | Precision | Recall | FPR | MITRE Exact |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `base-7b` (zero-shot) | `windows_eid_strict` | 704 | `77.1%` | `4.7%` | `80.0%` | `2.4%` | `0.19%` | `0.0%` |
| `v3.1-eid-strict-lora-7b` | `windows_eid_strict` | 704 | **`95.3%`** | **`89.6%`** | **`92.8%`** | `86.6%` | **`2.04%`** | `24.4%` |
| `v3.1-eid-strict-lora-7b` | `windows_ood_eid_strict` | 633 | `89.7%` | `54.5%` | `78.0%` | `41.9%` | **`2.04%`** | `8.6%` |
| `v3.1-eid-strict-lora-7b` | `combined_strict` (+Linux SSH) | 840 | **`96.1%`** | **`91.2%`** | `93.9%` | `88.5%` | **`1.70%`** | `35.4%` |
| `v3.2-multidataset-lora-7b` | `windows_otrf_eval` | 704 | `92.8%` | `85.6%` | `79.6%` | **`92.7%`** | `7.22%` | `34.8%` |
| `v3.2-multidataset-lora-7b` | `windows_evtx_holdout` | 638 | `89.5%` | **`68.2%`** | `63.7%` | **`73.5%`** | `7.59%` | **`46.9%`** |
| `v3.2-multidataset-lora-7b` | `linux_ssh` | 136 | `100.0%` | `100.0%` | `100.0%` | `100.0%` | `0.00%` | `100.0%` |

## Known Limitations & Trade-Offs
- **Registry EventID gap:** Process access (`EID 10`) and process creation (`EID 1`) transfer well across datasets (`78.8%` and `87.5%` EVTX holdout F1 in `v3.2`), whereas registry events remain weak (`EID 12`: `0.0%` F1, `0/5` TP; `EID 13`: `40.0%` F1).
- **Recall vs. FPR trade-off:** Adding `EVTX-ATTACK-SAMPLES` in `v3.2` raised EVTX holdout F1 by `+13.7` pp and MITRE exact by `+38.3` pp, but raised clean Win2022 AD FPR from `2.04%` (`v3.1`) to `7.59%` (`v3.2`, concentrated in `EID 12/13`).
- **Lab corpus scope:** Public datasets do not reflect organization-specific software, EDR exclusions, or multi-event alert correlation.
