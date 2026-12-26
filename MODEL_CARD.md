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
  - ml-bom
base_model: Qwen/Qwen2.5-7B-Instruct
datasets:
  - logpai/loghub
  - OTRF/Security-Datasets
  - NextronSystems/evtx-baseline
  - sbousseaden/EVTX-ATTACK-SAMPLES
---

# Model Card: `log-triage-lora-rocm` (`Qwen2.5-7B-Instruct` `bfloat16` LoRA)

## 1. Model & Base-Checkpoint Inheritance
Prompt-masked native `bfloat16` LoRA adapters (`r=16`, `alpha=32`, `40.4M` trainable parameters) fine-tuned on `Qwen/Qwen2.5-7B-Instruct` using **1x AMD Instinct MI300X (`191.7 GB` HBM3, `ROCm 10.2`)** for structured JSON SOC log triage and MITRE ATT&CK tagging across real public Windows and Linux telemetry.

- **Base checkpoint & licence:** `Qwen/Qwen2.5-7B-Instruct` ([Apache 2.0](https://huggingface.co/Qwen/Qwen2.5-7B-Instruct/blob/main/LICENSE))
- **Weight serialization & compression:** Adapters stored in **`safetensors`** (`~160 MB`, native `bfloat16`; **no pruning, no quantization**, no `.pkl` pickle files).
- **Inheritance risk disclosure:** LoRA modifies only `40.4M` adapter parameters; upstream pre-training biases, memorized knowledge, and potential safety/prompt-injection shifts from domain specialization remain inherited from `Qwen2.5-7B-Instruct`.
- **Software stack & compute:** `rocm/pytorch:latest` (`torch 2.15.0+rocm10.2.0`, `transformers 5.27.1`, `peft 0.22.0`). Training cost at `$1.99/GPU/hr`: `v3.1` `124.7s` (`$0.069`), `v3.2` `134.6s` (`$0.0744`).

## 2. ML-BOM, Data Provenance & PII / Host Scrubbing
All datasets are public security corpora collected on Linux (`2026-12-22` to `2026-12-25`); zero web scraping, zero synthetic logs, and zero corporate SIEM data:

| Dataset | Role & Split | Collection / Version | Upstream Licence | Modifications & Scrubbing |
| :--- | :--- | :--- | :--- | :--- |
| [logpai/loghub](https://github.com/logpai/loghub) | Real `OpenSSH_2k.log` (`T1110` + benign) | Cloned `2026-12-22` | [MIT](https://github.com/logpai/loghub/blob/master/LICENSE.md) | Stratified train/eval split |
| [OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets) | Windows attack events (split strictly by `.zip`) | Cloned `2026-12-22` | [GPL-3.0](https://github.com/OTRF/Security-Datasets/blob/master/LICENSE) | Globally deduplicated by `.zip`; stripped `Source:` header |
| [NextronSystems/evtx-baseline](https://github.com/NextronSystems/evtx-baseline) | Host-OS-disjoint benign (`win10_client` train -> `win2022_ad` eval) | Release `v0.8.5` | [MIT](https://github.com/NextronSystems/evtx-baseline/blob/main/LICENSE) | Scanned `Sysmon`, `Security.evtx`, `PowerShell%4Operational.evtx`; matched to 4-way EventID intersection `{1, 10, 11, 12, 13, 4688}` |
| [sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | OOD eval in `v3.1`; 50/50 `.evtx` file-disjoint train/holdout in `v3.2` | Cloned `2026-12-22` | [MIT](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES/blob/master/LICENSE) | Strictly file-disjoint split (`0` overlapping `.evtx` files) |

- **PII & identifier scrubbing:** Dropped `Hostname`, `Computer`, `User`, `Domain`, and `UtcTime` fields before serialization and scrubbed lab domain/host strings (`theshire.local`, `mordordc`, `workstation*`) so the adapter cannot memorize host identities or usernames.

## 3. Intended Use & Out-of-Scope Use
- **Intended use:** Research on shortcut-leak auditing, cross-dataset generalization, and low-cost `bfloat16` LoRA fine-tuning on real security telemetry.
- **Out-of-scope use:** Do not deploy as an autonomous Tier-1 alert blocker on live enterprise SIEM traffic. Public lab telemetry does not represent production endpoint baselines, and registry EventID generalization remains weak.

## 4. Shortcut-Leak Audit History (`v1 -> v3.2`)
1. **v1 (leaky, retired):** Included a `Source:` header that leaked ground truth (`100.0%` MITRE exact).
2. **v2 (format shortcut, retired):** Removed `Source:` and split `OTRF` by `.zip` (`99.7%` F1 on mixed data), but flagged **`350/350` benign Win2022 AD Sysmon logs as malicious (`100.0%` FPR)** because all Windows logs in v2 training were malicious.
3. **v3 (host-OS-disjoint benign + scrubbing):** Cut Win2022 FPR `100.0% -> 7.71%` (`85.7%` F1).
4. **v3.1 (strict 4-way EventID match):** Restricted eval to shared `{1, 10, 11, 12, 13, 4688}`, hitting `89.6%` F1 / `2.04%` FPR (`91.2%` combined).
5. **v3.2 (multi-dataset):** Added disjoint `EVTX-ATTACK-SAMPLES` training split (`1,071` rows), lifting EVTX holdout F1 `54.5% -> 68.2%` and MITRE exact `8.6% -> 46.9%`.

## 5. Quantitative Evaluation (`100.0%` Valid JSON Across All Slices)

| Adapter Version | Test Slice | `n` | Acc | F1 | Precision | Recall | FPR | MITRE Exact |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `base-7b` (zero-shot) | `windows_eid_strict` | 704 | `77.1%` | `4.7%` | `80.0%` | `2.4%` | `0.19%` | `0.0%` |
| `v3.1-eid-strict-lora-7b` | `windows_eid_strict` | 704 | **`95.3%`** | **`89.6%`** | **`92.8%`** | `86.6%` | **`2.04%`** | `24.4%` |
| `v3.1-eid-strict-lora-7b` | `windows_ood_eid_strict` | 633 | `89.7%` | `54.5%` | `78.0%` | `41.9%` | **`2.04%`** | `8.6%` |
| `v3.1-eid-strict-lora-7b` | `combined_strict` (+Linux SSH) | 840 | **`96.1%`** | **`91.2%`** | `93.9%` | `88.5%` | **`1.70%`** | `35.4%` |
| `v3.2-multidataset-lora-7b` | `windows_otrf_eval` | 704 | `92.8%` | `85.6%` | `79.6%` | **`92.7%`** | `7.22%` | `34.8%` |
| `v3.2-multidataset-lora-7b` | `windows_evtx_holdout` | 638 | `89.5%` | **`68.2%`** | `63.7%` | **`73.5%`** | `7.59%` | **`46.9%`** |
| `v3.2-multidataset-lora-7b` | `linux_ssh` | 136 | `100.0%` | `100.0%` | `100.0%` | `100.0%` | `0.00%` | `100.0%` |

## 6. Bias Assessment & Known Limitations
- **EventID & OS skew:** Evaluation covers only 6 Windows EventIDs (`{1, 10, 11, 12, 13, 4688}`) and `OpenSSH_2k.log` (`T1110`); other channels (PowerShell `4104`, SMB `5140/5145`, network `5156`, Linux auditd, cloud logs) are unrepresented in the strict split.
- **Registry EventID gap:** Process creation (`EID 1`: `87.5%` holdout F1) and process access (`EID 10`: `78.8%`) transfer cleanly across datasets, whereas registry events remain weak (`EID 12`: `0.0%` F1, `0/5` TP; `EID 13`: `40.0%` F1).
- **Recall vs. FPR trade-off:** Broadening training diversity in `v3.2` lifted EVTX holdout F1 by `+13.7` pp and MITRE exact by `+38.3` pp, but raised clean Win2022 AD FPR from `2.04%` (`v3.1`) to `7.59%` (`v3.2`, concentrated in `EID 12/13`).

## 7. Licence
Pipeline code and adapters are released under [Apache 2.0](https://www.apache.org/licenses/LICENSE-2.0) (matching `Qwen/Qwen2.5-7B-Instruct`; consult dataset licences in Section 2).
