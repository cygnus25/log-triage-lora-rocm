# Real-Data SOC Log Triage LoRA Pipeline (AMD MI300X / ROCm)

Native `bfloat16` LoRA fine-tuning for **`Qwen/Qwen2.5-7B-Instruct`** on real public telemetry ([LogPAI Loghub](https://github.com/logpai/loghub), [OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets), [NextronSystems/evtx-baseline](https://github.com/NextronSystems/evtx-baseline) `v0.8.5`, and [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)) on AMD Instinct MI300X (`ROCm 10.2`, `192 GB` HBM3). See [MODEL_CARD.md](MODEL_CARD.md) for full adapter specifications, data provenance, and limitations.

![SOC Log Triage LoRA shortcut-leak audit v1 to v3.2](assets/lora-leak-audit-v1-v32.jpg)

> [!WARNING]
> **Four-stage shortcut-leak audit (v1 -> v2 -> v3 -> v3.1).**
> - **v1** included a `Source:` header that leaked the label (`100.0%` MITRE exact).
> - **v2** removed `Source:` and split `OTRF` by `.zip` (`99.7%` F1 / `0.8%` FPR / `39.4%` MITRE), **but** when tested on real benign Windows 2022 AD Sysmon logs in v3, it flagged **`350/350` benign Windows events as malicious (`100.0%` FPR, `0` TN)** — proving v2's `99.7%` F1 was a **Windows-vs-Linux format shortcut**.
> - **v3** added host-OS-disjoint benign Windows telemetry (`win10_client` train -> `win2022_ad` eval), scrubbed host/domain fields (`Hostname`, `Computer`, `User`, `Domain`, `UtcTime`, `theshire.local`, `mordordc`, `workstation*`), and dropped Windows FPR **`100.0% -> 7.71%`** (`13x` reduction; `85.7%` F1).
> - **v3.1** explicitly scanned `Sysmon`, `Security.evtx`, and `PowerShell%4Operational.evtx`, restricted evaluation strictly to EventIDs present in **all 4 buckets** (`{1, 10, 11, 12, 13, 4688}`), and pushed `windows_eid_strict` to **`95.3%` Acc / `89.6%` F1 / `2.04%` FPR** (`windows_ood_eid_strict`: **`89.7%` Acc / `54.5%` F1 / `2.04%` FPR**; `combined_strict`: **`96.1%` Acc / `91.2%` F1 / `1.70%` FPR**).

## v3.1 Strict EventID-Matched Results (All 4 Shortcuts Eliminated)

Raw output: [results/v3_1_eid_strict.json](results/v3_1_eid_strict.json). Shared EventIDs present in all 4 buckets (Win10 train benign, Win2022 AD eval benign, OTRF train, OTRF eval): **`{1, 10, 11, 12, 13, 4688}`** (`13` non-shared `OTRF` eval rows dropped; `v3.1` LoRA train: `124.7s / $0.069`).

| Variant | Test Slice | `n` | Acc | F1 | Precision | Recall | FPR | MITRE Exact | TP / FP / FN / TN |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `base-7b` | `windows_eid_strict` | 704 | 77.1% | 4.7% | 80.0% | 2.4% | 0.19% | 0.0% | `4 / 1 / 160 / 539` |
| **`v3.1-eid-strict-lora-7b`** | **`windows_eid_strict`** | **704** | **95.3%** | **89.6%** | **92.8%** | **86.6%** | **2.04%** | **24.4%** | **`142 / 11 / 22 / 529`** |
| `base-7b` | `windows_ood_eid_strict` | 633 | 87.5% | 27.5% | 93.8% | 16.1% | 0.19% | 5.4% | `15 / 1 / 78 / 539` |
| **`v3.1-eid-strict-lora-7b`** | **`windows_ood_eid_strict`** | **633** | **89.7%** | **54.5%** | **78.0%** | **41.9%** | **2.04%** | **8.6%** | **`39 / 11 / 54 / 529`** |
| **`v3.1-eid-strict-lora-7b`** | **`linux_ssh`** | **136** | **100.0%** | **100.0%** | **100.0%** | **100.0%** | **0.00%** | **100.0%** | **`28 / 0 / 0 / 108`** |
| `base-7b` | `combined_strict` | 840 | 77.6% | 5.1% | 83.3% | 2.6% | 0.15% | 0.0% | `5 / 1 / 187 / 647` |
| **`v3.1-eid-strict-lora-7b`** | **`combined_strict`** | **840** | **96.1%** | **91.2%** | **93.9%** | **88.5%** | **1.70%** | **35.4%** | **`170 / 11 / 22 / 637`** |

### Per-EventID Breakdown (`v3.1-eid-strict-lora-7b`)

| EventID | ID `n` | ID F1 | ID FPR | ID TP / FP | OOD `n` | OOD F1 | OOD FPR | OOD TP / FP |
| :--- | ---: | ---: | ---: | :--- | ---: | ---: | ---: | :--- |
| `1` (Sysmon Proc Create) | 94 | 57.1% | 1.11% | `2 / 1` | 139 | 59.2% | 1.11% | `21 / 1` |
| `10` (Process Access) | 134 | 85.0% | 2.22% | `34 / 2` | 104 | **76.9%** | 2.22% | `10 / 2` |
| `11` (File Create) | 102 | 66.7% | 0.00% | `6 / 0` | 100 | 46.2% | 0.00% | `3 / 0` |
| `12` (Registry Create/Del) | 140 | **96.1%** | 3.33% | `49 / 3` | 92 | 33.3% | 3.33% | `1 / 3` |
| `13` (Registry Value Set) | 134 | **95.7%** | 4.44% | `44 / 4` | 108 | 30.8% | 4.44% | `4 / 4` |
| `4688` (Security Proc Create) | 100 | **77.8%** | 1.11% | `7 / 1` | 90 | n/a (0 atk) | 1.11% | `0 / 1` |

## v3.2 Multi-Dataset LoRA (`OTRF` + File-Split `EVTX-ATTACK-SAMPLES` + Tactic MITRE)

Raw output: [results/v3_2_multidataset.json](results/v3_2_multidataset.json) ([run_v3_2_multidataset.py](run_v3_2_multidataset.py)). Trains on `1,071` rows combining `OTRF` and a disjoint 50% `.evtx` file split of `EVTX-ATTACK-SAMPLES` (`train_loss = 0.0672`, `134.6s / $0.0744`, eval `162.5s`), evaluated on the same shared EventIDs `{1, 10, 11, 12, 13, 4688}`.

| Test Slice | `n` | Acc | F1 | Precision | Recall | FPR | MITRE Exact | MITRE Tactic | TP / FP / FN / TN |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `windows_otrf_eval` | 704 | 92.8% | 85.6% | 79.6% | **92.7%** | 7.22% | **34.8%** | 34.8% | `152 / 39 / 12 / 501` |
| **`windows_evtx_holdout`** | **638** | **89.5%** | **`68.2%`** | `63.7%` | **`73.5%`** | `7.59%` | **`46.9%`** | **46.9%** | **`72 / 41 / 26 / 499`** |
| **`linux_ssh`** | **136** | **100.0%** | **100.0%** | **100.0%** | **100.0%** | **0.00%** | **100.0%** | **100.0%** | **`28 / 0 / 0 / 108`** |

### Per-EventID Breakdown (`v3.2`, ID vs. `EVTX-ATTACK-SAMPLES` Holdout)

| EventID | OTRF `n` | OTRF F1 | OTRF FPR | OTRF TP / FP | EVTX Holdout `n` | EVTX F1 | EVTX FPR | EVTX TP / FP |
| :--- | ---: | ---: | ---: | :--- | ---: | ---: | ---: | :--- |
| `1` (Sysmon Proc Create) | 94 | 46.2% | 6.67% | `3 / 6` | 138 | **`87.5%`** | 6.67% | `42 / 6` |
| `10` (Process Access) | 134 | **90.3%** | 7.78% | `42 / 7` | 103 | **78.8%** | 7.78% | `13 / 7` |
| `11` (File Create) | 102 | 73.7% | 0.00% | `7 / 0` | 112 | **68.6%** | 1.11% | `12 / 1` |
| `12` (Registry Create/Del) | 140 | 86.0% | 16.67% | `49 / 15` | 95 | **`0.0%`** | 17.78% | `0 / 16` |
| `13` (Registry Value Set) | 134 | 88.7% | 11.11% | `43 / 10` | 100 | `40.0%` | 11.11% | `5 / 10` |
| `4688` (Security Proc Create) | 100 | 84.2% | 1.11% | `8 / 1` | 90 | n/a (0 atk) | 1.11% | `0 / 1` |

**v3.2 Takeaways (vs. v3.1):**
- Adding disjoint `EVTX-ATTACK-SAMPLES` training data lifted holdout `EVTX` F1 **`54.5% -> 68.2%`** (`+13.7 pp`, recall **`41.9% -> 73.5%`**), `MITRE Exact` **`8.6% -> 46.9%`** (`+38.3 pp`), and `EID 1` holdout F1 **`59.2% -> 87.5%`**, `EID 11` **`46.2% -> 68.6%`**.
- **Trade-off:** Broadening attack diversity raised benign FPR **`2.04% -> 7.22%` / `7.59%`** (`11 -> 39 / 41` FPs, concentrated in `EID 12/13` registry events at `11.1-17.8%` FPR).
- **Remaining gap:** `EID 12` holdout still scored `0/5` TP (`0.0%` F1) and `EID 13` only `5/10` TP (`40.0%` F1); registry events remain the weakest cross-dataset EventIDs.

## v3 Causal Ablation Results (Host-Scrubbed, Host-OS-Disjoint, `r=16`, `alpha=32`, `3` epochs, `$1.99/hr`)

Raw output: [results/v3_windows_controlled.json](results/v3_windows_controlled.json). Total v3 job wall time: `1,115s` (`$0.62`; LoRA train: `67.7s / $0.037` v2, `111.0s / $0.061` v3).

| Variant | Test Slice | `n` | Acc | F1 | Precision | Recall | FPR | MITRE Exact | TP / FP / FN / TN |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `base-7b` | `windows_controlled` | 527 | 67.4% | 5.5% | 100.0% | 2.8% | 0.00% | 0.0% | `5 / 0 / 172 / 350` |
| `v2-linux-benign-lora-7b` | `windows_controlled` | 527 | 32.8% | 49.4% | 33.1% | 97.7% | **100.00%** | 25.4% | `173 / 350 / 4 / 0` |
| **`v3-win-controlled-lora-7b`** | **`windows_controlled`** | **527** | **90.3%** | **85.7%** | **85.0%** | **86.4%** | **7.71%** | **32.8%** | **`153 / 27 / 24 / 323`** |
| `base-7b` | `windows_ood_evtx` | 424 | 85.1% | 25.9% | 100.0% | 14.9% | 0.00% | 2.7% | `11 / 0 / 63 / 350` |
| `v2-linux-benign-lora-7b` | `windows_ood_evtx` | 424 | 17.5% | 29.7% | 17.5% | 100.0% | **100.00%** | 17.6% | `74 / 350 / 0 / 0` |
| **`v3-win-controlled-lora-7b`** | **`windows_ood_evtx`** | **424** | **83.3%** | **45.0%** | **52.7%** | **39.2%** | **7.43%** | **5.4%** | **`29 / 26 / 45 / 324`** |
| `base-7b` | `linux_ssh` | 136 | 79.4% | 0.0% | 0.0% | 0.0% | 0.00% | 0.0% | `0 / 0 / 28 / 108` |
| `v2-linux-benign-lora-7b` | `linux_ssh` | 136 | 99.3% | 98.2% | 96.6% | 100.0% | 0.93% | 100.0% | `28 / 1 / 0 / 107` |
| **`v3-win-controlled-lora-7b`** | **`linux_ssh`** | **136** | **100.0%** | **100.0%** | **100.0%** | **100.0%** | **0.00%** | **100.0%** | **`28 / 0 / 0 / 108`** |
| `base-7b` | `combined` | 663 | 69.8% | 4.8% | 100.0% | 2.4% | 0.00% | 0.0% | `5 / 0 / 200 / 458` |
| `v2-linux-benign-lora-7b` | `combined` | 663 | 46.5% | 53.1% | 36.4% | 98.0% | 76.64% | 35.6% | `201 / 351 / 4 / 107` |
| **`v3-win-controlled-lora-7b`** | **`combined`** | **663** | **92.3%** | **87.7%** | **87.0%** | **88.3%** | **5.90%** | **41.5%** | **`181 / 27 / 24 / 431`** |

All variants produced `100.0%` valid JSON across every slice.

## Historical v1 & v2 Results (Kept for Auditability)

| Run | `Source:` header | OTRF split | Benign Windows | Test `n` | Variant | Acc | F1 | FPR | MITRE Exact | Train Time / Cost |
| :--- | :--- | :--- | :--- | ---: | :--- | ---: | ---: | ---: | ---: | ---: |
| **v1 (leaky)** | included | row-random | none | 226 | `lora-7b` | 100.0% | 100.0% | 0.0% | 100.0% | 84.7s / $0.047 |
| **v2 (audited)** | removed | by `.zip` | none | 301 | `honest-lora-7b` | 99.7% | 99.7% | 0.8% | 39.4% | 66.8s / $0.037 |

Raw outputs: [results/base_vs_lora.json](results/base_vs_lora.json) and [results/honest_base_vs_lora.json](results/honest_base_vs_lora.json).

## Honest Limitations & Remaining Confounders
1. **Partial EventID overlap:** Benign `win10_client` / `win2022_ad` Sysmon slices covered EventIDs `{1, 10, 11, 12, 13}`, whereas `otrf_test` (`n=177`) also contained `23` events from `{4688: 10, 4104: 8, 5145: 3, 5140: 1, 23: 1}` not present in the benign Sysmon file.
2. **Cross-dataset OOD recall drops sharply:** On `EVTX-ATTACK-SAMPLES` (`windows_ood_evtx`), `v3` stayed conservative on benign logs (`7.43%` FPR) but recalled `39.2%` of attacks (`45.0%` F1, `5.4%` MITRE exact).
3. **Lab telemetry:** Public datasets (`OTRF`, `evtx-baseline`, `EVTX-ATTACK-SAMPLES`) come from controlled lab hosts, not live corporate SIEM traffic.
4. **Duplicate archive fixed:** Global deduplication by `.zip` filename prevented cross-tactic `OTRF` duplicates (such as `empire_wmic_add_user_backdoor.zip`) from crossing train and test splits.

## Pipeline Files

| File | Purpose |
| :--- | :--- |
| `build_dataset.py` | v1 stratified 70/30 dataset builder (kept for auditability of the `Source:` leak) |
| `train_lora.py` | Prompt-masked `bf16` LoRA trainer (`40.4M` trainable params, `transformers` v5 `dtype`/`warmup_steps`) |
| `eval_lora.py` | Evaluates `base-7b` vs saved LoRA adapter on `data/test.jsonl` |
| `run_honest_ablation.py` | v2 ablation: drops `Source:`, splits `OTRF` strictly by `.zip` |
| `run_v3_windows_controlled.py` | v3 causal ablation: adds Win10/Win2022 benign EVTX, scrubs hosts, tests `base` vs `v2` vs `v3` + OOD EVTX |
| `run_v3_mi300x.sh` | End-to-end MI300X ROCm 10.2 runner for v3 |

## Reproducing on MI300X (`ROCm 10.2`)

```bash
chmod +x run_v3_mi300x.sh
./run_v3_mi300x.sh
```
Use `rocm/pytorch:latest` (tested: `torch 2.15.0+rocm10.2.0`, `transformers 5.27.1`, `peft 0.22.0`). Always download `OTRF` / `EVTX-ATTACK-SAMPLES` on Linux only.
