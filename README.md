# Real-Data SOC Log Triage LoRA Pipeline (AMD MI300X / ROCm)

Native `bfloat16` LoRA fine-tuning for **`Qwen/Qwen2.5-7B-Instruct`** on real public telemetry ([LogPAI Loghub](https://github.com/logpai/loghub), [OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets), [NextronSystems/evtx-baseline](https://github.com/NextronSystems/evtx-baseline) `v0.8.5`, and [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)) on AMD Instinct MI300X (`ROCm 10.2`, `192 GB` HBM3).

> [!WARNING]
> **Three-stage shortcut-leak audit (v1 -> v2 -> v3).**
> - **v1** included a `Source:` header that leaked the label (`100.0%` MITRE exact).
> - **v2** removed `Source:` and split `OTRF` by `.zip` (`99.7%` F1 / `0.8%` FPR / `39.4%` MITRE), **but** when tested on real benign Windows 2022 AD Sysmon logs in v3, it flagged **`350/350` benign Windows events as malicious (`100.0%` FPR, `0` TN)** — proving v2's `99.7%` F1 was a **Windows-vs-Linux format shortcut**.
> - **v3** adds host-OS-disjoint benign Windows telemetry (`win10_client` train -> `win2022_ad` eval), strips `Hostname`/`Computer`/`User`/`Domain`/`UtcTime` (and scrubs `theshire.local` / `mordordc` / `workstation*`), and drops Windows FPR **`100.0% -> 7.71%`** (`13x` reduction) while lifting F1 **`49.4% -> 85.7%`**.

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
