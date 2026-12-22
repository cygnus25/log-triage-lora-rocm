# Real-Data SOC Log Triage LoRA Pipeline (AMD MI300X / ROCm)

End-to-end `bfloat16` LoRA fine-tuning pipeline for **`Qwen/Qwen2.5-7B-Instruct`** on **real public security telemetry** ([LogPAI Loghub](https://github.com/logpai/loghub) + [OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets)), built to test whether a fine-tuned 7B model (`~$0.11/1k` logs) can close the accuracy gap against unquantized `72B` (`~$1.09/1k` logs) measured in [soc-realdata-rocm](https://github.com/cygnus25/soc-realdata-rocm).

> [!IMPORTANT]
> **Status:** Pipeline built, syntax-checked, and ready for GPU execution. No training metrics are reported yet — run `run_lora_mi300x.sh` on a 1× MI300X (ROCm 10.2) Droplet to generate `results/base_vs_lora.json`.

## Why LoRA Instead of QLoRA

On a 192 GB HBM3 MI300X, **`Qwen2.5-7B-Instruct` fits easily in native `bfloat16` (~15 GB)** — avoiding `bitsandbytes` quantization dependencies and ROCm compatibility friction while training all linear projections (`q/k/v/o/gate/up/down_proj`).

## Pipeline Architecture

```mermaid
flowchart LR
    A["Loghub 2k (Apache, Linux, OpenSSH)<br/>+ OTRF Windows Attack JSON"] --> B["build_dataset.py<br/>Stratified 70/30 split"]
    B --> C["train_lora.py<br/>bf16 LoRA (r=16, alpha=32)"]
    C --> D["eval_lora.py<br/>base-7b vs lora-7b on held-out test.jsonl"]
```

## Reference Baseline (Before Fine-Tuning)

From [soc-realdata-rocm](https://github.com/cygnus25/soc-realdata-rocm) (`192` untouched real logs, `$1.99/GPU/hr`):

| Model | Mode | Accuracy | F1 | FPR | MITRE Exact | Est. $/1k |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `Qwen2.5-7B-Instruct` | `hardened` | 71.9% | 47.1% | 5.0% | 31.9% | $0.11 |
| `Qwen2.5-72B-Instruct` | `baseline` | 76.6% | 62.8% | 9.2% | 41.7% | $1.09 |

## Quick Start (AMD MI300X / ROCm 10.2 Linux VM)

> [!WARNING]
> Always download real attack datasets (`OTRF/Security-Datasets`) on Linux only — Windows Defender may flag attack telemetry strings. Destroy the cloud GPU Droplet immediately after pulling `results/`.

```bash
chmod +x run_lora_mi300x.sh
./run_lora_mi300x.sh
```

Or run individual stages inside `rocm/vllm:latest`:

```bash
python3 build_dataset.py --data-dir real_data --out-dir data
python3 train_lora.py --train-file data/train.jsonl --output-dir outputs/qwen2.5-7b-soc-lora --epochs 3
python3 eval_lora.py --test-file data/test.jsonl --adapter-dir outputs/qwen2.5-7b-soc-lora/adapter --out results/base_vs_lora.json
```

## Key Design Choices

- **Prompt-masked loss:** `train_lora.py` sets `labels = -100` on system/user tokens so gradients optimize only the assistant's structured JSON verdict.
- **No `OpenSSH` label noise:** `build_dataset.py` separates failed-login / `Invalid user` / `BREAK-IN ATTEMPT` lines as real `T1110` attacks before sampling normal SSH benign lines.
- **Stratified 70/30 split:** Every source (`loghub_apache`, `loghub_linux`, `loghub_openssh`, `loghub_openssh_atk`, and 5 `OTRF` tactics) appears in both train and held-out test splits.
- **MITRE guardrails:** Targets use only current parent IDs (`T1110`, `T1003`, `T1059`, `T1021`, `T1547`, `T1087`) inside `<untrusted_log>` delimiter framing.
