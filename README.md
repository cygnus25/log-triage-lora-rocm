# Real-Data SOC Log Triage LoRA Pipeline (AMD MI300X / ROCm)

Native `bfloat16` LoRA fine-tuning for **`Qwen/Qwen2.5-7B-Instruct`** on real public telemetry ([LogPAI Loghub](https://github.com/logpai/loghub) + [OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets)), built to test whether a tuned 7B model can close the accuracy gap to unquantized `72B` on AMD Instinct MI300X (`ROCm 10.2`, `192 GB` HBM3).

> [!WARNING]
> **Shortcut-leak audit included.** Our first LoRA run hit `100.0%` F1 and `100.0%` MITRE exact match in `84.7s` because the prompt included a `Source:` header that leaked the label. Removing `Source:` and splitting `OTRF` strictly by `.zip` archive dropped MITRE exact match by **60.6 points (`100.0%` to `39.4%`)** and exposed a remaining Windows-vs-Linux format confounder.

## Results (MI300X `bfloat16` LoRA, `r=16`, `alpha=32`, `3` epochs, `$1.99/GPU/hr`)

| Run | `Source:` header | OTRF split | Test `n` | Variant | Acc | F1 | FPR | MITRE Exact | Train Time / Cost |
| :--- | :--- | :--- | ---: | :--- | ---: | ---: | ---: | ---: | ---: |
| **v1 (leaky)** | included | row-random | 226 | `base-7b` | 66.8% | 42.7% | 2.4% | 8.0% | — |
| **v1 (leaky)** | included | row-random | 226 | `lora-7b` | 100.0% | 100.0% | 0.0% | **100.0%** | 84.7s / $0.047 |
| **v2 (audited)** | **removed** | **by `.zip`** | 301 | `base-7b` | 42.2% | 1.1% | 0.0% | 0.0% | — |
| **v2 (audited)** | **removed** | **by `.zip`** | 301 | **`honest-lora-7b`** | **99.7%** | **99.7%** | **0.8%** | **39.4%** | **66.8s / $0.037** |

Raw outputs are stored in [results/base_vs_lora.json](results/base_vs_lora.json) and [results/honest_base_vs_lora.json](results/honest_base_vs_lora.json).

## Why `100.0%` Dropped to `39.4%` MITRE Exact (and Why `99.7%` F1 Is Still Inflated)

1. **`Source:` leaked the label in v1.** Every `otrf_*` and `loghub_openssh_atk` row was malicious; every `loghub_apache`, `loghub_linux`, and `loghub_openssh` row was benign. LoRA learned the prefix string in `84.7s` instead of reading log content.
2. **Splitting OTRF by `.zip` exposed weak technique generalization.** Once `Source:` was removed and held-out test attacks came from unseen `.zip` recordings, `honest-lora-7b` dropped to **`39.4%` MITRE exact**.
3. **Remaining binary confounder:** Even without `Source:`, all flattened Windows `EventID=... | Channel=...` events came from `OTRF` (`malicious`), while `Apache`/`Linux` came from `Loghub` (`benign`). Only `OpenSSH_2k` contained both classes. A future v3 needs clean **benign Windows Sysmon/Security logs** alongside `OTRF` attacks before trusting the `99.7%` binary F1.

## Pipeline Files

| File | Purpose |
| :--- | :--- |
| `build_dataset.py` | Initial v1 stratified 70/30 dataset builder (kept for auditability of the `Source:` leak) |
| `train_lora.py` | Prompt-masked `bf16` LoRA trainer (`40.4M` trainable params, `0.527%`, `transformers` v5 `dtype`/`warmup_steps`) |
| `eval_lora.py` | Evaluates `base-7b` vs saved LoRA adapter on `data/test.jsonl` |
| `run_honest_ablation.py` | Audited v2 run: drops `Source:`, splits `OTRF` strictly by `.zip` archive |
| `run_lora_mi300x.sh` | End-to-end MI300X ROCm 10.2 runner |

## Quick Start (AMD MI300X / ROCm 10.2 Linux VM)

> [!NOTE]
> `rocm/vllm:latest` ships `transformers` v5, where `torch_dtype` is replaced by `dtype` and `warmup_ratio` is replaced by `warmup_steps`. Download `OTRF/Security-Datasets` on Linux only.

```bash
chmod +x run_lora_mi300x.sh
./run_lora_mi300x.sh
# Run the audited leak-free ablation
docker run --rm --device=/dev/kfd --device=/dev/dri --group-add=video --ipc=host \
  --cap-add=SYS_PTRACE --security-opt seccomp=unconfined \
  -v "$PWD:/work" -v "$HOME/.cache/huggingface:/root/.cache/huggingface" \
  -w /work rocm/vllm:latest \
  bash -lc "pip install -q peft datasets accelerate && python3 run_honest_ablation.py"
```
