#!/usr/bin/env bash
# End-to-end MI300X ROCm 10.2 runner for Qwen2.5-7B-Instruct LoRA fine-tuning.
# Downloads real Loghub + OTRF data, builds 70/30 split, evaluates base vs LoRA.
set -euo pipefail

IMAGE="${ROCM_IMAGE:-rocm/vllm:latest}"
DATA_DIR="${DATA_DIR:-$PWD/real_data}"
HF_CACHE="${HF_CACHE:-$HOME/.cache/huggingface}"
mkdir -p "$DATA_DIR/loghub" "$HF_CACHE" data outputs results

echo "=== 1/4: Fetch real Loghub + OTRF datasets ==="
curl -fsSL "https://raw.githubusercontent.com/logpai/loghub/master/Apache/Apache_2k.log" -o "$DATA_DIR/loghub/Apache_2k.log"
curl -fsSL "https://raw.githubusercontent.com/logpai/loghub/master/Linux/Linux_2k.log" -o "$DATA_DIR/loghub/Linux_2k.log"
curl -fsSL "https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log" -o "$DATA_DIR/loghub/OpenSSH_2k.log" \
  || curl -fsSL "https://raw.githubusercontent.com/logpai/loghub-2.0/main/2k_dataset/OpenSSH/OpenSSH_2k.log" -o "$DATA_DIR/loghub/OpenSSH_2k.log"

if [ ! -d "$DATA_DIR/otrf" ]; then
  git clone --depth 1 --filter=blob:none --sparse https://github.com/OTRF/Security-Datasets.git "$DATA_DIR/otrf"
  git -C "$DATA_DIR/otrf" sparse-checkout set datasets/atomic/windows/credential_access datasets/atomic/windows/execution datasets/atomic/windows/lateral_movement datasets/atomic/windows/persistence datasets/atomic/windows/discovery
fi

echo "=== 2/4: Build stratified 70/30 train/test split ==="
python3 build_dataset.py --data-dir "$DATA_DIR" --out-dir data

echo "=== 3/4: Train LoRA adapter on MI300X (inside ROCm container) ==="
docker run --rm \
  --device=/dev/kfd --device=/dev/dri \
  --group-add=video --ipc=host \
  --cap-add=SYS_PTRACE --security-opt seccomp=unconfined \
  -v "$PWD:/work" -v "$HF_CACHE:/root/.cache/huggingface" \
  -w /work "$IMAGE" \
  bash -lc "pip install -q peft datasets accelerate && python3 train_lora.py --train-file data/train.jsonl --output-dir outputs/qwen2.5-7b-soc-lora"

echo "=== 4/4: Evaluate base 7B vs LoRA 7B on held-out data/test.jsonl ==="
docker run --rm \
  --device=/dev/kfd --device=/dev/dri \
  --group-add=video --ipc=host \
  --cap-add=SYS_PTRACE --security-opt seccomp=unconfined \
  -v "$PWD:/work" -v "$HF_CACHE:/root/.cache/huggingface" \
  -w /work "$IMAGE" \
  bash -lc "pip install -q peft && python3 eval_lora.py --test-file data/test.jsonl --adapter-dir outputs/qwen2.5-7b-soc-lora/adapter --out results/base_vs_lora.json"

echo "=== DONE! Results in results/base_vs_lora.json ==="
