#!/usr/bin/env bash
# End-to-end MI300X ROCm 10.2 runner for log-triage-lora-rocm v3 (Windows-controlled ablation).
# Downloads Loghub, OTRF, EVTX-ATTACK-SAMPLES, and NextronSystems/evtx-baseline v0.8.5 on Linux ONLY.
set -euo pipefail

IMAGE="${ROCM_IMAGE:-rocm/vllm:latest}"
DATA_DIR="${DATA_DIR:-$PWD/real_data}"
HF_CACHE="${HF_CACHE:-$HOME/.cache/huggingface}"
mkdir -p "$DATA_DIR/loghub" "$DATA_DIR/evtx_baseline/win10_client" "$DATA_DIR/evtx_baseline/win2022_ad" "$DATA_DIR/evtx_baseline/win2022_srv" "$HF_CACHE" results outputs

START_EPOCH=$(date +%s)

echo "=== 1/4: Loghub (Apache, Linux, OpenSSH) ==="
[ -f "$DATA_DIR/loghub/Apache_2k.log" ] || curl -fsSL "https://raw.githubusercontent.com/logpai/loghub/master/Apache/Apache_2k.log" -o "$DATA_DIR/loghub/Apache_2k.log"
[ -f "$DATA_DIR/loghub/Linux_2k.log" ] || curl -fsSL "https://raw.githubusercontent.com/logpai/loghub/master/Linux/Linux_2k.log" -o "$DATA_DIR/loghub/Linux_2k.log"
[ -f "$DATA_DIR/loghub/OpenSSH_2k.log" ] || (curl -fsSL "https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log" -o "$DATA_DIR/loghub/OpenSSH_2k.log" || curl -fsSL "https://raw.githubusercontent.com/logpai/loghub-2.0/main/2k_dataset/OpenSSH/OpenSSH_2k.log" -o "$DATA_DIR/loghub/OpenSSH_2k.log")

echo "=== 2/4: OTRF/Security-Datasets + EVTX-ATTACK-SAMPLES ==="
if [ ! -d "$DATA_DIR/otrf" ]; then
  git clone --depth 1 --filter=blob:none --sparse https://github.com/OTRF/Security-Datasets.git "$DATA_DIR/otrf"
  git -C "$DATA_DIR/otrf" sparse-checkout set datasets/atomic/windows/credential_access datasets/atomic/windows/execution datasets/atomic/windows/lateral_movement datasets/atomic/windows/persistence datasets/atomic/windows/discovery
fi
if [ ! -d "$DATA_DIR/evtx_samples" ]; then
  git clone --depth 1 https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES.git "$DATA_DIR/evtx_samples"
fi

echo "=== 3/4: NextronSystems/evtx-baseline v0.8.5 (Win10 train vs Win2022 AD+Srv eval) ==="
for pair in \
  "win10-client.tgz:$DATA_DIR/evtx_baseline/win10_client" \
  "win2022-ad.tgz:$DATA_DIR/evtx_baseline/win2022_ad" \
  "win2022-evtx.tgz:$DATA_DIR/evtx_baseline/win2022_srv"; do
  name="${pair%%:*}"
  dest="${pair#*:}"
  if [ -z "$(find "$dest" -name '*.evtx' | head -n 1)" ]; then
    echo "Downloading $name..."
    curl -fsSL "https://github.com/NextronSystems/evtx-baseline/releases/download/v0.8.5/$name" -o "/tmp/$name"
    tar -xzf "/tmp/$name" -C "$dest"
    rm -f "/tmp/$name"
  fi
done

echo "=== 4/4: Run v3 Windows-controlled LoRA ablation inside $IMAGE ==="
docker run --rm \
  --device=/dev/kfd --device=/dev/dri \
  --group-add=video --ipc=host --shm-size=16g \
  -v "$PWD:/work" -v "$HF_CACHE:/root/.cache/huggingface" \
  -w /work "$IMAGE" \
  bash -lc '
set -euo pipefail
mkdir -p /work/.pydeps
pip install -q --target /work/.pydeps python-evtx pyyaml
PYTHONPATH=/work/.pydeps python3 run_v3_windows_controlled.py --data-dir /work/real_data --out /work/results/v3_windows_controlled.json
'

ELAPSED=$(( $(date +%s) - START_EPOCH ))
COST=$(python3 -c "print(f'{$ELAPSED * 1.99 / 3600:.2f}')")
echo "=== DONE in ${ELAPSED}s (est. \$${COST} @ \$1.99/hr) ==="
echo "IMPORTANT: DESTROY the Droplet in the AMD portal after pulling results/!"
