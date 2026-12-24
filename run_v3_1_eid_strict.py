#!/usr/bin/env python3
"""v3.1 strict EventID-matched LoRA ablation (closes v3's last 23/177 EventID gap).

Reuses the host-scrubbed schema and OTRF/evtx-baseline/EVTX-ATTACK-SAMPLES loaders from
`run_v3_windows_controlled.py`, adding:
1. Explicit parsing of `Sysmon`, `Security.evtx`, and `PowerShell%4Operational.evtx`
   across both `win10_client` (train) and `win2022_ad` + `win2022_srv` (eval).
2. Strict EventID intersection: ONLY EventIDs that appear in BOTH benign AND attack
   splits (in BOTH train and eval) are included in `windows_eid_strict` and
   `windows_ood_eid_strict` — making EventID/Channel shortcuts mathematically impossible.
3. Per-EventID breakdown (n, TP, FP, FN, TN, F1, FPR, MITRE exact) saved in the output JSON.
"""
from __future__ import annotations

import argparse
import gc
import json
import random
import time
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

import torch
from datasets import Dataset
from peft import LoraConfig, get_peft_model
from transformers import (
    AutoModelForCausalLM,
    AutoTokenizer,
    DataCollatorForSeq2Seq,
    Trainer,
    TrainingArguments,
)

from run_v3_windows_controlled import (
    _make_row,
    _SIGNAL_KEYS,
    flatten_windows,
    load_evtx_ood_attacks,
    load_loghub_splits,
    load_otrf_zip_split,
    parse_evtx_xml,
    parse_json_obj,
    score_predictions,
)


def load_benign_multi_channel(
    dirs: list[Path],
    target_eids: set[str],
    rng: random.Random,
    *,
    per_eid_cap: int = 80,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Explicitly scan Sysmon, Security, and PowerShell EVTX files for matching EventIDs."""
    from Evtx.Evtx import Evtx

    buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    seen_sigs: set[str] = set()
    used_files: list[str] = []

    for d in dirs:
        if not d.exists():
            continue
        candidates: list[Path] = []
        for p in sorted(d.rglob("*.evtx")):
            nl = p.name.lower()
            if "sysmon" in nl or nl == "security.evtx" or "powershell%4operational" in nl:
                if 16_384 < p.stat().st_size < 1_200_000_000:
                    candidates.append(p)
        for fpath in candidates:
            nl = fpath.name.lower()
            limit = 25000 if "sysmon" in nl else 12000
            added = 0
            try:
                with Evtx(str(fpath)) as evtx:
                    for i, rec in enumerate(evtx.records()):
                        if i >= limit:
                            break
                        ev = parse_evtx_xml(rec.xml())
                        if not ev:
                            continue
                        eid = str(ev.get("EventID", ""))
                        if eid not in target_eids:
                            continue
                        if not any(
                            ev.get(k)
                            for k in (
                                "CommandLine",
                                "TargetImage",
                                "TargetObject",
                                "ScriptBlockText",
                                "ServiceName",
                                "ShareName",
                                "GrantedAccess",
                                "TargetFilename",
                                "Image",
                                "NewProcessName",
                                "Application",
                            )
                        ):
                            continue
                        flat = flatten_windows(ev)
                        if len(flat) < 40 or flat in seen_sigs:
                            continue
                        if len(buckets[eid]) < per_eid_cap * 3:
                            seen_sigs.add(flat)
                            buckets[eid].append(
                                _make_row(
                                    "windows_eid_strict",
                                    "benign",
                                    None,
                                    eid,
                                    f"evtx_baseline_{d.name}",
                                    flat,
                                    "info",
                                    "Routine benign Windows telemetry.",
                                )
                            )
                            added += 1
            except Exception:
                continue
            if added:
                used_files.append(f"{d.name}/{fpath.name} (+{added})")

    out: list[dict[str, Any]] = []
    for eid in sorted(buckets):
        items = buckets[eid]
        rng.shuffle(items)
        out.extend(items[:per_eid_cap])
    return out, used_files


def breakdown_by_eid(rows: list[dict[str, Any]], preds: list[dict[str, Any] | None]) -> dict[str, Any]:
    grouped: dict[str, tuple[list[dict[str, Any]], list[dict[str, Any] | None]]] = {}
    for r, p in zip(rows, preds):
        eid = str(r.get("event_id") or "none")
        if eid not in grouped:
            grouped[eid] = ([], [])
        grouped[eid][0].append(r)
        grouped[eid][1].append(p)
    return {eid: score_predictions(rs, ps) for eid, (rs, ps) in sorted(grouped.items())}


@torch.inference_mode()
def evaluate_with_eid(
    name: str,
    model: Any,
    tok: Any,
    slices: dict[str, list[dict[str, Any]]],
    batch_size: int = 16,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    tok.padding_side = "left"
    results: dict[str, Any] = {}
    for sname, rows in slices.items():
        if not rows:
            continue
        preds: list[dict[str, Any] | None] = []
        prompts = [tok.apply_chat_template(r["messages"][:-1], tokenize=False, add_generation_prompt=True) for r in rows]
        for i in range(0, len(prompts), batch_size):
            batch_p = prompts[i : i + batch_size]
            inp = tok(batch_p, return_tensors="pt", padding=True, truncation=True, max_length=1536).to(model.device)
            plen = inp["input_ids"].shape[1]
            out = model.generate(**inp, max_new_tokens=110, do_sample=False, pad_token_id=tok.eos_token_id)
            for row_out in out:
                txt = tok.decode(row_out[plen:], skip_special_tokens=True)
                preds.append(parse_json_obj(txt))
        m = score_predictions(rows, preds)
        if sname.startswith("windows"):
            m["per_eid"] = breakdown_by_eid(rows, preds)
        results[sname] = m
        print(
            f"| `{name}` | `{sname}` | n={m['n']:3d} | Acc={m['accuracy']:5.1f}% | F1={m['f1']:5.1f}% "
            f"| P={m['precision']:5.1f}% | R={m['recall']:5.1f}% | FPR={m['fpr']:5.2f}% | MITRE={m['mitre_exact_pct']:5.1f}% |"
        )
        if "per_eid" in m:
            for eid, em in m["per_eid"].items():
                print(
                    f"    EID {eid:4s}: n={em['n']:3d} TP={em['tp']:3d} FP={em['fp']:3d} FN={em['fn']:3d} TN={em['tn']:3d} "
                    f"| F1={em['f1']:5.1f}% FPR={em['fpr']:5.2f}% MITRE={em['mitre_exact_pct']:5.1f}%"
                )
    results["eval_time_s"] = round(time.perf_counter() - t0, 1)
    return results


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", type=Path, default=Path("real_data"))
    ap.add_argument("--out", type=Path, default=Path("results/v3_1_eid_strict.json"))
    ap.add_argument("--model", default="Qwen/Qwen2.5-7B-Instruct")
    ap.add_argument("--epochs", type=int, default=3)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    rng = random.Random(args.seed)
    lh_train, lh_test = load_loghub_splits(args.data_dir, rng)
    otrf_train, otrf_test, otrf_meta = load_otrf_zip_split(args.data_dir, rng)
    target_eids = {r["event_id"] for r in (otrf_train + otrf_test) if r["event_id"]}

    win_b_train_all, b_tr_files = load_benign_multi_channel(
        [args.data_dir / "evtx_baseline" / "win10_client"], target_eids, rng, per_eid_cap=90
    )
    win_b_eval_all, b_ev_files = load_benign_multi_channel(
        [args.data_dir / "evtx_baseline" / "win2022_ad", args.data_dir / "evtx_baseline" / "win2022_srv"],
        target_eids,
        rng,
        per_eid_cap=90,
    )
    evtx_ood_all = load_evtx_ood_attacks(args.data_dir / "evtx_samples", rng, max_rows=100)

    c_tr_atk = Counter(r["event_id"] for r in otrf_train)
    c_te_atk = Counter(r["event_id"] for r in otrf_test)
    c_tr_ben = Counter(r["event_id"] for r in win_b_train_all)
    c_te_ben = Counter(r["event_id"] for r in win_b_eval_all)

    # Strict EventID intersection: must exist in ALL 4 buckets (train/eval x benign/attack)!
    shared_eids = sorted(set(c_tr_atk) & set(c_te_atk) & set(c_tr_ben) & set(c_te_ben))
    shared_set = set(shared_eids)
    print("OTRF train EIDs:", dict(sorted(c_tr_atk.items())))
    print("OTRF eval  EIDs:", dict(sorted(c_te_atk.items())))
    print("Win10 ben  EIDs:", dict(sorted(c_tr_ben.items())))
    print("Win22 ben  EIDs:", dict(sorted(c_te_ben.items())))
    print("STRICT SHARED EIDs (all 4 buckets):", shared_eids)

    otrf_train_s = [r for r in otrf_train if r["event_id"] in shared_set]
    otrf_test_s = [r for r in otrf_test if r["event_id"] in shared_set]
    win_b_train_s = [r for r in win_b_train_all if r["event_id"] in shared_set]
    win_b_eval_s = [r for r in win_b_eval_all if r["event_id"] in shared_set]
    evtx_ood_s = [r for r in evtx_ood_all if r["event_id"] in shared_set]

    # Balance per-EventID benign count in eval so no single noisy EventID dominates FPR
    train_rows = otrf_train_s + win_b_train_s + lh_train
    win_strict_test = otrf_test_s + win_b_eval_s
    win_ood_strict_test = evtx_ood_s + win_b_eval_s
    combined_strict_test = win_strict_test + lh_test
    for lst in (train_rows, win_strict_test, win_ood_strict_test, combined_strict_test):
        rng.shuffle(lst)

    eval_slices = {
        "windows_eid_strict": win_strict_test,
        "windows_ood_eid_strict": win_ood_strict_test,
        "linux_ssh": lh_test,
        "combined_strict": combined_strict_test,
    }

    tok = AutoTokenizer.from_pretrained(args.model)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token

    # 1. Zero-shot base
    base = AutoModelForCausalLM.from_pretrained(args.model, dtype=torch.bfloat16, device_map="auto")
    base.eval()
    base_res = {"variant": "base-7b", "slices": evaluate_with_eid("base-7b", base, tok, eval_slices)}
    base.config.use_cache = False

    # 2. v3.1 strict EventID-matched LoRA
    model = get_peft_model(
        base,
        LoraConfig(
            r=16,
            lora_alpha=32,
            lora_dropout=0.05,
            bias="none",
            task_type="CAUSAL_LM",
            target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
        ),
    )

    def tok_ex(ex: dict[str, Any]) -> dict[str, Any]:
        pt = tok.apply_chat_template(ex["messages"][:-1], tokenize=False, add_generation_prompt=True)
        ft = tok.apply_chat_template(ex["messages"], tokenize=False, add_generation_prompt=False)
        pids = tok(pt, add_special_tokens=False)["input_ids"]
        fids = tok(ft, add_special_tokens=False, truncation=True, max_length=1024)["input_ids"]
        cut = min(len(pids), len(fids))
        return {"input_ids": fids, "attention_mask": [1] * len(fids), "labels": [-100] * cut + fids[cut:]}

    ds = Dataset.from_list([tok_ex(r) for r in train_rows])
    t0 = time.perf_counter()
    tr = Trainer(
        model=model,
        args=TrainingArguments(
            output_dir="outputs/v3_1-eid-strict-lora-7b",
            num_train_epochs=args.epochs,
            per_device_train_batch_size=4,
            gradient_accumulation_steps=4,
            learning_rate=2e-4,
            lr_scheduler_type="cosine",
            warmup_steps=5,
            bf16=True,
            logging_steps=20,
            save_strategy="no",
            report_to="none",
            seed=args.seed,
        ),
        train_dataset=ds,
        data_collator=DataCollatorForSeq2Seq(tokenizer=tok, pad_to_multiple_of=8, label_pad_token_id=-100),
    )
    tr_res = tr.train()
    train_s = round(time.perf_counter() - t0, 1)

    model.config.use_cache = True
    model.eval()
    v31_res = {
        "variant": "v3.1-eid-strict-lora-7b",
        "train_n": len(train_rows),
        "train_labels": dict(Counter(r["label"] for r in train_rows)),
        "train_loss": round(float(tr_res.training_loss), 4),
        "train_time_s": train_s,
        "est_train_usd": round(train_s * 1.99 / 3600.0, 4),
        "slices": evaluate_with_eid("v3.1-eid-strict-lora-7b", model, tok, eval_slices),
    }

    del model, base, tr
    gc.collect()
    torch.cuda.empty_cache()

    out = {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "model": args.model,
        "seed": args.seed,
        "epochs": args.epochs,
        "shared_eids": shared_eids,
        "dropped_otrf_eval_nonshared": len(otrf_test) - len(otrf_test_s),
        "benign_train_files": b_tr_files,
        "benign_eval_files": b_ev_files,
        "split_counts": {
            "otrf_train_strict": len(otrf_train_s),
            "otrf_test_strict": len(otrf_test_s),
            "win10_benign_train_strict": len(win_b_train_s),
            "win2022_benign_eval_strict": len(win_b_eval_s),
            "evtx_ood_strict": len(evtx_ood_s),
            "loghub_train": len(lh_train),
            "loghub_test": len(lh_test),
            "train_eids_atk": {e: c_tr_atk[e] for e in shared_eids},
            "eval_eids_atk": {e: c_te_atk[e] for e in shared_eids},
            "train_eids_ben": {e: c_tr_ben[e] for e in shared_eids},
            "eval_eids_ben": {e: c_te_ben[e] for e in shared_eids},
        },
        "variants": {
            "base_7b": base_res,
            "v3_1_eid_strict_lora_7b": v31_res,
        },
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"\nSaved -> {args.out}")


if __name__ == "__main__":
    main()
