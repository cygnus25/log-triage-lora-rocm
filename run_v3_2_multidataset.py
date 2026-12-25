#!/usr/bin/env python3
"""v3.2 multi-source LoRA ablation for `log-triage-lora-rocm`.

Tests whether adding a disjoint training split of `EVTX-ATTACK-SAMPLES` alongside `OTRF`
closes v3.1's registry (`EID 12/13`) OOD drop (`96.1%/95.7% -> 33.3%/30.8%`) and improves
tactic-level & parent-ID MITRE accuracy.
"""
from __future__ import annotations

import argparse
import gc
import json
import random
import time
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

import torch
from datasets import Dataset
from peft import LoraConfig, get_peft_model
from transformers import AutoModelForCausalLM, AutoTokenizer, DataCollatorForSeq2Seq, Trainer, TrainingArguments

from run_v3_1_eid_strict import breakdown_by_eid, load_benign_multi_channel
from run_v3_windows_controlled import (
    _SIGNAL_KEYS,
    _make_row,
    flatten_windows,
    load_loghub_splits,
    load_otrf_zip_split,
    parse_evtx_xml,
    parse_json_obj,
    score_predictions,
)

# MITRE tactic groups for parent IDs
ID_TO_TACTIC = {
    "T1110": "credential_access",
    "T1003": "credential_access",
    "T1059": "execution",
    "T1021": "lateral_movement",
    "T1547": "persistence",
    "T1087": "discovery",
}

FOLDER_MITRE = {
    "credential access": "T1003",
    "execution": "T1059",
    "lateral movement": "T1021",
    "persistence": "T1547",
    "discovery": "T1087",
}


def load_evtx_samples_file_split(evtx_dir: Path, rng: random.Random) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split EVTX-ATTACK-SAMPLES strictly by `.evtx` file (50% train / 50% held-out eval)."""
    from Evtx.Evtx import Evtx
    import re

    mitre_re = re.compile(r"\b(T1003|T1059|T1021|T1547|T1087)\b", re.I)
    files = sorted(p for p in evtx_dir.rglob("*.evtx") if 16_384 < p.stat().st_size < 4_000_000)
    rng.shuffle(files)
    file_groups: list[tuple[str, list[dict[str, Any]]]] = []
    seen_flat: set[str] = set()
    for fp in files[:70]:
        folder = fp.parent.name.lower()
        m = mitre_re.search(fp.name)
        mitre = m.group(1).upper() if m else FOLDER_MITRE.get(folder, "T1059")
        evs: list[dict[str, Any]] = []
        try:
            with Evtx(str(fp)) as evtx:
                for i, rec in enumerate(evtx.records()):
                    if i >= 160 or len(evs) >= 8:
                        break
                    ev = parse_evtx_xml(rec.xml())
                    if not ev or not any(ev.get(k) for k in _SIGNAL_KEYS):
                        continue
                    flat = flatten_windows(ev)
                    if len(flat) < 40 or flat in seen_flat:
                        continue
                    seen_flat.add(flat)
                    evs.append(_make_row("evtx_ood", "malicious", mitre, str(ev.get("EventID", "")), f"evtx_{folder}", flat, "high", "Attack capture telemetry."))
        except Exception:
            continue
        if evs:
            file_groups.append((fp.name, evs))

    rng.shuffle(file_groups)
    cut = len(file_groups) // 2
    tr = [e for _, evs in file_groups[:cut] for e in evs]
    te = [e for _, evs in file_groups[cut:] for e in evs]
    return tr, te


@torch.inference_mode()
def eval_with_tactic(name: str, model: Any, tok: Any, slices: dict[str, list[dict[str, Any]]], batch_size: int = 16) -> dict[str, Any]:
    t0 = time.perf_counter()
    tok.padding_side = "left"
    out: dict[str, Any] = {}
    for sname, rows in slices.items():
        if not rows:
            continue
        preds: list[dict[str, Any] | None] = []
        prompts = [tok.apply_chat_template(r["messages"][:-1], tokenize=False, add_generation_prompt=True) for r in rows]
        for i in range(0, len(prompts), batch_size):
            inp = tok(prompts[i : i + batch_size], return_tensors="pt", padding=True, truncation=True, max_length=1536).to(model.device)
            plen = inp["input_ids"].shape[1]
            gen = model.generate(**inp, max_new_tokens=110, do_sample=False, pad_token_id=tok.eos_token_id)
            for row_out in gen:
                preds.append(parse_json_obj(tok.decode(row_out[plen:], skip_special_tokens=True)))
        m = score_predictions(rows, preds)
        # Also compute tactic-level accuracy on true malicious rows
        tac_ok = tac_tot = 0
        for r, p in zip(rows, preds):
            if r["label"] == "malicious" and r.get("mitre_id"):
                tac_tot += 1
                pm = str((p or {}).get("mitre_id") or "").upper()[:5]
                if ID_TO_TACTIC.get(pm) and ID_TO_TACTIC.get(pm) == ID_TO_TACTIC.get(r["mitre_id"]):
                    tac_ok += 1
        m["mitre_tactic_pct"] = round(100 * tac_ok / tac_tot, 1) if tac_tot else 0.0
        if sname.startswith("windows"):
            m["per_eid"] = breakdown_by_eid(rows, preds)
        out[sname] = m
        print(f"| `{name}` | `{sname}` | n={m['n']:3d} | F1={m['f1']:5.1f}% | FPR={m['fpr']:5.2f}% | MITRE={m['mitre_exact_pct']:5.1f}% | Tactic={m['mitre_tactic_pct']:5.1f}% |")
    out["eval_time_s"] = round(time.perf_counter() - t0, 1)
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", type=Path, default=Path("real_data"))
    ap.add_argument("--out", type=Path, default=Path("results/v3_2_multidataset.json"))
    ap.add_argument("--model", default="Qwen/Qwen2.5-7B-Instruct")
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    rng = random.Random(args.seed)
    lh_tr, lh_te = load_loghub_splits(args.data_dir, rng)
    otrf_tr, otrf_te, _ = load_otrf_zip_split(args.data_dir, rng)
    evtx_tr, evtx_te = load_evtx_samples_file_split(args.data_dir / "evtx_samples", rng)
    target_eids = {r["event_id"] for r in (otrf_tr + otrf_te + evtx_tr + evtx_te) if r["event_id"]}
    wb_tr, _ = load_benign_multi_channel([args.data_dir / "evtx_baseline" / "win10_client"], target_eids, rng, per_eid_cap=90)
    wb_te, _ = load_benign_multi_channel([args.data_dir / "evtx_baseline" / "win2022_ad", args.data_dir / "evtx_baseline" / "win2022_srv"], target_eids, rng, per_eid_cap=90)

    shared = sorted(
        set(r["event_id"] for r in otrf_tr)
        & set(r["event_id"] for r in otrf_te)
        & set(r["event_id"] for r in wb_tr)
        & set(r["event_id"] for r in wb_te)
    )
    sset = set(shared)
    train_rows = (
        [r for r in otrf_tr if r["event_id"] in sset]
        + [r for r in evtx_tr if r["event_id"] in sset]
        + [r for r in wb_tr if r["event_id"] in sset]
        + lh_tr
    )
    rng.shuffle(train_rows)
    eval_slices = {
        "windows_otrf_eval": [r for r in otrf_te if r["event_id"] in sset] + [r for r in wb_te if r["event_id"] in sset],
        "windows_evtx_holdout": [r for r in evtx_te if r["event_id"] in sset] + [r for r in wb_te if r["event_id"] in sset],
        "linux_ssh": lh_te,
    }
    print(f"v3.2 multi-source train={len(train_rows)} (evtx_tr_in_shared={sum(1 for r in evtx_tr if r['event_id'] in sset)}, evtx_te_in_shared={sum(1 for r in evtx_te if r['event_id'] in sset)}) | shared_eids={shared}")

    tok = AutoTokenizer.from_pretrained(args.model)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    base = AutoModelForCausalLM.from_pretrained(args.model, dtype=torch.bfloat16, device_map="auto")
    base.config.use_cache = False
    model = get_peft_model(base, LoraConfig(r=16, lora_alpha=32, lora_dropout=0.05, bias="none", task_type="CAUSAL_LM", target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"]))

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
            output_dir="outputs/v3_2-multidataset-lora",
            num_train_epochs=3,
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
    res = eval_with_tactic("v3.2-multidataset-lora-7b", model, tok, eval_slices)
    out = {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "shared_eids": shared,
        "train_n": len(train_rows),
        "train_loss": round(float(tr_res.training_loss), 4),
        "train_time_s": train_s,
        "est_train_usd": round(train_s * 1.99 / 3600.0, 4),
        "slices": res,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(out, indent=2), encoding="utf-8")
    del model, base, tr
    gc.collect()
    torch.cuda.empty_cache()
    print("Saved ->", args.out)


if __name__ == "__main__":
    main()
