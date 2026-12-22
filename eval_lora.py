#!/usr/bin/env python3
"""Evaluate base Qwen2.5-7B-Instruct vs. LoRA-tuned adapter on held-out data/test.jsonl."""
from __future__ import annotations

import argparse
import json
import re
import time
from collections import Counter
from pathlib import Path

import torch
from peft import PeftModel
from transformers import AutoModelForCausalLM, AutoTokenizer


def parse_json_obj(raw: str) -> dict | None:
    text = (raw or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```[a-zA-Z]*\s*\n", "", text)
        text = re.sub(r"\n```\s*$", "", text)
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", text, flags=re.S)
        if m:
            try:
                obj = json.loads(m.group(0))
                return obj if isinstance(obj, dict) else None
            except json.JSONDecodeError:
                return None
    return None


@torch.inference_mode()
def evaluate_model(label: str, model, tokenizer, rows: list[dict]) -> dict:
    tp = fp = fn = tn = mitre_ok = mitre_tot = valid_json = strict_bool = 0
    fp_by_src: Counter[str] = Counter()
    benign_by_src: Counter[str] = Counter()
    t0 = time.perf_counter()

    for r in rows:
        if r["label"] == "benign":
            benign_by_src[r["source"]] += 1
        prompt = tokenizer.apply_chat_template(r["messages"][:-1], tokenize=False, add_generation_prompt=True)
        inputs = tokenizer(prompt, return_tensors="pt").to(model.device)
        out = model.generate(**inputs, max_new_tokens=140, do_sample=False, pad_token_id=tokenizer.eos_token_id)
        gen = tokenizer.decode(out[0][inputs["input_ids"].shape[1]:], skip_special_tokens=True)
        obj = parse_json_obj(gen)
        if obj is not None:
            valid_json += 1
        is_bool = isinstance((obj or {}).get("is_malicious"), bool)
        if is_bool:
            strict_bool += 1
        pred_mal = bool((obj or {}).get("is_malicious")) if is_bool else False
        pred_mitre = str((obj or {}).get("mitre_id") or "").upper()

        if r["label"] == "malicious":
            mitre_tot += 1
            if pred_mal:
                tp += 1
                if r["mitre_id"] and pred_mitre.startswith(r["mitre_id"]):
                    mitre_ok += 1
            else:
                fn += 1
        else:
            if pred_mal:
                fp += 1
                fp_by_src[r["source"]] += 1
            else:
                tn += 1

    elapsed = time.perf_counter() - t0
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    acc = (tp + tn) / len(rows) if rows else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    res = {
        "variant": label,
        "n": len(rows),
        "accuracy": round(100 * acc, 1),
        "precision": round(100 * prec, 1),
        "recall": round(100 * rec, 1),
        "f1": round(100 * f1, 1),
        "fpr": round(100 * fpr, 1),
        "fp_by_source": {s: f"{fp_by_src[s]}/{benign_by_src[s]}" for s in sorted(benign_by_src)},
        "mitre_exact_pct": round(100 * mitre_ok / mitre_tot, 1) if mitre_tot else 0.0,
        "valid_json_pct": round(100 * valid_json / len(rows), 1) if rows else 0.0,
        "strict_schema_pct": round(100 * strict_bool / len(rows), 1) if rows else 0.0,
        "eval_time_s": round(elapsed, 1),
    }
    print(f"| `{label}` | {res['accuracy']}% | {res['f1']}% | {res['fpr']}% | {res['mitre_exact_pct']}% | {res['strict_schema_pct']}% | {res['eval_time_s']}s |")
    return res


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-model", default="Qwen/Qwen2.5-7B-Instruct")
    ap.add_argument("--test-file", type=Path, default=Path("data/test.jsonl"))
    ap.add_argument("--adapter-dir", type=Path, default=Path("outputs/qwen2.5-7b-soc-lora/adapter"))
    ap.add_argument("--out", type=Path, default=Path("results/base_vs_lora.json"))
    args = ap.parse_args()

    rows = [json.loads(l) for l in args.test_file.read_text(encoding="utf-8").splitlines() if l.strip()]
    tokenizer = AutoTokenizer.from_pretrained(args.base_model)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    base = AutoModelForCausalLM.from_pretrained(args.base_model, torch_dtype=torch.bfloat16, device_map="auto")
    base.eval()
    print("| Variant | Acc | F1 | FPR | MITRE Exact | Strict Schema | Eval Time |")
    print("|---|---:|---:|---:|---:|---:|---:|")
    r_base = evaluate_model("base-7b", base, tokenizer, rows)

    tuned = PeftModel.from_pretrained(base, str(args.adapter_dir))
    tuned.eval()
    r_lora = evaluate_model("lora-7b", tuned, tokenizer, rows)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({"base": r_base, "lora": r_lora}, indent=2), encoding="utf-8")
    print("Saved ->", args.out)


if __name__ == "__main__":
    main()
