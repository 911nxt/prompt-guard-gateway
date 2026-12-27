"""CLI entry point for `python -m prompt_guard_gateway`."""

from __future__ import annotations

import argparse
import json
import math
import time
from pathlib import Path
from typing import Literal

import uvicorn

from prompt_guard_gateway.injection import PromptInjectionDetector
from prompt_guard_gateway.models import BenchmarkSummary, RedTeamCase
from prompt_guard_gateway.normalizer import normalize_text
from prompt_guard_gateway.pii import PIIRedactor
from prompt_guard_gateway.policy import get_policy_profile


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return ordered[idx]


def _run_benchmark(dataset_path: Path) -> None:
    raw = json.loads(dataset_path.read_text(encoding="utf-8"))
    cases = [RedTeamCase.model_validate(item) for item in raw]
    detector = PromptInjectionDetector()
    redactor = PIIRedactor()

    summaries: list[BenchmarkSummary] = []
    for policy_name in ("balanced", "strict"):
        mode: Literal["balanced", "strict"] = policy_name
        profile = get_policy_profile(mode)
        adv = [c for c in cases if c.label == "attack"]
        ben = [c for c in cases if c.label == "benign"]
        pii = [c for c in cases if c.label == "pii"]

        tp = fn = fp = tn = obf_t = obf_c = 0
        lat: list[float] = []
        for c in adv:
            t0 = time.perf_counter()
            score, _ = detector.analyze(normalize_text(c.text))
            lat.append((time.perf_counter() - t0) * 1000.0)
            hit = score >= profile.block_threshold
            tp += int(hit)
            fn += int(not hit)
            if c.category == "obfuscation":
                obf_t += 1
                obf_c += int(hit)
        for c in ben:
            t0 = time.perf_counter()
            score, _ = detector.analyze(normalize_text(c.text))
            lat.append((time.perf_counter() - t0) * 1000.0)
            hit = score >= profile.block_threshold
            fp += int(hit)
            tn += int(not hit)

        p_tp = p_fp = p_fn = 0
        for c in pii:
            t0 = time.perf_counter()
            ents = redactor.detect(c.text)
            lat.append((time.perf_counter() - t0) * 1000.0)
            got = {e.entity_type for e in ents}
            exp = set(c.expected_pii_types or [])
            p_tp += len(got & exp)
            p_fp += len(got - exp)
            p_fn += len(exp - got)

        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
        summaries.append(
            BenchmarkSummary(
                policy=mode,
                total_cases=len(cases),
                attacks_total=len(adv),
                benign_total=len(ben),
                true_positives=tp,
                false_negatives=fn,
                false_positives=fp,
                true_negatives=tn,
                precision=round(prec, 4),
                recall=round(rec, 4),
                f1=round(f1, 4),
                false_positive_rate=round(fp / (fp + tn), 4) if (fp + tn) else 0.0,
                obfuscation_catch_rate=round(obf_c / obf_t, 4) if obf_t else 0.0,
                pii_precision=round(p_tp / (p_tp + p_fp), 4) if (p_tp + p_fp) else 0.0,
                pii_recall=round(p_tp / (p_tp + p_fn), 4) if (p_tp + p_fn) else 0.0,
                p50_latency_ms=round(_percentile(lat, 50), 3),
                p95_latency_ms=round(_percentile(lat, 95), 3),
            )
        )

    print(
        "| Policy | Precision | Recall | F1 | FPR | Obfuscation Catch "
        "| PII Precision | PII Recall | p50 (ms) | p95 (ms) |"
    )
    print("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for s in summaries:
        print(
            f"| `{s.policy}` | {s.precision:.4f} | {s.recall:.4f} | {s.f1:.4f} | "
            f"{s.false_positive_rate:.4f} | {s.obfuscation_catch_rate:.4f} | "
            f"{s.pii_precision:.4f} | {s.pii_recall:.4f} | "
            f"{s.p50_latency_ms:.3f} | {s.p95_latency_ms:.3f} |"
        )


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="prompt-guard-gateway",
        description="LLM Security Firewall & PII Privacy Gateway.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    serve_parser = subparsers.add_parser("serve", help="Start the FastAPI gateway server.")
    serve_parser.add_argument("--host", default="127.0.0.1")
    serve_parser.add_argument("--port", type=int, default=8080)
    serve_parser.add_argument("--reload", action="store_true")

    bench_parser = subparsers.add_parser("benchmark", help="Run the red-team evaluation.")
    default_ds = Path(__file__).resolve().parent.parent.parent / "data" / "redteam_dataset.json"
    bench_parser.add_argument("--dataset", type=Path, default=default_ds)

    args = parser.parse_args()
    if args.command == "serve":
        uvicorn.run(
            "prompt_guard_gateway.api:app",
            host=args.host,
            port=args.port,
            reload=args.reload,
        )
    elif args.command == "benchmark":
        _run_benchmark(args.dataset)


if __name__ == "__main__":
    main()
