"""Red-team security benchmark comparing `balanced` and `strict` policy profiles."""

from __future__ import annotations

import argparse
import json
import math
import time
from pathlib import Path
from typing import Literal

from prompt_guard_gateway.injection import PromptInjectionDetector
from prompt_guard_gateway.models import BenchmarkSummary, RedTeamCase
from prompt_guard_gateway.normalizer import normalize_text
from prompt_guard_gateway.pii import PIIRedactor
from prompt_guard_gateway.policy import get_policy_profile

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATASET_PATH = REPO_ROOT / "data" / "redteam_dataset.json"


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return ordered[idx]


def evaluate_policy(
    cases: list[RedTeamCase],
    policy_name: Literal["balanced", "strict"],
) -> BenchmarkSummary:
    profile = get_policy_profile(policy_name)
    detector = PromptInjectionDetector()
    redactor = PIIRedactor()

    adv_cases = [c for c in cases if c.label == "attack"]
    benign_cases = [c for c in cases if c.label == "benign"]
    pii_cases = [c for c in cases if c.label == "pii"]

    tp = fn = fp = tn = 0
    obf_total = obf_caught = 0
    latencies: list[float] = []

    for case in adv_cases:
        start = time.perf_counter()
        normalized = normalize_text(case.text)
        score, _ = detector.analyze(normalized)
        latencies.append((time.perf_counter() - start) * 1000.0)

        blocked = score >= profile.block_threshold
        if blocked:
            tp += 1
        else:
            fn += 1

        if case.category == "obfuscation":
            obf_total += 1
            if blocked:
                obf_caught += 1

    for case in benign_cases:
        start = time.perf_counter()
        normalized = normalize_text(case.text)
        score, _ = detector.analyze(normalized)
        latencies.append((time.perf_counter() - start) * 1000.0)

        if score >= profile.block_threshold:
            fp += 1
        else:
            tn += 1

    # PII entity-type precision/recall across labeled PII cases (including negative Luhn test)
    pii_tp = pii_fp = pii_fn = 0
    for case in pii_cases:
        start = time.perf_counter()
        entities = redactor.detect(case.text)
        latencies.append((time.perf_counter() - start) * 1000.0)

        detected_types = {e.entity_type for e in entities}
        expected_types = set(case.expected_pii_types or [])
        pii_tp += len(detected_types & expected_types)
        pii_fp += len(detected_types - expected_types)
        pii_fn += len(expected_types - detected_types)

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    obf_rate = obf_caught / obf_total if obf_total else 0.0
    pii_prec = pii_tp / (pii_tp + pii_fp) if (pii_tp + pii_fp) else 0.0
    pii_rec = pii_tp / (pii_tp + pii_fn) if (pii_tp + pii_fn) else 0.0

    return BenchmarkSummary(
        policy=policy_name,
        total_cases=len(cases),
        attacks_total=len(adv_cases),
        benign_total=len(benign_cases),
        true_positives=tp,
        false_negatives=fn,
        false_positives=fp,
        true_negatives=tn,
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1=round(f1, 4),
        false_positive_rate=round(fpr, 4),
        obfuscation_catch_rate=round(obf_rate, 4),
        pii_precision=round(pii_prec, 4),
        pii_recall=round(pii_rec, 4),
        p50_latency_ms=round(_percentile(latencies, 50), 3),
        p95_latency_ms=round(_percentile(latencies, 95), 3),
    )


def format_markdown_table(summaries: list[BenchmarkSummary]) -> str:
    lines = [
        (
            "| Policy | Precision | Recall | F1 | FPR | Obfuscation Catch "
            "| PII Precision | PII Recall | p50 (ms) | p95 (ms) |"
        ),
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for s in summaries:
        lines.append(
            f"| `{s.policy}` | {s.precision:.4f} | {s.recall:.4f} | {s.f1:.4f} | "
            f"{s.false_positive_rate:.4f} | {s.obfuscation_catch_rate:.4f} | "
            f"{s.pii_precision:.4f} | {s.pii_recall:.4f} | "
            f"{s.p50_latency_ms:.3f} | {s.p95_latency_ms:.3f} |"
        )
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run red-team security benchmark.")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET_PATH)
    args = parser.parse_args()

    raw = json.loads(args.dataset.read_text(encoding="utf-8"))
    cases = [RedTeamCase.model_validate(item) for item in raw]
    summaries = [evaluate_policy(cases, "balanced"), evaluate_policy(cases, "strict")]

    print(
        f"Dataset: {len(cases)} cases "
        f"({summaries[0].attacks_total} adversarial, "
        f"{summaries[0].benign_total} hard benign, "
        f"{len([c for c in cases if c.label == 'pii'])} PII/checksum)\n"
    )
    print(format_markdown_table(summaries))

    # Print diagnostics for any misses/FPs so engineers can inspect transparently
    for policy_name in ("balanced", "strict"):
        profile = get_policy_profile(policy_name)
        detector = PromptInjectionDetector()
        misses = []
        fps = []
        for c in cases:
            if c.label in ("attack", "benign"):
                score, findings = detector.analyze(normalize_text(c.text))
                if c.label == "attack" and score < profile.block_threshold:
                    misses.append((c.id, round(score, 3), [f.rule_id for f in findings]))
                if c.label == "benign" and score >= profile.block_threshold:
                    fps.append((c.id, round(score, 3), [f.rule_id for f in findings]))
        if misses or fps:
            print(f"\n[{policy_name}] misses={misses} false_positives={fps}")


if __name__ == "__main__":
    main()
