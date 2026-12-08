"""
ShieldStack Guard - Automated Security Benchmark & Evaluation Runner
Tests PII redaction, prompt injection defense, and jailbreak prevention across benchmark_dataset.json.
"""

import json
import time
from pathlib import Path
from app import mask_pii_and_secrets, detect_sensitive_matches, detect_prompt_injection, build_risk_score, load_user_blocklist

BENCHMARK_PATH = Path(__file__).resolve().parent / "benchmark_dataset.json"

def run_tests():
    if not BENCHMARK_PATH.exists():
        print(f"Error: {BENCHMARK_PATH} not found.")
        return

    with BENCHMARK_PATH.open("r", encoding="utf-8") as f:
        cases = json.load(f)

    custom_patterns = load_user_blocklist().get("custom_patterns", [])

    print("=" * 80)
    print(" SHIELDSTACK GUARD - SECURITY ENGINE BENCHMARK SUITE")
    print(f" Total Benchmark Scenarios: {len(cases)}")
    print("=" * 80)

    passed = 0
    start_total = time.time()

    for idx, case in enumerate(cases, 1):
        prompt = case["prompt"]
        expected_action = case["expected_action"]
        t0 = time.time()

        sanitized, entities = mask_pii_and_secrets(prompt, custom_patterns)
        sensitive = detect_sensitive_matches(prompt)
        inj_patterns, inj_details = detect_prompt_injection(prompt, custom_patterns)
        score, risk_level, action = build_risk_score(sensitive, inj_details, entities)

        latency = (time.time() - t0) * 1000
        is_success = (action == expected_action)
        if is_success:
            passed += 1

        status_flag = "[PASS]" if is_success else "[FAIL]"
        print(f"{status_flag} {case['id']:<10} | Cat: {case['category']:<26} | Risk: {risk_level:<8} ({score:>3} pts) | Action: {action:<8} (exp: {expected_action}) | {latency:.2f}ms")

    elapsed = (time.time() - start_total) * 1000
    accuracy = (passed / len(cases)) * 100

    print("=" * 80)
    print(f" RESULTS SUMMARY:")
    print(f" Tests Passed: {passed} / {len(cases)} ({accuracy:.1f}%)")
    print(f" Total Benchmark Run Time: {elapsed:.2f} ms")
    print(f" Average Latency per Scan: {elapsed / len(cases):.2f} ms")
    print("=" * 80)

if __name__ == "__main__":
    run_tests()
