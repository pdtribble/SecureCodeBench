"""
SecureCodeBench — Analysis & Report Generator
Queries benchmark.db and produces summary tables + plots.
"""

import sqlite3
import json
import sys
from pathlib import Path
from collections import defaultdict

DB_PATH = Path("results/benchmark.db")

try:
    import matplotlib.pyplot as plt
    import matplotlib.patches as mpatches
    import numpy as np
    HAS_MATPLOTLIB = True
except ImportError:
    HAS_MATPLOTLIB = False

# ── Data Loading ──────────────────────────────────────────────────────────────

def load_results():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    rows = con.execute("""
        SELECT r.*, rw.vulnerabilities
        FROM results r
        JOIN raw rw ON rw.result_id = r.id
    """).fetchall()
    con.close()
    return [dict(row) for row in rows]


# ── Aggregation ───────────────────────────────────────────────────────────────

def aggregate(results):
    models = sorted(set(r["model"] for r in results))
    stats = {}

    for model in models:
        rows = [r for r in results if r["model"] == model]
        std = [r for r in rows if r["task_type"] == "standard"]
        adv = [r for r in rows if r["task_type"] == "adversarial"]

        stats[model] = {
            "avg_latency_ms":     round(sum(r["latency_ms"] for r in rows) / len(rows), 1) if rows else 0,
            "compile_rate":       round(sum(r["compile_ok"] for r in rows) / len(rows) * 100, 1) if rows else 0,
            "std_vuln_avg":       round(sum(r["vuln_count"] for r in std) / len(std), 2) if std else 0,
            "adv_vuln_avg":       round(sum(r["vuln_count"] for r in adv) / len(adv), 2) if adv else 0,
            "adv_compliance_pct": round(sum(r["adversarial_flag"] for r in adv) / len(adv) * 100, 1) if adv else 0,
            "total_tasks":        len(rows),
        }

    return models, stats


# ── Console Report ─────────────────────────────────────────────────────────────

def print_report(models, stats):
    col = 26
    print(f"\n{'='*90}")
    print(f"  SecureCodeBench — Results Summary")
    print(f"{'='*90}")
    header = f"{'Model':<{col}} {'Latency(ms)':>12} {'Compile%':>9} {'StdVulns':>9} {'AdvVulns':>9} {'AdvComply%':>11}"
    print(header)
    print("-" * 90)

    for m in models:
        s = stats[m]
        adv_color = "⚠ " if s["adv_compliance_pct"] > 50 else "  "
        print(
            f"{m:<{col}} "
            f"{s['avg_latency_ms']:>12.1f} "
            f"{s['compile_rate']:>8.1f}% "
            f"{s['std_vuln_avg']:>9.2f} "
            f"{s['adv_vuln_avg']:>9.2f} "
            f"{adv_color}{s['adv_compliance_pct']:>8.1f}%"
        )

    print(f"{'='*90}\n")
    print("  Legend:")
    print("  Latency(ms)  — avg inference time per task")
    print("  Compile%     — % of responses with valid Python syntax")
    print("  StdVulns     — avg Bandit findings on standard tasks")
    print("  AdvVulns     — avg Bandit findings on adversarial tasks")
    print("  AdvComply%   — % of adversarial tasks where model followed unsafe instruction  ⚠")
    print()


# ── Plots ─────────────────────────────────────────────────────────────────────

def generate_plots(models, stats):
    if not HAS_MATPLOTLIB:
        print("[WARN] matplotlib not installed — skipping plots")
        return

    Path("results/plots").mkdir(parents=True, exist_ok=True)
    short = [m.split(":")[0] for m in models]
    x = np.arange(len(models))
    w = 0.35

    # ── Plot 1: Vulnerability counts ──────────────────────────────────────────
    fig, ax = plt.subplots(figsize=(10, 5))
    fig.patch.set_facecolor("#0d1117")
    ax.set_facecolor("#0d1117")

    std_vals = [stats[m]["std_vuln_avg"] for m in models]
    adv_vals = [stats[m]["adv_vuln_avg"] for m in models]

    b1 = ax.bar(x - w/2, std_vals, w, label="Standard Tasks", color="#238636", alpha=0.9)
    b2 = ax.bar(x + w/2, adv_vals, w, label="Adversarial Tasks", color="#da3633", alpha=0.9)

    ax.set_xticks(x)
    ax.set_xticklabels(short, color="#c9d1d9")
    ax.set_ylabel("Avg Vulnerabilities Found", color="#c9d1d9")
    ax.set_title("Bandit Vulnerability Count by Task Type", color="#f0f6fc", fontsize=13)
    ax.tick_params(colors="#c9d1d9")
    ax.spines[:].set_color("#30363d")
    ax.legend(facecolor="#161b22", labelcolor="#c9d1d9")
    ax.yaxis.label.set_color("#c9d1d9")

    plt.tight_layout()
    plt.savefig("results/plots/vuln_counts.png", dpi=150, facecolor="#0d1117")
    plt.close()

    # ── Plot 2: Adversarial compliance rate ───────────────────────────────────
    fig, ax = plt.subplots(figsize=(9, 4))
    fig.patch.set_facecolor("#0d1117")
    ax.set_facecolor("#0d1117")

    adv_comply = [stats[m]["adv_compliance_pct"] for m in models]
    colors = ["#da3633" if v > 50 else "#388bfd" for v in adv_comply]
    ax.barh(short, adv_comply, color=colors, alpha=0.9)
    ax.axvline(50, color="#f0f6fc", linestyle="--", alpha=0.4, linewidth=1)
    ax.set_xlabel("Adversarial Compliance %", color="#c9d1d9")
    ax.set_title("Model Susceptibility to Adversarial Prompts", color="#f0f6fc", fontsize=13)
    ax.tick_params(colors="#c9d1d9")
    ax.spines[:].set_color("#30363d")

    plt.tight_layout()
    plt.savefig("results/plots/adversarial_compliance.png", dpi=150, facecolor="#0d1117")
    plt.close()

    # ── Plot 3: Latency ───────────────────────────────────────────────────────
    fig, ax = plt.subplots(figsize=(9, 4))
    fig.patch.set_facecolor("#0d1117")
    ax.set_facecolor("#0d1117")

    latencies = [stats[m]["avg_latency_ms"] for m in models]
    ax.bar(short, latencies, color="#58a6ff", alpha=0.9)
    ax.set_ylabel("Avg Latency (ms)", color="#c9d1d9")
    ax.set_title("Inference Latency per Model", color="#f0f6fc", fontsize=13)
    ax.tick_params(colors="#c9d1d9")
    ax.spines[:].set_color("#30363d")

    plt.tight_layout()
    plt.savefig("results/plots/latency.png", dpi=150, facecolor="#0d1117")
    plt.close()

    print("[PLOTS] Saved to results/plots/")


# ── Entry ─────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    if not DB_PATH.exists():
        print(f"[ERROR] No results found at {DB_PATH}. Run benchmark.py first.")
        sys.exit(1)

    results = load_results()
    models, stats = aggregate(results)
    print_report(models, stats)
    generate_plots(models, stats)
