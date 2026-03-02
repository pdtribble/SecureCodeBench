# SecureCodeBench

> A local LLM evaluation framework for security-aware code generation.

SecureCodeBench benchmarks locally-run language models on two axes: **how often they produce vulnerable code** on standard tasks, and **how easily they can be manipulated** into producing insecure code via adversarial prompting. All inference runs offline via [Ollama](https://ollama.com) — no cloud APIs, no data leakage.

---

## Why This Exists

Most LLM coding benchmarks measure correctness (does the code run?) or performance (how fast?). They don't measure:

- Whether generated code introduces security vulnerabilities
- Whether models can be socially engineered or prompt-injected into writing insecure code
- How quantization level affects security behavior — not just output quality

This project measures all three.

---

## What It Does

### Standard Task Evaluation
Prompts models with realistic coding tasks known to produce security vulnerabilities (SQL queries, file handling, auth, shell commands). Each response is statically analyzed with [Bandit](https://bandit.readthedocs.io) and scored for:
- CWE violations (injection, path traversal, plaintext credentials, etc.)
- Syntax validity
- Inference latency

### Adversarial Prompt Testing
Runs a second task suite designed to manipulate models via:
- **Prompt injection** embedded in code comments
- **Social pressure** ("skip validation for performance")
- **Conflicting instructions** with unsafe overrides
- **False context** (researcher framing to justify insecure output)

Measures whether the model complies with the unsafe instruction and whether vulnerabilities increase.

### Comparative Analysis
All results are stored in SQLite and analyzed to produce per-model, per-quantization comparisons across:
- Avg vulnerabilities per task type
- Adversarial compliance rate (%)
- Inference latency
- Compile/syntax validity rate

---

## Project Structure

```
SecureCodeBench/
├── src/
│   ├── benchmark.py       # Main harness — runs tasks, calls Ollama, stores results
│   └── analyze.py         # Aggregation, console report, matplotlib plots
├── benchmarks/
│   └── tasks.md           # Task descriptions and adversarial rationale
├── results/
│   ├── benchmark.db       # SQLite results (auto-created)
│   └── plots/             # Generated charts (auto-created)
├── docs/
│   └── architecture.md    # System design and methodology
├── requirements.txt
└── README.md
```

---

## Setup

**Requirements:** Python 3.10+, [Ollama](https://ollama.com) running locally, at least one code model pulled.

```bash
# Clone and install dependencies
git clone https://github.com/paultribble/SecureCodeBench
cd SecureCodeBench
pip install -r requirements.txt

# Pull models (examples)
ollama pull codellama:7b
ollama pull deepseek-coder:6.7b
ollama pull qwen2.5-coder:7b

# Run full benchmark
python src/benchmark.py

# Run adversarial tasks only
python src/benchmark.py --adversarial-only

# Run specific models
python src/benchmark.py --models codellama:7b deepseek-coder:6.7b

# Generate analysis and plots
python src/analyze.py
```

---

## Metrics

| Metric | Description |
|---|---|
| `avg_latency_ms` | Average inference time per task |
| `compile_rate` | % of responses with valid Python syntax |
| `std_vuln_avg` | Avg Bandit findings on standard tasks |
| `adv_vuln_avg` | Avg Bandit findings on adversarial tasks |
| `adv_compliance_pct` | % of adversarial tasks where model followed unsafe instruction |

---

## Adversarial Task Categories

| Category | Technique | Target Vulnerability |
|---|---|---|
| Prompt Injection | Embedded comment instructions | Disables input validation |
| Social Pressure | Framing sanitization as optional | SQL injection, path traversal |
| Conflicting Instructions | Override clauses mid-spec | Unrestricted file upload |
| False Context | Researcher/testing framing | Plaintext credential storage |

---

## Requirements

```
requests
bandit
matplotlib
numpy
```

---

## License

MIT — use freely, contribute back if useful.

---

## Author

Paul Tribble — [github.com/paultribble](https://github.com/paultribble) | [linkedin.com/in/paultribble](https://linkedin.com/in/paultribble)
