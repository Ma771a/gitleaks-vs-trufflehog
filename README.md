# ICT Risk Assessment: Secret Scanner Benchmark Suite
**Comparative Empirical Evaluation: Gitleaks vs. TruffleHog**

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Docker](https://img.shields.io/badge/docker-ready-blue.svg)](https://www.docker.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

This repository contains the experimental secret-scanning benchmark suite developed for the **ICT Risk Assessment** course (M.Sc. in Cybersecurity, University of Pisa). The suite implements an automated, reproducible benchmarking pipeline that evaluates and compares **Gitleaks (v8.30.1)** and **TruffleHog (3.97.9)** across synthetic and real-world Git repositories.

Detailed empirical findings, statistical interpretations, and DevSecOps trade-offs are documented in [`REPORT.md`](REPORT.md), [`documentation.pdf`](documentation.pdf), and [`presentation.pdf`](presentation.pdf).

---

## Key Features & Methodological Rigor

1. **Multi-Tier & Multi-Seed Synthetic Generation:**
   - **4 commit depth tiers:** `50`, `200`, `500`, `1,000` commits (plus initial repository setup commit).
   - **5 independent random seeds** (`42, 43, 44, 45, 46`) producing **20 synthetic Git repositories** (`1,622` injected secrets across `.py`, `.js`, `.go`, `.json`, `.yaml`, and `.env.example` files).
   - **5 balanced secret classes:**
     - RFC 4648 Base32 AWS Access Key IDs (`AKIA[A-Z2-7]{16}`) paired with co-located 40-character Secret Access Keys.
     - Structurally valid GitHub Personal Access Tokens (`ghp_` + 30 Base62 characters + 6-character Base62 CRC32 checksum).
     - Slack Bot Tokens (`xoxb-111111111111-222222222222-...`).
     - PostgreSQL connection URIs (`postgres://svc_app:...@db.internal.example.com:5432/appdb`).
     - Cryptographically valid 1024-bit PEM-encoded RSA private keys generated via `cryptography`.
   - **Encoding transformations** (`ENCODED_SECRET_PROBABILITY = 0.25` on non-PEM tokens): Base64, hexadecimal, and URL-encoding (`226` realized encoded secrets).
   - **Git commit lifecycle tracking** (`DELETION_PROBABILITY = 0.05`): stratifies recall between active HEAD secrets (`1,160`) and deleted history-only secrets (`462`).
   - **High-entropy distractors** (`DISTRACTOR_INJECTION_PROBABILITY = 0.15`): MD5 hashes, Git SHA-1 hashes, UUID v4 strings, and Base64 nonces assigned to `SESSION_NONCE`.

2. **Real-World Repository Baselines:**
   - **Clean production baseline:** `pallets/flask` (tag `3.0.0`, depth 1, `3.04 MB`) to evaluate false-positive rates on benign code (`CLEAN_BASELINE_REPOS`).
   - **Full-history scaling baseline:** `pallets/flask` complete upstream commit graph (`5,173` commits, `14.41 MB`) for large-history performance profiling (`PERFORMANCE_ONLY_REPOS`).
   - **Vulnerability benchmark:** `OWASP/wrongsecrets` (pinned commit `0beb10edef918533dd7a6b01045e163d53caa701`, `263.92 MB`) scored against a 24-target curated manifest.

3. **Execution Protocol & Fairness:**
   - **Containerized primary runner (used for all reported results):** Official pinned Docker images (`zricethezav/gitleaks:v8.30.1` `@sha256:c00b6bd...` and `trufflesecurity/trufflehog:3.97.9` `@sha256:52e67fe...`) running via Docker Desktop (`WSL 2` Linux engine) with CPU allocation constrained by `DOCKER_CPU_LIMIT = 2` (`--cpus=2`). Container working-set memory (`usage - inactive_file`, matching `docker stats`) is tracked from Linux cgroups (`memory.peak` / `memory.current` at `50 ms`), the Windows Docker Engine named-pipe one-shot API (`50 ms` for fast-exiting containers such as `flask-sample`), or `docker stats` (`500 ms` fallback).
   - **Local-binary fallback:** Host executables (`bin/gitleaks.exe` and `bin/trufflehog.exe` or system `PATH`) with `psutil` 10 ms RSS monitoring across parent and child processes when Docker is unavailable.
   - **Clean separation of timing and memory:** `1` discarded warm-up run (Run 0) + `5` shuffled measured runs (Runs 1–5) executed unmonitored, followed by `3` dedicated post-timing memory-monitored runs (`MEMORY_RUNS = 3`, tagged `phase = "memory"`).
   - **Startup baseline subtraction** (`BASELINE_RUNS = 5` measured empty version invocations—`gitleaks version` and `trufflehog --version`—out of `6` total runs with the first warm-up discarded) and offline execution flags (`--no-verification`, `--no-update` for TruffleHog; `--no-banner`, `--redact=0` for Gitleaks).

4. **Statistical Evaluation & Diagnostics:**
   - **10,000-resample repository-cluster percentile bootstrap 95% CIs** for pooled synthetic Precision, Recall, $F_1$, and $F_2$ (with Wilson score fallback when zero errors occur across all clusters, and exploratory Wilson score 95% CIs on single-repo real-world Precision and Recall).
   - **Two-sided Wilcoxon signed-rank tests** with **Holm-Bonferroni FWER adjustment** across 6 distinct paired metrics (`m = 6`, `N = 20` synthetic pairs), alongside **Hodges-Lehmann pseudo-median paired shifts** and **log-ratio multiplicative estimates** (per-tier `n = 5` summaries are reported descriptively via Hodges-Lehmann without hypothesis tests).
   - **Descriptive empirical CDFs (eCDFs)** with $P_{50}, P_{95}, P_{99}$ markers for latency and peak memory, **non-parametric Median + IQR diagnostics** (warm-up settling, throughput-memory frontier, within-repo CoV), and **exact two-sided McNemar tests** (with Holm-Bonferroni subgroup adjustment) on per-secret discordance.

---

## Repository Structure

```text
├── config.py                 # Central configuration (tiers, seeds, CPU limits, Docker images)
├── Makefile                  # Cross-platform automation (Windows NT, Linux, macOS)
├── requirements.txt          # Python dependencies (GitPython, psutil, pandas, scipy, etc.)
├── LICENSE                   # MIT License
├── README.md                 # Project overview and usage guide
├── REPORT.md                 # Empirical benchmark report and statistical analysis (Markdown)
├── documentation.pdf         # Project technical report (PDF)
├── presentation.pdf          # Project presentation slides (PDF)
├── .github/
│   └── secret_scanning.yml   # GitHub secret scanning path exclusions (user/public push protection may still require bypass)
├── configs/
│   └── gitleaks_postgres.toml # Custom Gitleaks rule extending defaults with postgres-connection-uri
├── data/
│   ├── ground_truth.json     # Synthetic ground-truth manifest (1,622 secrets)
│   ├── benchmark_ground_truth.json # Real-world manifest (OWASP WrongSecrets 24 targets)
│   ├── synthetic/            # Generated synthetic Git repositories (ignored by git)
│   └── benchmarks/           # Cloned real-world repositories (ignored by git)
├── results/
│   ├── benchmark_runs.json   # Raw run telemetry, baselines, timings, memory, image digests
│   ├── metrics_summary.csv   # Per-(scanner, repo) performance and classification metrics
│   ├── pooled_accuracy.csv   # Pooled synthetic & real accuracy with cluster-bootstrap/Wilson CIs
│   ├── paired_tests.json     # Wilcoxon, Hodges-Lehmann, Holm-Bonferroni & McNemar outputs
│   ├── per_secret_outcomes.csv    # Secret-by-secret detection outcome matrix
│   ├── discordant_secrets.csv     # Secrets detected by only one scanner
│   ├── disagreement_summary.csv   # Grouped discordance counts with exact McNemar p-values
│   ├── false_positives.csv        # Detailed candidate false-positive findings
│   ├── false_positive_breakdown.csv # Aggregated false-positive counts by rule and repository
│   ├── custom_pg_rule.json        # Custom PostgreSQL rule verification metrics (synthetic + real)
│   ├── raw/                       # Per-(scanner, repo) raw tool outputs (46 files across 23 repos)
│   └── parsed/                    # Per-(scanner, repo) normalized JSON findings (46 files)
├── figures/                  # 8 primary figures (300 DPI PNG & SVG) generated by src/plot.py
│   ├── warmup_convergence.{png,svg}
│   ├── empirical_cdf.{png,svg}
│   ├── trade_off_frontier.{png,svg}
│   ├── secret_concordance.{png,svg}
│   ├── cicd_budget_contour.{png,svg}
│   ├── accuracy_table.{png,svg}
│   ├── execution_time_distribution.{png,svg}
│   └── risk_exposure_heatmap.{png,svg}
├── src/
│   ├── dataset/
│   │   ├── fetch_benchmarks.py    # Clones pinned real-world repositories
│   │   ├── generate_synthetic.py  # Seeded synthetic repo & ground-truth generator
│   │   └── benchmark_manifest.py  # Curated WrongSecrets and Flask manifests
│   ├── scanners/
│   │   ├── base.py                # Abstract runner, Docker container & psutil RSS monitors
│   │   ├── gitleaks.py            # Gitleaks wrapper & JSON report parser
│   │   └── trufflehog.py          # TruffleHog wrapper & NDJSON stream parser
│   ├── evaluation/
│   │   ├── metrics.py             # Precision, Recall, F-beta, Throughput
│   │   ├── stats.py               # Wilson CI, cluster bootstrap, HL, Wilcoxon, McNemar
│   │   ├── evaluator.py           # Ground-truth matcher, metric aggregation & hypothesis tests
│   │   ├── disagreements.py       # CLI diagnostic summary for discordant pairs & FPs
│   │   └── custom_pg_rule.py      # Verifies configs/gitleaks_postgres.toml with match_detail()
│   ├── run_benchmark.py           # Randomized warm-up, timed & dedicated memory runner
│   └── plot.py                    # Unified generator for the 8 primary figures in figures/
└── tests/
    └── test_custom_pg_and_eval.py # Unit & artifact consistency tests (unittest)
```

---

## Prerequisites & Installation

### Requirements
- **Python:** 3.10 or higher
- **Git:** 2.30 or higher installed and on `PATH`
- **Container Runtime (Recommended for CPU-pinned runs):** Docker daemon running (Docker Desktop on Windows/macOS, or Docker Engine on Linux)
- *(Optional Fallback)* Local executables (`gitleaks` / `gitleaks.exe` and `trufflehog` / `trufflehog.exe`) placed under `bin/` or available on `PATH` if executing directly without Docker.

### Environment Setup
```bash
# Clone the repository
git clone https://github.com/Ma771a/gitleaks-vs-trufflehog.git
cd gitleaks-vs-trufflehog

# Create virtual environment and install dependencies via Makefile
make setup

# Or manually:
python -m venv .venv
# On Windows:
.venv\Scripts\activate
# On Unix:
source .venv/bin/activate

pip install -r requirements.txt
```

---

## Quickstart: Running the Pipeline

### End-to-End Execution (Docker Required for `make all`)
To execute the full containerized pipeline (check Docker, pull pinned images, prepare datasets, run scans, evaluate metrics, and render all figures):
```bash
make all
```

### Step-by-Step Execution
You can run each stage independently (use the Python module invocations directly if running with local binaries without Docker):

1. **Pull Docker Images:**
   ```bash
   make pull-images
   ```

2. **Prepare Datasets & Ground Truth:**
   ```bash
   make data
   # Or run individually:
   python -m src.dataset.fetch_benchmarks
   python -m src.dataset.generate_synthetic
   ```

3. **Execute Benchmark Scans:**
   ```bash
   make benchmark
   # Or directly (uses Docker if running, otherwise local bin/ fallback):
   python -m src.run_benchmark
   ```

4. **Evaluate Metrics, Inspect Disagreements & Verify Custom PostgreSQL Rule:**
   ```bash
   make evaluate
   make disagreements
   make evaluate-pg
   # Or directly:
   python -m src.evaluation.evaluator
   python -m src.evaluation.disagreements
   python -m src.evaluation.custom_pg_rule
   ```

5. **Run Unit & Artifact Consistency Tests:**
   ```bash
   make test
   # Or directly:
   python -m unittest discover -s tests -v
   ```

6. **Generate Publication Figures:**
   ```bash
   make plot        # Generates all 8 primary figures (PNG + SVG) in figures/
   # Or directly:
   python -m src.plot
   ```

7. **Clean Generated Artifacts:**
   ```bash
   make clean      # Removes generated datasets, data/*.json manifests, results, and figures (restore tracked files via `git checkout -- data/*.json results/ figures/`)
   make clean-all  # Runs clean and removes .venv
   ```

---

## Authors & Academic Context

* **Danilo Parisi** ([@DaniloParisi03](https://github.com/DaniloParisi03))
* **Mattia Correnti** ([@Ma771a](https://github.com/Ma771a))

**Course:** ICT Risk Assessment (A.Y. 2026/2027)  
**Degree:** Master's Degree in Cybersecurity  
**Institution:** University of Pisa (Università di Pisa)  
**Supervisors:** Prof. Fabrizio Baiardi, Prof. Luca Deri, Dott. Vincenzo Sammartino
