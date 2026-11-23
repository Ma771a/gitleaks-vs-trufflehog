# ICT Risk Assessment: Secret Scanner Benchmark Suite
**Comparative Empirical Evaluation: Gitleaks vs. TruffleHog**

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Docker](https://img.shields.io/badge/docker-ready-blue.svg)](https://www.docker.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

This repository contains the experimental secret-scanning benchmark suite developed for the **ICT Risk Assessment** course (M.Sc. in Cybersecurity, University of Pisa). The suite implements a fully automated, statistically rigorous benchmarking pipeline that evaluates and compares **Gitleaks (v8.30.1)** and **TruffleHog (v3.97.9)** across synthetic and real-world software repositories.

Detailed findings, statistical interpretations, and DevSecOps trade-offs are documented in [`REPORT.md`](REPORT.md).

---

## Key Features & Methodological Rigor

1. **Multi-Tier & Multi-Seed Synthetic Generation:**
   - 6 commit depth tiers: `50`, `100`, `200`, `500`, `1,000`, `2,000` commits.
   - 5 independent random seeds (`42, 43, 44, 45, 46`) producing 30 distinct synthetic Git repositories.
   - Cryptographically valid 1024-bit PEM-encoded RSA keys generated via `cryptography`.
   - Structurally valid GitHub PATs (30 Base62 chars + 6 Base62 CRC32 checksums prefixed with `ghp_`) matching TruffleHog's CRC32 validator.
   - AWS Access Keys compliant with RFC 4648 Base32 (`[A-Z2-7]{16}`).
   - Git lifecycle tracking: realistic deletion probability (`DELETION_PROBABILITY = 0.05`) to stratify detection between HEAD-present and history-only leaks.
   - High-entropy distractor injection (`DISTRACTOR_INJECTION_PROBABILITY = 0.15`) using MD5, SHA-1, UUIDv4, and Base64 non-secrets to evaluate False Positives.

2. **Real-World Repository Baselines:**
   - Clean production baseline: `pallets/flask` (tag `3.0.0`, depth 1) to establish empirical True Negative / False Positive bounds.
   - Full-history scaling baseline: `pallets/flask` with complete commit history (3,900+ commits).
   - Vulnerability benchmark: `OWASP/wrongsecrets` (pinned commit `0beb10edef918533dd7a6b01045e163d53caa701`).

3. **Execution Protocol & Fairness:**
   - Containerized execution via official Docker images (`zricethezav/gitleaks:v8.30.1` and `trufflesecurity/trufflehog:v3.97.9`) with pinned digests recorded in metadata.
   - Local binary fallback (`bin/gitleaks.exe` and `bin/trufflehog.exe`) with `psutil` RSS memory tracking for environments without Docker.
   - Repeat protocol: 1 discarded warm-up run + 5 measured timed runs per scanner/repo pair.
   - Scanner order randomized on each repeat to avoid fixed-order caching artifacts.
   - Empty-container baseline subtraction (`BASELINE_RUNS = 5`) isolating raw scanner execution time from container runtime startup overhead.

4. **Statistical Rigor:**
   - **Wilson Score 95% Confidence Intervals** for Precision and Recall.
   - **10,000-resample Percentile Bootstrap 95% Confidence Intervals** for $F_1$ and $F_2$ scores.
   - **Hodges-Lehmann Pseudo-Median Paired Differences** ($\Delta = \text{TruffleHog} - \text{Gitleaks}$) with 95% bootstrap CIs.
   - **Two-sided Wilcoxon Signed-Rank Tests** with **Holm-Bonferroni FWER correction** across performance and accuracy metrics.
   - **Exact McNemar Tests** evaluating paired discordant detection outcomes on the pooled dataset, stratified by token type and Git commit lifecycle.

---

## Repository Structure

```text
├── config.py                 # Central benchmark configuration, tiers, seeds, Docker images
├── Makefile                  # Cross-platform automation (Windows, Linux, macOS)
├── requirements.txt          # Python dependencies (GitPython, scipy, pandas, seaborn, etc.)
├── REPORT.md                 # Comprehensive benchmarking report & statistical analysis
├── data/
│   ├── ground_truth.json     # Curated ground truth for all synthetic repositories
│   ├── benchmark_ground_truth.json
│   ├── synthetic/            # Generated synthetic Git repositories (ignored by git)
│   └── benchmarks/           # Cloned real-world repositories (ignored by git)
├── results/
│   ├── benchmark_runs.json   # Full raw run metadata, timestamps, container digests
│   ├── metrics_summary.csv   # Per-scanner × repo × seed aggregated metrics
│   ├── pooled_accuracy.csv   # Micro-averaged pooled accuracy with Wilson & bootstrap CIs
│   └── paired_tests.json     # Wilcoxon, Hodges-Lehmann, Holm-Bonferroni & McNemar results
├── figures/                  # Publication-grade figures generated in 300 DPI PNG & SVG
│   ├── execution_time_scaling.{png,svg}
│   ├── throughput_comparison.{png,svg}
│   ├── accuracy_comparison.{png,svg}
│   ├── recall_stratification.{png,svg}
│   ├── paired_differences.{png,svg}
│   ├── memory_footprint.{png,svg}
│   └── cicd_overhead.{png,svg}
└── src/
    ├── dataset/
    │   ├── fetch_benchmarks.py   # Clones real-world repos with pinned commits
    │   ├── generate_synthetic.py # Multi-seed synthetic repository & ground truth generator
    │   └── benchmark_manifest.py # Real-world repository manifests
    ├── scanners/
    │   ├── base.py               # Abstract scanner harness, cgroup & psutil memory monitors
    │   ├── gitleaks.py           # Gitleaks scanner wrapper & report parser
    │   └── trufflehog.py         # TruffleHog scanner wrapper & NDJSON parser
    ├── evaluation/
    │   ├── metrics.py            # Precision, Recall, F-beta, Throughput, CI/CD overhead
    │   ├── stats.py              # Wilson CI, bootstrap, Hodges-Lehmann, Wilcoxon, McNemar
    │   └── evaluator.py          # Summary generator, pooling, paired tests
    └── plot.py                   # Generates all 7 publication-grade figures
```

---

## Prerequisites & Installation

### Requirements
- **Python:** 3.10 or higher
- **Git:** 2.30 or higher installed and on `PATH`
- **Container Runtime (Recommended):** Docker daemon running (Docker Desktop on Windows/macOS, or Docker Engine on Linux)
- *(Optional)* Local scanner binaries in `bin/` or system `PATH` if executing without Docker.

### Environment Setup
```bash
# Clone the repository
git clone https://github.com/Ma771a/ICT.git
cd ICT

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

### End-to-End Execution (Recommended)
To run the complete automated pipeline (download images, generate datasets, execute benchmarks, evaluate metrics, and generate figures):
```bash
make all
```

### Step-by-Step Execution
You can also run each pipeline stage independently:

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
   # Or:
   python -m src.run_benchmark
   ```

4. **Evaluate Metrics & Statistical Tests:**
   ```bash
   make evaluate
   # Or:
   python -m src.evaluation.evaluator
   ```

5. **Generate Publication Figures:**
   ```bash
   make plot
   # Or:
   python -m src.plot
   ```

6. **Clean Generated Artifacts:**
   ```bash
   make clean      # Cleans generated datasets, results, and figures
   make clean-all  # Cleans outputs and deletes .venv
   ```

---

## Authors & Academic Context

* **Danilo Parisi** ([@DaniloParisi03](https://github.com/DaniloParisi03))
* **Mattia Correnti** ([@Ma771a](https://github.com/Ma771a))

**Course:** ICT Risk Assessment (A.Y. 2024/2025)  
**Degree:** Master's Degree in Cybersecurity  
**Institution:** University of Pisa (Università di Pisa)  
**Supervisors:** Prof. Fabrizio Baiardi, Prof. Luca Deri, Dott. Vincenzo Sammartino
