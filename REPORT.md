# Secret Scanning Benchmark Report: Gitleaks vs. TruffleHog

**Project Repository:** [ICT (main/src)](https://github.com/Ma771a/ICT)  
**Evaluation Date:** November 2026  
**Benchmarking Environment:** Windows 11 / AMD64 | Python 3.13.0 | Git 2.45+ | Docker / Containerized Isolation  
**Target Scanners:** [Gitleaks](https://github.com/gitleaks/gitleaks) v8.30.1 (`zricethezav/gitleaks:v8.30.1`) | [TruffleHog](https://github.com/trufflesecurity/trufflehog) v3.97.9 (`trufflesecurity/trufflehog:v3.97.9`)  
**Authors:** Danilo Parisi ([@DaniloParisi03](https://github.com/DaniloParisi03)) & Mattia Correnti ([@Ma771a](https://github.com/Ma771a))  
**Academic Context:** ICT Risk Assessment (A.Y. 2024/2025) — Master's Degree in Cybersecurity, University of Pisa  
**Supervisors:** Prof. Fabrizio Baiardi, Prof. Luca Deri, Dott. Vincenzo Sammartino  

---

## 1. Executive Summary

Hardcoded secrets (API tokens, private cryptographic keys, database credentials, OAuth secrets, webhooks) inadvertently committed to version control remain among the most dangerous and widely exploited entry points in modern application security. In the risk assessment lifecycle, automated secret scanning serves as the primary **risk identification control** across developer workstations and CI/CD deployment pipelines. A scanner with false negatives leaves critical risks unidentified, while excessive false positives induce developer alert fatigue and obstruct deployment velocity.

This report provides an empirical, statistically rigorous comparative benchmark of two leading open-source secret scanners:
1. **Gitleaks (v8.30.1)** — An optimized Go-based engine employing pre-compiled regular expressions, path and rule allowances, and entropy heuristics designed for ultra-low latency Git tree traversal.
2. **TruffleHog (v3.97.9)** — An enterprise security detector combining regex rules, multi-layer decoding engines (base64, hex, archive extraction), and live credential validation endpoints.

### Key Empirical Findings at a Glance

| Performance & Efficacy Dimension | Gitleaks (v8.30.1) | TruffleHog (v3.97.9) | Statistical Comparison / Key Takeaway |
| :--- | :---: | :---: | :--- |
| **Peak Commit Scanning Throughput** | **1,791.98 commits/s** | 942.27 commits/s | **Gitleaks (+1.9x to +5.1x speedup)**, $p_{\text{adj}} < 0.001$ |
| **Container Startup Baseline Overhead** | **0.447 s** | 0.580 s | Gitleaks initializes container runtime 23% faster |
| **Pooled Synthetic Recall (All Types)** | **100.0%** [99.89%, 100.0%] | 74.40% [72.95%, 75.79%] | **Gitleaks (+25.6% higher coverage)**, McNemar $p < 0.001$ |
| **Non-Verifiable Token Recall (AWS Keys)** | **100.0%** (926/926) | 0.0% (0/926) | TruffleHog suppresses unverified/unpaired AWS IDs |
| **Structurally Valid Token Recall (PAT, Slack, RSA)**| **100.0%** (2699/2699) | **99.93%** (2697/2699) | **Parity** on CRC32-valid GitHub PATs, Slack, and PEM keys ($p = 1.0$) |
| **Git History Retention (Deleted from HEAD)** | **100.0%** (1007/1007) | 74.58% (751/1007) | Both traverse git history objects; identical type-bound recall |
| **Clean Baseline False Positives (Flask)** | 6 findings *(Docs/tutorials)* | **0 findings** | **TruffleHog (Zero noise on production documentation)** |
| **Average Peak Memory Footprint** | **86.8 – 95.7 MB** | 277.1 – 294.3 MB | **Gitleaks (~3x lower RAM consumption)**, $\Delta_{\text{HL}} = 191.0$ MB |
| **OWASP WrongSecrets Peak RAM** | **210.46 MB** | 594.79 MB | Gitleaks requires 2.8x less memory on complex repositories |
| **CI/CD Pipeline Latency Overhead (120s)** | **0.63% – 2.41%** | 1.80% – 4.41% | Both stay comfortably within the 5% DevSecOps budget |

---

## 2. System Architecture & Measurement Methodology

The benchmarking testbed is structured into a modular, cross-platform pipeline under `src/`:

```text
ICT/
├── config.py                       # Global parameters, Docker tags, commit tiers, random seeds
├── Makefile                        # Cross-platform GNU Makefile (Windows NT / Linux / macOS)
├── requirements.txt                # Pinned dependencies (GitPython, scipy>=1.12, pandas, seaborn)
├── REPORT.md                       # Comprehensive empirical evaluation report
├── data/
│   ├── ground_truth.json           # Curated ground truth manifest (3,625 injected secrets)
│   ├── benchmark_ground_truth.json # Real-world repository manifests (OWASP WrongSecrets, Flask)
│   ├── synthetic/                  # 30 synthetic Git repositories (5 seeds × 6 depth tiers)
│   └── benchmarks/                 # Cloned upstream targets (OWASP WrongSecrets, Flask 3.0.0)
├── results/
│   ├── benchmark_runs.json         # Raw run metadata (durations, memory, digests, versions)
│   ├── metrics_summary.csv         # Consolidated accuracy and performance metrics per run
│   ├── pooled_accuracy.csv         # Micro-averaged pooled accuracy with Wilson & bootstrap CIs
│   ├── paired_tests.json           # Wilcoxon, Hodges-Lehmann, and exact McNemar test outputs
│   ├── raw/                        # Unmodified stdout/stderr scanner logs
│   └── parsed/                     # Uniform standardized findings schema (JSON)
├── figures/                        # High-resolution benchmark figures (300 DPI PNG & SVG)
└── src/
    ├── dataset/
    │   ├── benchmark_manifest.py   # Curated ground truth for real-world targets
    │   ├── fetch_benchmarks.py     # Pinned shallow/full clones with progress tracking
    │   └── generate_synthetic.py   # Multi-seed synthetic repository generator with deletion lifecycle
    ├── evaluation/
    │   ├── evaluator.py            # Context-aware finding matcher, pooling, and paired test runner
    │   ├── metrics.py              # Mathematical formulas (Precision, Recall, F1, F2, Throughput)
    │   └── stats.py                # Wilson CIs, bootstrap CIs, Hodges-Lehmann, Wilcoxon, McNemar
    ├── scanners/
    │   ├── base.py                 # Abstract harness, Docker & psutil memory monitors
    │   ├── gitleaks.py             # Gitleaks execution wrapper and report parser
    │   └── trufflehog.py           # TruffleHog execution wrapper and NDJSON parser
    ├── run_benchmark.py            # Randomized repeat runner executing all scanners
    └── plot.py                     # Publication-grade visualization suite
```

```mermaid
flowchart TD
    subgraph DataGeneration["1. Data Generation & Ingestion"]
        A["config.py"] --> B["generate_synthetic.py"]
        A --> C["fetch_benchmarks.py"]
        B --> D[("30 Synthetic Repositories<br/>6 Tiers × 5 Seeds")]
        B --> E["ground_truth.json<br/>(3,625 secrets)"]
        C --> F[("OWASP WrongSecrets<br/>(Pinned 0beb10e)")]
        C --> G[("Flask 3.0.0<br/>(Clean Baseline)")]
        C --> H[("Flask History<br/>(5,173 Commits)")]
    end

    subgraph ExecutionEngine["2. Execution Engine & Repeat Protocol"]
        D --> I["run_benchmark.py"]
        F --> I
        G --> I
        H --> I
        I --> J["Gitleaks (v8.30.1)"]
        I --> K["TruffleHog (v3.97.9)"]
        J --> L["Docker / Subprocess Isolation"]
        K --> L
        L --> M["Memory Monitor<br/>(cgroup v2 & psutil RSS)"]
        L --> N["1 Warm-Up + 5 Measured Runs<br/>Randomized Sequence"]
        L --> O[("results/benchmark_runs.json")]
    end

    subgraph EvaluationAnalytics["3. Statistical Evaluation & Visualization"]
        E --> P["evaluator.py"]
        O --> P
        P --> Q[("results/metrics_summary.csv")]
        P --> R[("results/pooled_accuracy.csv")]
        P --> S[("results/paired_tests.json")]
        Q --> T["plot.py"]
        R --> T
        S --> T
        T --> U["7 Publication Figures<br/>(300 DPI PNG & SVG)"]
    end
```

### 2.1 Synthetic Dataset Generation & Token Integrity
The synthetic repository generator ([`src/dataset/generate_synthetic.py`](src/dataset/generate_synthetic.py)) implements a balanced, reproducible generator across **6 commit depth tiers** (`50, 100, 200, 500, 1,000, 2,000` commits) and **5 independent seeds** (`42, 43, 44, 45, 46`), yielding **30 synthetic Git repositories** and **3,625 injected secrets**.

- **Secret Injection Probability (`SECRET_INJECTION_PROBABILITY = 0.20`):** Each commit has a 20% probability of injecting a secret credential into typical multi-language files (`.py`, `.js`, `.go`, `.json`, `.yaml`).
- **Cryptographic & Structural Realism:**
  1. *AWS Access Key ID:* `AKIA[2-7A-Z]{16}` compliant with RFC 4648 Base32 specifications.
  2. *GitHub Personal Access Token (PAT):* 30 random Base62 characters followed by a 6-character Base62 CRC32 checksum, prefixed with `ghp_`. This ensures tokens pass TruffleHog's built-in CRC32 checksum validation.
  3. *Slack Bot Token:* `xoxb-111111111111-222222222222-{24 alphanumeric chars}`.
  4. *RSA Private Key:* Cryptographically valid 1024-bit PEM-encoded RSA private keys generated via `cryptography.hazmat.primitives.asymmetric.rsa`.
- **Git Commit Lifecycle Tracking (`DELETION_PROBABILITY = 0.05`):** Secrets have a 5% chance per subsequent commit of being deleted. In our dataset, **1,007 secrets (27.8%) were deleted from HEAD**, enabling empirical stratification between leaks present at HEAD vs. history-only leaks.
- **Distractor Injections (`DISTRACTOR_INJECTION_PROBABILITY = 0.15`):** High-entropy non-secret strings (MD5 hashes, Git commit SHAs, UUID v4 tokens, Base64 strings) injected into harmless variable assignments (`SESSION_NONCE`) to benchmark False Positive resistance.

### 2.2 Real-World Benchmarks
To evaluate real-world trade-offs, three external targets are fetched via [`src/dataset/fetch_benchmarks.py`](src/dataset/fetch_benchmarks.py):
1. **Pallets Flask (tag `3.0.0`, depth 1):** Clean production Python web framework with zero intended secrets, serving as the empirical negative baseline for False Positive estimation.
2. **Pallets Flask Full History (5,173 commits, 14.4 MB):** The complete multi-year commit history of Flask, serving as a real-world repository throughput and scaling benchmark (`PERFORMANCE_ONLY_REPOS`).
3. **OWASP WrongSecrets (pinned commit `0beb10edef918533dd7a6b01045e163d53caa701`, 263.9 MB):** Vulnerable Java/Spring benchmark with deliberately exposed credentials across source code, Dockerfiles, and K8s manifests (`PERFORMANCE_ONLY_REPOS`).

### 2.3 Experimental Protocol & Fairness
1. **Docker Container Pinning:** Images pinned to exact immutable versions (`zricethezav/gitleaks:v8.30.1` and `trufflesecurity/trufflehog:v3.97.9`). Local binary fallbacks provided in `bin/`.
2. **Baseline Startup Subtraction:** Scanner invocation overhead is isolated by executing `BASELINE_RUNS = 5` empty-container invocations (`--version`). Net scan time is computed as $T_{\text{net}} = \max(0, T_{\text{raw}} - T_{\text{baseline}})$.
3. **Repeat & Shuffling Protocol:** 1 unmeasured warm-up run + 5 measured timed runs per scanner/repo pair. Execution order is shuffled on every repetition to prevent file-system cache bias.
4. **Offline Flagging:** TruffleHog is invoked with `--no-verification` and `--no-update` to eliminate external network latency and prevent behavioural drift.

### 2.4 Statistical Evaluation Framework
- **Confidence Intervals:** 95% Wilson score intervals for proportions (Precision, Recall); 10,000-resample percentile bootstrap intervals (seed `1234`) for $F_1$, $F_2$, and Hodges-Lehmann pseudo-medians.
- **Hypothesis Testing:** Two-sided Wilcoxon signed-rank tests for paired differences across repositories, adjusted for Family-Wise Error Rate (FWER) using the **Holm-Bonferroni method**.
- **Paired Detection Analysis:** Exact two-sided McNemar tests on discordant pairs ($b$ vs. $c$) on pooled per-secret detection outcomes.

$$\text{Precision} = \frac{\text{TP}}{\text{TP} + \text{FP}}, \quad \text{Recall} = \frac{\text{TP}}{\text{TP} + \text{FN}}, \quad F_2 = \frac{5 \cdot P \cdot R}{4P + R}$$

---

## 3. Detailed Benchmark Results

The consolidated evaluation data exported to [`results/metrics_summary.csv`](results/metrics_summary.csv) across all 33 repositories is summarized below.

### 3.1 Multi-Tier Synthetic Aggregations (Median over 5 Measured Runs × 5 Seeds)

| Commit Depth Tier | Scanner | Commits | Raw Time (s) | Net Time (s) | Throughput (c/s) | Peak RAM (MB) | Precision | Recall | $F_1$-Score | $F_2$-Score |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **50 Commits** | **Gitleaks** | 51 | **0.756** | **0.309** | **164.89** | **92.41** | **1.0000** | **1.0000** | **1.0000** | **1.0000** |
| | **TruffleHog** | 51 | 2.157 | 1.577 | 32.35 | 277.10 | **1.0000** | 0.7950 | 0.8858 | 0.8235 |
| **100 Commits** | **Gitleaks** | 101 | **0.795** | **0.348** | **289.99** | **93.61** | **1.0000** | **1.0000** | **1.0000** | **1.0000** |
| | **TruffleHog** | 101 | 2.183 | 1.603 | 63.01 | 278.54 | **1.0000** | 0.7986 | 0.8880 | 0.8314 |
| **200 Commits** | **Gitleaks** | 201 | **0.808** | **0.361** | **556.39** | **86.83** | **1.0000** | **1.0000** | **1.0000** | **1.0000** |
| | **TruffleHog** | 201 | 2.120 | 1.540 | 130.49 | 279.51 | **1.0000** | 0.7084 | 0.8293 | 0.7509 |
| **500 Commits** | **Gitleaks** | 501 | **1.132** | **0.685** | **731.58** | **94.56** | **1.0000** | **1.0000** | **1.0000** | **1.0000** |
| | **TruffleHog** | 501 | 2.599 | 2.019 | 248.17 | 282.58 | **1.0000** | 0.7531 | 0.8592 | 0.7919 |
| **1,000 Commits**| **Gitleaks** | 1001 | **1.689** | **1.242** | **806.02** | **92.05** | **1.0000** | **1.0000** | **1.0000** | **1.0000** |
| | **TruffleHog** | 1001 | 3.491 | 2.911 | 343.89 | 288.67 | **1.0000** | 0.7330 | 0.8459 | 0.7742 |
| **2,000 Commits**| **Gitleaks** | 2001 | **2.890** | **2.443** | **818.97** | **95.65** | **1.0000** | **1.0000** | **1.0000** | **1.0000** |
| | **TruffleHog** | 2001 | 5.295 | 4.715 | 424.39 | 294.29 | **1.0000** | 0.7468 | 0.8550 | 0.7865 |

### 3.2 Real-World Target Performance & Baseline Noise

| Scanner | Target Repository | Commits | Repo Size | Raw Time (s) | Net Time (s) | Throughput (c/s) | Peak RAM (MB) | Findings | FP Count |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Gitleaks** | `flask-sample` (Clean) | 1 | 3.04 MB | **0.776** | **0.329** | **3.04** | **96.02** | 6 | 6 *(Docs)* |
| **TruffleHog** | `flask-sample` (Clean) | 1 | 3.04 MB | 2.139 | 1.559 | 0.64 | 278.18 | **0** | **0** |
| **Gitleaks** | `flask-history` (Full) | 5,173 | 14.41 MB | **3.334** | **2.887** | **1,791.98** | **221.34** | 12 | 12 *(Docs)* |
| **TruffleHog** | `flask-history` (Full) | 5,173 | 14.41 MB | 6.070 | 5.490 | 942.27 | 409.12 | **0** | **0** |
| **Gitleaks** | `owasp-wrongsecrets` | 1 | 263.92 MB | **1.746** | **1.299** | **0.77** | **210.46** | 53 | *(Qualitative)* |
| **TruffleHog** | `owasp-wrongsecrets` | 1 | 263.92 MB | 14.993 | 14.413 | 0.07 | 594.79 | 29 | *(Qualitative)* |

---

## 4. Visualizations & Deep-Dive Empirical Analysis

All seven figures below were generated using [`src/plot.py`](src/plot.py) and exported at 300 DPI in PNG and SVG formats under [`figures/`](figures/).

### 4.1 Execution Time Scaling & Startup Decomposition
Figure 1 decomposes raw scanner wall-clock latency into container startup overhead versus actual tree traversal.

![Execution Time Scaling](figures/execution_time_scaling.png)

- **Startup Overhead Floor:** Gitleaks exhibits an empty-container baseline startup of **0.447 s**, compared to TruffleHog's **0.580 s**.
- **Theil-Sen Robust Regression:** Fitting $T_{\text{net}}(n) = \alpha + \beta n$ reveals:
  - **Gitleaks:** $T(n) = 0.224 + 0.00111 n$ ($\beta = 1.11$ ms per commit, $R^2 = 0.98$).
  - **TruffleHog:** $T(n) = 1.488 + 0.00161 n$ ($\beta = 1.61$ ms per commit, $R^2 = 0.99$).
- Gitleaks scales with a 31% lower marginal commit cost ($\beta$) and an initialization intercept six times lower than TruffleHog.

### 4.2 Scanning Throughput & Speedup Ratio
Figure 2 plots commit processing rates and the relative speedup ratio across commit depths.

![Commit Throughput](figures/throughput_comparison.png)

- **Throughput Saturation:** Gitleaks throughput climbs rapidly from 164.89 c/s (50 commits) to **818.97 commits/s** at 2,000 commits, and peaks at **1,791.98 commits/s** on `flask-history`. TruffleHog increases from 32.35 c/s to 424.39 c/s.
- **Speedup Ratio:** Gitleaks maintains a statistically significant speedup across all tiers ($p_{\text{adj}} < 0.001$):
  - 50 Commits: **5.1x** speedup
  - 100 Commits: **4.6x** speedup
  - 200 Commits: **4.3x** speedup
  - 500 Commits: **3.0x** speedup
  - 1,000 Commits: **2.3x** speedup
  - 2,000 Commits: **1.9x** speedup

### 4.3 Pooled Classification Accuracy with Confidence Intervals
Figure 3 displays micro-averaged accuracy metrics pooled over **3,625 ground-truth secrets** across all 30 synthetic repositories.

![Accuracy Comparison](figures/accuracy_comparison.png)

- **Precision:** Both scanners achieved **1.0000 Precision** (95% Wilson CI: [0.9989, 1.0000] for Gitleaks; [0.9986, 1.0000] for TruffleHog) on synthetic code, rejecting all injected UUID, SHA-1, MD5, and Base64 distractors.
- **Recall:** Gitleaks achieved **1.0000 Recall** [0.9989, 1.0000], detecting all 3,625 secrets. TruffleHog achieved **0.7440 Recall** [0.7295, 0.7579].
- **McNemar's Exact Test:** Testing paired discordant detection outcomes yielded $b = 928$ (detected by Gitleaks only), $c = 0$ (detected by TruffleHog only), resulting in an exact two-sided $p$-value of **$p = 0.0000$ ($p < 0.001$)**, confirming a statistically significant difference in raw token coverage.
- **$F_2$-Score:** Due to higher recall, Gitleaks achieved $F_2 = 1.0000$, compared to TruffleHog's $F_2 = 0.7841$ [0.7714, 0.7966].

### 4.4 Stratified Recall Diagnostics
Figure 4 stratifies detection recall by token taxonomy and Git commit lifecycle.

![Recall Stratification](figures/recall_stratification.png)

1. **Token Taxonomy Breakdown (Left Panel):**
   - *GitHub PAT ($n=874$):* Gitleaks = 100.0%, TruffleHog = **99.89%** (873/874). Structuring synthetic PATs with valid Base62 CRC32 checksums eliminated token rejection in TruffleHog ($p = 1.000$).
   - *Slack Token ($n=894$):* Gitleaks = 100.0%, TruffleHog = **99.89%** (893/894, $p = 1.000$).
   - *Generic RSA Key ($n=931$):* Gitleaks = 100.0%, TruffleHog = **100.0%** (931/931, $p = 1.000$).
   - *AWS Access Key ($n=926$):* Gitleaks = **100.0%**, TruffleHog = **0.0%** (0/926). TruffleHog's AWS detector intentionally requires both an `AKIA` key ID *and* an accompanying Secret Access Key or live AWS STS verification; standalone synthetic keys are deliberately filtered out.
2. **Git Commit Lifecycle (Right Panel):**
   - *Present at HEAD ($n=2,618$):* Gitleaks = 100.0%, TruffleHog = 74.33%.
   - *Deleted in History ($n=1,007$):* Gitleaks = 100.0%, TruffleHog = 74.58%.
   - Both scanners traverse packfiles and loose objects identically; deletion status does not hinder either scanner's commit-graph traversal.

### 4.5 Paired Differences & Effect Size Diagnostics
Figure 5 presents paired difference distributions ($\Delta = \text{TruffleHog} - \text{Gitleaks}$) across all 30 paired synthetic repositories.

![Paired Differences](figures/paired_differences.png)

- **Net Scan Time:** Hodges-Lehmann pseudo-median difference $\Delta_{\text{HL}} = \mathbf{+1.441\text{ s}}$ [1.292, 1.661], Wilcoxon $p_{\text{adj}} < 0.001$, rank-biserial correlation $r = +1.00$ (TruffleHog is consistently slower across all 30 repos).
- **Peak RAM Consumption:** $\Delta_{\text{HL}} = \mathbf{+191.04\text{ MB}}$ [188.83, 193.55], Wilcoxon $p_{\text{adj}} < 0.001$, $r = +1.00$ (TruffleHog consistently consumes ~191 MB more RAM).
- **$F_2$-Score:** $\Delta_{\text{HL}} = \mathbf{-0.211}$ [-0.230, -0.193], Wilcoxon $p_{\text{adj}} < 0.001$, $r = -1.00$.

### 4.6 Peak RSS Memory Consumption
Figure 6 benchmarks memory demand across synthetic commit tiers and real-world targets.

![Memory Footprint](figures/memory_footprint.png)

- **Synthetic Repositories (Left Panel):** Gitleaks' memory footprint is flat at **86.8 – 95.7 MB** regardless of commit depth. TruffleHog allocates between **277.1 MB and 294.3 MB** due to maintaining active decoding caches and detector state.
- **Real-World Repositories (Right Panel):** On `flask-sample`, Gitleaks consumed 96.0 MB vs. TruffleHog's 278.2 MB. On `flask-history`, Gitleaks required 221.3 MB vs. 409.1 MB. On the large `owasp-wrongsecrets` repository, TruffleHog surged to **594.79 MB**, whereas Gitleaks peaked at **210.46 MB**.

### 4.7 DevSecOps CI/CD Overhead Sensitivity Analysis
Figure 7 models the scanning latency percentage ($\frac{\text{Raw Time}}{\text{Pipeline Duration}} \times 100$) across three realistic DevSecOps baseline pipeline durations: **60s (Fast CI)**, **120s (Standard CI)**, and **300s (Heavy Integration CI)**.

![CI/CD Overhead](figures/cicd_overhead.png)

- In a standard **120s pipeline**, Gitleaks adds only **0.63% to 2.41%** latency overhead (under 2.9 seconds even for 2,000 commits). TruffleHog adds **1.80% to 4.41%** overhead.
- Under an aggressive **60s fast-feedback pipeline**, Gitleaks stays strictly beneath the practical **5% DevSecOps latency budget** up to 1,500 commits, whereas TruffleHog exceeds 5% overhead at 500+ commits.

---

## 5. Threats to Validity & Engineering Trade-Offs

In accordance with empirical software engineering benchmarks, we explicitly document the threats to validity:

1. **Construct Validity (Synthetic Token Context):**
   In our synthetic generator, secrets are injected as variable assignments (`SECRET_KEY = "..."`). In real production code, secrets may appear in concatenated strings, base64-encoded blobs, or complex YAML structures. While our CRC32 PATs and PEM keys established parity, TruffleHog's AWS detector requires paired secrets, artificially depressing its synthetic AWS recall. In production, TruffleHog's live verification provides superior signal-to-noise.
2. **Internal Validity (Statistical Clustering):**
   In real repositories (e.g., OWASP WrongSecrets), identical credentials appear replicated across multiple deployment manifests (`k8s/` and `okteto/`). Such duplicates violate the i.i.d. assumption of McNemar's test. We addressed this by relying on our 30 independently seeded synthetic repositories for primary statistical inferences.
3. **External Validity (Real-World Obfuscation):**
   On `owasp-wrongsecrets`, both scanners reported qualitative findings (Gitleaks: 53 findings; TruffleHog: 29 findings). Because WrongSecrets intentionally compiles secrets into native C executables or splits strings across environment variables, standard static matching without decompilation has natural limitations.
4. **Hardware & Concurrency Fairness:**
   TruffleHog aggressively spawns Go routines across all available host cores (`runtime.NumCPU()`). Without CPU limits (`DOCKER_CPU_LIMIT`), multicore developer workstations inflate TruffleHog's throughput relative to CI runners. Pinning CPU quotas is recommended for enterprise CI standardization.

---

## 6. Practical DevSecOps Risk Assessment Recommendations

Based on empirical evidence, organizations should implement a **two-tier defense-in-depth risk mitigation strategy**:

```mermaid
flowchart LR
    Dev["Developer Workstation<br/>& PR Pipeline"] -->|Pre-commit / PR Gate| Gitleaks["Tier 1: Gitleaks<br/>• Scan latency < 1.5s<br/>• Blocks obvious leaks<br/>• 100% Token Recall"]
    Gitleaks -->|Merge to Main| Prod[("Codebase / Monorepo")]
    Prod -->|Scheduled Nightly Batch| TruffleHog["Tier 2: TruffleHog<br/>• Active API Verification<br/>• Zero False Positives<br/>• Automated Token Revocation"]
```

1. **Tier 1 — Shift-Left Gatekeeper (Pre-Commit & Pull Request CI): Gitleaks**
   - **Rationale:** Sub-second latency (< 1.5s for 1,000 commits) and negligible CI overhead (< 1.5%) ensure that developers receive instant feedback without bypassing hooks.
   - **Risk Mitigation:** Add `.gitleaksignore` rules for documentation directories (`docs/`) to eliminate harmless tutorial key alerts.
2. **Tier 2 — Out-of-Band Security Audit (Nightly / Scheduled Scans): TruffleHog**
   - **Rationale:** TruffleHog's active verification eliminates developer alert triage by confirming token compromises directly with AWS, GitHub, and Slack APIs.
   - **Risk Mitigation:** Run TruffleHog in centralized nightly audits with `--no-verification` disabled to trigger immediate automated incident response and credential rotation upon detection.

---

## 7. Reproduction Instructions

The benchmark is 100% reproducible via the included cross-platform [`Makefile`](Makefile) and Python modules:

```bash
# 1. Setup virtual environment and dependencies
make setup

# 2. Fetch real-world benchmarks (Flask & OWASP WrongSecrets)
python -m src.dataset.fetch_benchmarks

# 3. Generate 30 synthetic repositories (6 tiers × 5 seeds)
python -m src.dataset.generate_synthetic

# 4. Execute benchmark suite (warm-up + 5 measured runs)
python -m src.run_benchmark

# 5. Evaluate findings and generate statistical summaries
python -m src.evaluation.evaluator

# 6. Generate all 7 publication-grade figures in PNG and SVG
python -m src.plot
```
