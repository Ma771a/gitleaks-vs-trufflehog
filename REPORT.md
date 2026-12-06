# Secret Scanning Benchmark Report: Gitleaks vs. TruffleHog

**Project Repository:** [ICT (`github.com/Ma771a/gitleaks-vs-trufflehog`)](https://github.com/Ma771a/gitleaks-vs-trufflehog)  
**Evaluation Environment:** Windows 11 (build 10.0.26300, AMD64, 12 logical cores) | Python 3.13.0 | Local-binary fallback (`bin/gitleaks.exe`, `bin/trufflehog.exe`)  
**Target Scanners:** [Gitleaks](https://github.com/gitleaks/gitleaks) v8.30.1 (`zricethezav/gitleaks:v8.30.1`) | [TruffleHog](https://github.com/trufflesecurity/trufflehog) 3.97.9 (`trufflesecurity/trufflehog:3.97.9`)  
**Authors:** Danilo Parisi ([@DaniloParisi03](https://github.com/DaniloParisi03)) & Mattia Correnti ([@Ma771a](https://github.com/Ma771a))  
**Academic Context:** ICT Risk Assessment (A.Y. 2026/2027) — Master's Degree in Cybersecurity, University of Pisa  
**Supervisors:** Prof. Fabrizio Baiardi, Prof. Luca Deri, Dott. Vincenzo Sammartino

---

## 1. Executive Summary

Hardcoded credentials accidentally committed to Git repositories persist across the commit graph even after removal from `HEAD`, creating sustained risk exposure unless automated secret scanners inspect both active trees and historical packfiles.

This report documents the empirical comparison between **Gitleaks (v8.30.1)** and **TruffleHog (3.97.9)** across **23 repositories**: 20 synthetic repositories (`1,622` injected secrets across 4 commit depths, 5 seeds, 5 credential classes, and 4 encodings) plus two real-world codebases ([Pallets Flask](https://github.com/pallets/flask) tag `3.0.0` and full `5,173`-commit history, and [OWASP WrongSecrets](https://github.com/OWASP/wrongsecrets) at commit `0beb10e`).

### Key Empirical Findings at a Glance

| Dimension | Gitleaks (v8.30.1) | TruffleHog (3.97.9) | Statistical Comparison / Key Takeaway |
| :--- | :---: | :---: | :--- |
| **Peak Commit Throughput (`flask-history`)** | **1,299.57 c/s** | 674.87 c/s | **Gitleaks (`1.9x–4.0x` faster across multi-commit repos)** |
| **Empty-Process Startup Baseline** | **0.476 s** | 0.769 s | Gitleaks initializes 38% faster before scan work starts |
| **Pooled Synthetic Recall (`N = 1,622`)** | 79.90% `[78.20%, 81.65%]` | **92.54%** `[91.30%, 93.83%]` | **TruffleHog (`+12.64 pp`, McNemar $p < 0.001$)**; driven by PostgreSQL URIs |
| **Synthetic Recall Excl. PostgreSQL URIs (`n = 1,298`)** | **99.85%** (1,296/1,298) | 94.38% (1,225/1,298) | Gitleaks outperforms on hex-encoded tokens (`78.49%` vs. `0.0%`) |
| **Synthetic Precision** | **1.0000** `[0.9970, 1.0000]` | **1.0000** `[0.9974, 1.0000]` | Parity (`0` FPs on `SESSION_NONCE` distractors by design) |
| **Git History Retention (`history_only`, `n = 462`)** | 77.92% (360/462) | **91.99%** (425/462) | Both tools traverse full commit history consistently with HEAD |
| **Clean Baseline (`flask-sample` / `flask-history`)** | 6 / 12 alerts *(Docs)* | **0 / 0 alerts** | **TruffleHog emits zero noise on clean production code** |
| **OWASP WrongSecrets (`N = 24` manifest)** | **95.83%** R / 43.40% P | 29.17% R / 25.00% P | Exploratory (incomplete manifest + generic-rule bias; $p = 0.000145$) |
| **Synthetic Peak RSS Median (3 dedicated runs)** | **91.48 – 97.45 MB** | 276.78 – 291.45 MB | **Gitleaks uses ~`3x` less RAM** ($\Delta_{\text{HL}} = +187.75\,\text{MB}$, $p_{\text{adj}} < 0.001$) |
| **OWASP WrongSecrets Peak RSS (IQR)** | **208.84 MB** (1.99 MB) | 628.12 MB (21.94 MB) | TruffleHog peaks `3.0x` higher with wider worker-memory variance |
| **CI/CD 5% Latency Budget @ 1,000 Commits** | Needs **>= 51.3 s** pipeline | Needs >= 102.1 s pipeline | Gitleaks fits fast 60 s PR checks (`4.27%`); TruffleHog exceeds (`8.51%`) |

---

## 2. System Architecture & Measurement Methodology

### 2.1 Synthetic Dataset Design (`src/dataset/generate_synthetic.py`)
The synthetic generator builds **20 Git repositories** across **4 commit depth tiers** (`50`, `200`, `500`, `1,000` injected-history commits, yielding `51`, `201`, `501`, and `1,001` total commits including the initial commit) and **5 random seeds** (`42, 43, 44, 45, 46`), storing **1,622 secrets** in [`data/ground_truth.json`](data/ground_truth.json) across `.py`, `.js`, `.go`, `.json`, `.yaml`, and `.env.example` files.

- **Injection Probability (`SECRET_INJECTION_PROBABILITY = 0.20`) across 5 classes:**
  1. **AWS Key Pair (`n = 367`):** RFC 4648 Base32 `AKIA[A-Z2-7]{16}` paired with a co-located 40-character Secret Access Key.
  2. **GitHub PAT (`n = 297`):** `ghp_` + 30 Base62 chars + 6-char Base62 CRC32 checksum.
  3. **Slack Bot Token (`n = 325`):** `xoxb-111111111111-222222222222-{24 alnum}`.
  4. **PostgreSQL Database URL (`n = 324`):** `postgres://svc_app:{16 alnum}@db.internal.example.com:5432/appdb`.
  5. **RSA Private Key (`n = 309`):** 1024-bit PEM RSA keys generated via `cryptography`.
- **Encoding Transformations (`ENCODED_SECRET_PROBABILITY = 0.25`):** Applied to non-PEM classes (`1,313` candidates). Because URL-encoding leaves AWS, GitHub, and Slack tokens unchanged (falling back to plain), `226` secrets are realized in encoded form: `105` Base64, `93` hexadecimal, and `28` URL-encoded (all 28 are Database URLs), alongside `1,396` plain secrets.
- **High-Entropy Distractors (`DISTRACTOR_INJECTION_PROBABILITY = 0.15`):** MD5 hashes, Git SHA-1 hashes, UUIDv4 values, and Base64 strings placed in `SESSION_NONCE` variables.
- **Commit Deletion Lifecycle (`DELETION_PROBABILITY = 0.05`):** Removes previously leaked snippets in later commits, producing **1,160 `head_present` (71.5%)** and **462 `history_only` (28.5%)** secrets.

### 2.2 Real-World Baselines (`src/dataset/fetch_benchmarks.py`)
1. **[Pallets Flask](https://github.com/pallets/flask) (`flask-sample`, tag `3.0.0`, 1 commit, 3.04 MB):** Clean production codebase (`CLEAN_BASELINE_REPOS`) with zero ground-truth secrets.
2. **[Pallets Flask](https://github.com/pallets/flask) (`flask-history`, 5,173 commits, 14.41 MB):** Full upstream history reserved for large-history performance and memory scaling (`PERFORMANCE_ONLY_REPOS`).
3. **[OWASP WrongSecrets](https://github.com/OWASP/wrongsecrets) (`owasp-wrongsecrets`, commit `0beb10e`, 1 commit, 263.92 MB):** Vulnerable Java/Spring app evaluated against a curated 24-secret manifest ([`src/dataset/benchmark_manifest.py`](src/dataset/benchmark_manifest.py)).

### 2.3 Execution, Isolation & Memory Instrumentation (`src/run_benchmark.py`)
- **Runner Backend:** Supports pinned Docker containers (`DOCKER_CPU_LIMIT = 2`) with Linux cgroup / `docker stats` memory tracking and a local-binary fallback (`bin/`). All reported measurements (`results/benchmark_runs.json`, `414` total runs, `0` failures) ran on Windows 11 via the **local-binary fallback** (`bin/gitleaks.exe` v8.30.1 and `bin/trufflehog.exe` 3.97.9) without OS-level CPU pinning.
- **Startup Baseline Subtraction:** `BASELINE_RUNS = 5` measured empty version invocations (`gitleaks version` and `trufflehog --version`; `6` total runs with the first warm-up discarded) yielded median baselines of **`0.476 s`** (Gitleaks) and **`0.769 s`** (TruffleHog), giving $T_{\text{net}} = \max(0, T_{\text{raw}} - T_{\text{baseline}})$.
- **Timing & Dedicated Memory Protocol:** For each of the 23 repositories, each scanner runs **1 discarded warm-up run (Run 0)** and **5 shuffled measured runs (Runs 1–5)** *without* memory monitoring (`monitor_memory=False`), followed by a **dedicated post-timing pass of 3 shuffled monitored runs (`MEMORY_RUNS = 3`, `phase = "memory"`)** sampling root + child process RSS at 10 ms intervals via `psutil`. Separating memory sampling keeps Run 0 cold-start measurements clean and yields intra-repository memory medians and IQRs. *(Unit note: RAM and repository sizes throughout this report use binary megabytes, $1\,\text{MB} = 1{,}024^2\,\text{bytes}$ / MiB, matching the CSV columns.)*
- **Offline Flags:** TruffleHog executes with `--no-verification` and `--no-update`; Gitleaks executes with `--no-banner` and `--redact=0`.

### 2.4 Statistical Evaluation (`src/evaluation/`)
- **Confidence Intervals:** 10,000-resample repository-level cluster percentile bootstrap 95% CIs for pooled synthetic Precision, Recall, $F_1$, and $F_2$ (falling back to Wilson score intervals when zero errors occur across all clusters, e.g., 100% precision or 0%/100% subset recall, to avoid degenerate zero-width bounds); 95% Wilson score intervals for per-tier synthetic totals (`n = 5` seeds) and exploratory Precision/Recall on single-repo `owasp-wrongsecrets` (point estimates only for single-repo $F_1$/$F_2$).
- **Hypothesis & Paired Diagnostics:** Two-sided Wilcoxon signed-rank tests with Holm-Bonferroni FWER correction across a single non-redundant family of `m = 6` distinct paired metrics (`net_time_s`, `throughput_cps`, `peak_ram_mb`, `recall`, `f1`, `f2`) over the 20 synthetic repository pairs, paired with Hodges-Lehmann pseudo-median shifts and log-ratio multiplicative estimates (per-tier `n = 5` breakdowns report descriptive Hodges-Lehmann estimates only); descriptive eCDFs with $P_{50}, P_{95}, P_{99}$ markers; exact two-sided McNemar tests on per-secret concordance ($N=1,622$ synthetic, with Holm-Bonferroni subgroup adjustment, and $N=24$ WrongSecrets).

---

## 3. Detailed Benchmark Results

### 3.1 Multi-Tier Synthetic Aggregations (`results/metrics_summary.csv`)
Time and throughput report medians across 5 seeds of per-repository medians (5 measured runs). Peak RAM reports medians across 5 seeds of per-repository medians (3 dedicated monitored runs; intra-repository IQRs range over `0.10–4.30 MB` for Gitleaks and `0.30–2.27 MB` for TruffleHog). Per-tier Precision and Recall show micro-averaged pooled totals with 95% Wilson score intervals.

| Commit Tier | Scanner | Commits | Raw Time (s) | Net Time (s) | Throughput (c/s) | Peak RSS (MB) | Precision (95% CI) | Recall (95% CI) | $F_1$ | $F_2$ |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **50** | **Gitleaks** | 51 | **0.939** | **0.463** | **110.06** | **95.63** | **1.000** `[0.898, 1.000]` | 0.829 `[0.687, 0.915]` | 0.907 | 0.859 |
| | **TruffleHog** | 51 | 2.613 | 1.844 | 27.66 | 277.42 | **1.000** `[0.912, 1.000]` | **0.976** `[0.874, 0.996]` | **0.988** | **0.980** |
| **200** | **Gitleaks** | 201 | **1.269** | **0.793** | **253.49** | **94.73** | **1.000** `[0.973, 1.000]` | 0.788 `[0.722, 0.841]` | 0.881 | 0.823 |
| | **TruffleHog** | 201 | 3.221 | 2.452 | 81.99 | 280.03 | **1.000** `[0.978, 1.000]` | **0.961** `[0.921, 0.981]` | **0.980** | **0.968** |
| **500** | **Gitleaks** | 501 | **1.689** | **1.213** | **413.11** | **94.28** | **1.000** `[0.990, 1.000]` | 0.816 `[0.779, 0.848]` | 0.899 | 0.847 |
| | **TruffleHog** | 501 | 3.822 | 3.053 | 164.12 | 283.27 | **1.000** `[0.991, 1.000]` | **0.908** `[0.879, 0.931]` | **0.952** | **0.925** |
| **1,000** | **Gitleaks** | 1,001 | **2.565** | **2.089** | **479.18** | **96.53** | **1.000** `[0.995, 1.000]` | 0.791 `[0.763, 0.816]` | 0.883 | 0.825 |
| | **TruffleHog** | 1,001 | 5.104 | 4.335 | 230.90 | 290.16 | **1.000** `[0.996, 1.000]` | **0.925** `[0.906, 0.941]` | **0.961** | **0.939** |

### 3.2 Real-World Targets Performance & Classification

| Scanner | Repository | Commits | Size (MB) | Raw (s) | Net (s) | Thr. (c/s) | RSS Median (IQR) | Findings | TP / FP / FN | Precision (95% CI) | Recall (95% CI) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Gitleaks** | `flask-sample` | 1 | 3.04 | **0.990** | **0.514** | --- | **95.24 MB** (0.91) | 6 | 0 / 6 / 0 | --- | --- |
| **TruffleHog** | `flask-sample` | 1 | 3.04 | 3.030 | 2.261 | --- | 279.54 MB (0.83) | **0** | 0 / **0** / 0 | --- | --- |
| **Gitleaks** | `flask-history` | 5,173 | 14.41 | **4.457** | **3.981** | **1,299.57** | **220.59 MB** (1.00) | 12 | --- | --- | --- |
| **TruffleHog** | `flask-history` | 5,173 | 14.41 | 8.434 | 7.665 | 674.87 | 409.70 MB (0.97) | **0** | --- | --- | --- |
| **Gitleaks** | `owasp-wrongsecrets` | 1 | 263.92 | **2.161** | **1.685** | --- | **208.84 MB** (1.99) | 53 | **23** / 30 / **1** | **0.434** `[0.310, 0.567]` | **0.958** `[0.798, 0.993]` |
| **TruffleHog** | `owasp-wrongsecrets` | 1 | 263.92 | 17.362 | 16.593 | --- | 628.12 MB (21.94) | 29* | 7 / **21** / 17 | 0.250 `[0.127, 0.434]` | 0.292 `[0.149, 0.492]` |

*\*On `owasp-wrongsecrets`, TruffleHog's 29 raw findings resolve to `7 TP + 21 FP + 1 duplicate hit`. WrongSecrets precision is only indicative: candidate FPs mix uncataloged challenge material (test fixtures, hint files) with clear noise (9 Gitleaks Docker image tags, 8 TruffleHog `Box` hits on Swift binary symbols). Throughput is omitted on 1-commit snapshots.*

---

## 4. Diagnostic Visualizations & Statistical Analysis

The 8 primary figures under [`figures/`](figures/) were generated by [`src/plot.py`](src/plot.py).

### 4.1 Warm-Up Convergence & Cache Settling
![Warm-Up Convergence](figures/warmup_convergence.png)

- Normalizing each of the `N = 23` repositories by its steady-state median (Runs 1–5) makes heterogeneous repository sizes commensurable. With memory monitoring removed from Run 0, cold-start overhead isolates pure OS/page-cache initialization: Gitleaks has a Run 0 median of **`1.052x`** (`+5.2%` median cold overhead; IQR `[0.988x, 1.131x]`), and TruffleHog has a Run 0 median of **`1.032x`** (`+3.2%`; IQR `[1.003x, 1.096x]`). Across Runs 1–5, ensemble medians flatten around `1.00x` (`0.984x–1.013x` for Gitleaks, `0.992x–1.011x` for TruffleHog), validating Run 0 exclusion.

### 4.2 Execution Dispersion & Empirical CDFs
![Execution Time Distribution](figures/execution_time_distribution.png)
![Empirical CDF](figures/empirical_cdf.png)

- **Dispersion (Median Within-Repo CoV & IQR across 5 seeds):** Both scanners exhibit low steady-state run-to-run variability. TruffleHog maintains median within-repo $\text{CoV} \in [0.010, 0.064]$ (`0.010`, `0.064`, `0.059`, `0.062` across the 50–1,000 commit tiers). Gitleaks maintains median within-repo $\text{CoV} \in [0.051, 0.096]$ (`0.052`, `0.096`, `0.078`, `0.051`). A single `6.75 s` host outlier on Gitleaks Run 5 at 500 commits appears as the purple worst-case max diamond in Panel A (raising that individual repository's CoV to `0.851`), while the tier median CoV (`0.078`, IQR `[0.070, 0.081]`) and tier median latency (`1.689 s`) remain unaffected.
- **Descriptive Latency eCDF ($N = 115$ measured runs per scanner):** Gitleaks $P_{50}=1.64\,\text{s}, P_{95}=3.40\,\text{s}, P_{99}=4.60\,\text{s}$ vs. TruffleHog $P_{50}=3.69\,\text{s}, P_{95}=8.55\,\text{s}, P_{99}=17.45\,\text{s}$ (heavy tail on `owasp-wrongsecrets`).
- **Descriptive Peak RSS eCDF ($N = 23$ repo medians):** Non-overlapping distributions — Gitleaks $P_{50}=95.3\,\text{MB}, P_{95}=197.7\,\text{MB}, P_{99}=218.0\,\text{MB}$ (`max = 220.59 MB`) vs. TruffleHog $P_{50}=282.5\,\text{MB}, P_{95}=397.9\,\text{MB}, P_{99}=580.1\,\text{MB}$ (`max = 628.12 MB`).
- **Paired Inference ($N = 20$ synthetic pairs, Wilcoxon + Holm-Bonferroni, `m = 6`):** $\Delta_{\text{HL}}(\text{Net Time}) = +1.787\,\text{s}$ `[1.647, 1.935]` (paired ratio `2.83x` `[2.45, 3.20]`, $p_{\text{adj}} = 1.2 \times 10^{-5}$), $\Delta_{\text{HL}}(\text{Throughput}) = -183.92\,\text{c/s}$ `[-224.00, -150.54]` (`0.353x` `[0.312, 0.409]`, $p_{\text{adj}} = 1.2 \times 10^{-5}$), $\Delta_{\text{HL}}(\text{Peak RSS}) = +187.75\,\text{MB}$ `[185.62, 189.94]` (`2.98x` `[2.95, 3.00]`, $p_{\text{adj}} = 1.2 \times 10^{-5}$), and $\Delta_{\text{HL}}(F_2) = +0.1126$ `[0.0881, 0.1411]` ($p_{\text{adj}} = 1.2 \times 10^{-5}$; $\Delta_{\text{HL}}(\text{Recall}) = +0.1328$, $p_{\text{adj}} = 0.000132$).

### 4.3 Throughput–Memory Operating Frontier
![Throughput-Memory Frontier](figures/trade_off_frontier.png)

- Plotting across-seed medians and IQRs shows that memory stays flat across synthetic depths (`~94–97 MB` for Gitleaks, `~277–290 MB` for TruffleHog), indicating fixed runtime/detector baseline overhead rather than history-proportional RAM growth. Gitleaks sustains a `1.9x–4.0x` throughput advantage over TruffleHog (`479.18` vs. `230.90 c/s` at 1,000 commits; `1,299.57` vs. `674.87 c/s` on `flask-history`).

### 4.4 Pooled Accuracy, Concordance & Encoding Stratification
![Accuracy Summary Table](figures/accuracy_table.png)
![Secret Concordance](figures/secret_concordance.png)

- **Global Synthetic (`N = 1,622`, cluster-bootstrap 95% CIs):** Both achieve `1.0000` Precision (Wilson fallback: `[0.9970, 1.0000]` GL, `[0.9974, 1.0000]` TH); TruffleHog achieves `0.9254` `[0.9130, 0.9383]` Recall ($F_2 = 0.9394$ `[0.9292, 0.9500]`) vs. Gitleaks `0.7990` `[0.7820, 0.8165]` ($F_2 = 0.8325$ `[0.8177, 0.8476]`), with `1,223` concordant detections, `73` Gitleaks-only, `278` TruffleHog-only, and `48` missed by both (exact McNemar $p < 0.001$).
- **Class Breakdown (Holm-Bonferroni adjusted subgroup McNemar):**
  - **PostgreSQL Database URLs (`n = 324`):** Gitleaks misses all `324` (`0.0%`, no default generic PostgreSQL URI rule), whereas TruffleHog detects `276` (`85.19%`), explaining `276` of its `278` exclusive detections ($p_{\text{adj}} < 0.001$). Excluding Database URLs leaves Gitleaks at `1,296/1,298` (`99.85%`) vs. TruffleHog at `1,225/1,298` (`94.38%`).
  - **Paired AWS Keys (`n = 367`), GitHub PATs (`n = 297`), Slack Tokens (`n = 325`):** Gitleaks achieves `99.46%–100.0%` vs. TruffleHog `91.38%–93.94%` ($p_{\text{adj}} < 0.001$), primarily because TruffleHog misses hexadecimal encodings.
  - **1024-bit RSA Keys (`n = 309`):** `100.0%` parity (`309/309` each, $p_{\text{adj}} = 1.000$).
- **Encoding & Lifecycle:** TruffleHog catches `100.0%` of plain (`1,396/1,396`) and Base64 (`105/105`) tokens (vs. `82.31%` and `70.48%` for Gitleaks, $p_{\text{adj}} < 0.001$). Conversely, Gitleaks catches `78.49%` (`73/93`) of hex-encoded tokens vs. `0.0%` (`0/93`) for TruffleHog ($p_{\text{adj}} < 0.001$). Under default rules, neither catches the `28` URL-encoded secrets (all `database_url`, $p_{\text{adj}} = 1.000$). Both traverse packfiles cleanly (`head_present`: `80.69% [79.28%, 82.18%]` vs. `92.76% [91.38%, 94.07%]`; `history_only`: `77.92% [74.69%, 81.42%]` vs. `91.99% [88.35%, 95.21%]`).

### 4.5 Parametric CI/CD Overhead Contours
![CI/CD Budget Contour](figures/cicd_budget_contour.png)

- At `1,000` commits, keeping scanning under a `5%` latency budget requires a baseline pipeline duration of **>= 51.3 s** for Gitleaks (`0.78%–2.14%` across synthetic tiers in a `120 s` pipeline; `4.27%` in a `60 s` pipeline) versus **>= 102.1 s** for TruffleHog (`2.18%–4.25%` in a `120 s` pipeline; `8.51%` in a `60 s` pipeline).

### 4.6 Real-World Baselines & False-Positive Breakdown
- **Flask (`flask-sample` & `flask-history`):** TruffleHog emitted **0 findings** on both targets. Gitleaks emitted `6` `generic-api-key` FPs on `flask-sample` and `12` raw findings on `flask-history` (all in documentation examples under `docs/tutorial/deploy.rst` and `docs/config.rst`; `0` alerts in `tests/`).
- **OWASP WrongSecrets (`N = 24` manifest):** Gitleaks detects `23/24` (`95.83%` recall) with `30` candidate FPs (`17 generic-api-key`, `8 slack-webhook-url`, `3 vault-service-token`, `2 private-key`). TruffleHog detects `7/24` (`29.17%` recall — all `2 private-key`, `4 slack-webhook-url`, `1 Postgres`) and misses the `17` generic/Kubernetes-YAML targets, while raising `21` candidate FPs (`8 Box` on compiled Swift binaries, `8 SlackWebhook`, `3 JDBC`, `1 Postgres`, `1 PrivateKey`) plus `1` duplicate hit.

---

## 5. Risk & Exposure Analysis

Treating each undetected secret as an active exposure rather than a mere benchmark miss highlights how scanner blind spots translate into operational risk:

- **AWS Access Keys (`n = 367`):** Exposure grants programmatic access to cloud infrastructure, enabling resource hijacking, data exfiltration from S3/RDS, or lateral movement across IAM roles. Out-of-the-box, Gitleaks detects `99.46%` (`365/367`, missing `2` Base64-encoded keys: `1` `head_present`, `1` `history_only`), while TruffleHog detects `92.64%` (`340/367`, missing all `27` hex-encoded keys: `16` `head_present`, `11` `history_only`).
- **GitHub Personal Access Tokens (`n = 297`):** Exposure compromises source code repositories, CI/CD pipelines, and supply-chain integrity (e.g., pushing malicious commits or reading private secrets). Gitleaks achieves `100.00%` (`297/297`), whereas TruffleHog detects `93.94%` (`279/297`, missing all `18` hex-encoded tokens: `14` `head_present`, `4` `history_only`).
- **Slack Bot Tokens (`n = 325`):** Exposure allows attackers to read private channels, exfiltrate internal communications, or post phishing messages as a trusted bot. Gitleaks achieves `100.00%` (`325/325`), while TruffleHog detects `91.38%` (`297/325`, missing all `28` hex-encoded tokens: `21` `head_present`, `7` `history_only`).
- **PostgreSQL Database URLs (`n = 324`):** Exposure provides direct, authenticated access to application databases, risking full customer-data exfiltration or destructive tampering. Out-of-the-box, Gitleaks misses all `324` (`0.00%`—`247` plain, `29` Base64, `20` hex, `28` URL-encoded; `223` `head_present` + `101` `history_only`), whereas TruffleHog detects `85.19%` (`276/324`), missing `20` hex-encoded and `28` URL-encoded URIs (`33` `head_present` + `15` `history_only`).
- **Generic Private Keys (`n = 309`):** Exposure enables TLS/SSH impersonation, code-signing forgery, or decryption of captured traffic. Both scanners achieve `100.00%` (`309/309`), though `owasp-wrongsecrets` shows that format differences matter in real codebases (e.g., both tools detect the uncataloged PKCS#8 `RSAprivatekey.pem` alongside manifest keys, while Gitleaks also triggers a false positive on the `"-----BEGIN PRIVATE KEY-----"` header-stripping literal in `Challenge29.java`).

### Residual Exposure Under the Two-Tier Setup

![Residual Exposure Heatmap](figures/risk_exposure_heatmap.png)

Combining Gitleaks (Tier 1) and TruffleHog (Tier 2) eliminates single-tool blind spots for Base64-encoded AWS keys and hex-encoded AWS/GitHub/Slack tokens, yet concrete residual exposures remain depending on whether Tier 1 runs out-of-the-box or with the custom PostgreSQL rule:

- **Out-of-the-Box Two-Tier Residual Exposure (Default Rules):**
  1. **48 Secrets Missed by Both Tools (`2.96%` of `1,622`):** Across the synthetic corpus, `48` `database_url` secrets evade both default scanners entirely—specifically `20` hex-encoded (`14` `head_present`, `6` `history_only`) and `28` URL-encoded (`19` `head_present`, `9` `history_only`) connection strings (`33` at `HEAD` and `15` `history_only` overall).
  2. **URL-Encoded Database URLs (`0/28` detected out-of-the-box):** Default Gitleaks and TruffleHog both record `0.00%` recall on percent-encoded URIs, but for distinct architectural reasons: TruffleHog fails to decode URL-encoded (and hex-encoded) payloads, whereas Gitleaks decodes both encodings in preprocessing yet lacks a built-in generic PostgreSQL URI rule.
  3. **History-Only Secrets (`n = 462`):** Secrets deleted in subsequent commits remain recoverable via `git log` or `git reflog`. Out-of-the-box, Gitleaks misses `22.08%` (`102/462`) and TruffleHog misses `8.01%` (`37/462`) of history-only secrets, leaving `15` `history_only` `database_url` secrets (`3.25%`) undetected by both tools. Even when detected, removing the secret from `HEAD` does not close the exposure; credential rotation and history rewriting (`git filter-repo`) are required.
- **Residual Exposure After Adding the Custom PostgreSQL Rule (`configs/gitleaks_postgres.toml`):**
  - Enabling `postgres-connection-uri` in Tier 1 raises Gitleaks' detection of `database_url` to `324/324` (`100.00%`, catching all `20/20` hex and `28/28` URL-encoded URIs), eliminating the `48` out-of-the-box dual-misses (`1,622/1,622` combined synthetic coverage when paired with TruffleHog on the `2` remaining Base64 AWS keys).
  - Three operational residual risks nevertheless persist outside the synthetic generator: (a) **non-userinfo URI syntaxes**, such as `jdbc:postgresql://...?user=...&password=...` in `owasp-wrongsecrets` `Challenge58.java`, which evade the `user:pass@host` regex (covered by TruffleHog's `JDBC`/`Postgres` detectors in Tier 2 unless hex- or URL-encoded); (b) **unrotated historical exposures** in Git packfiles until keys are revoked and history is rewritten; and (c) **novel encodings or uncataloged secret classes** outside existing detector signatures.

---

## 6. Limitations & Threats to Validity

1. **Unpinned Host CPU Scheduling:** Collected via local binaries on a 12-core Windows host without OS CPU pinning; under Docker `--cpus=2` (configured in `config.py`) or a future memory cap such as `--memory=512m` (not currently enforced), TruffleHog's parallel Go workers and memory peaks (`628.12 MB` on WrongSecrets) may behave differently.
2. **Incomplete Real-World Ground Truth & Rule-Label Bias:** `OWASP_WRONGSECRETS_GROUND_TRUTH` catalogs only 24 targets using labels largely matching Gitleaks rule names (17 of 24 are generic or Kubernetes secrets, which TruffleHog's typed detectors do not target), leaving uncataloged challenge material (Vault tokens in hints, a PKCS#8 key, test fixtures) and clear noise (Docker image tags, Swift binary symbols) scored alike as FPs.
3. **Synthetic Generator Confounding & Uniform Context:** URL-encoding alters only `database_url`, confounding encoding with token class; `SESSION_NONCE` distractors lack credential keywords (guaranteeing `1.000` synthetic precision by design); injected snippets use uniform variable names (`aws_access_key_id`, `GITHUB_TOKEN`, `SLACK_BOT_TOKEN`, `DATABASE_URL`, `ENCODED_CONFIG_BLOB`).
4. **Instrumentation & Statistical Caveats:** `psutil` samples RSS immediately on start and every 10 ms thereafter (shorter sub-10 ms spikes can still be missed); empty version checks (`gitleaks version` / `trufflehog --version`) capture process startup only; exact McNemar tests treat per-secret observations as independent despite repository clustering (mitigated for synthetic CIs and latency/accuracy inference by repository-cluster bootstrapping and `N = 20` paired Wilcoxon tests); per-tier paired comparisons (`n = 5`) report descriptive Hodges-Lehmann shifts only, without hypothesis tests; `cryptography` RSA keys cannot be seeded deterministically (reproducibility rests on the saved `data/ground_truth.json`).
5. **Default Benchmark Configurations:** The primary 414-run benchmark evaluated both scanners with out-of-the-box rules (no `.gitleaksignore` exclusions); the custom PostgreSQL rule experiment is reported separately in Section 7.

---

## 7. Two-Tier DevSecOps Recommendation

1. **Tier 1 — Shift-Left Gate (Pre-Commit & PR Checks): Gitleaks**
   - `2.565 s` median runtime at 1,000 commits, `96.53 MB` tier-median peak RSS (per-seed medians up to `97.45 MB`), and `>= 51.3 s` CI budget threshold preserve fast developer feedback. Add a custom rule for database URIs; a `docs/` allowlist could suppress documentation alerts (not benchmarked), while `tests/` should stay scanned because it holds 194 of the 1,622 synthetic secrets and WrongSecrets fixtures such as `RSAprivatekey.pem`.
   - *Custom PostgreSQL Rule Verification ([`configs/gitleaks_postgres.toml`](configs/gitleaks_postgres.toml), [`src/evaluation/custom_pg_rule.py`](src/evaluation/custom_pg_rule.py)):* Extending Gitleaks' default configuration (`--redact=0`, scored via `GitleaksScanner.parse_findings()` and `match_detail()`) with a custom `postgres-connection-uri` rule (``postgres(?:ql)?://[^\s:/?#]+:[^\s@/?#]+@[^\s/?#"'\`),;]+``) across all 20 synthetic repositories (`N = 1,622`) yields **`TP = 1,620`, `FP = 0`, `FN = 2`**, raising **Precision to `1.0000` `[0.9976, 1.0000]`** and **Recall from `79.90%` to `99.88%` `[99.71%, 100.00%]`** ($F_1 = 0.9994$ `[0.9985, 1.0000]`, $F_2 = 0.9990$ `[0.9976, 1.0000]`; [`results/custom_pg_rule.json`](results/custom_pg_rule.json)). It detects **`324/324` (`100.00%`) `database_url`** secrets, **`93/93` (`100.00%`) hex**, **`28/28` (`100.00%`) URL-encoded**, **`1,396/1,396` (`100.00%`) plain**, and `103/105` (`98.10%`) Base64 secrets (`1,159/1,160` `head_present`, `461/462` `history_only`). Combined with TruffleHog (which catches both remaining Base64 AWS keys), two-tier synthetic recall reaches `100.00%` (`1,622/1,622`). On the real-world baselines (`flask-sample`, `flask-history`, `owasp-wrongsecrets`), the custom rule triggers **0 additional findings and 0 added false positives** (`flask-sample`: `6` findings; `flask-history`: `12` findings; `owasp-wrongsecrets`: `53` findings, `TP = 23`, `FP = 30`, `FN = 1`, as `Challenge58.java` uses `jdbc:postgresql://...?user=...&password=...` query parameters rather than `user:pass@host` userinfo).
2. **Tier 2 — Centralized Audit Tier (Scheduled Scans & Incident Response): TruffleHog**
   - Typed detectors, recursive Base64 decoding, PostgreSQL/JDBC URI coverage (catching query-parameter JDBC credentials such as WrongSecrets `Challenge58.java`), and zero alerts on clean code minimize triage fatigue during deep repository audits (ideally with live verification enabled where network access permits).

---

## 8. Reproduction Instructions

```bash
# 1. Setup virtual environment and dependencies
make setup

# Activate the virtual environment before running Python modules directly:
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# Linux / macOS:      source .venv/bin/activate

# 2. Fetch real-world benchmarks and generate 20 synthetic repositories
make data

# 3. Execute benchmark suite (1 warm-up + 5 timed + 3 memory runs per repo/scanner)
python -m src.run_benchmark

# 4. Evaluate findings, print disagreements, and render all figures
python -m src.evaluation.evaluator
python -m src.evaluation.disagreements
python -m src.plot

# 5. Reproduce the custom PostgreSQL rule verification (Section 7)
python -m src.evaluation.custom_pg_rule
```
