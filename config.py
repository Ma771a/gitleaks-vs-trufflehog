import os
from pathlib import Path
from typing import Optional

# ==============================================================================
# 1. Base Directories & Paths
# ==============================================================================
BASE_DIR = Path(__file__).resolve().parent

# Data Paths
DATA_DIR = BASE_DIR / "data"
SYNTHETIC_DATA_DIR = DATA_DIR / "synthetic"
BENCHMARK_DATA_DIR = DATA_DIR / "benchmarks"
GROUND_TRUTH_FILE = DATA_DIR / "ground_truth.json"

# Results Paths
RESULTS_DIR = BASE_DIR / "results"
RAW_RESULTS_DIR = RESULTS_DIR / "raw"
PARSED_RESULTS_DIR = RESULTS_DIR / "parsed"
BENCHMARK_RUNS_FILE = RESULTS_DIR / "benchmark_runs.json"
METRICS_SUMMARY_FILE = RESULTS_DIR / "metrics_summary.csv"
POOLED_ACCURACY_FILE = RESULTS_DIR / "pooled_accuracy.csv"
PAIRED_TESTS_FILE = RESULTS_DIR / "paired_tests.json"

# Output Figures Path
FIGURES_DIR = BASE_DIR / "figures"

# Ensure all runtime directories exist
for directory in [
    DATA_DIR,
    SYNTHETIC_DATA_DIR,
    BENCHMARK_DATA_DIR,
    RESULTS_DIR,
    RAW_RESULTS_DIR,
    PARSED_RESULTS_DIR,
    FIGURES_DIR,
]:
    directory.mkdir(parents=True, exist_ok=True)


# ==============================================================================
# 2. Docker & Scanner Execution Settings
# ==============================================================================
DOCKER_IMAGES = {
    "gitleaks": os.environ.get("GITLEAKS_IMAGE", "zricethezav/gitleaks:v8.30.1"),
    "trufflehog": os.environ.get("TRUFFLEHOG_IMAGE", "trufflesecurity/trufflehog:v3.97.9"),
}

# Subprocess timeout in seconds per repository run (prevents hanging)
SCANNER_TIMEOUT_SECONDS = 600

# Container volume mount path inside the Docker container
CONTAINER_TARGET_MOUNT = "/repo"

# Pin CPUs given to each scanner container (e.g. "2"). None = unrestricted.
# TruffleHog is heavily parallel, so unrestricted results depend on host cores.
DOCKER_CPU_LIMIT: Optional[str] = os.environ.get("DOCKER_CPU_LIMIT") or None


# ==============================================================================
# 3. Measurement Protocol
# ==============================================================================
WARMUP_RUNS = 1
MEASURED_RUNS = 5
SHUFFLE_SEED = 1234

# Empty-container runs used to estimate fixed Docker startup cost per scanner.
BASELINE_RUNS = 5


# ==============================================================================
# 4. Synthetic Dataset Generation Parameters
# ==============================================================================
# More tiers -> a usable scaling fit. Several seeds -> variance across datasets.
COMMIT_DEPTH_TIERS = [50, 100, 200, 500, 1000, 2000]
SYNTHETIC_SEEDS = [42, 43, 44, 45, 46]

# Percentage chance that a generated commit contains a secret vs harmless code
SECRET_INJECTION_PROBABILITY = 0.20

# Percentage chance of injecting high-entropy non-secret strings (to test False Positives)
DISTRACTOR_INJECTION_PROBABILITY = 0.15

# Chance per commit that a previously leaked secret is removed in a later commit.
# Such secrets are absent at HEAD and can only be found by history scanning.
DELETION_PROBABILITY = 0.05

# Kept for backwards compatibility with older scripts.
RANDOM_SEED = SYNTHETIC_SEEDS[0]

# Repos used ONLY for performance (no trustworthy ground truth for their history).
PERFORMANCE_ONLY_REPOS = {"flask-history", "owasp-wrongsecrets"}


# ==============================================================================
# 5. Secret Templates & Distractors
# ==============================================================================
SECRET_PATTERNS = {
    "aws_access_key": {
        "length": 16,
        "charset": "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",  # RFC 4648 / AWS Base32 compliant
        "format": "AKIA{token}",
    },
    "github_pat": {
        "length": 30,  # 30 Base62 chars + 6 Base62 CRC32 checksum via generate_synthetic.py
        "charset": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        "format": "ghp_{token}",
    },
    "slack_token": {
        "length": 24,
        "charset": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        "format": "xoxb-111111111111-222222222222-{token}",
    },
    "generic_private_key": {
        "format": "PEM_RSA_1024",
        "description": "Cryptographically valid 1024-bit PEM-encoded RSA private key generated via cryptography",
    },
}

# High-entropy strings and UUIDs that are NOT secrets (used to measure False Positives)
DISTRACTOR_PATTERNS = [
    "c4ca4238a0b923820dcc509a6f75849b",          # MD5 hash
    "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d",  # Git SHA-1 commit hash
    "e28d99c4-6c38-40bd-8b8a-9f5b21665a58",      # UUID v4
    "dGVzdGluZ19lbmNvZGVkX3N0cmluZ192YWx1ZQ==",  # Base64 string
]


# ==============================================================================
# 6. Visualization & Plot Settings
# ==============================================================================
PLOT_CONFIG = {
    "figure_size": (10, 6),
    "dpi": 300,
    "palette": {
        "gitleaks": "#2b5c8f",     # Steel Blue
        "trufflehog": "#d95f02",   # Burnt Orange
    },
    "font_family": "sans-serif",
}