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
# Optional: secrets you verified by hand (e.g. found in WrongSecrets after manual
# triage of false positives). Same schema as benchmark_manifest.py entries.
BENCHMARK_EXTRA_GT_FILE = DATA_DIR / "benchmark_ground_truth_extra.json"

# Results Paths
RESULTS_DIR = BASE_DIR / "results"
RAW_RESULTS_DIR = RESULTS_DIR / "raw"
PARSED_RESULTS_DIR = RESULTS_DIR / "parsed"
BENCHMARK_RUNS_FILE = RESULTS_DIR / "benchmark_runs.json"
METRICS_SUMMARY_FILE = RESULTS_DIR / "metrics_summary.csv"
POOLED_ACCURACY_FILE = RESULTS_DIR / "pooled_accuracy.csv"
PAIRED_TESTS_FILE = RESULTS_DIR / "paired_tests.json"
PER_SECRET_FILE = RESULTS_DIR / "per_secret_outcomes.csv"
FALSE_POSITIVES_FILE = RESULTS_DIR / "false_positives.csv"
DISCORDANT_FILE = RESULTS_DIR / "discordant_secrets.csv"
DISAGREEMENT_SUMMARY_FILE = RESULTS_DIR / "disagreement_summary.csv"
FP_BREAKDOWN_FILE = RESULTS_DIR / "false_positive_breakdown.csv"
CUSTOM_PG_RESULTS_FILE = RESULTS_DIR / "custom_pg_rule.json"

# Custom Scanner Configs
CONFIGS_DIR = BASE_DIR / "configs"
CUSTOM_PG_CONFIG_FILE = CONFIGS_DIR / "gitleaks_postgres.toml"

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
    "trufflehog": os.environ.get("TRUFFLEHOG_IMAGE", "trufflesecurity/trufflehog:3.97.9"),
}

# Subprocess timeout in seconds per repository run (prevents hanging)
SCANNER_TIMEOUT_SECONDS = 600

# Container volume mount path inside the Docker container
CONTAINER_TARGET_MOUNT = "/repo"

# CPUs given to each scanner container. TruffleHog is heavily parallel, so an
# unrestricted run depends on the host core count. Default is 2 for comparability;
# override with DOCKER_CPU_LIMIT=... (set it to "0" to run unrestricted).
# NOTE: only applies to Docker runs; the local-binary fallback is NOT CPU-limited.
_cpu = os.environ.get("DOCKER_CPU_LIMIT", "2")
DOCKER_CPU_LIMIT: Optional[str] = None if _cpu in ("", "0") else _cpu


# ==============================================================================
# 3. Measurement Protocol
# ==============================================================================
WARMUP_RUNS = 1
MEASURED_RUNS = 5
MEMORY_RUNS = 3
SHUFFLE_SEED = 1234

# Empty invocations used to estimate fixed process/container startup cost per scanner.
BASELINE_RUNS = 5


# ==============================================================================
# 4. Synthetic Dataset Generation Parameters
# ==============================================================================
# Tiers match the project proposal (50, 200, 500, 1000 commits).
COMMIT_DEPTH_TIERS = [50, 200, 500, 1000]
SYNTHETIC_SEEDS = [42, 43, 44, 45, 46]

# Probability that a generated commit contains a secret vs harmless code
SECRET_INJECTION_PROBABILITY = 0.20

# Probability of injecting high-entropy non-secret strings (to test False Positives)
DISTRACTOR_INJECTION_PROBABILITY = 0.15

# Chance per commit that a previously leaked secret is removed in a later commit.
# Such secrets are absent at HEAD and can only be found by history scanning.
DELETION_PROBABILITY = 0.05

# Probability that an injected secret is written in an encoded form rather than
# as a plain string literal (tests the decoder claims of the proposal).
ENCODED_SECRET_PROBABILITY = 0.25
ENCODINGS = ["base64", "hex", "urlencoded"]

# Repos used ONLY for performance (no trustworthy ground truth for their history).
PERFORMANCE_ONLY_REPOS = {"flask-history"}

# Repos with zero true secrets: every finding is a candidate false positive and
# must be triaged by hand.
CLEAN_BASELINE_REPOS = {"flask-sample"}


# ==============================================================================
# 5. Secret Templates & Distractors
# ==============================================================================
_ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

SECRET_PATTERNS = {
    "aws_access_key": {
        "length": 16,
        "charset": "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
        "format": "AKIA{token}",
        # TruffleHog's AWS detector needs the key ID AND the secret key in the same
        # chunk; injecting only the ID would bias recall against TruffleHog.
        "companion": {"length": 40, "charset": _ALNUM + "+/"},
    },
    "github_pat": {
        "length": 30,  # 30 Base62 chars + 6 Base62 CRC32 checksum via generate_synthetic.py
        "charset": _ALNUM,
        "format": "ghp_{token}",
        "var_name": "GITHUB_TOKEN",
    },
    "slack_token": {
        "length": 24,
        "charset": _ALNUM,
        "format": "xoxb-111111111111-222222222222-{token}",
        "var_name": "SLACK_BOT_TOKEN",
    },
    "database_url": {
        "length": 16,
        "charset": _ALNUM,
        "format": "postgres://svc_app:{token}@db.internal.example.com:5432/appdb",
        "var_name": "DATABASE_URL",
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