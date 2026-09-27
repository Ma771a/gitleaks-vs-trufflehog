from pathlib import Path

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
METRICS_SUMMARY_FILE = RESULTS_DIR / "metrics_summary.csv"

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
    "gitleaks": "zricethezav/gitleaks:latest",
    "trufflehog": "trufflesecurity/trufflehog:latest",
}

# Subprocess timeout in seconds per repository run (prevents hanging)
SCANNER_TIMEOUT_SECONDS = 600

# Container volume mount path inside the Docker container
CONTAINER_TARGET_MOUNT = "/repo"


# ==============================================================================
# 3. Synthetic Dataset Generation Parameters
# ==============================================================================
# Test repositories of varying commit depths to evaluate scalability & throughput
COMMIT_DEPTH_TIERS = [50, 200, 500, 1000]

# Percentage chance that a generated commit contains a secret vs harmless code
SECRET_INJECTION_PROBABILITY = 0.20

# Percentage chance of injecting high-entropy non-secret strings (to test False Positives)
DISTRACTOR_INJECTION_PROBABILITY = 0.15

# Deterministic random seed for reproducibility
RANDOM_SEED = 42


# ==============================================================================
# 4. Secret Templates & Distractors
# ==============================================================================
# Known regex patterns and structural formats supported by both Gitleaks and TruffleHog
SECRET_PATTERNS = {
    "aws_access_key": {
        "prefix": "AKIA",
        "length": 16,
        "charset": "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        "format": "AKIA{token}",
    },
    "github_pat": {
        "prefix": "ghp_",
        "length": 36,
        "charset": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        "format": "ghp_{token}",
    },
    "slack_token": {
        "prefix": "xoxb-",
        "length": 24,
        "charset": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        "format": "xoxb-123456789012-123456789012-{token}",
    },
    "generic_private_key": {
        "format": "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC3\n-----END PRIVATE KEY-----"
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
# 5. Visualization & Plot Settings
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