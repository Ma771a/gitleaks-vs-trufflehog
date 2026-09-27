import json
import random
import shutil
import string
from pathlib import Path
from typing import Dict, List, Tuple

import git
from tqdm import tqdm

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

from config import (
    COMMIT_DEPTH_TIERS,
    DISTRACTOR_INJECTION_PROBABILITY,
    DISTRACTOR_PATTERNS,
    GROUND_TRUTH_FILE,
    RANDOM_SEED,
    SECRET_INJECTION_PROBABILITY,
    SECRET_PATTERNS,
    SYNTHETIC_DATA_DIR,
)

# Dummy filenames and extensions to simulate a realistic multi-language repository
FILE_NAMES = [
    "src/app.py",
    "src/utils/helpers.py",
    "config/settings.json",
    "deployment/deploy.yaml",
    "frontend/api_client.js",
    "services/auth.go",
    "tests/test_service.py",
    ".env.example",
]

DUMMY_CODE_SNIPPETS = [
    "def initialize_service():\n    print('Service starting...')\n",
    "// API Gateway Routing logic\nconst route = '/api/v1/resource';\n",
    "database:\n  host: 127.0.0.1\n  port: 5432\n  name: production_db\n",
    "package main\n\nimport \"fmt\"\n\nfunc main() {\n    fmt.Println(\"Running\")\n}\n",
]


_DUMMY_KEY = rsa.generate_private_key(public_exponent=65537, key_size=1024)
VALID_DUMMY_RSA_PEM = _DUMMY_KEY.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.TraditionalOpenSSL,
    encryption_algorithm=serialization.NoEncryption(),
).decode("utf-8").strip()


def generate_mock_secret(secret_type: str, spec: dict) -> str:
    """Generates a mock secret string using spec charset/format."""
    if secret_type == "generic_private_key":
        return VALID_DUMMY_RSA_PEM

    if "charset" in spec and "length" in spec:
        random_token = "".join(random.choices(spec["charset"], k=spec["length"]))
        return spec["format"].format(token=random_token)
    elif "format" in spec:
        return spec["format"]
    return f"MOCK_SECRET_{random.randint(100000, 999999)}"


def format_secret_for_file(secret_value: str, file_path: str) -> str:
    """Formats the secret into file content, handling multi-line strings cleanly."""
    if "\n" in secret_value:
        # Multi-line secret (e.g. RSA / Private Key)
        return f"\n# Injected Certificate / Private Key\n\"\"\"\n{secret_value}\n\"\"\"\n"
    return f"\n# Injected configuration secret\nSECRET_KEY = \"{secret_value}\"\n"


def build_synthetic_repo(repo_name: str, total_commits: int) -> Tuple[Path, List[Dict]]:
    """Creates a local Git repository and generates commits with injected secrets."""
    repo_path = SYNTHETIC_DATA_DIR / repo_name

    # Clean existing repo folder if it exists
    if repo_path.exists():
        shutil.rmtree(repo_path)
    repo_path.mkdir(parents=True, exist_ok=True)

    # Initialize Git repository
    repo = git.Repo.init(repo_path)

    # Configure local author to avoid missing global git config issues
    with repo.config_writer() as config_writer:
        config_writer.set_value("user", "name", "Benchmark Bot")
        config_writer.set_value("user", "email", "benchmark-bot@test.local")

    ground_truth_entries = []

    # Pre-create directory structure and placeholder files inside repo
    for file_rel_path in FILE_NAMES:
        full_file_path = repo_path / file_rel_path
        full_file_path.parent.mkdir(parents=True, exist_ok=True)
        full_file_path.write_text("# Initial file placeholder\n")

    repo.git.add(A=True)
    repo.index.commit("Initial repository commit")

    for commit_idx in range(1, total_commits + 1):
        target_file_rel = random.choice(FILE_NAMES)
        target_file_abs = repo_path / target_file_rel

        # Generate base commit content
        content_lines = [
            f"# Commit {commit_idx} update",
            random.choice(DUMMY_CODE_SNIPPETS),
        ]

        injected_this_commit = []

        # 1. Secret Injection
        if random.random() < SECRET_INJECTION_PROBABILITY:
            secret_type = random.choice(list(SECRET_PATTERNS.keys()))
            spec = SECRET_PATTERNS[secret_type]
            secret_value = generate_mock_secret(secret_type, spec)

            formatted_snippet = format_secret_for_file(secret_value, target_file_rel)
            content_lines.append(formatted_snippet)

            injected_this_commit.append({
                "repo": repo_name,
                "file_path": target_file_rel,
                "secret_type": secret_type,
                "secret_value": secret_value,
                "is_secret": True,
            })

        # 2. Distractor Injection (Non-secret high-entropy string)
        if random.random() < DISTRACTOR_INJECTION_PROBABILITY:
            distractor_val = random.choice(DISTRACTOR_PATTERNS)
            content_lines.append(f"\n# Session UUID / Non-secret hash\nSESSION_NONCE = \"{distractor_val}\"\n")

        # Append changes to target file
        with open(target_file_abs, "a", encoding="utf-8") as f:
            f.write("\n" + "\n".join(content_lines) + "\n")

        # Stage and commit
        repo.git.add(target_file_rel)
        commit = repo.index.commit(f"Commit {commit_idx}: chore updates and refactoring")

        # Record commit hash for injected secrets
        for entry in injected_this_commit:
            entry["commit_hash"] = commit.hexsha
            entry["commit_index"] = commit_idx
            ground_truth_entries.append(entry)

    return repo_path, ground_truth_entries


def main():
    print(f"[*] Setting random seed: {RANDOM_SEED}")
    random.seed(RANDOM_SEED)

    all_ground_truth: List[Dict] = []

    print(f"[*] Generating {len(COMMIT_DEPTH_TIERS)} synthetic repositories...")
    for depth in tqdm(COMMIT_DEPTH_TIERS, desc="Repositories"):
        repo_name = f"synthetic_repo_{depth}_commits"
        _, entries = build_synthetic_repo(repo_name, total_commits=depth)
        all_ground_truth.extend(entries)

    # Save Ground Truth Manifest
    GROUND_TRUTH_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(GROUND_TRUTH_FILE, "w", encoding="utf-8") as f:
        json.dump(all_ground_truth, f, indent=2)

    print(f"\n[✓] Synthetic datasets successfully created in '{SYNTHETIC_DATA_DIR}'")
    print(f"[✓] Ground truth saved to '{GROUND_TRUTH_FILE}'")
    print(f"    Total secrets injected across all tiers: {len(all_ground_truth)}")


if __name__ == "__main__":
    main()