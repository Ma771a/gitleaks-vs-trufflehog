import json
import random
import shutil
import zlib
from pathlib import Path
from typing import Any, Dict, List, Tuple

import git
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from tqdm import tqdm

from config import (
    COMMIT_DEPTH_TIERS,
    DELETION_PROBABILITY,
    DISTRACTOR_INJECTION_PROBABILITY,
    DISTRACTOR_PATTERNS,
    GROUND_TRUTH_FILE,
    SECRET_INJECTION_PROBABILITY,
    SECRET_PATTERNS,
    SYNTHETIC_DATA_DIR,
    SYNTHETIC_SEEDS,
)

BASE62_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def base62_encode(num: int, length: int = 6) -> str:
    """Encodes an integer into a base62 string with fixed zero-padding."""
    res = []
    while num > 0:
        res.append(BASE62_CHARS[num % 62])
        num //= 62
    while len(res) < length:
        res.append("0")
    return "".join(reversed(res))


def generate_github_pat(rng: random.Random) -> str:
    """
    Generates structurally valid GitHub Personal Access Token (PAT).
    Format: 'ghp_' + 30 random Base62 chars + 6 Base62 CRC32 checksum.
    Guarantees that TruffleHog's CRC32 token validator does not reject synthetic tokens.
    """
    token_30 = "".join(rng.choices(BASE62_CHARS, k=30))
    crc = zlib.crc32(token_30.encode("ascii"))
    checksum = base62_encode(crc, 6)
    return f"ghp_{token_30}{checksum}"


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


def new_dummy_rsa_pem() -> str:
    """A fresh, valid RSA PEM for every injection, so repeated keys cannot be
    deduplicated by a scanner and look like misses.
    NOTE: `cryptography` cannot be seeded, so key bytes differ between runs.
    Reproducibility is provided by the saved dataset + ground_truth.json."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8").strip()


def generate_mock_secret(secret_type: str, spec: dict, rng: random.Random) -> str:
    """Generates a mock secret string using spec charset/format."""
    if secret_type == "generic_private_key":
        return new_dummy_rsa_pem()
    if secret_type == "github_pat":
        return generate_github_pat(rng)
    if "charset" in spec and "length" in spec:
        token = "".join(rng.choices(spec["charset"], k=spec["length"]))
        return spec["format"].format(token=token)
    if "format" in spec:
        return spec["format"]
    return f"MOCK_SECRET_{rng.randint(100000, 999999)}"


def format_secret_for_file(secret_value: str, file_path: str) -> str:
    """Formats the secret into file content, handling multi-line strings cleanly."""
    if "\n" in secret_value:
        return f"\n# Injected Certificate / Private Key\n\"\"\"\n{secret_value}\n\"\"\"\n"
    return f"\n# Injected configuration secret\nSECRET_KEY = \"{secret_value}\"\n"


def build_synthetic_repo(repo_name: str, total_commits: int, rng: random.Random) -> Tuple[Path, List[Dict]]:
    """Creates a local Git repository with injected secrets. Some secrets are later
    removed again (is_deleted=True, present_at_head=False) -- only history scanning can find those."""
    repo_path = SYNTHETIC_DATA_DIR / repo_name
    if repo_path.exists():
        shutil.rmtree(repo_path)
    repo_path.mkdir(parents=True, exist_ok=True)

    repo = git.Repo.init(repo_path)
    with repo.config_writer() as cw:
        cw.set_value("user", "name", "Benchmark Bot")
        cw.set_value("user", "email", "benchmark-bot@test.local")

    ground_truth_entries: List[Dict[str, Any]] = []
    live: List[Tuple[Dict[str, Any], str]] = []  # (entry, exact snippet text) still at HEAD

    for file_rel_path in FILE_NAMES:
        full = repo_path / file_rel_path
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_text("# Initial file placeholder\n")

    repo.git.add(A=True)
    repo.index.commit("Initial repository commit")

    for commit_idx in range(1, total_commits + 1):
        # ---- deletion commit: remove a previously leaked secret -----------------
        if live and rng.random() < DELETION_PROBABILITY:
            entry, snippet = live.pop(rng.randrange(len(live)))
            target_abs = repo_path / entry["file_path"]
            text = target_abs.read_text(encoding="utf-8")
            new_text = text.replace(snippet, "", 1)
            if new_text != text:
                target_abs.write_text(new_text, encoding="utf-8")
                repo.git.add(entry["file_path"])
                commit = repo.index.commit(f"Commit {commit_idx}: remove leaked credential")
                entry["is_deleted"] = True
                entry["present_at_head"] = False
                entry["deleted_in_commit"] = commit.hexsha
                entry["deleted_commit_index"] = commit_idx
                continue

        target_file_rel = rng.choice(FILE_NAMES)
        target_file_abs = repo_path / target_file_rel

        content_lines = [f"# Commit {commit_idx} update", rng.choice(DUMMY_CODE_SNIPPETS)]
        injected: List[Tuple[Dict[str, Any], str]] = []

        if rng.random() < SECRET_INJECTION_PROBABILITY:
            secret_type = rng.choice(list(SECRET_PATTERNS.keys()))
            secret_value = generate_mock_secret(secret_type, SECRET_PATTERNS[secret_type], rng)
            snippet = format_secret_for_file(secret_value, target_file_rel)
            content_lines.append(snippet)
            injected.append(({
                "repo": repo_name,
                "file_path": target_file_rel,
                "secret_type": secret_type,
                "secret_value": secret_value,
                "is_secret": True,
                "is_deleted": False,
                "present_at_head": True,
            }, snippet))

        if rng.random() < DISTRACTOR_INJECTION_PROBABILITY:
            distractor_val = rng.choice(DISTRACTOR_PATTERNS)
            content_lines.append(f"\n# Session UUID / Non-secret hash\nSESSION_NONCE = \"{distractor_val}\"\n")

        with open(target_file_abs, "a", encoding="utf-8") as f:
            f.write("\n" + "\n".join(content_lines) + "\n")

        repo.git.add(target_file_rel)
        commit = repo.index.commit(f"Commit {commit_idx}: chore updates and refactoring")

        for entry, snippet in injected:
            entry["commit_hash"] = commit.hexsha
            entry["commit_index"] = commit_idx
            ground_truth_entries.append(entry)
            live.append((entry, snippet))

    return repo_path, ground_truth_entries


def main():
    all_ground_truth: List[Dict] = []
    jobs = [(seed, depth) for seed in SYNTHETIC_SEEDS for depth in COMMIT_DEPTH_TIERS]
    print(f"Generating {len(jobs)} synthetic repositories "
          f"({len(SYNTHETIC_SEEDS)} seeds x {len(COMMIT_DEPTH_TIERS)} tiers)...")

    for seed, depth in tqdm(jobs, desc="Repositories"):
        rng = random.Random(f"{seed}-{depth}")  # per-repo, deterministic string seed
        repo_name = f"synthetic_repo_{depth}_commits_s{seed}"
        _, entries = build_synthetic_repo(repo_name, depth, rng)
        all_ground_truth.extend(entries)

    GROUND_TRUTH_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(GROUND_TRUTH_FILE, "w", encoding="utf-8") as f:
        json.dump(all_ground_truth, f, indent=2)

    deleted = sum(1 for e in all_ground_truth if e.get("present_at_head") is False)
    print(f"\nSynthetic datasets created in '{SYNTHETIC_DATA_DIR}'")
    print(f"Ground truth saved to '{GROUND_TRUTH_FILE}'")
    print(f"    Secrets injected: {len(all_ground_truth)} (of which {deleted} later deleted from HEAD)")


if __name__ == "__main__":
    main()