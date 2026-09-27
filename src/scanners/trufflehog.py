import json
from pathlib import Path
from typing import Any, Dict, List

from config import CONTAINER_TARGET_MOUNT, DOCKER_IMAGES
from src.scanners.base import BaseScanner


class TrufflehogScanner(BaseScanner):
    """TruffleHog implementation of BaseScanner."""

    def __init__(self):
        super().__init__(
            name="trufflehog",
            docker_image=DOCKER_IMAGES["trufflehog"],
        )

    def build_command(self, host_repo_path: Path) -> List[str]:
        """
        Constructs Docker CLI command to run TruffleHog on the target repository.
        - Mounts the target repo at /repo in read-only mode (:ro).
        - Scans using the Git engine ('git file:///repo').
        - Disables active API verification ('--no-verification') to prevent network calls.
        - Outputs results as JSON Lines to stdout ('--json').
        """
        return [
            "docker", "run", "--rm",
            "-v", f"{host_repo_path}:{CONTAINER_TARGET_MOUNT}:ro",
            self.docker_image,
            "git",
            f"file://{CONTAINER_TARGET_MOUNT}",
            "--json",
            "--no-verification",
        ]

    def parse_findings(self, raw_output: str, repo_name: str) -> List[Dict[str, Any]]:
        """
        Parses TruffleHog's newline-delimited JSON (NDJSON) output into the 
        standardized findings schema.
        """
        findings: List[Dict[str, Any]] = []

        if not raw_output or not raw_output.strip():
            return findings

        # TruffleHog emits one JSON object per line for each secret found
        for line in raw_output.splitlines():
            line = line.strip()
            if not line or not line.startswith("{"):
                continue

            try:
                item = json.loads(line)

                # Extract Git metadata from nested TruffleHog v3 structure
                git_meta = (
                    item.get("SourceMetadata", {})
                    .get("Data", {})
                    .get("Git", {})
                )

                commit_hash = git_meta.get("commit", "").strip()
                file_path = git_meta.get("file", "").lstrip("/")
                line_number = git_meta.get("line")

                # Extract detector and raw secret payload
                detector_name = item.get("DetectorName", "generic")
                raw_secret = item.get("Raw", "").strip()

                finding = {
                    "scanner": self.name,
                    "repo": repo_name,
                    "file_path": file_path,
                    "commit_hash": commit_hash,
                    "secret_type": detector_name,
                    "secret_value": raw_secret,
                    "line_number": line_number,
                }
                findings.append(finding)

            except json.JSONDecodeError:
                # Ignore non-JSON log lines (e.g., progress or informational messages)
                continue

        return findings