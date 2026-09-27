import json
from pathlib import Path
from typing import Any, Dict, List

from config import CONTAINER_TARGET_MOUNT, DOCKER_IMAGES
from src.scanners.base import BaseScanner


class GitleaksScanner(BaseScanner):
    """Gitleaks implementation of BaseScanner."""

    def __init__(self):
        super().__init__(
            name="gitleaks",
            docker_image=DOCKER_IMAGES["gitleaks"],
        )

    def build_command(self, host_repo_path: Path) -> List[str]:
        """
        Constructs Docker CLI command to run Gitleaks on the target repository.
        - Mounts the target repo at /repo in read-only mode (:ro).
        - Scans the full commit history ('git --source=/repo').
        - Outputs the report in JSON format to stdout.
        - Suppresses CLI banners for clean stdout parsing.
        """
        return [
            "docker", "run", "--rm",
            "-v", f"{host_repo_path}:{CONTAINER_TARGET_MOUNT}:ro",
            self.docker_image,
            "git",
            f"--source={CONTAINER_TARGET_MOUNT}",
            "--report-format=json",
            "--report-path=/dev/stdout",
            "--no-banner",
            "--verbose",
        ]

    def parse_findings(self, raw_output: str, repo_name: str) -> List[Dict[str, Any]]:
        """
        Parses raw Gitleaks JSON array output into the standardized findings schema.
        Handles Gitleaks returning exit code 1 (which indicates leaks found, not failure).
        """
        findings: List[Dict[str, Any]] = []

        if not raw_output or not raw_output.strip():
            return findings

        # Locate the start of JSON array in case of auxiliary stdout logging
        json_start = raw_output.find("[")
        json_end = raw_output.rfind("]")

        if json_start == -1 or json_end == -1:
            return findings

        json_payload = raw_output[json_start : json_end + 1]

        try:
            raw_entries = json.loads(json_payload)
            if not isinstance(raw_entries, list):
                return findings

            for item in raw_entries:
                finding = {
                    "scanner": self.name,
                    "repo": repo_name,
                    "file_path": item.get("File", "").lstrip("/"),
                    "commit_hash": item.get("Commit", "").strip(),
                    "secret_type": item.get("RuleID") or item.get("Description", "generic"),
                    "secret_value": item.get("Secret") or item.get("Match", "").strip(),
                    "line_number": item.get("StartLine"),
                }
                findings.append(finding)

        except json.JSONDecodeError as e:
            print(f"[!] Warning: Failed to parse Gitleaks JSON output for '{repo_name}': {e}")

        return findings