import json
from pathlib import Path
from typing import Any, Dict, List

from config import CONTAINER_TARGET_MOUNT, DOCKER_IMAGES
from src.scanners.base import BaseScanner


class TrufflehogScanner(BaseScanner):
    def __init__(self):
        super().__init__("trufflehog", DOCKER_IMAGES["trufflehog"])

    def scanner_args(self, report_dir: Path) -> List[str]:
        # --no-verification disables live credential checks (TruffleHog's main
        # precision feature). State this in the write-up.
        # --no-update disables external network checks for updates during benchmark runs.
        return ["git", f"file://{CONTAINER_TARGET_MOUNT}", "--json", "--no-verification", "--no-update"]

    def local_scanner_args(self, repo_path: Path, report_dir: Path) -> List[str]:
        return ["git", f"file://{repo_path.as_posix()}", "--json", "--no-verification", "--no-update"]

    def parse_findings(self, raw_output: str, repo_name: str) -> List[Dict[str, Any]]:
        """Parses TruffleHog NDJSON; skips non-JSON log lines."""
        findings: List[Dict[str, Any]] = []
        for line in raw_output.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue

            git_meta = item.get("SourceMetadata", {}).get("Data", {}).get("Git", {})
            findings.append({
                "scanner": self.name,
                "repo": repo_name,
                "file_path": git_meta.get("file", "").lstrip("/"),
                "commit_hash": git_meta.get("commit", "").strip(),
                "secret_type": item.get("DetectorName", "generic"),
                "secret_value": item.get("Raw", "").strip(),
                "line_number": git_meta.get("line"),
            })
        return findings