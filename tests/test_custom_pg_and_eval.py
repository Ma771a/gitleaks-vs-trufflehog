import json
import subprocess
import unittest
from pathlib import Path

from config import (
    BENCHMARK_RUNS_FILE,
    CUSTOM_PG_CONFIG_FILE,
    GROUND_TRUTH_FILE,
    PARSED_RESULTS_DIR,
    RAW_RESULTS_DIR,
)
from src.evaluation.custom_pg_rule import score_real_repo, score_synthetic_corpus
from src.evaluation.evaluator import match_detail
from src.scanners.gitleaks import CONFIG_MOUNT, GitleaksScanner


class TestGitleaksScannerConfig(unittest.TestCase):
    def test_default_args_preserve_redact_zero_without_config(self):
        scanner = GitleaksScanner()
        report_dir = Path("/tmp/report")
        repo_path = Path("/tmp/repo")

        docker_args = scanner.scanner_args(report_dir)
        local_args = scanner.local_scanner_args(repo_path, report_dir)

        self.assertIn("--redact=0", docker_args)
        self.assertIn("--redact=0", local_args)
        self.assertFalse(any(arg.startswith("--config") for arg in docker_args))
        self.assertNotIn("--config", local_args)

    def test_custom_config_mounts_and_passes_config_flag(self):
        scanner = GitleaksScanner(config_path=CUSTOM_PG_CONFIG_FILE)
        report_dir = Path("/tmp/report")
        repo_path = Path("/tmp/repo")

        extra = scanner.extra_docker_args(report_dir)
        docker_args = scanner.scanner_args(report_dir)
        local_args = scanner.local_scanner_args(repo_path, report_dir)

        self.assertIn(f"{CUSTOM_PG_CONFIG_FILE.resolve()}:{CONFIG_MOUNT}:ro", extra)
        self.assertIn(f"--config={CONFIG_MOUNT}", docker_args)
        self.assertIn("--config", local_args)
        self.assertIn(str(CUSTOM_PG_CONFIG_FILE.resolve()), local_args)


class TestCustomPgScoring(unittest.TestCase):
    def test_score_synthetic_handles_encoded_and_companion_findings(self):
        gt_by_repo = {
            "synthetic_repo_50_commits_s42": [
                {
                    "repo": "synthetic_repo_50_commits_s42",
                    "file_path": "src/app.py",
                    "commit_hash": "abc12345",
                    "secret_type": "database_url",
                    "secret_value": "postgres://svc_app:Pass1234@db.internal.example.com:5432/appdb",
                    "encoded_value": "postgres%3A%2F%2Fsvc_app%3APass1234%40db.internal.example.com%3A5432%2Fappdb",
                    "companion_value": "",
                    "encoding": "urlencoded",
                    "is_deleted": False,
                    "present_at_head": True,
                },
                {
                    "repo": "synthetic_repo_50_commits_s42",
                    "file_path": "config/settings.json",
                    "commit_hash": "def67890",
                    "secret_type": "aws_access_key",
                    "secret_value": "AKIAIOSFODNN7EXAMPLE",
                    "encoded_value": "",
                    "companion_value": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                    "encoding": "plain",
                    "is_deleted": True,
                    "present_at_head": False,
                },
            ]
        }

        raw_report = json.dumps([
            {
                "File": "src/app.py",
                "Commit": "abc12345",
                "RuleID": "postgres-connection-uri",
                "Secret": "postgres://svc_app:Pass1234@db.internal.example.com:5432",
                "StartLine": 12,
            },
            {
                "File": "config/settings.json",
                "Commit": "def67890",
                "RuleID": "aws-access-token",
                "Secret": "AKIAIOSFODNN7EXAMPLE",
                "StartLine": 4,
            },
            {
                "File": "config/settings.json",
                "Commit": "def67890",
                "RuleID": "generic-api-key",
                "Secret": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "StartLine": 5,
            },
        ])
        scanner = GitleaksScanner(config_path=CUSTOM_PG_CONFIG_FILE)
        findings = scanner.parse_findings(raw_report, "synthetic_repo_50_commits_s42")

        summary = score_synthetic_corpus(
            {"synthetic_repo_50_commits_s42": findings},
            gt_by_repo,
            trufflehog_detected_map={
                ("synthetic_repo_50_commits_s42", 0): False,
                ("synthetic_repo_50_commits_s42", 1): True,
            },
        )
        self.assertEqual(summary["tp"], 2)
        self.assertEqual(summary["fp"], 0)
        self.assertEqual(summary["fn"], 0)
        self.assertEqual(summary["precision"], 1.0)
        self.assertEqual(summary["recall"], 1.0)
        self.assertEqual(summary["postgres_rule_hits"], 1)
        self.assertEqual(summary["by_encoding"]["urlencoded"]["tp"], 1)
        self.assertEqual(summary["two_tier_with_trufflehog"]["combined_detected"], 2)

    def test_score_real_repo_roles(self):
        clean_res = score_real_repo("flask-sample", [], [], baseline_findings_count=0)
        self.assertEqual(clean_res["role"], "clean_baseline")
        self.assertEqual(clean_res["fp"], 0)

        perf_res = score_real_repo("flask-history", [{"secret_type": "generic-api-key"}], [], baseline_findings_count=1)
        self.assertEqual(perf_res["role"], "performance_only")
        self.assertIsNone(perf_res["fp"])

        matched, fps = match_detail([], [])
        self.assertEqual(matched, set())
        self.assertEqual(fps, [])


class TestRepositoryArtifactsAndGitignore(unittest.TestCase):
    def test_raw_and_parsed_match_exact_23_repos(self):
        runs = json.loads(BENCHMARK_RUNS_FILE.read_text(encoding="utf-8"))
        repos = {r["repo_name"] for r in runs["runs"]}
        self.assertEqual(len(repos), 23)

        expected_raw = {f"{s}_{r}_raw.txt" for s in ("gitleaks", "trufflehog") for r in repos}
        expected_parsed = {f"{s}_{r}_findings.json" for s in ("gitleaks", "trufflehog") for r in repos}

        actual_raw = {p.name for p in RAW_RESULTS_DIR.iterdir() if p.is_file()}
        actual_parsed = {p.name for p in PARSED_RESULTS_DIR.iterdir() if p.is_file()}

        self.assertEqual(actual_raw, expected_raw)
        self.assertEqual(actual_parsed, expected_parsed)

    def test_ground_truth_and_gitignore_rules(self):
        gt = json.loads(GROUND_TRUTH_FILE.read_text(encoding="utf-8"))
        self.assertEqual(len(gt), 1622)
        self.assertTrue(CUSTOM_PG_CONFIG_FILE.exists())

        res_tracked = subprocess.run(
            ["git", "check-ignore", "data/ground_truth.json", "data/benchmark_ground_truth.json"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res_tracked.returncode, 1)

        res_ignored = subprocess.run(
            ["git", "check-ignore", "data/benchmark_ground_truth_extra.json"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res_ignored.returncode, 0)


if __name__ == "__main__":
    unittest.main()
