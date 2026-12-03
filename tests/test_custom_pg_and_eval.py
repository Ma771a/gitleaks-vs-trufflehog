import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from config import (
    BASE_DIR,
    BENCHMARK_RUNS_FILE,
    CUSTOM_PG_CONFIG_FILE,
    GROUND_TRUTH_FILE,
    PARSED_RESULTS_DIR,
    RAW_RESULTS_DIR,
)
from src.evaluation.custom_pg_rule import score_real_repo, score_synthetic_corpus
from src.evaluation.evaluator import _round_p, match_detail, resolve_parsed_output_path
from src.evaluation.stats import wilcoxon_paired
from src.scanners.base import is_docker_available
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

    def test_benchmark_runs_use_portable_relative_paths_and_resolve(self):
        runs = json.loads(BENCHMARK_RUNS_FILE.read_text(encoding="utf-8"))["runs"]
        self.assertEqual(len(runs), 414)
        for r in runs:
            for key in ("raw_output_path", "parsed_output_path"):
                val = r[key]
                self.assertFalse(Path(val).is_absolute(), msg=f"Absolute path leaked: {val}")
                self.assertNotIn(":", val, msg=f"Drive prefix leaked: {val}")
                self.assertNotIn("\\", val, msg=f"Backslash leaked: {val}")
                self.assertTrue((BASE_DIR / val).exists(), msg=f"Missing artifact: {val}")

        foreign_win_path = r"C:\Users\other_user\Desktop\ICT\results\parsed\gitleaks_flask-sample_findings.json"
        resolved = resolve_parsed_output_path(foreign_win_path, "gitleaks", "flask-sample")
        self.assertEqual(resolved.resolve(), (PARSED_RESULTS_DIR / "gitleaks_flask-sample_findings.json").resolve())
        self.assertTrue(resolved.exists())

    def test_report_and_readme_links_and_no_emojis(self):
        emoji_re = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]")
        for rel in ("README.md", "REPORT.md", "configs/gitleaks_postgres.toml", ".github/secret_scanning.yml"):
            text = (BASE_DIR / rel).read_text(encoding="utf-8")
            self.assertIsNone(emoji_re.search(text), msg=f"Unexpected emoji/symbol in {rel}")
            if rel.endswith(".md"):
                for target in re.findall(r"\[[^\]]*\]\(([^)]+)\)", text):
                    if target.startswith(("http://", "https://", "#")):
                        continue
                    self.assertTrue((BASE_DIR / target).exists(), msg=f"Broken link in {rel}: {target}")

    def test_custom_pg_rule_live_edge_cases_when_scanner_available(self):
        scanner = GitleaksScanner(config_path=CUSTOM_PG_CONFIG_FILE)
        if not is_docker_available() and not scanner.get_local_binary():
            self.skipTest("No Gitleaks binary or Docker available")

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "pg_edge_repo"
            repo.mkdir()
            subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "test@local"], cwd=repo, check=True, capture_output=True)

            (repo / "clean.py").write_text(
                "URL_NO_CREDS = 'postgres://localhost:5432/appdb'\n"
                "WEB_QUERY = 'https://example.com/cb?next=a:b@c'\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "clean commit"], cwd=repo, check=True, capture_output=True)
            self.assertEqual(scanner.scan_findings(repo), [])

            (repo / "leaks.py").write_text(
                'DB1 = "postgresql://svc:Pass123@db.internal:5432"\n'
                'DB2 = connect("postgres://svc:Pass456@db.internal:5432")\n',
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "add pg leaks"], cwd=repo, check=True, capture_output=True)
            findings = scanner.scan_findings(repo)
            pg_vals = sorted(f["secret_value"] for f in findings if f["secret_type"] == "postgres-connection-uri")
            self.assertEqual(
                pg_vals,
                [
                    "postgres://svc:Pass456@db.internal:5432",
                    "postgresql://svc:Pass123@db.internal:5432",
                ],
            )


class TestSmallSamplePValues(unittest.TestCase):
    def test_wilcoxon_returns_exact_p_for_fewer_than_five_pairs(self):
        # Tier-50 recall shape: one tied seed leaves 4 positive differences -> exact p = 2 / 2**4.
        self.assertAlmostEqual(wilcoxon_paired([0.125, 0.1818, 0.1, 0.3333, 0.0]), 0.125)
        self.assertAlmostEqual(wilcoxon_paired([0.1, 0.2, 0.3, 0.4, 0.5]), 0.0625)
        self.assertEqual(wilcoxon_paired([0.0, 0.0, 0.0]), 1.0)

    def test_tiny_p_values_are_not_rounded_to_zero(self):
        self.assertGreater(_round_p(2.0 ** -171), 0.0)
        self.assertEqual(_round_p(0.000145), 0.000145)
        self.assertEqual(_round_p(1.0), 1.0)


if __name__ == "__main__":
    unittest.main()
