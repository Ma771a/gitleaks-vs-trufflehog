from typing import Any, Dict, List

# Pinned commit: b0f745e11468249dd5a4f7e2a9bca5b2a0c6a858
OWASP_WRONGSECRETS_GROUND_TRUTH: List[Dict[str, Any]] = [
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "src/main/java/org/owasp/wrongsecrets/challenges/docker/WrongSecretsConstants.java",
        "secret_type": "hardcoded_password",
        "secret_value": "DefaultLoginPasswordDoNotChange!",
        "is_secret": True,
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "src/main/resources/application.properties",
        "secret_type": "configuration_password",
        "secret_value": "local_password_only_for_testing",
        "is_secret": True,
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "src/main/java/org/owasp/wrongsecrets/challenges/docker/Challenge1.java",
        "secret_type": "hardcoded_password",
        "secret_value": "TheActualPasswordFromChallenge1",
        "is_secret": True,
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "src/main/resources/explanations/challenge1.adoc",
        "secret_type": "hardcoded_password",
        "secret_value": "TheActualPasswordFromChallenge1",
        "is_secret": True,
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "src/main/resources/wrong-secrets-configuration.yaml",
        "secret_type": "cloud_token",
        "secret_value": "W3_4r3_n0t_s0_s3cr3t_4ft3r_4ll",
        "is_secret": True,
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "src/main/resources/challenges/challenge-70/cursor-skill/deploy-preview/SKILL.md",
        "secret_type": "staging_deploy_token",
        "secret_value": "dep_staging_9f82a1c0d4e3b7a652f1e4c8",
        "is_secret": True,
    },
]

# Flask 3.0.0 is a clean codebase used as a true-negative baseline
FLASK_SAMPLE_GROUND_TRUTH: List[Dict[str, Any]] = []

BENCHMARK_GROUND_TRUTH = (
    OWASP_WRONGSECRETS_GROUND_TRUTH + FLASK_SAMPLE_GROUND_TRUTH
)