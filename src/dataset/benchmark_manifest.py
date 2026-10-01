from typing import Any, Dict, List

# Ground Truth for OWASP WrongSecrets pinned commit: 0beb10edef918533dd7a6b01045e163d53caa701
OWASP_WRONGSECRETS_GROUND_TRUTH: List[Dict[str, Any]] = [
    {
        "repo": "owasp-wrongsecrets",
        "file_path": ".ssh/wrongsecrets.keys",
        "secret_type": "private-key",
        "secret_value": "-----BEGIN OPENSSH PRIVATE KEY-----",
        "is_secret": True
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": ".github/scripts/.bash_history",
        "secret_type": "generic-api-key",
        "secret_value": "7XcGTc8LG2D/3u11Bi6ecJA6ko+7ALlvLzilcyqx3bo=",
        "is_secret": True
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "Dockerfile",
        "secret_type": "slack-webhook-url",
        "secret_value": "https://hooks.slack.com/services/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",
        "is_secret": True
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "Dockerfile.web",
        "secret_type": "slack-webhook-url",
        "secret_value": "https://hooks.slack.com/services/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",
        "is_secret": True
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "k8s/secrets-secret.yml",
        "secret_type": "kubernetes-secret-yaml",
        "secret_value": "dGhpcyBpcyBhcGFzc3dvcmQ=",
        "is_secret": True
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "okteto/k8s/secrets-secret.yml",
        "secret_type": "kubernetes-secret-yaml",
        "secret_value": "dGhpcyBpcyBhcGFzc3dvcmQ=",
        "is_secret": True
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "k8s/challenge33.yml",
        "secret_type": "kubernetes-secret-yaml",
        "secret_value": "VkJVR2gzd3UvM0kxbmFIajFVZjk3WTBMcThCNS85MnExandwMy9h",
        "is_secret": True
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "k8s/challenge33.yml",
        "secret_type": "kubernetes-secret-yaml",
        "secret_value": "VBUGh3wu/3I1naHj1Uf97Y0Lq8B5/92q1jwp3/aYSwHSJI8WqdZn",
        "is_secret": True
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "okteto/k8s/challenge33.yml",
        "secret_type": "kubernetes-secret-yaml",
        "secret_value": "VkJVR2gzd3UvM0kxbmFIajFVZjk3WTBMcThCNS85MnExandwMy9h",
        "is_secret": True
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "okteto/k8s/challenge33.yml",
        "secret_type": "kubernetes-secret-yaml",
        "secret_value": "VBUGh3wu/3I1naHj1Uf97Y0Lq8B5/92q1jwp3/aYSwHSJI8WqdZn",
        "is_secret": True
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "okteto/k8s/secret-challenge-deployment.yml",
        "secret_type": "generic-api-key",
        "secret_value": "6519be82ef910868529091527c3edb3f",
        "is_secret": True
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "okteto/k8s/secret-challenge-ctf-deployment.yml",
        "secret_type": "generic-api-key",
        "secret_value": "7f75f2b2a4207c91fbc1ea59f7a495eb",
        "is_secret": True
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "scripts/generate-slack-webhook.sh",
        "secret_type": "slack-webhook-url",
        "secret_value": "https://hooks.slack.com/services/T123456789/B123456789/1a2b3c4d5e6f7g8h9i0j1k2l3m4n5o6p",
        "is_secret": True
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "src/main/java/org/owasp/wrongsecrets/canaries/AdditionalCanaryData.java",
        "secret_type": "generic-api-key",
        "secret_value": "09193ea6b8def3e27a1a41f98d4265d7",
        "is_secret": True
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "src/main/java/org/owasp/wrongsecrets/challenges/docker/Challenge54.java",
        "secret_type": "generic-api-key",
        "secret_value": "qQJhKBO20XX1y8/AJVM4PwME0Sl+l/3/76cP6zIRLJo=",
        "is_secret": True
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "src/main/java/org/owasp/wrongsecrets/challenges/docker/WrongSecretsConstants.java",
        "secret_type": "generic-api-key",
        "secret_value": "mISydD0En55Fq8FXbUfX720K8Vc6/aQYtkFmkp7ntsM=",
        "is_secret": True
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "src/main/java/org/owasp/wrongsecrets/challenges/docker/authchallenge/Challenge37.java",
        "secret_type": "generic-api-key",
        "secret_value": "YjNCbGJpQnpaWE5oYldVPQo=",
        "is_secret": True
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "src/main/java/org/owasp/wrongsecrets/challenges/docker/authchallenge/Challenge37.java",
        "secret_type": "generic-api-key",
        "secret_value": "b3BlbiBzZXNhbWU=",
        "is_secret": True
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "src/main/resources/executables/secrchallenge.json",
        "secret_type": "generic-api-key",
        "secret_value": "3Ulyfmfgro6uh1cN",
        "is_secret": True
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "src/main/resources/executables/secrchallenge.json",
        "secret_type": "generic-api-key",
        "secret_value": "7RwunHeLkY7c0TCTLRMOGCIeX0jWiYibAexA0unYGDI=",
        "is_secret": True
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "k8s/main.key",
        "secret_type": "private-key",
        "secret_value": "-----BEGIN RSA PRIVATE KEY-----",
        "is_secret": True
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "src/main/resources/application.properties",
        "secret_type": "generic-api-key",
        "secret_value": "UEBzc3dvcmQxMjM=",
        "is_secret": True
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "src/main/resources/application.properties",
        "secret_type": "slack-webhook-url",
        "secret_value": "https://hooks.slack.com/services/T123456789/B123456789/1a2b3c4d5e6f7g8h9i0j1k2l3m4n5o6p",
        "is_secret": True
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "src/main/java/org/owasp/wrongsecrets/challenges/docker/Challenge58.java",
        "secret_type": "Postgres",
        "secret_value": "SuperSecretDB2024!",
        "is_secret": True
    }
]

# Flask 3.0.0 is an entirely clean production repository used as the true-negative baseline.
FLASK_SAMPLE_GROUND_TRUTH: List[Dict[str, Any]] = []

BENCHMARK_GROUND_TRUTH = (
    OWASP_WRONGSECRETS_GROUND_TRUTH + FLASK_SAMPLE_GROUND_TRUTH
)