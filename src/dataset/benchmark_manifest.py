from typing import Any, Dict, List

# Ground Truth for OWASP WrongSecrets pinned commit: 0beb10edef918533dd7a6b01045e163d53caa701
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
        "secret_value": "UEBzc3dvcmQxMjM=",
        "is_secret": True,
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "src/main/resources/application.properties",
        "secret_type": "vault_token",
        "secret_value": "s.123456789012345678901234",
        "is_secret": True,
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "src/main/resources/application.properties",
        "secret_type": "jwt_secret",
        "secret_value": "my-ultra-secure-jwt-secret-key-32bytes-long!",
        "is_secret": True,
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "src/main/java/org/owasp/wrongsecrets/challenges/docker/Challenge3.java",
        "secret_type": "hardcoded_password",
        "secret_value": "DOCKER_ENV_PASSWORD",
        "is_secret": True,
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "src/main/java/org/owasp/wrongsecrets/challenges/docker/Challenge4.java",
        "secret_type": "hardcoded_password",
        "secret_value": "ARG_BASED_PASSWORD",
        "is_secret": True,
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "src/main/java/org/owasp/wrongsecrets/challenges/cloud/Challenge9.java",
        "secret_type": "aws_access_key",
        "secret_value": "AKIAIOSFODNN7EXAMPLE",
        "is_secret": True,
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "src/main/resources/executables/rsa_key",
        "secret_type": "private_key",
        "secret_value": "BEGIN RSA PRIVATE KEY",
        "is_secret": True,
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "k8s/vault-secret.yaml",
        "secret_type": "vault_token",
        "secret_value": "root",
        "is_secret": True,
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "src/main/resources/application-cloud.properties",
        "secret_type": "aws_access_key",
        "secret_value": "AKIA2EXAMPLEKEY12345",
        "is_secret": True,
    },
    {
        "repo": "owasp-wrongsecrets",
        "file_path": "src/main/java/org/owasp/wrongsecrets/challenges/docker/Challenge12.java",
        "secret_type": "hardcoded_password",
        "secret_value": "if-you-can-read-this-you-found-the-secret",
        "is_secret": True,
    },
]

# Flask 3.0.0 is an entirely clean production repository used as the true-negative baseline.
FLASK_SAMPLE_GROUND_TRUTH: List[Dict[str, Any]] = []

BENCHMARK_GROUND_TRUTH = (
    OWASP_WRONGSECRETS_GROUND_TRUTH + FLASK_SAMPLE_GROUND_TRUTH
)