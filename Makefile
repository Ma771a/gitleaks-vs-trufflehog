# ==============================================================================
# Secret Scanner Benchmark Suite Makefile
# ==============================================================================

# Cross-platform environment configuration (Windows NT vs Unix/macOS)
VENV := .venv
# SYS_PYTHON is the interpreter used to create the venv and run the cleanup helpers:
# Windows ships `python` (python.org installer / py launcher), while many Linux distros
# and macOS only provide `python3`. Override with `make SYS_PYTHON=...` if needed.
ifeq ($(OS),Windows_NT)
    VENV_BIN   := $(VENV)/Scripts
    PYTHON     := $(VENV_BIN)/python.exe
    SYS_PYTHON ?= python
else
    VENV_BIN   := $(VENV)/bin
    PYTHON     := $(VENV_BIN)/python
    SYS_PYTHON ?= python3
endif

# Pinned Docker image tags matching evaluated releases
GITLEAKS_IMG   ?= zricethezav/gitleaks:v8.30.1
TRUFFLEHOG_IMG ?= trufflesecurity/trufflehog:3.97.9

# Directories
DATA_DIR     := data
RESULTS_DIR  := results
FIGURES_DIR  := figures

.PHONY: all help setup check-docker pull-images data data-benchmarks data-synthetic benchmark evaluate evaluate-pg disagreements plot plot-pecsn test clean clean-all

# Default target: executes full end-to-end benchmarking pipeline
all: check-docker pull-images setup data benchmark evaluate plot
	@echo =======================================================
	@echo  Benchmark workflow completed successfully!
	@echo  Results: $(RESULTS_DIR)/metrics_summary.csv
	@echo  Figures: $(FIGURES_DIR)/
	@echo =======================================================

help:
	@echo "Available commands:"
	@echo "  make all             - Run complete pipeline (fetch, generate, scan, evaluate, plot)"
	@echo "  make check-docker    - Verify Docker daemon is running"
	@echo "  make pull-images     - Pull official Docker images for Gitleaks and TruffleHog"
	@echo "  make setup           - Create virtualenv and install Python dependencies"
	@echo "  make data            - Fetch real-world benchmarks and generate synthetic repos"
	@echo "  make benchmark       - Run TruffleHog and Gitleaks benchmarks via Docker"
	@echo "  make evaluate        - Compute TP, FP, FN, Precision, Recall, and Throughput"
	@echo "  make disagreements   - Print per-secret disagreement and false-positive tables"
	@echo "  make evaluate-pg     - Evaluate Gitleaks with custom PostgreSQL URI rule"
	@echo "  make plot            - Generate all 15 figures (8 primary + 7 legacy in figures/old_fig/)"
	@echo "  make plot-pecsn      - Generate only the 8 primary figures (7 PECSN + risk heatmap)"
	@echo "  make test            - Run unit and artifact consistency tests"
	@echo "  make clean           - Remove generated datasets, raw results, and plots"
	@echo "  make clean-all       - Full reset (cleans outputs and removes .venv)"

# ------------------------------------------------------------------------------
# 1. Docker Environment Checks & Image Pulling
# ------------------------------------------------------------------------------
# Implemented in Python so it also works under cmd.exe on Windows (no /dev/null there).
check-docker:
	@echo "==> Checking Docker daemon..."
	@$(SYS_PYTHON) -c "import shutil, sys; sys.exit(0 if shutil.which('docker') else 'Error: the docker CLI is not installed.')"
	@$(SYS_PYTHON) -c "import subprocess, sys; sys.exit(0 if subprocess.run(['docker', 'info'], capture_output=True).returncode == 0 else 'Error: Docker daemon is not running. Please start Docker.')"
	@echo "    Docker daemon is running."

pull-images: check-docker
	@echo "==> Pulling scanner Docker images..."
	@docker pull $(GITLEAKS_IMG)
	@docker pull $(TRUFFLEHOG_IMG)
	@echo "    Docker images are up to date."

# ------------------------------------------------------------------------------
# 2. Virtual Environment Setup
# ------------------------------------------------------------------------------
setup: $(VENV)/.installed

$(VENV)/.installed: requirements.txt
	@echo "==> Setting up Python virtual environment..."
	@$(SYS_PYTHON) -c "import sys, pathlib; sys.exit(0 if pathlib.Path('$(VENV)').is_dir() else 1)" || $(SYS_PYTHON) -m venv $(VENV)
	@$(PYTHON) -m pip install --upgrade pip
	@$(PYTHON) -m pip install -r requirements.txt
	@$(SYS_PYTHON) -c "import pathlib; pathlib.Path('$(VENV)/.installed').touch()"
	@echo "    Python dependencies installed successfully."

# ------------------------------------------------------------------------------
# 3. Pipeline Stages
# ------------------------------------------------------------------------------
data-benchmarks: setup
	@echo "==> Fetching real-world benchmark repositories (OWASP WrongSecrets & Flask)..."
	@$(PYTHON) -m src.dataset.fetch_benchmarks

data-synthetic: setup
	@echo "==> Generating synthetic git repositories and ground truth..."
	@$(PYTHON) -m src.dataset.generate_synthetic

data: data-benchmarks data-synthetic

benchmark: setup check-docker
	@echo "==> Executing benchmark runs via Docker..."
	@$(PYTHON) -m src.run_benchmark

disagreements: setup
	@echo "==> Printing disagreement and false-positive diagnostics..."
	@$(PYTHON) -m src.evaluation.disagreements

evaluate: setup
	@echo "==> Evaluating findings against ground truth..."
	@$(PYTHON) -m src.evaluation.evaluator

evaluate-pg: setup
	@echo "==> Evaluating Gitleaks with custom PostgreSQL URI rule..."
	@$(PYTHON) -m src.evaluation.custom_pg_rule

plot: setup
	@echo "==> Generating plots and figures..."
	@$(PYTHON) -m src.plot

plot-pecsn: setup
	@echo "==> Generating PECSN benchmark figures..."
	@$(PYTHON) -m src.plot_pecsn

test: setup
	@echo "==> Running unit and artifact consistency tests..."
	@$(PYTHON) -m unittest discover -s tests -v

# ------------------------------------------------------------------------------
# 4. Cross-Platform Cleanup
# ------------------------------------------------------------------------------

clean:
	@echo "==> Cleaning generated datasets, outputs, and plots..."
	@$(SYS_PYTHON) -c "import os, stat, shutil, pathlib; dirs = [pathlib.Path('$(DATA_DIR)/synthetic'), pathlib.Path('$(DATA_DIR)/benchmarks'), pathlib.Path('$(RESULTS_DIR)/raw'), pathlib.Path('$(RESULTS_DIR)/parsed')]; [os.chmod(os.path.join(r, f), stat.S_IWRITE) for d in dirs for r, _, fs in os.walk(d) for f in fs]; [shutil.rmtree(p, ignore_errors=True) for p in dirs]; [p.unlink(missing_ok=True) for p in [pathlib.Path('$(DATA_DIR)/ground_truth.json'), pathlib.Path('$(DATA_DIR)/benchmark_ground_truth.json'), pathlib.Path('$(RESULTS_DIR)/benchmark_runs.json'), pathlib.Path('$(RESULTS_DIR)/metrics_summary.csv'), pathlib.Path('$(RESULTS_DIR)/pooled_accuracy.csv'), pathlib.Path('$(RESULTS_DIR)/paired_tests.json'), pathlib.Path('$(RESULTS_DIR)/per_secret_outcomes.csv'), pathlib.Path('$(RESULTS_DIR)/false_positives.csv'), pathlib.Path('$(RESULTS_DIR)/discordant_secrets.csv'), pathlib.Path('$(RESULTS_DIR)/disagreement_summary.csv'), pathlib.Path('$(RESULTS_DIR)/false_positive_breakdown.csv'), pathlib.Path('$(RESULTS_DIR)/custom_pg_rule.json')]]; [p.unlink(missing_ok=True) for p in pathlib.Path('$(FIGURES_DIR)').glob('*.*') if p.name != '.gitkeep']; [shutil.rmtree(p, ignore_errors=True) for p in pathlib.Path('.').rglob('__pycache__')]"
	@echo "    Clean complete."

clean-all: clean
	@echo "==> Removing virtual environment..."
	@$(SYS_PYTHON) -c "import shutil, pathlib; shutil.rmtree('$(VENV)', ignore_errors=True)"
	@echo "    Full reset complete."
