# ==============================================================================
# Secret Scanner Benchmark Suite Makefile
# ==============================================================================

# Virtual environment configuration
VENV         := .venv
VENV_BIN     := $(VENV)/bin
PYTHON       := $(VENV_BIN)/python
PIP          := $(VENV_BIN)/pip

# Docker image tags
GITLEAKS_IMG   := zricethezav/gitleaks:latest
TRUFFLEHOG_IMG := trufflesecurity/trufflehog:latest

# Directories
DATA_DIR     := data
RESULTS_DIR  := results
FIGURES_DIR  := figures

.PHONY: all help setup check-docker pull-images data data-benchmarks data-synthetic benchmark evaluate plot clean clean-all

# Default target: executes full end-to-end benchmarking pipeline
all: check-docker pull-images setup data benchmark evaluate plot
	@echo "\n======================================================="
	@echo " Benchmark workflow completed successfully!"
	@echo " Results: $(RESULTS_DIR)/metrics_summary.csv"
	@echo " Figures: $(FIGURES_DIR)/"
	@echo "=======================================================\n"

help:
	@echo "Available commands:"
	@echo "  make all             - Run complete pipeline (fetch, generate, scan, evaluate, plot)"
	@echo "  make check-docker    - Verify Docker daemon is running"
	@echo "  make pull-images     - Pull official Docker images for Gitleaks and TruffleHog"
	@echo "  make setup           - Create virtualenv and install Python dependencies"
	@echo "  make data            - Fetch real-world benchmarks and generate synthetic repos"
	@echo "  make benchmark       - Run TruffleHog and Gitleaks benchmarks via Docker"
	@echo "  make evaluate        - Compute TP, FP, FN, Precision, Recall, and Throughput"
	@echo "  make plot            - Generate performance and accuracy graphs"
	@echo "  make clean           - Remove generated datasets, raw results, and plots"
	@echo "  make clean-all       - Full reset (cleans outputs and removes .venv)"

# ------------------------------------------------------------------------------
# 1. Docker Environment Checks & Image Pulling
# ------------------------------------------------------------------------------
check-docker:
	@echo "==> Checking Docker daemon..."
	@which docker > /dev/null 2>&1 || (echo "[!] Error: 'docker' CLI is not installed." && exit 1)
	@docker info > /dev/null 2>&1 || (echo "[!] Error: Docker daemon is not running. Please start Docker." && exit 1)
	@echo "    [✓] Docker daemon is running."

pull-images: check-docker
	@echo "==> Pulling scanner Docker images..."
	@docker pull $(GITLEAKS_IMG)
	@docker pull $(TRUFFLEHOG_IMG)
	@echo "    [✓] Docker images are up to date."

# ------------------------------------------------------------------------------
# 2. Virtual Environment Setup
# ------------------------------------------------------------------------------
setup: $(VENV)/.installed

$(VENV)/.installed: requirements.txt
	@echo "==> Setting up Python virtual environment..."
	@test -d $(VENV) || python3 -m venv $(VENV)
	@$(PIP) install --upgrade pip
	@$(PIP) install -r requirements.txt
	@touch $(VENV)/.installed
	@echo "    [✓] Python dependencies installed successfully."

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

evaluate: setup
	@echo "==> Evaluating findings against ground truth..."
	@$(PYTHON) -m src.evaluation.evaluator

plot: setup
	@echo "==> Generating plots and figures..."
	@$(PYTHON) -m src.plot

# ------------------------------------------------------------------------------
# 4. Cleanup
# ------------------------------------------------------------------------------
clean:
	@echo "==> Cleaning generated datasets, outputs, and plots..."
	@rm -rf $(DATA_DIR)/synthetic \
	        $(DATA_DIR)/benchmarks \
	        $(DATA_DIR)/ground_truth.json \
	        $(DATA_DIR)/benchmark_ground_truth.json \
	        $(RESULTS_DIR)/* \
	        $(FIGURES_DIR)/*
	@find . -type d -name "__pycache__" -exec rm -rf {} +
	@echo "    [✓] Clean complete."

clean-all: clean
	@echo "==> Removing virtual environment..."
	@rm -rf $(VENV)
	@echo "    [✓] Full reset complete."