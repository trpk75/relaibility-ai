#!/usr/bin/env bash
set -e
echo "========================================"
echo " Reliability AI Checker"
echo " Sensitive-data-aware chat gateway"
echo "========================================"
echo

echo "[1/3] Checking Python..."
command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 not found."; exit 1; }

echo "[2/3] Installing dependencies..."
pip3 install -r requirements.txt --quiet

echo "[3/3] Starting server..."
echo
echo " Server will be available at: http://localhost:7000"
echo " Set ANTHROPIC_API_KEY before launching to use a live model instead of the mock LLM."
echo " Press Ctrl+C to stop."
echo
python3 app.py
