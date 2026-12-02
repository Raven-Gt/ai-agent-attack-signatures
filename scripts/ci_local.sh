#!/usr/bin/env bash
# Reproduce the GitHub Actions pipeline locally, in the same shape:
#   * a clean checkout of HEAD (the runner never sees the working tree)
#   * a fresh virtual environment with research/requirements.txt installed
#
# The working tree is NOT a substitute: it can hide a missing import, a file
# that was never committed, and a dependency version difference.
set -euo pipefail
cd "$(dirname "$0")/.."

PY_BIN=${PY_BIN:-python3}
VENV=${VENV:-$(mktemp -d)/venv}
WORK=${WORK:-$(mktemp -d)/checkout}

echo "=== clean checkout of HEAD -> $WORK ==="
git archive HEAD | tar -x -C "$WORK"

echo "=== fresh venv with research/requirements.txt -> $VENV ==="
$PY_BIN -m venv "$VENV"
"$VENV/bin/python" -m pip install --quiet --upgrade pip
"$VENV/bin/python" -m pip install --quiet -r research/requirements.txt
"$VENV/bin/python" -c "import sys, scipy, numpy; print('python', sys.version.split()[0], 'scipy', scipy.__version__, 'numpy', numpy.__version__)"

cd "$WORK"
PY="$VENV/bin/python"

echo "--- lint the rule sets and check the platform files ---"
$PY -m research.ci.check_signatures \
  --rules signatures/rules.json \
  --platform-dir signatures \
  --agpl-rules signatures/agpl/rules-agpl.json \
  --agpl-dir signatures/agpl
echo "--- signature self-tests ---"
$PY -m research.ci.selftest_rules
echo "--- unit tests ---"
$PY -m pytest research/tests -q
echo "--- recompute the documented headline numbers ---"
$PY -m research.ci.check_headline_numbers --readme README.md
echo "--- run the evaluation scripts ---"
$PY -m research.evaluation.evaluate_detection --threshold 0.35
$PY -m research.evaluation.false_positive_eval --threshold 0.35
$PY -m research.evaluation.lofo
$PY -m research.evaluation.family_ablation --threshold 0.35
$PY -m research.evaluation.threshold_sweep
echo "--- score one published capture ---"
$PY -m research.pipeline.actor_segmentation --input data/positive/xalgorix-1/access.jsonl --out out/actors.jsonl
$PY -m research.pipeline.score_actor --actors out/actors.jsonl --out out/scores.jsonl
echo "--- dataset card regenerates identically ---"
$PY -m research.ci.make_dataset_card
git -C "$(cd .. && pwd)" diff --exit-code -- data/DATASET_CARD.md || { echo 'the dataset card is not reproducible'; exit 1; }
echo ""
echo "OK: a clean checkout with the pinned dependencies reproduces every published number."
