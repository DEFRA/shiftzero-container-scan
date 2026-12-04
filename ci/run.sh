#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
export PYTHONDONTWRITEBYTECODE=1

case "${1:-unit}" in
    unit|smoke) mode="${1:-unit}" ;;
    *) printf 'Usage: bash ci/run.sh [unit|smoke]\n' >&2; exit 2 ;;
esac

workspace="$(mktemp -d)"
trap 'rm -rf -- "$workspace"' EXIT
setup_args=(--venv-dir "$workspace/venv")
if [[ "$mode" == unit ]]; then
    setup_args+=(--python-only)
fi
# Call through bash: browser uploads and some zip tools drop the executable bit.
CONTAINERSCAN_PYTHON="${CONTAINERSCAN_PYTHON:-python3.11}" bash ./setup.sh "${setup_args[@]}"
UV_PROJECT_ENVIRONMENT="$workspace/venv" uv sync --locked --project "$PWD"
# shellcheck disable=SC1091
source "$workspace/venv/bin/activate"
python -m ruff format --check containerscan*.py smoke_test.py ci/*.py tests
python -m ruff check containerscan*.py smoke_test.py ci/*.py tests
export COVERAGE_FILE="$workspace/.coverage"
coverage_sources='containerscan*.py,ci/*.py'
python -m coverage run --source=. --omit='*/tests/*,smoke_test.py' -m unittest -q -b
mkdir -p output/workspace-cache
python -m coverage xml --include="$coverage_sources" -o output/workspace-cache/coverage.xml
python -m coverage report --include="$coverage_sources" --fail-under=95

if [[ "$mode" == smoke ]]; then
    python smoke_test.py
fi
