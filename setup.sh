#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
venv_dir="$project_dir/.venv"
python_command="${CONTAINERSCAN_PYTHON:-python3}"
install_scanners=true

usage() {
    cat <<'HELP'
Usage: bash setup.sh [--venv-dir DIRECTORY] [--python-only]

Create a virtual environment and install pinned Python dependencies.
On Linux, also install checksum-verified Syft, Grype and Trivy into it.

  --venv-dir DIRECTORY  Use a different environment directory (default: .venv).
  --python-only         Install only Python dependencies for jobs that do not scan.
  -h, --help           Show this help.

Set CONTAINERSCAN_PYTHON to choose the Python interpreter.
HELP
}

while (( $# > 0 )); do
    case "$1" in
        --venv-dir)
            if (( $# < 2 )) || [[ -z "$2" || "$2" == -* ]]; then
                printf 'Provide a directory after --venv-dir.\n' >&2
                exit 2
            fi
            venv_dir="$2"
            shift 2
            ;;
        --python-only) install_scanners=false; shift ;;
        --with-trivy) shift ;; # Accepted by earlier versions.
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done

case "$venv_dir" in
    /*) ;;
    *) venv_dir="$PWD/$venv_dir" ;;
esac
venv_python="$venv_dir/bin/python"

printf '\nPreparing the Python environment in %s\n' "$venv_dir"
if ! command -v uv >/dev/null 2>&1; then
    printf 'uv is required. Install it from https://docs.astral.sh/uv/getting-started/installation/ and add it to PATH.\n' >&2
    exit 1
fi
if [[ -x "$venv_python" ]]; then
    python_command="$venv_python"
fi
"$python_command" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else "ContainerScan requires Python 3.11 or later.")'
UV_PROJECT_ENVIRONMENT="$venv_dir" uv sync --locked --no-dev --project "$project_dir" --python "$python_command"

export PATH="$venv_dir/bin:$PATH"
if $install_scanners; then
    printf '\nPreparing Syft, Grype and Trivy\n'
    if [[ "$(uname -s)" == Linux ]]; then
        CONTAINERSCAN_PYTHON="$venv_python" bash "$project_dir/ci/install-scanners.sh" "$venv_dir/bin"
    else
        missing_scanners=()
        for scanner in syft grype trivy; do
            if ! command -v "$scanner" >/dev/null 2>&1; then
                missing_scanners+=("$scanner")
            fi
        done
        if (( ${#missing_scanners[@]} > 0 )); then
            printf 'Install these scanner tools and add them to PATH: %s\n' "${missing_scanners[*]}" >&2
            exit 1
        fi
    fi
    "$venv_python" "$project_dir/ci/verify_scanner_versions.py" "$project_dir/ci"
fi
"$venv_python" "$project_dir/containerscan.py" --help >/dev/null

printf '\nSetup complete. To use this environment in your current shell:\n'
printf '  source %q\n' "$venv_dir/bin/activate"
if $install_scanners; then
    printf '\nAdd one image reference per line to images.txt in the project folder, then run:\n'
    printf '  python containerscan.py --image-list images.txt\n'
fi
