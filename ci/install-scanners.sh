#!/usr/bin/env bash
set -euo pipefail

destination="${1:?Usage: bash ci/install-scanners.sh DIRECTORY}"
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
if [[ "$(uname -s)" != Linux ]]; then
    printf 'The pinned scanner installer requires Linux.\n' >&2
    exit 1
fi

case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) printf 'Unsupported Linux runner architecture.\n' >&2; exit 1 ;;
esac

for scanner in syft grype trivy; do
    "${CONTAINERSCAN_PYTHON:-python3}" "$script_dir/scanner_release.py" --scanner "$scanner" install \
        --manifest "$script_dir/$scanner-version.json" \
        --arch "$arch" --output "$destination/$scanner"
done
