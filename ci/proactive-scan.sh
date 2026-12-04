#!/usr/bin/env bash
set -euo pipefail

report_dir="${REPORT_DIR:?Set REPORT_DIR to a fresh writable report directory}"
image="${IMAGE:-}"
image_list="${IMAGE_LIST:-}"
baseline="${BASELINE:-}"
allowed_registries="${ALLOWED_REGISTRIES:-}"
caller_dir="$PWD"
tool_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ -n "$image" && -n "$image_list" ]] || [[ -z "$image" && -z "$image_list" ]]; then
    printf 'Provide exactly one of IMAGE or IMAGE_LIST.\n' >&2
    exit 2
fi

work_dir="$(mktemp -d)"
trap 'rm -rf -- "$work_dir"' EXIT
if [[ -n "$image" ]]; then
    if [[ "$image" == *$'\n'* ]]; then
        printf 'Provide a single image in IMAGE. For several images use IMAGE_LIST.\n' >&2
        exit 2
    fi
    image_list="$work_dir/images.txt"
    printf '%s\n' "$image" > "$image_list"
elif [[ "$image_list" != /* ]]; then
    image_list="$caller_dir/$image_list"
fi
if [[ -n "$baseline" && "$baseline" != /* ]]; then baseline="$caller_dir/$baseline"; fi
if [[ "$report_dir" != /* ]]; then report_dir="$caller_dir/$report_dir"; fi

# Accept only digest-pinned references, so the policy judges exactly the images scanned.
awk '
    /^[[:space:]]*($|#)/ { next }
    {
        sub(/^[[:space:]]+/, "")
        sub(/[[:space:]]+$/, "")
        part_count = split($0, parts, "@")
        if ($0 ~ /[[:space:]]/ || part_count != 2 || !length(parts[1]) ||
            parts[2] !~ /^(sha256|sha512):[0-9a-f]+$/ ||
            (parts[2] ~ /^sha256:/ && length(parts[2]) != 71) ||
            (parts[2] ~ /^sha512:/ && length(parts[2]) != 135)) {
            print "Use an image repository pinned to a digest on line " NR > "/dev/stderr"
            invalid = 1
        }
        count++
    }
    END { if (invalid || !count) exit 2 }
' "$image_list"

if [[ -n "${VERIFY_ADVISORIES:-}" && -z "$baseline" ]]; then
    printf 'Specify BASELINE to verify advisories on a rebuilt image.\n' >&2
    exit 2
fi

mkdir -p -- "$report_dir"
cd -- "$tool_dir"
bash ./setup.sh --venv-dir "$work_dir/venv"
# shellcheck disable=SC1091
source "$work_dir/venv/bin/activate"
baseline_args=()
if [[ -n "$baseline" ]]; then
    baseline_args=(--baseline "$baseline")
fi
registry_args=()
IFS=',' read -ra registries <<< "$allowed_registries"
for registry in "${registries[@]}"; do
    [[ -n "$registry" ]] && registry_args+=(--allowed-registry "$registry")
done

scan_exit=0
python containerscan.py --image-list "$image_list" --output-dir "$report_dir" \
    --skip-scanner-version-check --disable-nvd --release-policy report \
    "${baseline_args[@]}" "${registry_args[@]}" || scan_exit=$?

summary_exit=0
python -m ci.proactive_report "$report_dir" --scan-exit "$scan_exit" \
    --owner "${SCAN_OWNER:-}" --artifact-url "${ARTIFACT_URL:-}" \
    --verify-advisories "${VERIFY_ADVISORIES:-}" "${baseline_args[@]}" \
    > "$work_dir/summary.md" || summary_exit=$?
if [[ "$summary_exit" -eq 0 ]]; then
    mv -- "$work_dir/summary.md" "$report_dir/scan-summary.md"
fi

if [[ "$scan_exit" -eq 0 ]]; then
    exit "$summary_exit"
fi
exit "$scan_exit"
