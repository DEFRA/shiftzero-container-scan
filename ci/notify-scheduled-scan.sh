#!/usr/bin/env bash
set -euo pipefail

policy="${REPORT_DIR:?Set REPORT_DIR}/release-policy.json"
jq -e '.decision == "report_only" and (.finding_changes | type == "object")' "$policy" >/dev/null || {
    printf 'Scheduled alerts need a complete scan with a comparison baseline.\n' >&2
    exit 1
}
counts="$(jq -c '{
    new_findings: (.finding_changes.new // 0),
    new_detections_on_same_digest: (.finding_changes.newly_detected_on_same_image // 0)
}' "$policy")"
if jq -e 'all(.[]; . == 0)' <<< "$counts" > /dev/null; then
    exit 0
fi

if [[ "${SCAN_ALERT_WEBHOOK:-}" != https://* || -z "${SCAN_OWNER:-}" ]] ||
   [[ "${ARTIFACT_URL:-}" != https://* ]]; then
    printf 'Configure the HTTPS alert webhook, owning team and pipeline run URL.\n' >&2
    exit 1
fi

payload="$(jq -n --arg owner "$SCAN_OWNER" --arg run_url "$ARTIFACT_URL" --argjson counts "$counts" '
  $counts + {
    event: "containerscan_new_findings",
    owner: $owner,
    run_url: $run_url
  }'
)"

status="$(curl --disable --silent --fail --max-time 15 --output /dev/null --write-out '%{http_code}' \
    --proto '=https' --header 'Content-Type: application/json' --data "$payload" \
    --url "$SCAN_ALERT_WEBHOOK")" || status=''
if [[ ! "$status" =~ ^2[0-9]{2}$ ]]; then
    printf 'ContainerScan alert delivery failed. Check the configured webhook.\n' >&2
    exit 1
fi
