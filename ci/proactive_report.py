"""Summarise an image scan for a pull request or scheduled pipeline run."""

from __future__ import annotations

import argparse
import json
import re
from collections.abc import Iterable
from pathlib import Path
from typing import cast
from urllib.parse import quote

from openpyxl import load_workbook

from containerscan_policy import pinned_image_digest
from containerscan_types import (
    BaselineFinding,
    BaselineSnapshot,
    BaselineStatus,
    ReleaseDecision,
)
from containerscan_vendor import valid_advisory_url

_OWNER = re.compile(r'[@A-Za-z0-9][A-Za-z0-9 @._/-]{0,95}')
_ADVISORY = re.compile(r'[A-Z0-9][A-Z0-9_.+-]{0,79}')
_CHANGE_LABELS: tuple[tuple[BaselineStatus, str], ...] = (
    ('new', 'New findings on a changed image'),
    ('newly_detected_on_same_image', 'New detections on an unchanged image'),
    ('existing_advisory_changed_package', 'Known advisories on a changed package'),
    ('baseline_unavailable', 'Findings without baseline coverage'),
)


def _read_json(path: Path) -> dict:
    with path.open(encoding='utf-8') as source:
        data = json.load(source)
    if not isinstance(data, dict):
        raise ValueError(f'Invalid JSON report in {path.name}')
    return data


def _matching_repositories(
    findings: Iterable[BaselineFinding], advisory: str
) -> set[str]:
    return {
        finding['repository']
        for finding in findings
        if advisory in {finding['vulnerability_id'], *finding.get('aliases', [])}
    }


def _verification_status(
    advisory: str, previous: BaselineSnapshot, current: BaselineSnapshot
) -> str:
    affected = _matching_repositories(previous['findings'], advisory)
    if not affected:
        return 'Advisory absent from the before-fix snapshot'
    if _matching_repositories(current['findings'], advisory) & affected:
        return 'Still detected in a previously affected repository'
    before = previous.get('provenance')
    after = current.get('provenance')
    if not before or not after or before['scope'] != after['scope']:
        return 'Verification needs comparable scan scopes'
    for repository in sorted(affected):
        old = pinned_image_digest(previous['images'].get(repository, ''))
        new = pinned_image_digest(current['images'].get(repository, ''))
        if not old or not new or old == new:
            return 'Verification needs a rebuilt digest for each affected repository'
    return 'Absent on the rebuilt image in this scan'


def _completed_summary(report_dir: Path) -> list[str]:
    decision = cast(ReleaseDecision, _read_json(report_dir / 'release-policy.json'))
    if decision.get('decision') != 'report_only':
        raise ValueError('Expected completed report-only policy evidence')
    workbook = load_workbook(report_dir / 'scan_results.xlsx', read_only=True)
    try:
        overview: dict[str, object] = {
            str(row[0]): row[1]
            for row in workbook['Summary'].values
            if len(row) >= 2 and row[0] is not None
        }
    finally:
        workbook.close()
    if overview.get('Scan outcome') != 'Complete':
        raise ValueError('Expected a complete scan workbook')
    assessment = decision['assessment'].replace('_', ' ')
    lines: list[str] = []
    lines.extend(
        [
            '',
            f'**Scan complete.** Report-only assessment: **{assessment}**.',
            '',
            f"- Findings: {overview['Findings']}",
            f"- Update actions: {overview['Update actions']}",
            f"- Findings needing review: {overview['Findings needing review']}",
            '- Findings with no fix available: '
            f"{overview.get('Findings with no fix available', 0)}",
        ]
    )
    if 'finding_changes' in decision:
        changes = decision['finding_changes']
        lines.extend(
            f'- {label}: {changes.get(key, 0)}' for key, label in _CHANGE_LABELS
        )
    else:
        lines.append('- New findings: baseline not supplied')
    if comparison := decision.get('baseline_comparison'):
        if comparison['differences']:
            lines.append(
                '- Baseline context differences: '
                + ', '.join(comparison['differences'])
            )
        elif comparison['status'] == 'unavailable':
            lines.append('- Baseline scan context: unavailable')
    lines.extend(
        [
            '',
            'Use **Developer Fix List** for updates, **Needs Review** for scanner disagreements and missing evidence, and **No Fix Available** to track findings without a fix yet. Rebuild and rescan the new digest after applying a fix.',
        ]
    )
    return lines


def render_summary(
    report_dir: Path,
    *,
    scan_exit: int,
    owner: str,
    artifact_url: str = '',
    baseline: Path | None = None,
    verify_advisories: tuple[str, ...] = (),
) -> str:
    if owner and not _OWNER.fullmatch(owner):
        raise ValueError('Owner must be a team name or GitHub handle')
    if any(not _ADVISORY.fullmatch(advisory) for advisory in verify_advisories):
        raise ValueError('Verification needs advisory IDs separated by spaces')
    if len(verify_advisories) > 20:
        raise ValueError('Verify up to 20 advisory IDs per scan summary')
    if verify_advisories and baseline is None:
        raise ValueError('Verification requires the before-fix baseline')
    lines = [
        '### ShiftZero ContainerScan',
        '',
        f'Owning team: {owner or "Assign in the delivery pipeline"}',
    ]
    if artifact_url:
        if not valid_advisory_url(artifact_url):
            raise ValueError('The artifact run URL must use HTTPS')
        url = quote(artifact_url, safe=':/?&=%+@~#-._')
        lines.append(f'[Open the pipeline run and its Excel artifact]({url})')
    if scan_exit != 0:
        lines.extend(
            [
                '',
                '**Scan incomplete.** Review the pipeline log and rerun before making a decision.',
            ]
        )
        return '\n'.join(lines) + '\n'

    lines.extend(_completed_summary(report_dir))

    if verify_advisories and baseline is not None:
        previous = cast(BaselineSnapshot, _read_json(baseline))
        current = cast(
            BaselineSnapshot, _read_json(report_dir / 'release-baseline.json')
        )
        lines.extend(['', '**Fix verification**'])
        lines.extend(
            f'- `{advisory}`: {_verification_status(advisory, previous, current)}'
            for advisory in verify_advisories
        )
    return '\n'.join(lines) + '\n'


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report_dir', type=Path)
    parser.add_argument('--scan-exit', type=int, required=True)
    parser.add_argument('--owner', default='')
    parser.add_argument('--artifact-url', default='')
    parser.add_argument('--baseline', type=Path)
    parser.add_argument('--verify-advisories', default='')
    args = parser.parse_args()
    advisories = tuple(dict.fromkeys(args.verify_advisories.upper().split()))
    try:
        summary = render_summary(
            args.report_dir,
            scan_exit=args.scan_exit,
            owner=args.owner,
            artifact_url=args.artifact_url,
            baseline=args.baseline,
            verify_advisories=advisories,
        )
    except (KeyError, OSError, TypeError, ValueError) as error:
        parser.exit(1, f'ContainerScan summary: {error}\n')
    print(summary, end='')


if __name__ == '__main__':
    main()
