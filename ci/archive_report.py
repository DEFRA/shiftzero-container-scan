"""Summarise the native Grype and Trivy SARIF reports from an archive scan."""

import argparse
import json
import os
from dataclasses import dataclass
from html import escape
from pathlib import Path
from typing import Iterator

BLOCKING_SEVERITIES = {'MEDIUM', 'HIGH', 'CRITICAL'}
MAX_SUMMARY_ROWS = 50
MAX_NATIVE_REPORT_BYTES = 256 * 1024 * 1024
SEVERITY_ORDER = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'UNKNOWN': 4}


@dataclass(frozen=True)
class Finding:
    advisory: str
    package: str
    installed: str
    severity: str
    fixed: str


@dataclass
class Scan:
    scanner: str
    status: str
    findings: list[Finding]


def _fields(message: str) -> dict[str, str]:
    return dict(line.split(': ', 1) for line in message.splitlines() if ': ' in line)


def _results(path: Path, scanner: str) -> Iterator[Finding]:
    report = json.loads(path.read_text(encoding='utf-8'))
    if report['version'] != '2.1.0' or not report['runs']:
        raise ValueError('Expected a SARIF 2.1.0 run')
    for run in report['runs']:
        driver = run['tool']['driver']
        if driver['name'].lower() != scanner.lower():
            raise ValueError('Unexpected SARIF driver')
        rules = {rule['id']: rule for rule in driver.get('rules', [])}
        for result in run.get('results', []):
            rule_id = result['ruleId']
            if scanner == 'Grype':
                message = rules[rule_id]['help']['text']
                advisory = message.splitlines()[0].removeprefix('Vulnerability ')
                fields = _fields(message)
                yield Finding(
                    advisory,
                    fields['Package'],
                    fields['Version'],
                    fields['Severity'].upper(),
                    fields.get('Fix Version', ''),
                )
            else:
                fields = _fields(result['message']['text'])
                yield Finding(
                    rule_id,
                    fields.get('Package', ''),
                    fields.get('Installed Version', ''),
                    fields.get('Severity', '').upper(),
                    fields.get('Fixed Version', ''),
                )


def read_scan(path: Path, scanner: str, outcome: str) -> Scan:
    if path.is_file() and path.stat().st_size > MAX_NATIVE_REPORT_BYTES:
        return Scan(scanner, 'incomplete', [])
    try:
        findings = list(_results(path, scanner))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError):
        return Scan(scanner, 'incomplete', [])
    if outcome == 'success':
        return Scan(scanner, 'pass', findings)
    has_blocking_result = any(
        finding.severity in BLOCKING_SEVERITIES for finding in findings
    )
    if outcome == 'failure' and (
        has_blocking_result or (scanner == 'Trivy' and findings)
    ):
        return Scan(scanner, 'block', findings)
    return Scan(scanner, 'incomplete', findings)


def _cell(value: str) -> str:
    text = escape(' '.join(value.split()))
    entities = {ord(char): f'&#{ord(char)};' for char in '|`[]()'}
    return text.translate(entities)


def render(scans: list[Scan], decision: str) -> str:
    entries: dict[tuple[str, str, str], set[tuple[str, str, str]]] = {}
    for scan in scans:
        for finding in scan.findings:
            identity = (finding.advisory, finding.package, finding.installed)
            entries.setdefault(identity, set()).add(
                (scan.scanner, finding.severity, finding.fixed)
            )

    lines = [
        '## ContainerScan',
        '',
        f'**Decision** {decision}',
        '',
        ', '.join(f'{scan.scanner}: {scan.status}' for scan in scans),
        '',
        f'**{len(entries)}** distinct advisory and package version combinations.',
    ]
    if entries:
        lines.extend(
            [
                '',
                '| Advisory | Package | Installed | Scanner evidence |',
                '| --- | --- | --- | --- |',
            ]
        )
    ordered = sorted(
        entries,
        key=lambda identity: (
            min(
                SEVERITY_ORDER.get(severity, SEVERITY_ORDER['UNKNOWN'])
                for _, severity, _ in entries[identity]
            ),
            identity,
        ),
    )
    for identity in ordered[:MAX_SUMMARY_ROWS]:
        evidence = '; '.join(
            (
                f'{scanner} {severity} (fix {fixed})'
                if fixed
                else f'{scanner} {severity}'.strip()
            )
            for scanner, severity, fixed in sorted(entries[identity])
        )
        lines.append(
            '| ' + ' | '.join(_cell(value) for value in (*identity, evidence)) + ' |'
        )
    if len(entries) > MAX_SUMMARY_ROWS:
        lines.extend(
            [
                '',
                f'Showing the {MAX_SUMMARY_ROWS} highest-severity rows. '
                f'{len(entries) - MAX_SUMMARY_ROWS} additional rows are in the SARIF reports.',
            ]
        )
    lines.extend(
        [
            '',
            'See the native SARIF files for locations and the full scanner results.',
            '',
        ]
    )
    return '\n'.join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report_dir', type=Path)
    parser.add_argument('grype_outcome')
    parser.add_argument('trivy_outcome')
    parser.add_argument('enforce', choices=('true', 'false'))
    args = parser.parse_args()

    scans = [
        read_scan(args.report_dir / 'grype.sarif', 'Grype', args.grype_outcome),
        read_scan(args.report_dir / 'trivy.sarif', 'Trivy', args.trivy_outcome),
    ]
    decision = next(
        (
            status
            for status in ('incomplete', 'block')
            if any(scan.status == status for scan in scans)
        ),
        'pass',
    )
    summary = render(scans, decision)
    (args.report_dir / 'summary.md').write_text(summary, encoding='utf-8')
    evidence = {
        'decision': decision,
        'scanners': {
            'grype': {'outcome': args.grype_outcome, 'status': scans[0].status},
            'trivy': {'outcome': args.trivy_outcome, 'status': scans[1].status},
        },
    }
    (args.report_dir / 'decision.json').write_text(
        json.dumps(evidence, indent=2) + '\n', encoding='utf-8'
    )
    if summary_path := os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(summary_path, 'a', encoding='utf-8') as output:
            output.write(summary)
    if output_path := os.environ.get('GITHUB_OUTPUT'):
        with open(output_path, 'a', encoding='utf-8') as output:
            output.write(f'decision={decision}\n')
    print(f'ContainerScan decision: {decision}')
    return int(args.enforce == 'true' and decision != 'pass')


if __name__ == '__main__':
    raise SystemExit(main())
