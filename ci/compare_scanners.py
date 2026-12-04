"""Compare scanner versions on the same archives and vulnerability database."""

import argparse
import hashlib
import json
import os
import subprocess
import tempfile
from collections import Counter
from dataclasses import asdict, dataclass
from html import escape
from pathlib import Path

from ci.archive_report import Finding, read_scan
from ci.grype_archive import command as grype_command
from ci.trivy_archive import command as trivy_command

# Reserve an exit code for policy blocks so errors from Trivy stay distinct.
BLOCK_EXIT = 42
EXIT_CODES = {'unchanged': 0, 'review_required': 1, 'incomplete': 2, 'gate_changed': 3}
DATABASE_FILES = ('db/trivy.db', 'db/metadata.json')
GRYPE_DATABASE_FILES = ('6/vulnerability.db', '6/import.json')
JAVA_DATABASE_FILES = ('java-db/trivy-java.db', 'java-db/metadata.json')
SUMMARY_LIMIT = 10
SCANNER_TIMEOUT = 300


@dataclass
class Scan:
    status: str
    count: int
    exit_code: int


@dataclass
class ArchiveComparison:
    archive: str
    sha256: str
    baseline: Scan
    candidate: Scan
    added: list[Finding]
    removed: list[Finding]

    @property
    def decision(self) -> str:
        statuses = {self.baseline.status, self.candidate.status}
        if 'incomplete' in statuses:
            return 'incomplete'
        if len(statuses) > 1:
            return 'gate_changed'
        if self.added or self.removed:
            return 'review_required'
        return 'unchanged'


def sha256(path: Path) -> str:
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def database_snapshot(cache: Path, scanner: str) -> dict[str, str]:
    files: tuple[str, ...] = (
        GRYPE_DATABASE_FILES if scanner == 'grype' else DATABASE_FILES
    )
    if scanner == 'trivy' and (cache / 'java-db').is_dir():
        files += JAVA_DATABASE_FILES
    return {filename: sha256(cache / filename) for filename in files}


def require_same_database(cache: Path, expected: dict[str, str], scanner: str) -> None:
    if database_snapshot(cache, scanner) != expected:
        raise ValueError('The vulnerability database changed during the comparison.')


def run(command: list[str], log: Path, settings: dict[str, str] | None = None) -> int:
    environment = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(('TRIVY_', 'GRYPE_', 'ACTIONS_', 'GITHUB_', 'GH_'))
    }
    with log.open('w', encoding='utf-8') as stream:
        completed = subprocess.run(
            command,
            stdout=stream,
            stderr=subprocess.STDOUT,
            env={**environment, **(settings or {})},
            cwd=log.parent,
            check=False,
            timeout=SCANNER_TIMEOUT,
        )
    return completed.returncode


def scanner_command(binary: Path, cache: Path) -> list[str]:
    return [str(binary), '--config', '', '--cache-dir', str(cache), 'image']


def scan(
    binary: Path, archive: Path, cache: Path, report: Path, policy: list[str]
) -> tuple[Scan, Counter[Finding]]:
    report.unlink(missing_ok=True)
    ignore_file = None
    skip_directories: list[str] = []
    for index, value in enumerate(policy):
        if value == '--ignorefile':
            ignore_file = Path(policy[index + 1])
        elif value == '--skip-dirs':
            skip_directories.append(policy[index + 1])
    code = run(
        trivy_command(
            binary,
            archive,
            report,
            cache,
            exit_code=BLOCK_EXIT,
            ignore_file=ignore_file,
            skip_directories=skip_directories,
            offline=True,
        ),
        report.with_suffix('.log'),
    )
    if code not in (0, BLOCK_EXIT):
        return Scan('incomplete', 0, code), Counter()
    parsed = read_scan(report, 'Trivy', 'success' if code == 0 else 'failure')
    return Scan(parsed.status, len(parsed.findings), code), Counter(parsed.findings)


def grype_environment(cache: Path, auto_update: bool) -> dict[str, str]:
    return {
        'GRYPE_DB_CACHE_DIR': str(cache),
        'GRYPE_DB_AUTO_UPDATE': str(auto_update).lower(),
        'GRYPE_CHECK_FOR_APP_UPDATE': 'false',
    }


def scan_grype(
    binary: Path, archive: Path, cache: Path, report: Path, _policy: list[str]
) -> tuple[Scan, Counter[Finding]]:
    report.unlink(missing_ok=True)
    report.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode='w',
        prefix='.grype-controlled-',
        suffix='.json',
        dir=report.parent,
        encoding='utf-8',
    ) as config:
        json.dump({'ignore': []}, config)
        config.flush()
        code = run(
            grype_command(binary, archive, report, Path(config.name)),
            report.with_suffix('.log'),
            grype_environment(cache, auto_update=False),
        )
    if code not in (0, 2):
        return Scan('incomplete', 0, code), Counter()
    parsed = read_scan(report, 'Grype', 'success' if code == 0 else 'failure')
    return Scan(parsed.status, len(parsed.findings), code), Counter(parsed.findings)


def sorted_findings(findings: Counter[Finding]) -> list[Finding]:
    return sorted(
        findings.elements(),
        key=lambda item: (
            item.advisory,
            item.package,
            item.installed,
            item.severity,
            item.fixed,
        ),
    )


def compare_archive(
    archive: Path, output: Path, args: argparse.Namespace, database: dict[str, str]
) -> ArchiveComparison:
    archive_sha = sha256(archive)
    policy: list[str] = []
    if args.ignore_file:
        policy.extend(('--ignorefile', str(args.ignore_file)))
    if args.skip_dirs:
        policy.extend(('--skip-dirs', args.skip_dirs))
    scan_image = scan_grype if args.scanner == 'grype' else scan
    baseline, old_findings = scan_image(
        args.baseline, archive, args.cache_dir, output / 'baseline.sarif', policy
    )
    require_same_database(args.cache_dir, database, args.scanner)
    candidate, new_findings = scan_image(
        args.candidate, archive, args.cache_dir, output / 'candidate.sarif', policy
    )
    require_same_database(args.cache_dir, database, args.scanner)
    if sha256(archive) != archive_sha:
        raise ValueError(
            f'The image archive changed during the comparison: {archive.name}'
        )
    complete = 'incomplete' not in (baseline.status, candidate.status)
    return ArchiveComparison(
        archive.name,
        archive_sha,
        baseline,
        candidate,
        sorted_findings(new_findings - old_findings) if complete else [],
        sorted_findings(old_findings - new_findings) if complete else [],
    )


def markdown(value: str) -> str:
    text = escape(' '.join(value.split()))
    entities = {ord(char): f'&#{ord(char)};' for char in '|\x60[]()'}
    return text.translate(entities)


def render(
    comparisons: list[ArchiveComparison], decision: str, error: str | None, scanner: str
) -> str:
    lines = [
        f'## {scanner.capitalize()} version comparison',
        '',
        f'**Decision** {decision}',
        '',
    ]
    if error:
        lines.extend([markdown(error), ''])
    for result in comparisons:
        lines.extend(
            [
                f'### {markdown(result.archive)}',
                '',
                f'Baseline **{result.baseline.status}** ({result.baseline.count} findings). '
                f'Candidate **{result.candidate.status}** ({result.candidate.count} findings).',
                '',
            ]
        )
        for label, findings in (('Added', result.added), ('Removed', result.removed)):
            if not findings:
                continue
            lines.extend([f'**{label} findings** ({len(findings)})', ''])
            for item in findings[:SUMMARY_LIMIT]:
                fields = ' · '.join(
                    filter(None, (item.package, item.installed, item.severity))
                )
                fixed = f' · fix {item.fixed}' if item.fixed else ''
                lines.append(
                    f'- {markdown(item.advisory)} · {markdown(fields + fixed)}'
                )
            lines.append('')
    lines.extend(
        [
            'The comparison artifact contains the complete differences and native reports.',
            '',
        ]
    )
    return '\n'.join(lines)


def write_results(
    output: Path,
    comparisons: list[ArchiveComparison],
    database: dict[str, str],
    decision: str,
    error: str | None,
    scanner: str,
) -> None:
    evidence: dict[str, object] = {
        'scanner': scanner,
        'decision': decision,
        'error': error,
        'database_sha256': database,
        'archives': [
            asdict(item) | {'decision': item.decision} for item in comparisons
        ],
    }
    (output / 'comparison.json').write_text(
        json.dumps(evidence, indent=2) + '\n', encoding='utf-8'
    )
    summary = render(comparisons, decision, error, scanner)
    (output / 'summary.md').write_text(summary, encoding='utf-8')
    if summary_path := os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(summary_path, 'a', encoding='utf-8') as stream:
            stream.write(summary)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scanner', choices=('trivy', 'grype'), default='trivy')
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--archive', type=Path, required=True, action='append')
    parser.add_argument('--cache-dir', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path, required=True)
    parser.add_argument('--ignore-file', type=Path)
    parser.add_argument('--skip-dirs', default='')
    parser.add_argument('--reuse-db', action='store_true')
    args = parser.parse_args()
    if args.scanner == 'grype' and (args.ignore_file or args.skip_dirs):
        parser.error('The ignore-file and skip-dirs options apply to Trivy')

    for field in ('baseline', 'candidate', 'cache_dir', 'output_dir', 'ignore_file'):
        if (value := getattr(args, field)) is not None:
            setattr(args, field, value.resolve())
    args.archive = [path.resolve() for path in args.archive]
    return args


def compare(
    args: argparse.Namespace,
    comparisons: list[ArchiveComparison],
    database: dict[str, str],
) -> None:
    if args.ignore_file and not args.ignore_file.is_file():
        raise ValueError(f'Trivy ignore file is missing: {args.ignore_file.name}')
    if not args.reuse_db:
        if args.scanner == 'grype':
            # A newer Grype can rebuild a cache hydrated by an older version on first use.
            status = run(
                [str(args.candidate), 'db', 'update'],
                args.output_dir / 'database.log',
                grype_environment(args.cache_dir, auto_update=True),
            )
        else:
            status = run(
                scanner_command(args.baseline, args.cache_dir)
                + ['--download-db-only', '--no-progress'],
                args.output_dir / 'database.log',
            )
        if status:
            raise ValueError(
                'Could not prepare the vulnerability database. See database.log.'
            )
    database.update(database_snapshot(args.cache_dir, args.scanner))
    for index, archive in enumerate(args.archive, 1):
        output = args.output_dir / f'archive-{index}'
        output.mkdir(exist_ok=True)
        comparisons.append(compare_archive(archive, output, args, database))


def main() -> int:
    args = parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    comparisons: list[ArchiveComparison] = []
    database: dict[str, str] = {}
    error = None
    try:
        compare(args, comparisons, database)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        error = str(exc)
    decisions = {result.decision for result in comparisons}
    decision = next(
        (
            name
            for name in ('incomplete', 'gate_changed', 'review_required')
            if name in decisions
        ),
        'unchanged',
    )
    if error is not None:
        decision = 'incomplete'
    write_results(args.output_dir, comparisons, database, decision, error, args.scanner)
    print(f'{args.scanner.capitalize()} comparison: {decision}')
    return EXIT_CODES[decision]


if __name__ == '__main__':
    raise SystemExit(main())
