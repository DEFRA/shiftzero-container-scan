"""Run Trivy against a Docker archive with the published ContainerScan policy."""

from __future__ import annotations

import argparse
import os
import subprocess
from pathlib import Path
from typing import Iterable

SCANNER_TIMEOUT = 300
BLOCKING_SEVERITIES = 'CRITICAL,HIGH,MEDIUM'


def _safe_skip_directory(value: str) -> str:
    if (
        not value.startswith('/')
        or value == '/'
        or '..' in Path(value).parts
        or any(character in value for character in '*?[')
    ):
        raise ValueError(f'Unsafe Trivy skip directory: {value}')
    return value


def command(
    binary: Path,
    archive: Path,
    report: Path,
    cache: Path,
    *,
    exit_code: int,
    ignore_file: Path | None = None,
    skip_directories: Iterable[str] = (),
    offline: bool = False,
) -> list[str]:
    """Build the single Trivy policy used by the action and updater."""
    args = [
        str(binary),
        '--config',
        '',
        'image',
        '--cache-dir',
        str(cache),
        '--no-progress',
        '--skip-version-check',
        '--format',
        'sarif',
        '--output',
        str(report),
        '--exit-code',
        str(exit_code),
        '--scanners',
        'vuln',
        '--pkg-types',
        'os,library',
        '--ignore-unfixed',
        '--severity',
        BLOCKING_SEVERITIES,
    ]
    if offline:
        args.extend(
            ('--cache-backend', 'memory', '--skip-db-update', '--skip-java-db-update')
        )
    if ignore_file is not None:
        args.extend(('--ignorefile', str(ignore_file)))
    for directory in skip_directories:
        args.extend(('--skip-dirs', _safe_skip_directory(directory)))
    args.extend(('--input', str(archive)))
    return args


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('archive', type=Path)
    parser.add_argument('report', type=Path)
    parser.add_argument('--cache-dir', type=Path, required=True)
    parser.add_argument('--exit-code', type=int, choices=range(1, 126), required=True)
    parser.add_argument('--ignore-file', type=Path)
    parser.add_argument('--skip-dir', action='append', default=[])
    args = parser.parse_args()
    for name in ('binary', 'archive', 'report', 'cache_dir', 'ignore_file'):
        if (value := getattr(args, name)) is not None:
            setattr(args, name, value.resolve())
    if not args.binary.is_file() or not args.archive.is_file():
        parser.error('The Trivy binary and Docker archive must be files')
    if args.ignore_file is not None and not args.ignore_file.is_file():
        parser.error('The Trivy ignore file is missing')
    return args


def main() -> int:
    args = _parse_args()
    args.cache_dir.mkdir(parents=True, exist_ok=True)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    environment = {
        key: value for key, value in os.environ.items() if not key.startswith('TRIVY_')
    }
    completed = subprocess.run(
        command(
            args.binary,
            args.archive,
            args.report,
            args.cache_dir,
            exit_code=args.exit_code,
            ignore_file=args.ignore_file,
            skip_directories=args.skip_dir,
        ),
        check=False,
        cwd=args.cache_dir.parent,
        env=environment,
        timeout=SCANNER_TIMEOUT,
    )
    return completed.returncode


if __name__ == '__main__':
    raise SystemExit(main())
