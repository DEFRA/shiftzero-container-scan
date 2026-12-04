"""Record archive-scanner provenance and reject stale vulnerability databases."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

MAX_DATABASE_AGE = timedelta(hours=48)

# Trivy prints Go timestamps with nanoseconds and a "+0000 UTC" offset. Before
# Python 3.11, fromisoformat rejects both, and the action runs on whatever
# python3 the runner has, so normalise to six digits and "+00:00" first.
_TIMESTAMP = re.compile(
    r'(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:\.(\d+))?'
    r'\s*(Z|[+-]\d{2}:?\d{2})(?: UTC)?'
)


def _parse_time(value: str) -> datetime:
    match = _TIMESTAMP.fullmatch(value.strip())
    if match is None:
        raise ValueError('Database timestamp has no timezone')
    date, time, fraction, offset = match.groups()
    if offset == 'Z':
        offset = '+00:00'
    elif ':' not in offset:
        offset = f'{offset[:3]}:{offset[3:]}'
    fraction = f'.{(fraction or "")[:6].ljust(6, "0")}'
    parsed = datetime.fromisoformat(f'{date}T{time}{fraction}{offset}')
    return parsed.astimezone(timezone.utc)


def _require_fresh(value: str) -> None:
    built = _parse_time(value)
    now = datetime.now(timezone.utc)
    if not now - MAX_DATABASE_AGE <= built <= now + timedelta(minutes=5):
        raise ValueError('Vulnerability database is not less than 48 hours old')


def _run(command: list[str], scanner: str, workdir: Path) -> str:
    # Read provenance under the same conditions as the scan. Otherwise a scanner
    # variable or a config file in the workspace could point these commands at a
    # different, fresher database than the one the scan used.
    prefix = f'{scanner.upper()}_'
    environment = {
        key: value
        for key, value in os.environ.items()
        if not key.upper().startswith(prefix)
    }
    return subprocess.run(
        command,
        capture_output=True,
        check=True,
        cwd=workdir,
        env=environment,
        text=True,
        timeout=30,
    ).stdout


def collect(
    scanner: str,
    binary: Path,
    manifest: Path | None = None,
    cache_dir: Path | None = None,
) -> dict[str, str]:
    # The commands run from a private directory, so resolve paths first.
    binary = binary.absolute()
    cache_dir = cache_dir.absolute() if cache_dir is not None else None
    with tempfile.TemporaryDirectory(prefix='containerscan-provenance-') as name:
        return _collect(scanner, binary, manifest, cache_dir, Path(name))


def _collect(
    scanner: str,
    binary: Path,
    manifest: Path | None,
    cache_dir: Path | None,
    workdir: Path,
) -> dict[str, str]:
    if scanner == 'grype':
        config = workdir / 'grype.json'
        config.write_text('{}\n', encoding='utf-8')
        version_command = [str(binary), '--config', str(config), '--version']
    else:
        version_command = [str(binary), '--config', '']
        if cache_dir is not None:
            version_command.extend(('--cache-dir', str(cache_dir)))
        version_command.append('--version')
    version_output = _run(version_command, scanner, workdir)
    version = version_output.splitlines()[0].partition(':')[2].strip()
    if scanner == 'grype':
        version = version_output.splitlines()[0].split()[-1].removeprefix('v')
        status = _run(
            [str(binary), '--config', str(config), 'db', 'status', '-o', 'json'],
            scanner,
            workdir,
        )
        database = json.loads(status)
        built = database.get('built') if database.get('valid') else None
    else:
        built = next(
            (
                line.partition(':')[2].strip()
                for line in version_output.splitlines()
                if line.strip().startswith('UpdatedAt:')
            ),
            None,
        )
    if not version or not isinstance(built, str) or not built:
        raise ValueError(f'Could not read {scanner} version and database build time')
    if manifest is not None:
        expected = json.loads(manifest.read_text(encoding='utf-8'))
        if not isinstance(expected, dict) or expected.get('version') != version:
            raise ValueError(
                f'Running {scanner} {version} does not match the pinned manifest'
            )
    _require_fresh(built)
    return {'scanner': scanner, 'version': version, 'database_built': built}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('scanner', choices=('grype', 'trivy'))
    parser.add_argument('binary', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--manifest', type=Path)
    parser.add_argument('--cache-dir', type=Path)
    args = parser.parse_args()
    try:
        evidence = collect(args.scanner, args.binary, args.manifest, args.cache_dir)
        args.output.write_text(json.dumps(evidence, indent=2) + '\n', encoding='utf-8')
    except (
        OSError,
        ValueError,
        json.JSONDecodeError,
        subprocess.SubprocessError,
    ) as error:
        print(f'{args.scanner} database provenance failed: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
