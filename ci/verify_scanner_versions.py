"""Verify that installed scanners match the repository manifests."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from pathlib import Path

VERSION = re.compile(r'(?<![0-9])([0-9]+\.[0-9]+\.[0-9]+)(?![0-9])')


def installed_version(scanner: str) -> str:
    result = subprocess.run(
        [scanner, '--version'],
        capture_output=True,
        check=True,
        text=True,
        timeout=30,
    )
    match = VERSION.search(result.stdout + '\n' + result.stderr)
    if match is None:
        raise ValueError(f'Could not read the installed {scanner} version')
    return match.group(1)


def verify(scanner: str, manifest: Path) -> None:
    data = json.loads(manifest.read_text(encoding='utf-8'))
    expected = data.get('version') if isinstance(data, dict) else None
    if not isinstance(expected, str) or VERSION.fullmatch(expected) is None:
        raise ValueError(f'Invalid {scanner} version manifest')
    actual = installed_version(scanner)
    if actual != expected:
        raise ValueError(
            f'{scanner} {actual} is installed but ContainerScan requires {expected}'
        )
    print(f'Verified {scanner} {actual}')


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('manifest_dir', type=Path)
    args = parser.parse_args()
    try:
        for scanner in ('syft', 'grype', 'trivy'):
            verify(scanner, args.manifest_dir / f'{scanner}-version.json')
    except (
        OSError,
        ValueError,
        json.JSONDecodeError,
        subprocess.SubprocessError,
    ) as error:
        parser.error(str(error))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
