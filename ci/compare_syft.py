"""Compare package inventories from two Syft versions on one image archive."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path

TIMEOUT_SECONDS = 300


def _sha256(path: Path) -> str:
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def _inventory(binary: Path, archive: Path, output: Path) -> set[tuple[str, ...]]:
    environment = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(('SYFT_', 'ACTIONS_', 'GITHUB_', 'GH_'))
    }
    with tempfile.TemporaryDirectory(dir=output.parent) as directory:
        config = Path(directory) / 'syft.yaml'
        config.write_text('{}\n', encoding='utf-8')
        completed = subprocess.run(
            [
                str(binary),
                '--config',
                str(config),
                '--scope',
                'squashed',
                '-o',
                f'syft-json={output}',
                '--',
                f'docker-archive:{archive}',
            ],
            cwd=output.parent,
            env=environment,
            capture_output=True,
            text=True,
            timeout=TIMEOUT_SECONDS,
        )
    output.with_suffix('.log').write_text(
        completed.stdout + completed.stderr, encoding='utf-8'
    )
    if completed.returncode:
        raise ValueError(f'{binary.name} returned {completed.returncode}')
    data = json.loads(output.read_text(encoding='utf-8'))
    artifacts = data.get('artifacts') if isinstance(data, dict) else None
    if not isinstance(artifacts, list):
        raise ValueError('Syft output does not contain an artifact list')
    result: set[tuple[str, ...]] = set()
    for artifact in artifacts:
        if not isinstance(artifact, dict):
            raise ValueError('Syft output contains an invalid artifact')
        result.add(
            tuple(
                str(artifact.get(field) or '')
                for field in ('name', 'version', 'type', 'purl')
            )
        )
    return result


def compare(
    baseline: Path, candidate: Path, archive: Path, output_dir: Path
) -> dict[str, object]:
    archive_hash = _sha256(archive)
    old = _inventory(baseline, archive, output_dir / 'baseline.json')
    if _sha256(archive) != archive_hash:
        raise ValueError('The image archive changed during the comparison')
    new = _inventory(candidate, archive, output_dir / 'candidate.json')
    if _sha256(archive) != archive_hash:
        raise ValueError('The image archive changed during the comparison')
    added = sorted(new - old)
    removed = sorted(old - new)
    return {
        'archive': archive.name,
        'sha256': archive_hash,
        'baseline_packages': len(old),
        'candidate_packages': len(new),
        'added': added,
        'removed': removed,
        'decision': 'review_required' if added or removed else 'unchanged',
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path, required=True)
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    try:
        evidence = compare(
            args.baseline.resolve(),
            args.candidate.resolve(),
            args.archive.resolve(),
            args.output_dir.resolve(),
        )
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        evidence = {'decision': 'incomplete', 'error': str(error)}
    (args.output_dir / 'comparison.json').write_text(
        json.dumps(evidence, indent=2) + '\n', encoding='utf-8'
    )
    decision = str(evidence['decision'])
    summary = f'## Syft version comparison\n\n**Decision** {decision}\n'
    (args.output_dir / 'summary.md').write_text(summary, encoding='utf-8')
    if summary_path := os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(summary_path, 'a', encoding='utf-8') as stream:
            stream.write(summary)
    print(f'Syft comparison: {decision}')
    return {'unchanged': 0, 'review_required': 1, 'incomplete': 2}[decision]


if __name__ == '__main__':
    raise SystemExit(main())
