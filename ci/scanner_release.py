"""Discover and install checksum-pinned scanner releases for Linux."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

UPSTREAMS = {
    'trivy': 'aquasecurity/trivy',
    'grype': 'anchore/grype',
    'syft': 'anchore/syft',
}
LATEST_RELEASES = {
    scanner: f'https://api.github.com/repos/{repo}/releases/latest'
    for scanner, repo in UPSTREAMS.items()
}
ARCHIVE_SUFFIX = {'amd64': '64bit', 'arm64': 'ARM64'}
VERSION = re.compile(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)')
SHA256 = re.compile(r'[0-9a-f]{64}')
MAX_ARCHIVE_SIZE = 300 * 1024 * 1024
MAX_METADATA_SIZE = 4 * 1024 * 1024


@dataclass(frozen=True)
class Manifest:
    version: str
    sha256: dict[str, str]
    scanner: str = 'trivy'

    def asset_name(self, arch: str) -> str:
        if self.scanner in ('grype', 'syft'):
            return f'{self.scanner}_{self.version}_linux_{arch}.tar.gz'
        return f'trivy_{self.version}_Linux-{ARCHIVE_SUFFIX[arch]}.tar.gz'


def _version_key(version: object) -> tuple[int, ...]:
    if not isinstance(version, str) or not VERSION.fullmatch(version):
        raise ValueError('Scanner version must be a stable version such as 0.77.0')
    return tuple(map(int, version.split('.')))


def _digest(value: object) -> str:
    if not isinstance(value, str) or not SHA256.fullmatch(value):
        raise ValueError('Expected a 64-character lowercase SHA-256 digest')
    return value


def read_manifest(path: Path, scanner: str = 'trivy') -> Manifest:
    data = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(data, dict) or set(data) != {'version', 'sha256'}:
        raise ValueError('Expected version and sha256 in the scanner manifest')
    version = data['version']
    _version_key(version)
    hashes = data['sha256']
    if not isinstance(hashes, dict) or set(hashes) != set(ARCHIVE_SUFFIX):
        raise ValueError('Expected amd64 and arm64 checksums in the scanner manifest')
    return Manifest(
        version, {arch: _digest(hashes[arch]) for arch in ARCHIVE_SUFFIX}, scanner
    )


# Keep a rate-limited run from hanging if GitHub asks for a long wait.
MAX_RETRY_WAIT = 60


def _retryable(error: HTTPError) -> bool:
    if error.code == 429 or error.code >= 500:
        return True
    # GitHub reports rate limits as 403. Several workflows often start at once
    # and share the limit, so wait and try again rather than failing the run.
    headers = error.headers or {}
    return error.code == 403 and (
        headers.get('x-ratelimit-remaining') == '0' or 'retry-after' in headers
    )


def _reason(error: HTTPError) -> str:
    try:
        message = json.loads(error.read(4096)).get('message', '')
    except (OSError, ValueError, AttributeError):
        message = ''
    return str(message)[:200] or 'no reason given'


def _wait_after(error: HTTPError, request: Request, attempt: int) -> int:
    """Return the seconds to wait before trying again, or raise the error."""
    if (
        error.code == 403
        and not _retryable(error)
        and request.has_header('Authorization')
    ):
        # Some organisations refuse tokens issued to another organisation's
        # runners. Release details are public, so ask again without the token
        # rather than failing the update.
        request.remove_header('Authorization')
        return 0
    if not _retryable(error) or attempt == 2:
        error.msg = f'{error.msg}. GitHub said: {_reason(error)}'
        raise error
    retry_after = (error.headers or {}).get('retry-after', '')
    if retry_after.isdigit():
        return min(int(retry_after), MAX_RETRY_WAIT)
    return 2**attempt


def _fetch(url: str, path: Path, limit: int) -> None:
    request = Request(url, headers={'User-Agent': 'ShiftZero-ContainerScan'})
    if url in LATEST_RELEASES.values() and (token := os.environ.get('GH_TOKEN')):
        request.add_unredirected_header('Authorization', f'Bearer {token}')
    for attempt in range(3):
        try:
            # Callers build URLs from fixed HTTPS GitHub release endpoints.
            with (
                urlopen(request, timeout=30) as response,  # nosec B310
                path.open('wb') as output,
            ):
                remaining = limit
                while chunk := response.read(1024 * 1024):
                    remaining -= len(chunk)
                    if remaining < 0:
                        raise ValueError('GitHub response exceeds download size limit')
                    output.write(chunk)
            return
        except HTTPError as error:
            wait = _wait_after(error, request, attempt)
        except (URLError, TimeoutError):
            if attempt == 2:
                raise
            wait = 2**attempt
        if wait:
            time.sleep(wait)


def _release_manifest(release: dict[str, Any], scanner: str) -> Manifest:
    tag = release.get('tag_name')
    if not isinstance(tag, str) or not tag.startswith('v'):
        raise ValueError('Expected a v-prefixed scanner release tag')
    version = tag[1:]
    _version_key(version)
    if (
        release.get('draft') is not False
        or release.get('prerelease') is not False
        or release.get('immutable') is not True
    ):
        raise ValueError('Scanner release must be published, stable and immutable')
    assets = release.get('assets')
    if not isinstance(assets, list) or not all(
        isinstance(asset, dict) for asset in assets
    ):
        raise ValueError('Expected scanner release assets')

    digests: dict[str, str] = {}
    manifest = Manifest(version, digests, scanner)
    for arch in ARCHIVE_SUFFIX:
        name = manifest.asset_name(arch)
        matches = [asset for asset in assets if asset.get('name') == name]
        if len(matches) != 1 or matches[0].get('state') != 'uploaded':
            raise ValueError(
                f'Expected one uploaded scanner release asset named {name}'
            )
        digest = matches[0].get('digest')
        if not isinstance(digest, str) or not digest.startswith('sha256:'):
            raise ValueError(f'GitHub did not provide a SHA-256 digest for {name}')
        digests[arch] = _digest(digest.removeprefix('sha256:'))
    return manifest


def write_candidate(current_path: Path, output: Path, scanner: str = 'trivy') -> None:
    current = read_manifest(current_path, scanner)
    if output.exists():
        raise ValueError('Scanner candidate output path already exists')
    with tempfile.TemporaryDirectory() as directory:
        metadata = Path(directory) / 'release.json'
        _fetch(LATEST_RELEASES[scanner], metadata, MAX_METADATA_SIZE)
        release = json.loads(metadata.read_text(encoding='utf-8'))
        if not isinstance(release, dict):
            raise ValueError('Expected a scanner release object')
        candidate = _release_manifest(release, scanner)

    if _version_key(candidate.version) < _version_key(current.version):
        raise ValueError('Latest scanner release is older than the pinned version')
    if candidate.version == current.version:
        if candidate != current:
            raise ValueError(
                'Pinned scanner checksums differ from the immutable release'
            )
        print(f'{scanner.capitalize()} {current.version} is already current.')
        return

    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open('x', encoding='utf-8') as stream:
        json.dump(
            {'version': candidate.version, 'sha256': candidate.sha256}, stream, indent=2
        )
        stream.write('\n')
    print(
        f'Found {scanner.capitalize()} {candidate.version} (pinned {current.version}).'
    )


def _extract_binary(archive: Path, output: Path, scanner: str) -> None:
    with tarfile.open(archive, 'r:gz') as contents:
        matches = [member for member in contents if member.name == scanner]
        if len(matches) != 1 or not matches[0].isfile():
            raise ValueError(
                f'Expected one regular {scanner} binary in the release archive'
            )
        source = contents.extractfile(matches[0])
        if source is None:
            raise ValueError(
                f'Could not read the {scanner} binary from the release archive'
            )
        with source, output.open('xb') as destination:
            shutil.copyfileobj(source, destination)
    output.chmod(0o755)


def install(
    manifest: Manifest,
    arch: str,
    output: Path,
    archive: Path | None,
    verify_release: bool,
) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    name = manifest.asset_name(arch)
    upstream = UPSTREAMS[manifest.scanner]
    with tempfile.TemporaryDirectory(dir=output.parent) as directory:
        staging = Path(directory)
        asset = staging / name
        if archive is None:
            url = f'https://github.com/{upstream}/releases/download/v{manifest.version}/{name}'
            _fetch(url, asset, MAX_ARCHIVE_SIZE)
        else:
            shutil.copyfile(archive, asset)
        with asset.open('rb') as data:
            actual = hashlib.file_digest(data, 'sha256').hexdigest()
        if actual != manifest.sha256[arch]:
            raise ValueError(f'SHA-256 checksum mismatch for {name}')
        if verify_release:
            subprocess.run(
                [
                    'gh',
                    'release',
                    'verify-asset',
                    f'v{manifest.version}',
                    str(asset),
                    '-R',
                    upstream,
                ],
                check=True,
                timeout=120,
            )

        binary = staging / manifest.scanner
        _extract_binary(asset, binary, manifest.scanner)
        binary.replace(output)
    print(
        f'Installed SHA-256 verified {manifest.scanner.capitalize()} {manifest.version} ({arch}).'
    )


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scanner', choices=tuple(UPSTREAMS), default='trivy')
    commands = parser.add_subparsers(dest='command', required=True)
    candidate = commands.add_parser(
        'candidate', help='Write the latest release if newer'
    )
    candidate.add_argument('--current', type=Path, required=True)
    candidate.add_argument('--output', type=Path, required=True)

    for command in ('asset', 'install'):
        manifest_command = commands.add_parser(command)
        manifest_command.add_argument('--manifest', type=Path, required=True)
        manifest_command.add_argument(
            '--arch', choices=tuple(ARCHIVE_SUFFIX), required=True
        )
        if command == 'install':
            manifest_command.add_argument('--output', type=Path, required=True)
            manifest_command.add_argument('--archive', type=Path)
            manifest_command.add_argument('--verify-release', action='store_true')
    return parser.parse_args()


def main() -> int:
    args = _parse_args()
    try:
        if args.command == 'candidate':
            write_candidate(args.current, args.output, args.scanner)
        else:
            manifest = read_manifest(args.manifest, args.scanner)
            if args.command == 'asset':
                print(manifest.asset_name(args.arch))
            else:
                install(
                    manifest, args.arch, args.output, args.archive, args.verify_release
                )
    except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError) as error:
        print(f'{args.scanner.capitalize()} release error: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
