import hashlib
import io
import json
import sys
import tarfile
import tempfile
import unittest
from email.message import Message
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request

from ci import scanner_release

AMD64_HASH = '1' * 64
ARM64_HASH = '2' * 64


def _release(version: str, *, immutable: bool = True) -> dict:
    return {
        'tag_name': f'v{version}',
        'draft': False,
        'prerelease': False,
        'immutable': immutable,
        'assets': [
            {
                'name': f'trivy_{version}_Linux-64bit.tar.gz',
                'state': 'uploaded',
                'digest': f'sha256:{AMD64_HASH}',
            },
            {
                'name': f'trivy_{version}_Linux-ARM64.tar.gz',
                'state': 'uploaded',
                'digest': f'sha256:{ARM64_HASH}',
            },
        ],
    }


def _headers(**values: str) -> Message:
    """Build response headers the way urllib does, matched without case."""
    message = Message()
    for name, value in values.items():
        message[name.replace('_', '-')] = value
    return message


class TrivyReleaseTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.current = self.root / 'current.json'
        self.candidate = self.root / 'candidate.json'
        self.current.write_text(
            json.dumps(
                {
                    'version': '0.99.0',
                    'sha256': {'amd64': AMD64_HASH, 'arm64': ARM64_HASH},
                }
            ),
            encoding='utf-8',
        )

    def _check_release(self, release: dict) -> None:
        def fetch(_url: str, directory: Path, _max_size: int) -> None:
            directory.write_text(json.dumps(release), encoding='utf-8')

        with patch.object(scanner_release, '_fetch', side_effect=fetch):
            scanner_release.write_candidate(self.current, self.candidate)

    def test_writes_newer_stable_release_with_both_architectures(self) -> None:
        self._check_release(_release('0.100.0'))
        result = scanner_release.read_manifest(self.candidate)
        self.assertEqual(result.version, '0.100.0')
        self.assertEqual(result.sha256, {'amd64': AMD64_HASH, 'arm64': ARM64_HASH})

    def test_grype_uses_anchore_release_and_linux_asset_names(self) -> None:
        release = _release('0.100.0')
        for arch, asset in zip(('amd64', 'arm64'), release['assets'], strict=True):
            asset['name'] = f'grype_0.100.0_linux_{arch}.tar.gz'

        def fetch(url: str, path: Path, _max_size: int) -> None:
            self.assertEqual(
                url, 'https://api.github.com/repos/anchore/grype/releases/latest'
            )
            path.write_text(json.dumps(release), encoding='utf-8')

        with patch.object(scanner_release, '_fetch', side_effect=fetch):
            scanner_release.write_candidate(self.current, self.candidate, 'grype')
        result = scanner_release.read_manifest(self.candidate, 'grype')
        self.assertEqual(result.asset_name('arm64'), 'grype_0.100.0_linux_arm64.tar.gz')
        self.assertEqual(result.sha256['arm64'], ARM64_HASH)

    def test_no_candidate_when_pins_match_latest(self) -> None:
        self._check_release(_release('0.99.0'))
        self.assertFalse(self.candidate.exists())

    def test_rejects_downgrades_and_mutable_releases(self) -> None:
        cases = [
            (_release('0.98.9'), 'older than'),
            (_release('0.100.0', immutable=False), 'stable and immutable'),
            (_release('0.100.0-rc.1'), 'stable version'),
        ]
        for release, diagnostic in cases:
            with (
                self.subTest(release=release),
                self.assertRaisesRegex(ValueError, diagnostic),
            ):
                self._check_release(release)
            self.assertFalse(self.candidate.exists())

    def test_rejects_stale_candidate_output(self) -> None:
        self.candidate.write_text('previous candidate', encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'already exists'):
            self._check_release(_release('0.100.0'))
        self.assertEqual(
            self.candidate.read_text(encoding='utf-8'), 'previous candidate'
        )

    def test_rejects_missing_assets_or_changed_immutable_checksum(self) -> None:
        release = _release('0.99.0')
        release['assets'][0]['digest'] = f'sha256:{"0" * 64}'
        with self.assertRaisesRegex(ValueError, 'checksums differ'):
            self._check_release(release)

        release['assets'].pop()
        with self.assertRaisesRegex(ValueError, 'scanner release asset'):
            self._check_release(release)
        self.assertFalse(self.candidate.exists())

    def test_github_token_is_limited_to_release_metadata_request(self) -> None:
        output = self.root / 'download'
        urls = [
            scanner_release.LATEST_RELEASES['trivy'],
            'https://github.com/aquasecurity/trivy/releases/download/archive',
        ]
        for url in urls:
            with (
                patch.dict('os.environ', {'GH_TOKEN': 'test-token'}),
                patch.object(
                    scanner_release, 'urlopen', return_value=io.BytesIO(b'data')
                ) as open_url,
            ):
                scanner_release._fetch(url, output, 1024)
            request = open_url.call_args.args[0]
            self.assertIsInstance(request, Request)
            if url == scanner_release.LATEST_RELEASES['trivy']:
                self.assertEqual(
                    request.get_header('Authorization'), 'Bearer test-token'
                )
            else:
                self.assertIsNone(request.get_header('Authorization'))
            redirected = HTTPRedirectHandler().redirect_request(
                request,
                None,
                302,
                'Found',
                {},
                'https://release-assets.githubusercontent.com/item',
            )
            self.assertIsNone(redirected.get_header('Authorization'))

    def test_download_stops_at_size_limit_before_writing_oversized_chunk(self) -> None:
        output = self.root / 'oversized-download'
        with (
            patch.object(scanner_release, 'urlopen', return_value=io.BytesIO(b'1234')),
            self.assertRaisesRegex(ValueError, 'download size limit'),
        ):
            scanner_release._fetch('https://github.com/example/archive', output, 3)
        self.assertEqual(output.read_bytes(), b'')

    def test_download_retries_transient_failures_but_not_client_errors(self) -> None:
        output = self.root / 'retry-download'
        with (
            patch.object(
                scanner_release,
                'urlopen',
                side_effect=[URLError('temporary'), io.BytesIO(b'ok')],
            ) as open_url,
            patch.object(scanner_release.time, 'sleep') as sleep,
        ):
            scanner_release._fetch('https://github.com/example/archive', output, 10)
        self.assertEqual(output.read_bytes(), b'ok')
        self.assertEqual(open_url.call_count, 2)
        sleep.assert_called_once_with(1)

        client_error = HTTPError('https://github.com/example', 404, 'missing', {}, None)
        with (
            patch.object(scanner_release, 'urlopen', side_effect=client_error),
            patch.object(scanner_release.time, 'sleep') as sleep,
            self.assertRaises(HTTPError),
        ):
            scanner_release._fetch('https://github.com/example/archive', output, 10)
        sleep.assert_not_called()

    def test_download_waits_out_github_rate_limits(self) -> None:
        output = self.root / 'rate-limited-download'
        limited = HTTPError(
            'https://api.github.com/x',
            403,
            'rate limited',
            _headers(Retry_After='90'),
            None,
        )
        exhausted = HTTPError(
            'https://api.github.com/x',
            403,
            'rate limited',
            _headers(X_RateLimit_Remaining='0'),
            None,
        )
        with (
            patch.object(
                scanner_release,
                'urlopen',
                side_effect=[limited, exhausted, io.BytesIO(b'ok')],
            ),
            patch.object(scanner_release.time, 'sleep') as sleep,
        ):
            scanner_release._fetch('https://api.github.com/x', output, 10)
        self.assertEqual(output.read_bytes(), b'ok')
        self.assertEqual([call.args[0] for call in sleep.call_args_list], [60, 2])

    def test_release_lookup_retries_without_a_refused_token(self) -> None:
        refused = HTTPError(
            scanner_release.LATEST_RELEASES['trivy'],
            403,
            'Forbidden',
            _headers(),
            io.BytesIO(b'{"message": "IP allow list enabled"}'),
        )
        with (
            patch.dict('os.environ', {'GH_TOKEN': 'token'}),
            patch.object(
                scanner_release,
                'urlopen',
                side_effect=[refused, io.BytesIO(b'{}')],
            ) as open_url,
            patch.object(scanner_release.time, 'sleep') as sleep,
        ):
            scanner_release._fetch(
                scanner_release.LATEST_RELEASES['trivy'], self.root / 'release', 10
            )
        first, second = (call.args[0] for call in open_url.call_args_list)
        self.assertIs(first, second)
        self.assertFalse(second.has_header('Authorization'))
        sleep.assert_not_called()

    def test_refused_release_lookup_reports_github_reason(self) -> None:
        refused = HTTPError(
            'https://api.github.com/x',
            403,
            'Forbidden',
            _headers(),
            io.BytesIO(b'{"message": "Resource not accessible"}'),
        )
        with (
            patch.object(scanner_release, 'urlopen', side_effect=refused),
            self.assertRaisesRegex(HTTPError, 'GitHub said: Resource not accessible'),
        ):
            scanner_release._fetch('https://api.github.com/x', self.root / 'x', 10)

    def test_download_does_not_retry_a_403_that_is_not_a_rate_limit(self) -> None:
        forbidden = HTTPError(
            'https://api.github.com/x', 403, 'forbidden', _headers(), None
        )
        with (
            patch.object(scanner_release, 'urlopen', side_effect=forbidden),
            patch.object(scanner_release.time, 'sleep') as sleep,
            self.assertRaises(HTTPError),
        ):
            scanner_release._fetch('https://api.github.com/x', self.root / 'x', 10)
        sleep.assert_not_called()

    def test_download_stops_after_three_transient_failures(self) -> None:
        output = self.root / 'failed-download'
        with (
            patch.object(
                scanner_release,
                'urlopen',
                side_effect=[TimeoutError('timeout')] * 3,
            ),
            patch.object(scanner_release.time, 'sleep') as sleep,
            self.assertRaises(TimeoutError),
        ):
            scanner_release._fetch('https://github.com/example/archive', output, 10)
        self.assertEqual([call.args[0] for call in sleep.call_args_list], [1, 2])

    def test_bad_archive_checksum_leaves_previous_binary_intact(self) -> None:
        output = self.root / 'trivy'
        output.write_bytes(b'previous binary')
        archive = self.root / 'corrupt.tar.gz'
        archive.write_bytes(b'bad archive')

        with (
            patch.object(scanner_release.subprocess, 'run') as verify,
            self.assertRaisesRegex(ValueError, 'SHA-256 checksum mismatch'),
        ):
            scanner_release.install(
                scanner_release.read_manifest(self.current),
                'amd64',
                output,
                archive,
                verify_release=True,
            )
        verify.assert_not_called()
        self.assertEqual(output.read_bytes(), b'previous binary')

    def test_good_archive_extracts_only_binary_after_verification(self) -> None:
        output = self.root / 'bin' / 'trivy'
        archive = self.root / 'release.tar.gz'
        binary = b'test binary'
        with tarfile.open(archive, 'w:gz') as contents:
            for name in ('trivy', '../unexpected'):
                entry = tarfile.TarInfo(name)
                entry.size = len(binary)
                contents.addfile(entry, io.BytesIO(binary))
        with archive.open('rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        manifest = scanner_release.Manifest('0.99.0', {'amd64': digest})

        with patch.object(scanner_release.subprocess, 'run') as verify:
            scanner_release.install(
                manifest, 'amd64', output, archive, verify_release=True
            )
        command, *_ = verify.call_args.args
        self.assertEqual(command[:4], ['gh', 'release', 'verify-asset', 'v0.99.0'])
        self.assertEqual(output.read_bytes(), binary)
        self.assertEqual(output.stat().st_mode & 0o777, 0o755)
        self.assertFalse((output.parent / 'unexpected').exists())

    def test_manifest_validation_rejects_malformed_documents(self) -> None:
        cases = [
            ({'version': '0.99.0'}, 'version and sha256'),
            ({'version': 'next', 'sha256': {}}, 'stable version'),
            ({'version': '0.99.0', 'sha256': {}}, 'amd64 and arm64'),
            (
                {
                    'version': '0.99.0',
                    'sha256': {'amd64': 'bad', 'arm64': ARM64_HASH},
                },
                '64-character',
            ),
        ]
        for document, diagnostic in cases:
            with self.subTest(document=document):
                self.current.write_text(json.dumps(document), encoding='utf-8')
                with self.assertRaisesRegex(ValueError, diagnostic):
                    scanner_release.read_manifest(self.current)

    def test_release_metadata_rejects_invalid_shapes_and_digests(self) -> None:
        cases = [
            ({}, 'v-prefixed'),
            ({**_release('0.100.0'), 'assets': 'invalid'}, 'release assets'),
            (
                {
                    **_release('0.100.0'),
                    'assets': [
                        {
                            **_release('0.100.0')['assets'][0],
                            'digest': 'not-sha256',
                        },
                        _release('0.100.0')['assets'][1],
                    ],
                },
                'did not provide',
            ),
        ]
        for release, diagnostic in cases:
            with (
                self.subTest(diagnostic=diagnostic),
                self.assertRaisesRegex(ValueError, diagnostic),
            ):
                scanner_release._release_manifest(release, 'trivy')

    def test_main_dispatches_commands_and_converts_expected_errors(self) -> None:
        candidate = SimpleNamespace(
            command='candidate',
            current=self.current,
            output=self.candidate,
            scanner='trivy',
        )
        with (
            patch.object(scanner_release, '_parse_args', return_value=candidate),
            patch.object(scanner_release, 'write_candidate') as write,
        ):
            self.assertEqual(scanner_release.main(), 0)
        write.assert_called_once_with(self.current, self.candidate, 'trivy')

        asset = SimpleNamespace(
            command='asset', manifest=self.current, arch='amd64', scanner='trivy'
        )
        with patch.object(scanner_release, '_parse_args', return_value=asset):
            self.assertEqual(scanner_release.main(), 0)

        install = SimpleNamespace(
            command='install',
            manifest=self.current,
            arch='amd64',
            scanner='trivy',
            output=self.root / 'trivy',
            archive=self.root / 'archive.tar.gz',
            verify_release=True,
        )
        with (
            patch.object(scanner_release, '_parse_args', return_value=install),
            patch.object(scanner_release, 'install') as install_release,
        ):
            self.assertEqual(scanner_release.main(), 0)
        install_release.assert_called_once()

        with (
            patch.object(scanner_release, '_parse_args', return_value=candidate),
            patch.object(
                scanner_release,
                'write_candidate',
                side_effect=ValueError('invalid release'),
            ),
        ):
            self.assertEqual(scanner_release.main(), 1)

    def test_parse_args_supports_each_subcommand(self) -> None:
        commands = [
            [
                'scanner_release.py',
                'candidate',
                '--current',
                str(self.current),
                '--output',
                str(self.candidate),
            ],
            [
                'scanner_release.py',
                'asset',
                '--manifest',
                str(self.current),
                '--arch',
                'amd64',
            ],
            [
                'scanner_release.py',
                'install',
                '--manifest',
                str(self.current),
                '--arch',
                'arm64',
                '--output',
                str(self.root / 'trivy'),
            ],
        ]
        for argv in commands:
            with self.subTest(command=argv[1]), patch.object(sys, 'argv', argv):
                self.assertEqual(scanner_release._parse_args().command, argv[1])
