import json
import subprocess
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from ci.archive_provenance import _parse_time, collect, main


class ArchiveProvenanceTests(unittest.TestCase):
    def test_grype_requires_a_valid_fresh_database(self) -> None:
        built = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
        responses = [
            subprocess.CompletedProcess([], 0, 'grype 0.122.1\n', ''),
            subprocess.CompletedProcess(
                [], 0, json.dumps({'valid': True, 'built': built}), ''
            ),
        ]
        with patch('ci.archive_provenance.subprocess.run', side_effect=responses):
            evidence = collect('grype', Path('/tools/grype'))
        self.assertEqual(evidence['version'], '0.122.1')
        self.assertEqual(evidence['database_built'], built)

    def test_trivy_rejects_a_stale_database(self) -> None:
        built = datetime.now(timezone.utc) - timedelta(days=3)
        output = (
            f'Version: 0.77.0\nVulnerability DB:\n  UpdatedAt: {built.isoformat()}\n'
        )
        response = subprocess.CompletedProcess([], 0, output, '')
        with (
            patch('ci.archive_provenance.subprocess.run', return_value=response),
            self.assertRaisesRegex(ValueError, '48 hours'),
        ):
            collect('trivy', Path('/tools/trivy'))

    def test_trivy_reads_provenance_from_the_scan_cache(self) -> None:
        built = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
        output = f'Version: 0.77.0\n  UpdatedAt: {built}\n'
        with patch(
            'ci.archive_provenance.subprocess.run',
            return_value=subprocess.CompletedProcess([], 0, output, ''),
        ) as run:
            collect('trivy', Path('/tools/trivy'), cache_dir=Path('/scan/trivy-cache'))
        self.assertEqual(
            run.call_args.args[0],
            [
                '/tools/trivy',
                '--config',
                '',
                '--cache-dir',
                '/scan/trivy-cache',
                '--version',
            ],
        )

    def test_provenance_ignores_scanner_settings_from_the_workspace(self) -> None:
        built = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
        responses = [
            subprocess.CompletedProcess([], 0, 'grype 0.122.1\n', ''),
            subprocess.CompletedProcess(
                [], 0, json.dumps({'valid': True, 'built': built}), ''
            ),
        ]
        with (
            patch.dict(
                'os.environ', {'GRYPE_DB_CACHE_DIR': '/fresh/elsewhere', 'HOME': '/h'}
            ),
            patch('ci.archive_provenance.subprocess.run', side_effect=responses) as run,
        ):
            collect('grype', Path('/tools/grype'))
        for call in run.call_args_list:
            self.assertNotIn('GRYPE_DB_CACHE_DIR', call.kwargs['env'])
            self.assertEqual(call.kwargs['env']['HOME'], '/h')
            self.assertNotEqual(call.kwargs['cwd'], Path.cwd())
            self.assertIn('--config', call.args[0])

    def test_running_version_must_match_the_manifest(self) -> None:
        built = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
        output = f'Version: 0.77.0\n  UpdatedAt: {built}\n'
        manifest = Path(self.id().replace('.', '-'))
        self.addCleanup(manifest.unlink, missing_ok=True)
        manifest.write_text('{"version":"0.76.2"}', encoding='utf-8')
        with (
            patch(
                'ci.archive_provenance.subprocess.run',
                return_value=subprocess.CompletedProcess([], 0, output, ''),
            ),
            self.assertRaisesRegex(ValueError, 'does not match'),
        ):
            collect('trivy', Path('/tools/trivy'), manifest)

    def test_scanner_timestamp_formats_parse_on_every_python_version(self) -> None:
        expected = datetime(2026, 12, 4, 7, 8, 40, 772872, tzinfo=timezone.utc)
        for value in (
            '2026-12-04 07:08:40.772872489 +0000 UTC',
            '2026-12-04T07:08:40.772872Z',
            '2026-12-04T08:08:40.772872+01:00',
        ):
            with self.subTest(value=value):
                self.assertEqual(_parse_time(value), expected)

    def test_timestamp_requires_a_timezone(self) -> None:
        with self.assertRaisesRegex(ValueError, 'timezone'):
            _parse_time('2026-12-04T12:00:00')

    def test_cli_writes_evidence_or_fails_closed(self) -> None:
        output = Path(self.id().replace('.', '-'))
        self.addCleanup(output.unlink, missing_ok=True)
        args = ['archive-provenance', 'trivy', '/tools/trivy', str(output)]
        evidence = {
            'scanner': 'trivy',
            'version': '0.77.0',
            'database_built': '2026-12-04T12:00:00Z',
        }
        with (
            patch('sys.argv', args),
            patch('ci.archive_provenance.collect', return_value=evidence),
        ):
            self.assertEqual(main(), 0)
        self.assertEqual(json.loads(output.read_text(encoding='utf-8')), evidence)
        with (
            patch('sys.argv', args),
            patch(
                'ci.archive_provenance.collect', side_effect=ValueError('bad database')
            ),
        ):
            self.assertEqual(main(), 1)


if __name__ == '__main__':
    unittest.main()
