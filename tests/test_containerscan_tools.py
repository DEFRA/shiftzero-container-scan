import io
import json
import subprocess
import unittest
from unittest.mock import patch

import containerscan_tools as tools


class ScannerVersionTests(unittest.TestCase):
    def test_installed_versions_accept_each_scanner_output(self):
        cases = (
            ('syft', 'syft 1.57.2\n', '', '1.57.2'),
            ('grype', 'Application: grype\n', 'Version: 0.122.1\n', '0.122.1'),
            ('trivy', 'Version: 0.76.2\n', '', '0.76.2'),
            ('trivy', 'unrecognized metadata\n', '', ''),
        )
        for tool, stdout, stderr, expected in cases:
            with (
                self.subTest(tool=tool, stdout=stdout),
                patch.object(
                    tools.subprocess,
                    'run',
                    return_value=subprocess.CompletedProcess(
                        [tool, '--version'], 0, stdout, stderr
                    ),
                ) as run,
            ):
                self.assertEqual(tools._installed_scanner_version(tool), expected)
                run.assert_called_once_with(
                    [tool, '--version'],
                    capture_output=True,
                    check=True,
                    text=True,
                    timeout=5,
                )

    def test_latest_release_uses_scanner_repository_and_validates_tag(self):
        cases = (
            (b'{"tag_name": "v0.76.2"}', 'v0.76.2'),
            (b'{"tag_name": "rolling"}', None),
            (b'["v0.76.2"]', None),
            (b'not JSON', None),
        )
        for payload, expected in cases:
            with (
                self.subTest(payload=payload),
                patch.object(tools, 'urlopen', return_value=io.BytesIO(payload)) as get,
            ):
                self.assertEqual(tools._latest_scanner_version('trivy'), expected)
                request = get.call_args.args[0]
                self.assertEqual(
                    request.full_url,
                    'https://api.github.com/repos/aquasecurity/trivy/releases/latest',
                )
                self.assertEqual(get.call_args.kwargs['timeout'], 4)

    def test_release_lookup_failure_returns_no_update(self):
        with (
            patch.object(tools, 'urlopen', side_effect=TimeoutError),
            self.assertLogs(tools.logger, level='DEBUG') as logs,
        ):
            self.assertIsNone(tools._latest_scanner_version('grype'))
        self.assertIn('grype release lookup failed', '\n'.join(logs.output))

    def test_pinned_mode_queries_selected_local_binary_only(self):
        with (
            patch.object(tools, '_installed_scanner_version', return_value='') as local,
            patch.object(tools, '_latest_scanner_version') as remote,
            self.assertLogs(tools.logger, level='INFO') as logs,
        ):
            self.assertEqual(
                tools.check_dependencies(scanner='trivy', check_updates=False),
                {'trivy': ''},
            )
        local.assert_called_once_with('trivy')
        remote.assert_not_called()
        self.assertIn('release check skipped', '\n'.join(logs.output))

    def test_missing_scanner_stops_before_release_lookup(self):
        with (
            patch.object(
                tools, '_installed_scanner_version', side_effect=FileNotFoundError
            ),
            patch.object(tools, '_latest_scanner_version') as remote,
            self.assertRaises(SystemExit) as stopped,
            self.assertLogs(tools.logger, level='INFO') as logs,
        ):
            tools.check_dependencies(scanner='trivy')
        self.assertEqual(stopped.exception.code, 1)
        self.assertIn('Install Trivy with ./setup.sh', '\n'.join(logs.output))
        remote.assert_not_called()

    def test_unknown_installed_version_does_not_trigger_upgrade(self):
        with (
            patch.object(tools, '_upgrade_homebrew_scanner') as upgrade,
            self.assertLogs(tools.logger, level='WARNING') as logs,
        ):
            self.assertEqual(
                tools._check_scanner_update('syft', '', 'v1.57.2', True), ''
            )
        upgrade.assert_not_called()
        self.assertIn('Could not compare the installed syft', '\n'.join(logs.output))

    def test_unavailable_homebrew_does_not_run_commands(self):
        with (
            patch.object(tools, 'which', side_effect=[None, '/usr/bin/syft']),
            patch.object(tools.subprocess, 'run') as run,
        ):
            self.assertFalse(tools._upgrade_homebrew_scanner('syft'))
        run.assert_not_called()

    def test_unverifiable_homebrew_ownership_does_not_start_upgrade(self):
        with (
            patch.object(
                tools, 'which', side_effect=['/bin/brew', '/Cellar/syft/1/bin/syft']
            ),
            patch.object(
                tools.subprocess,
                'run',
                side_effect=subprocess.TimeoutExpired('brew', 5),
            ) as run,
        ):
            self.assertFalse(tools._upgrade_homebrew_scanner('syft'))
        self.assertEqual(run.call_count, 1)

    def test_failed_homebrew_upgrade_rechecks_version_and_reports_old_binary(self):
        with (
            patch.object(
                tools, 'which', side_effect=['/bin/brew', '/Cellar/syft/1/bin/syft']
            ),
            patch.object(
                tools.subprocess,
                'run',
                side_effect=[
                    subprocess.CompletedProcess([], 0, '/Cellar/syft\n'),
                    subprocess.TimeoutExpired('brew', 300),
                    subprocess.CompletedProcess([], 0, 'syft 1.0.0\n', ''),
                ],
            ) as run,
            self.assertLogs(tools.logger, level='WARNING') as logs,
        ):
            self.assertEqual(
                tools._check_scanner_update('syft', '1.0.0', 'v1.57.2', True),
                '1.0.0',
            )
        self.assertEqual(run.call_args.args[0], ['syft', '--version'])
        self.assertIn(
            'Homebrew could not finish upgrading syft', '\n'.join(logs.output)
        )
        self.assertIn('syft update available. Using 1.0.0', '\n'.join(logs.output))


class ScannerDatabaseProvenanceTests(unittest.TestCase):
    def test_reads_database_timestamps_independently_of_tool_versions(self):
        timestamp = '2026-11-30T14:34:00Z'
        with patch.object(
            tools.subprocess,
            'run',
            side_effect=[
                subprocess.CompletedProcess(
                    [], 0, json.dumps({'valid': True, 'built': timestamp})
                ),
                subprocess.CompletedProcess(
                    [], 0, f'Version: 0.76.2\n  UpdatedAt: {timestamp}\n'
                ),
            ],
        ) as run:
            self.assertEqual(
                tools.scanner_database_dates(
                    {'syft': '1.57.2', 'grype': '0.122.1', 'trivy': '0.76.2'}
                ),
                {'grype': timestamp, 'trivy': timestamp},
            )
        grype, trivy = run.call_args_list
        self.assertEqual(grype.args[0][:2], ['grype', '--config'])
        self.assertEqual(grype.args[0][-4:], ['db', 'status', '-o', 'json'])
        self.assertEqual(trivy.args[0], ['trivy', '--config', '', '--version'])
        for scanner, invocation in (('GRYPE_', grype), ('TRIVY_', trivy)):
            self.assertEqual(
                invocation.kwargs['timeout'], tools._DATABASE_STATUS_TIMEOUT_SECONDS
            )
            self.assertFalse(
                any(name.startswith(scanner) for name in invocation.kwargs['env'])
            )
            self.assertIn('cwd', invocation.kwargs)

    def test_unknown_database_timestamp_preserves_selected_scanner(self):
        cases = (
            (
                'grype',
                subprocess.CompletedProcess([], 0, '{"valid": false, "built": "old"}'),
            ),
            ('grype', subprocess.CompletedProcess([], 0, '{}')),
            ('grype', subprocess.CompletedProcess([], 0, '[]')),
            ('grype', subprocess.CompletedProcess([], 0, 'malformed')),
            ('trivy', subprocess.CompletedProcess([], 0, 'Version: 0.76.2\n')),
            ('trivy', subprocess.TimeoutExpired('trivy', 10)),
        )
        for scanner, outcome in cases:
            with (
                self.subTest(scanner=scanner, outcome=outcome),
                patch.object(tools.subprocess, 'run', side_effect=[outcome]) as run,
            ):
                self.assertEqual(
                    tools.scanner_database_dates({scanner: '1.0.0'}),
                    {scanner: 'Unknown'},
                )
                self.assertEqual(run.call_count, 1)
