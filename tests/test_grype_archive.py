import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ci import grype_archive


class GrypeArchiveTests(unittest.TestCase):
    def test_command_matches_the_reference_archive_policy(self) -> None:
        self.assertEqual(
            grype_archive.command(
                Path('/tools/grype'),
                Path('/tmp/image.tar'),
                Path('/tmp/grype.sarif'),
                Path('/safe/grype.json'),
            ),
            [
                '/tools/grype',
                '--output',
                'sarif',
                '--file',
                '/tmp/grype.sarif',
                '--fail-on',
                'medium',
                '--only-fixed',
                '--config',
                '/safe/grype.json',
                'docker-archive:/tmp/image.tar',
            ],
        )

    def test_main_propagates_grype_exit_code_and_disables_update_checks(self) -> None:
        completed = subprocess.CompletedProcess([], 7)
        argv = ['grype_archive.py', 'grype', 'image.tar', 'report.sarif']
        with (
            patch.object(sys, 'argv', argv),
            patch.object(
                grype_archive.subprocess, 'run', return_value=completed
            ) as run,
        ):
            self.assertEqual(grype_archive.main(), 7)
        self.assertFalse(run.call_args.kwargs['check'])
        self.assertEqual(
            run.call_args.kwargs['env']['GRYPE_CHECK_FOR_APP_UPDATE'], 'false'
        )
        self.assertEqual(run.call_args.kwargs['cwd'], Path.cwd())
        self.assertEqual(run.call_args.kwargs['timeout'], 300)
        self.assertNotIn('GRYPE_EXCLUDE', run.call_args.kwargs['env'])

    def test_relative_archive_is_found_when_reports_go_elsewhere(self) -> None:
        # The action passes the archive as the team wrote it, such as image.tar,
        # and writes reports to a separate temporary directory.
        with tempfile.TemporaryDirectory() as reports:
            report = Path(reports) / 'grype.sarif'
            argv = ['grype_archive.py', 'grype', 'image.tar', str(report)]
            with (
                patch.object(sys, 'argv', argv),
                patch.object(
                    grype_archive.subprocess,
                    'run',
                    return_value=subprocess.CompletedProcess([], 0),
                ) as run,
            ):
                self.assertEqual(grype_archive.main(), 0)
        arguments = run.call_args.args[0]
        self.assertEqual(run.call_args.kwargs['cwd'], report.parent.resolve())
        self.assertIn(f'docker-archive:{Path.cwd() / "image.tar"}', arguments)
        self.assertIn(str(report.resolve()), arguments)

    def test_main_fails_closed_when_grype_times_out(self) -> None:
        argv = ['grype_archive.py', 'grype', 'image.tar', 'report.sarif']
        with (
            patch.object(sys, 'argv', argv),
            patch.object(
                grype_archive.subprocess,
                'run',
                side_effect=subprocess.TimeoutExpired(['grype'], 300),
            ),
            patch('sys.stderr'),
        ):
            self.assertEqual(grype_archive.main(), 1)

    def test_command_loads_approved_ignore_rules_from_grype_config(self) -> None:
        result = grype_archive.command(
            Path('/tools/grype'),
            Path('/tmp/image.tar'),
            Path('/tmp/grype.sarif'),
            Path('/safe/grype.json'),
        )

        self.assertEqual(result[result.index('--config') + 1], '/safe/grype.json')
        self.assertEqual(result[-1], 'docker-archive:/tmp/image.tar')

    def ignore_file(self, text: str) -> Path:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / 'grype-ignore.json'
        path.write_text(text, encoding='utf-8')
        return path

    def test_main_passes_ignore_file_to_grype(self) -> None:
        completed = subprocess.CompletedProcess([], 0)
        ignore = self.ignore_file(
            '{"ignore":[{"vulnerability":"CVE-2026-12345",'
            '"package":{"name":"libssl3"}}]}\n'
        )
        argv = [
            'grype_archive.py',
            'grype',
            'image.tar',
            'report.sarif',
            '--ignore-file',
            str(ignore),
        ]
        with (
            patch.object(sys, 'argv', argv),
            patch.object(
                grype_archive.subprocess, 'run', return_value=completed
            ) as run,
        ):
            self.assertEqual(grype_archive.main(), 0)

        command = run.call_args.args[0]
        controlled = Path(command[command.index('--config') + 1])
        self.assertNotEqual(controlled, ignore)
        self.assertFalse(controlled.exists())

    def test_settings_other_than_ignore_rules_are_rejected_before_scanning(
        self,
    ) -> None:
        cases = {
            'exclude every path': 'ignore: []\nexclude:\n  - "**"\n',
            'lower the gate': 'fail-on-severity: critical\n',
            'json document': '{"exclude": ["**"]}\n',
            'second document': 'ignore: []\n---\nexclude: ["**"]\n',
            'indented top level': '  ignore: []\n  exclude: ["**"]\n',
            'inline document': '--- {exclude: ["**"]}\n',
        }
        for name, text in cases.items():
            with self.subTest(name):
                argv = [
                    'grype_archive.py',
                    'grype',
                    'image.tar',
                    'report.sarif',
                    '--ignore-file',
                    str(self.ignore_file(text)),
                ]
                with (
                    patch.object(sys, 'argv', argv),
                    patch.object(grype_archive.subprocess, 'run') as run,
                    patch('sys.stderr'),
                ):
                    self.assertEqual(grype_archive.main(), 1)
                run.assert_not_called()

    def test_json_ignore_contract_accepts_only_ignore_rules(self) -> None:
        path = self.ignore_file(
            '{"ignore":[{"vulnerability":"CVE-2026-12345","include-aliases":true}]}\n'
        )
        self.assertEqual(
            grype_archive.load_ignore_rules(path),
            [{'vulnerability': 'CVE-2026-12345', 'include-aliases': True}],
        )

    def test_missing_ignore_file_fails_closed(self) -> None:
        argv = [
            'grype_archive.py',
            'grype',
            'image.tar',
            'report.sarif',
            '--ignore-file',
            '/nonexistent/.grype.yaml',
        ]
        with (
            patch.object(sys, 'argv', argv),
            patch.object(grype_archive.subprocess, 'run') as run,
            patch('sys.stderr'),
        ):
            self.assertEqual(grype_archive.main(), 1)
        run.assert_not_called()


if __name__ == '__main__':
    unittest.main()
