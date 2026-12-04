import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from ci.release_gate import main, read_decision


class ReleaseGateTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.directory = Path(workspace.name)
        self.policy = self.directory / 'release-policy.json'
        self.workbook = self.directory / 'scan_results.xlsx'
        self.workbook.write_bytes(b'test workbook')
        self.result = {
            'schema_version': 1,
            'mode': 'enforce',
            'images': {'docker.io/library/debian': f"debian@sha256:{'a' * 64}"},
            'decision': 'pass',
            'assessment': 'pass',
        }

    def write_result(self, **overrides):
        self.policy.write_text(
            json.dumps({**self.result, **overrides}), encoding='utf-8'
        )

    def test_accepts_only_the_matching_exit_for_each_complete_decision(self):
        for decision, scan_exit in (('pass', 0), ('review_required', 0), ('fail', 2)):
            with self.subTest(decision=decision):
                self.write_result(decision=decision, assessment=decision)
                self.assertEqual(read_decision(self.directory, scan_exit), decision)
                with self.assertRaisesRegex(ValueError, 'does not match'):
                    read_decision(self.directory, 1)

    def test_rejects_incomplete_malformed_and_report_only_results(self):
        with self.assertRaises(FileNotFoundError):
            read_decision(self.directory, 1)
        self.policy.write_text('{', encoding='utf-8')
        with self.assertRaises(json.JSONDecodeError):
            read_decision(self.directory, 0)
        for overrides in (
            {'decision': 'scan_incomplete'},
            {'decision': 'report_only', 'mode': 'report'},
            {'decision': 'pass', 'assessment': 'fail'},
            {'decision': None},
            {'schema_version': True},
        ):
            with self.subTest(overrides=overrides):
                self.write_result(**overrides)
                with self.assertRaises(ValueError):
                    read_decision(self.directory, 0)

    def test_requires_immutable_image_references_and_a_published_workbook(self):
        self.write_result(images={'docker.io/library/debian': 'debian:12'})
        with self.assertRaisesRegex(ValueError, 'digest-pinned'):
            read_decision(self.directory, 0)
        self.write_result()
        self.workbook.write_bytes(b'')
        with self.assertRaisesRegex(ValueError, 'workbook'):
            read_decision(self.directory, 0)

    def test_cli_writes_decision_or_exits_with_actionable_error(self):
        self.write_result()
        with (
            patch('sys.argv', ['release_gate', str(self.directory), '0']),
            redirect_stdout(io.StringIO()) as output,
        ):
            main()
        self.assertEqual(output.getvalue().strip(), 'pass')

        with (
            patch('sys.argv', ['release_gate', str(self.directory), '2']),
            redirect_stderr(io.StringIO()) as error,
            self.assertRaises(SystemExit) as failure,
        ):
            main()
        self.assertEqual(failure.exception.code, 1)
        self.assertIn('does not match decision pass', error.getvalue())
