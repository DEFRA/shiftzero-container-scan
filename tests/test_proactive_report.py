import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from openpyxl import Workbook

from ci.proactive_report import main, render_summary

REPOSITORY = 'docker.io/library/debian'
ADVISORY = 'CVE-2026-1000'


class ProactiveReportTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.report = Path(directory.name)
        self.previous = self.report / 'before.json'
        self.current = self.report / 'release-baseline.json'
        self.policy = self.report / 'release-policy.json'
        self.overview = self.report / 'scan_results.xlsx'

    def write_policy(self, **overrides):
        self.policy.write_text(
            json.dumps(
                {
                    'decision': 'report_only',
                    'assessment': 'review_required',
                    **overrides,
                }
            ),
            encoding='utf-8',
        )

    def write_workbook(self, outcome='Complete'):
        workbook = Workbook()
        sheet = workbook.active
        sheet.title = 'Summary'
        for row in (
            ('Field', 'Value'),
            ('Scan outcome', outcome),
            ('Findings', 12),
            ('Update actions', 3),
            ('Findings needing review', 4),
            ('Findings with no fix available', 5),
        ):
            sheet.append(row)
        workbook.save(self.overview)
        workbook.close()

    def test_summary_shows_ownership_workbook_counts_and_baseline_deltas(self):
        self.write_workbook()
        self.write_policy(
            finding_changes={
                'new': 2,
                'newly_detected_on_same_image': 1,
                'baseline_unavailable': 3,
            },
            baseline_comparison={
                'status': 'different',
                'differences': ['Database timestamps'],
            },
        )
        summary = render_summary(
            self.report,
            scan_exit=0,
            owner='@org/team',
            artifact_url='https://example.org/runs/42',
            baseline=self.previous,
        )
        for expected in (
            'Owning team: @org/team',
            '(https://example.org/runs/42)',
            'review required',
            'Update actions: 3',
            'Findings needing review: 4',
            'Findings with no fix available: 5',
            'New findings on a changed image: 2',
            'New detections on an unchanged image: 1',
            'Findings without baseline coverage: 3',
            'Baseline context differences: Database timestamps',
        ):
            self.assertIn(expected, summary)

    def test_first_scan_and_incomplete_scan_are_explicit(self):
        self.write_workbook()
        self.write_policy()
        self.assertIn(
            'baseline not supplied', render_summary(self.report, scan_exit=0, owner='')
        )
        self.write_policy(decision='scan_incomplete')
        self.assertIn(
            'Scan incomplete', render_summary(self.report, scan_exit=1, owner='')
        )
        with self.assertRaisesRegex(ValueError, 'completed'):
            render_summary(self.report, scan_exit=0, owner='')
        self.write_workbook('Incomplete')
        self.write_policy()
        with self.assertRaisesRegex(ValueError, 'complete scan workbook'):
            render_summary(self.report, scan_exit=0, owner='')

    def test_input_validation_precedes_reading_reports(self):
        for kwargs, expected in (
            ({'owner': 'Owner\nNew paragraph'}, 'team name'),
            ({'artifact_url': 'http://example.org'}, 'HTTPS'),
            ({'verify_advisories': ('bad label',)}, 'advisory IDs'),
            ({'verify_advisories': tuple(f'CVE-{i}' for i in range(21))}, 'up to 20'),
            ({'verify_advisories': (ADVISORY,)}, 'before-fix baseline'),
        ):
            with (
                self.subTest(kwargs=kwargs),
                self.assertRaisesRegex(ValueError, expected),
            ):
                render_summary(self.report, scan_exit=0, **{'owner': '', **kwargs})

    def test_verification_requires_the_advisory_and_a_new_digest(self):
        self.write_workbook()
        self.write_policy(
            finding_changes={},
            baseline_comparison={'status': 'unavailable', 'differences': []},
        )
        before = f'{REPOSITORY}@sha256:{"a" * 64}'
        after = f'{REPOSITORY}@sha256:{"b" * 64}'
        affected = {
            'repository': REPOSITORY,
            'vulnerability_id': 'GHSA-TEST-FFFF-GGGG',
            'aliases': [ADVISORY],
        }
        self.previous.write_text(
            json.dumps(
                {
                    'images': {REPOSITORY: before},
                    'findings': [affected],
                    'provenance': {'scope': 'squashed'},
                }
            ),
            encoding='utf-8',
        )

        for images, findings, scope, expected in (
            ({REPOSITORY: after}, [], 'squashed', 'Absent on the rebuilt image'),
            ({REPOSITORY: before}, [], 'squashed', 'needs a rebuilt digest'),
            ({}, [], 'squashed', 'needs a rebuilt digest'),
            ({REPOSITORY: after}, [], 'all-layers', 'needs comparable scan scopes'),
            ({REPOSITORY: after}, [affected], 'squashed', 'Still detected'),
        ):
            with self.subTest(expected=expected):
                self.current.write_text(
                    json.dumps(
                        {
                            'images': images,
                            'findings': findings,
                            'provenance': {'scope': scope},
                        }
                    ),
                    encoding='utf-8',
                )
                summary = render_summary(
                    self.report,
                    scan_exit=0,
                    owner='',
                    baseline=self.previous,
                    verify_advisories=(ADVISORY, 'CVE-2026-1001'),
                )
                self.assertIn('Baseline scan context: unavailable', summary)
                self.assertIn(expected, summary)
                self.assertIn('absent from the before-fix snapshot', summary)

    def test_cli_emits_summary_or_fails_for_malformed_policy(self):
        args = ['proactive_report', str(self.report), '--scan-exit', '0']
        self.write_workbook()
        self.write_policy()
        with patch('sys.argv', args), redirect_stdout(io.StringIO()) as output:
            main()
        self.assertIn('Scan complete', output.getvalue())

        self.policy.write_text('[]', encoding='utf-8')
        with (
            patch('sys.argv', args),
            redirect_stderr(io.StringIO()) as error,
            self.assertRaises(SystemExit) as failure,
        ):
            main()
        self.assertEqual(failure.exception.code, 1)
        self.assertIn('Invalid JSON report', error.getvalue())
