import json
import tempfile
import unittest
from html import unescape
from pathlib import Path
from unittest.mock import patch

from ci.archive_report import Finding, Scan, main, read_scan, render


def write_sarif(path: Path, scanner: str, *, finding: bool) -> None:
    advisory = 'CVE-2026-12345'
    driver: dict = {'name': scanner}
    result: dict = {'ruleId': advisory}
    if scanner == 'grype':
        driver['rules'] = [
            {
                'id': advisory,
                'help': {
                    'text': f'Vulnerability {advisory}\nSeverity: High\nPackage: demo'
                    '\nVersion: 1.0\nFix Version: 1.1'
                },
            }
        ]
    else:
        result['message'] = {
            'text': 'Package: demo\nInstalled Version: 1.0\nSeverity: LOW\nFixed Version: 1.2'
        }
    path.write_text(
        json.dumps(
            {
                'version': '2.1.0',
                'runs': [
                    {
                        'tool': {'driver': driver},
                        'results': [result] if finding else [],
                    }
                ],
            }
        ),
        encoding='utf-8',
    )


class ArchiveReportTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_combines_rows_and_preserves_native_evidence(self) -> None:
        scans = []
        for scanner in ('Grype', 'Trivy'):
            path = self.root / f'{scanner.lower()}.sarif'
            write_sarif(path, scanner.lower(), finding=True)
            scans.append(read_scan(path, scanner, 'failure'))
        self.assertEqual([scan.status for scan in scans], ['block', 'block'])
        body = unescape(render(scans, 'block'))
        self.assertEqual(body.count('CVE-2026-12345'), 1)
        self.assertIn('Grype HIGH (fix 1.1)', body)
        self.assertIn('Trivy LOW (fix 1.2)', body)

    def test_oversized_native_report_is_incomplete(self) -> None:
        path = self.root / 'grype.sarif'
        path.write_text('{}')
        with patch('ci.archive_report.MAX_NATIVE_REPORT_BYTES', 1):
            self.assertEqual(read_scan(path, 'Grype', 'success').status, 'incomplete')

    def test_missing_report_blocks_when_enforced_and_records_incomplete(self) -> None:
        write_sarif(self.root / 'grype.sarif', 'grype', finding=False)
        outputs = self.root / 'outputs'
        with (
            patch.dict('os.environ', {'GITHUB_OUTPUT': str(outputs)}, clear=True),
            patch(
                'sys.argv',
                ['archive_report', str(self.root), 'success', 'failure', 'true'],
            ),
        ):
            self.assertEqual(main(), 1)
        self.assertEqual(outputs.read_text(), 'decision=incomplete\n')
        evidence = json.loads((self.root / 'decision.json').read_text())
        self.assertEqual(evidence['scanners']['grype']['status'], 'pass')
        self.assertEqual(evidence['scanners']['trivy']['status'], 'incomplete')

    def test_empty_valid_reports_pass(self) -> None:
        for scanner in ('grype', 'trivy'):
            write_sarif(self.root / f'{scanner}.sarif', scanner, finding=False)
        with (
            patch.dict('os.environ', {}, clear=True),
            patch(
                'sys.argv',
                ['archive_report', str(self.root), 'success', 'success', 'true'],
            ),
        ):
            self.assertEqual(main(), 0)

    def test_summary_shows_critical_rows_first_and_reports_truncation(self) -> None:
        findings = [
            Finding(f'CVE-2026-{number:05}', 'demo', '1.0', 'LOW', '')
            for number in range(60)
        ]
        findings.append(Finding('CVE-9999-00001', 'critical', '1.0', 'CRITICAL', '2'))
        body = render([Scan('Grype', 'block', findings)], 'block')
        table = body.partition('| Advisory |')[2]
        self.assertLess(table.index('CVE-9999-00001'), table.index('CVE-2026-00000'))
        self.assertIn('Showing the 50 highest-severity rows', body)
        self.assertIn('11 additional rows', body)
