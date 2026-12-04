import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ci.compare_scanners import BLOCK_EXIT, main, scan_grype


class TrivyComparisonTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.cache = self.root / 'cache'
        (self.cache / 'db').mkdir(parents=True)
        self.database = self.cache / 'db' / 'trivy.db'
        self.database.write_bytes(b'fixed database')
        (self.cache / 'db' / 'metadata.json').write_text('{}', encoding='utf-8')
        self.archive = self.root / 'node.tar'
        self.archive.write_bytes(b'container archive')
        self.output = self.root / 'output'
        self.ignore = self.root / '.trivyignore.yaml'
        self.ignore.write_text('vulnerabilities: []', encoding='utf-8')
        self.summary = self.root / 'summary'
        self.native = {'trivy-old': (0, []), 'trivy-new': (0, [])}
        self.commands = []
        self.mutate_database = False

    def fake_run(self, command: list[str], log: Path) -> int:
        self.commands.append(command)
        if '--download-db-only' in command:
            return 0
        name = Path(command[0]).name
        exit_code, advisories = self.native[name]
        log.write_text(name, encoding='utf-8')
        if self.mutate_database and name == 'trivy-old':
            self.database.write_bytes(b'changed database')
        if exit_code not in (0, BLOCK_EXIT):
            return exit_code
        results = [
            {
                'ruleId': advisory,
                'message': {
                    'text': 'Package: demo\nInstalled Version: 2.0\nSeverity: LOW\nFixed Version: 2.1'
                },
            }
            for advisory in advisories
        ]
        Path(command[command.index('--output') + 1]).write_text(
            json.dumps(
                {
                    'version': '2.1.0',
                    'runs': [
                        {'tool': {'driver': {'name': 'Trivy'}}, 'results': results}
                    ],
                }
            ),
            encoding='utf-8',
        )
        return exit_code

    def compare(self, extra: tuple[str, ...] = ()) -> tuple[int, dict]:
        args = [
            'compare-trivy',
            '--baseline',
            str(self.root / 'trivy-old'),
            '--candidate',
            str(self.root / 'trivy-new'),
            '--archive',
            str(self.archive),
            '--cache-dir',
            str(self.cache),
            '--output-dir',
            str(self.output),
            '--ignore-file',
            str(self.ignore),
            '--skip-dirs',
            '/usr/local/lib/node_modules/npm',
            *extra,
        ]
        with (
            patch('sys.argv', args),
            patch.dict(
                'os.environ', {'GITHUB_STEP_SUMMARY': str(self.summary)}, clear=True
            ),
            patch('ci.compare_scanners.run', side_effect=self.fake_run),
        ):
            status = main()
        evidence = json.loads(
            (self.output / 'comparison.json').read_text(encoding='utf-8')
        )
        return status, evidence

    def test_same_block_passes_comparison_with_same_archive_and_database(self) -> None:
        findings = ['CVE-2026-12345']
        self.native = {
            'trivy-old': (BLOCK_EXIT, findings),
            'trivy-new': (BLOCK_EXIT, findings),
        }
        code, evidence = self.compare()

        self.assertEqual(code, 0)
        self.assertEqual(evidence['decision'], 'unchanged')
        result = evidence['archives'][0]
        self.assertEqual(result['baseline']['status'], 'block')
        self.assertEqual(result['candidate']['status'], 'block')
        self.assertIn('db/trivy.db', evidence['database_sha256'])
        database, baseline, candidate = self.commands
        self.assertIn('--download-db-only', database)
        for command in (baseline, candidate):
            self.assertIn('--skip-db-update', command)
            self.assertEqual(
                command[command.index('--input') + 1], str(self.archive.resolve())
            )
            self.assertEqual(
                command[command.index('--ignorefile') + 1], str(self.ignore.resolve())
            )
            self.assertEqual(command[command.index('--scanners') + 1], 'vuln')
            self.assertEqual(command[command.index('--pkg-types') + 1], 'os,library')
            self.assertIn('--ignore-unfixed', command)
            self.assertEqual(
                command[command.index('--severity') + 1], 'CRITICAL,HIGH,MEDIUM'
            )

    def test_findings_only_change_needs_review(self) -> None:
        self.native = {
            'trivy-old': (BLOCK_EXIT, ['CVE-2026-12345']),
            'trivy-new': (BLOCK_EXIT, ['CVE-2026-54321']),
        }
        code, evidence = self.compare(('--reuse-db',))

        self.assertEqual(code, 1)
        self.assertEqual(evidence['decision'], 'review_required')
        result = evidence['archives'][0]
        self.assertEqual(result['added'][0]['advisory'], 'CVE-2026-54321')
        self.assertEqual(result['removed'][0]['advisory'], 'CVE-2026-12345')
        self.assertIn('Added findings', self.summary.read_text(encoding='utf-8'))
        self.assertEqual(len(self.commands), 2)

    def test_block_becoming_pass_changes_gate(self) -> None:
        self.native['trivy-old'] = (BLOCK_EXIT, ['CVE-2026-12345'])
        code, evidence = self.compare(('--reuse-db',))

        self.assertEqual(code, 3)
        self.assertEqual(evidence['decision'], 'gate_changed')

    def test_scan_error_and_stale_report_remain_incomplete(self) -> None:
        self.assertEqual(self.compare(('--reuse-db',))[0], 0)
        self.native['trivy-new'] = (1, [])
        code, evidence = self.compare(('--reuse-db',))

        self.assertEqual(code, 2)
        self.assertEqual(evidence['archives'][0]['candidate']['status'], 'incomplete')
        self.assertEqual(evidence['decision'], 'incomplete')
        self.assertFalse((self.output / 'archive-1' / 'candidate.sarif').exists())

    def test_database_change_stops_before_candidate(self) -> None:
        self.mutate_database = True
        code, evidence = self.compare(('--reuse-db',))

        self.assertEqual(code, 2)
        self.assertIn('database changed', evidence['error'])
        self.assertEqual(len(self.commands), 1)

    def test_grype_uses_shared_database_and_its_native_policy_exit(self) -> None:
        report = self.root / 'grype.sarif'
        with patch('ci.compare_scanners.run', return_value=1) as run:
            scan, findings = scan_grype(
                self.root / 'grype', self.archive, self.cache, report, []
            )
        command, _, environment = run.call_args.args
        self.assertIn('--only-fixed', command)
        self.assertEqual(command[command.index('--fail-on') + 1], 'medium')
        self.assertEqual(environment['GRYPE_DB_CACHE_DIR'], str(self.cache))
        self.assertEqual(environment['GRYPE_DB_AUTO_UPDATE'], 'false')
        self.assertEqual(scan.status, 'incomplete')
        self.assertFalse(findings)

    def test_grype_candidate_prepares_the_database_before_either_scan(self) -> None:
        database = self.cache / '6'
        database.mkdir()
        (database / 'vulnerability.db').write_bytes(b'pinned db')
        (database / 'import.json').write_text('{}', encoding='utf-8')
        baseline, candidate = self.root / 'grype-old', self.root / 'grype-new'
        args = [
            'compare-scanners',
            '--scanner',
            'grype',
            '--baseline',
            str(baseline),
            '--candidate',
            str(candidate),
            '--archive',
            str(self.archive),
            '--cache-dir',
            str(self.cache),
            '--output-dir',
            str(self.output),
        ]
        with (
            patch('sys.argv', args),
            patch('ci.compare_scanners.run', side_effect=(0, 1, 1)) as run,
        ):
            self.assertEqual(main(), 2)
        self.assertEqual(
            run.call_args_list[0].args[0], [str(candidate.resolve()), 'db', 'update']
        )
        for scan_call in run.call_args_list[1:]:
            self.assertEqual(scan_call.args[2]['GRYPE_DB_AUTO_UPDATE'], 'false')
