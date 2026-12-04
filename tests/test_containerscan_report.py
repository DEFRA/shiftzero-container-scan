import csv
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from openpyxl import load_workbook

import containerscan as scan
from containerscan_compare import merge_scanner_results
from containerscan_policy import PolicyInputs, ReleasePolicy
from containerscan_report import (
    ScanStats,
    generate_excel_report,
    initialize_csv_file,
    remediation_action,
    write_results,
)


class WorkbookTests(unittest.TestCase):
    def setUp(self):
        writable = tempfile.TemporaryDirectory()
        self.addCleanup(writable.cleanup)
        directory = Path(writable.name)
        self.config = SimpleNamespace(
            scanner='both',
            scan_results_file=directory / 'report.csv',
            excel_results_file=directory / 'report.xlsx',
        )
        initialize_csv_file(self.config)
        self.stats = ScanStats()
        self.stats.total_images = self.stats.successful_scans = 1

    def open_report(self):
        workbook = load_workbook(self.config.excel_results_file)
        self.addCleanup(workbook.close)
        return workbook

    def test_zero_findings_writes_fresh_report_with_headers(self):
        self.config.excel_results_file.write_text('previous exporter output')
        generate_excel_report(self.config, self.stats, images=['demo@sha256:digest'])
        workbook = self.open_report()
        summary = dict(workbook['Summary'].values)
        self.assertEqual(summary['Scan outcome'], 'Complete')
        self.assertEqual(summary['Findings'], 0)
        self.assertEqual(workbook['Detailed Results'].max_row, 1)
        self.assertEqual(summary['Image 1'], 'demo@sha256:digest')
        self.assertEqual(workbook.active.title, 'Developer Fix List')
        self.assertEqual(
            workbook.sheetnames,
            [
                'Developer Fix List',
                'Needs Review',
                'No Fix Available',
                'Summary',
                'Detailed Results',
            ],
        )

    def test_workbook_preserves_literal_cells_and_links_vendor_fix(self):
        with self.config.scan_results_file.open(newline='', encoding='utf-8') as source:
            header = next(csv.reader(source))
        advisory_url = 'https://security.example.org/example'
        row = {
            'Package': 'NA',
            'Version': '001',
            'Severity': 'Unknown',
            'Vulnerability ID': 'CVE-2026-1000',
            'Description': '=1+1',
            'Vendor Status': 'Fix available',
            'Vendor Fixed Version': '002',
            'Vendor Advisory URL': advisory_url,
        }
        with self.config.scan_results_file.open(
            'a', newline='', encoding='utf-8'
        ) as output:
            csv.DictWriter(output, fieldnames=header).writerow(row)
        generate_excel_report(self.config, self.stats)
        workbook = self.open_report()
        details = workbook['Detailed Results']
        values = {col: details.cell(2, i) for i, col in enumerate(header, 1)}
        self.assertEqual(values['Package'].value, 'NA')
        self.assertEqual(values['Version'].value, '001')
        self.assertEqual(values['Description'].data_type, 's')
        self.assertEqual(values['Description'].value, '=1+1')
        self.assertEqual(values['Vendor Advisory URL'].hyperlink.target, advisory_url)
        self.assertEqual(details.freeze_panes, 'A2')
        self.assertEqual(details.auto_filter.ref, 'A1:AH2')
        self.assertEqual(workbook['Developer Fix List']['C2'].value, '002')
        self.assertEqual(
            workbook['Developer Fix List']['D2'].value,
            'Apply the vendor-confirmed fix, then rebuild and rescan',
        )

    def test_csv_neutralises_formula_like_scanner_fields(self):
        findings = {
            'package': {
                'name': '@package',
                'version': '-1',
                'type': 'npm',
                'vulns': {
                    'CVE-2026-1000': {
                        'severity': 'High',
                        'description': '=HYPERLINK("https://example.org")',
                    }
                },
            }
        }
        write_results('=image', findings, csv_file=self.config.scan_results_file)
        with self.config.scan_results_file.open(newline='', encoding='utf-8') as source:
            row = next(csv.DictReader(source))
        self.assertEqual(row['Image'], "'=image")
        self.assertEqual(row['Package'], "'@package")
        self.assertEqual(row['Version'], "'-1")
        self.assertTrue(row['Description'].startswith("'=HYPERLINK"))

    def test_remediation_action_prefers_applicable_vendor_evidence(self):
        row = {'Fix Available': 'Conflicting', 'Fixed Versions': ''}
        self.assertEqual(
            remediation_action(row),
            'Check the vendor advisory and resolve the fix conflict',
        )
        row.update(
            {
                'Vendor Status': 'Fix available',
                'Vendor Fixed Version': '1.2',
                'Vendor Advisory URL': 'https://security.example.org/advisory',
            }
        )
        self.assertEqual(
            remediation_action(row),
            'Apply the vendor-confirmed fix, then rebuild and rescan',
        )
        row['Vendor Advisory URL'] = 'http://security.example.org/advisory'
        self.assertEqual(
            remediation_action(row),
            'Check the vendor advisory and resolve the fix conflict',
        )
        row['Vendor Status'] = 'Not affected'
        row['Vendor Fixed Version'] = ''
        row['Vendor Advisory URL'] = 'https://security.example.org/advisory'
        self.assertEqual(
            remediation_action(row),
            'Record the vendor evidence that this package is not affected',
        )

    def test_fix_list_groups_only_the_same_installation_and_confirmed_version(self):
        image = 'registry.example.org/team/demo@sha256:123'
        other_image = 'registry.example.org/team/other@sha256:456'
        unique = {'name': 'libdemo', 'type': 'deb', 'version': '1.0'}
        ambiguous = {**unique, 'name': 'libmulti'}
        inventory = self.config.scan_results_file.with_suffix('.json')
        inventory.write_text(
            json.dumps(
                {
                    'artifacts': [
                        unique,
                        {**unique, 'version': '0.9'},
                        ambiguous,
                        ambiguous,
                    ]
                }
            ),
            encoding='utf-8',
        )
        fixed = {
            'Image': image,
            'Package': 'libdemo',
            'Package Type': 'deb',
            'Version': '1.0',
            'Severity': 'Medium',
            'EPSS%': '',
            'Vulnerability ID': 'CVE-2026-1000',
            'Vendor Status': 'Fix available',
            'Vendor Fixed Version': '1.1',
            'Vendor Advisory URL': 'https://security.example.org/CVE-2026-1000',
        }
        second = {
            **fixed,
            'Vulnerability ID': 'CVE-2026-1001',
            'Vendor Advisory URL': 'https://security.example.org/CVE-2026-1001',
            'Severity': 'High',
            'EPSS%': '16.525',
        }
        rows = [
            fixed,
            second,
            {**second, 'EPSS%': '3.5'},
            {**fixed, 'Vendor Fixed Version': '1.2'},
            {**fixed, 'Version': '0.9'},
            {**fixed, 'Image': other_image},
            {**fixed, 'Package': 'libmulti'},
            {**second, 'Package': 'libmulti'},
            {**fixed, 'Vendor Status': 'Already fixed', 'Vendor Fixed Version': ''},
            {**fixed, 'Vendor Status': 'Not affected', 'Vendor Fixed Version': ''},
            {
                **fixed,
                'Vendor Status': 'Not affected',
                'Vendor Fixed Version': '',
                'Vendor Advisory URL': '',
                'EPSS%': '0',
            },
            {
                **fixed,
                'Vendor Status': 'No Debian fix confirmed',
                'Grype Fixed Versions': '1.1',
                'Trivy Fixed Versions': '1.2',
                'Review': 'Scanners report different fixes',
            },
        ]
        with self.config.scan_results_file.open(newline='', encoding='utf-8') as source:
            header = next(csv.reader(source))
        with self.config.scan_results_file.open(
            'a', newline='', encoding='utf-8'
        ) as output:
            csv.DictWriter(output, fieldnames=header).writerows(rows)
        original_csv = self.config.scan_results_file.read_bytes()

        generate_excel_report(
            self.config,
            self.stats,
            syft_inventories={image: inventory, other_image: inventory},
        )

        workbook = self.open_report()
        fixes = workbook['Developer Fix List']
        combined = [
            row
            for row in list(fixes.values)[1:]
            if row[0:3] == ('libdemo', '1.0', '1.1') and row[8] == image
        ]
        (update,) = combined
        self.assertEqual(update[4:7], ('CVE-2026-1000, CVE-2026-1001', 'High', 0.16525))
        self.assertEqual(fixes['G2'].number_format, '0.000%')
        self.assertEqual(fixes['H2'].hyperlink.location, "'Detailed Results'!A2")
        review = workbook['Needs Review']
        self.assertEqual(review['E2'].value, 0)
        self.assertEqual(review['F2'].value, 'Vendor evidence incomplete')
        self.assertIsNone(review['E3'].value)
        self.assertIn('Scanners report different fixes', review['F3'].value)
        self.assertEqual((review['H3'].value, review['I3'].value), ('1.1', '1.2'))
        self.assertEqual(review['J3'].hyperlink.location, "'Detailed Results'!A13")
        summary = dict(workbook['Summary'].values)
        self.assertEqual(summary['Findings'], 12)
        self.assertEqual(summary['Findings with confirmed fixes'], 8)
        self.assertEqual(summary['Update actions'], 6)
        self.assertEqual(summary['Confirmed findings listed individually'], 2)
        self.assertEqual(summary['Findings needing review'], 2)
        self.assertEqual(summary['Findings already fixed or not affected'], 2)
        self.assertEqual(workbook['Detailed Results'].max_row, 13)
        self.assertEqual(self.config.scan_results_file.read_bytes(), original_csv)

    def test_scanner_agreed_and_unfixed_findings_leave_needs_review(self):
        base = {
            'Image': 'registry.example.org/team/node@sha256:123',
            'Package Type': 'apk',
            'Version': '1.2.5-r3',
            'Severity': 'High',
            'Vendor Status': 'Package outside Debian review scope',
        }
        agreed = {
            **base,
            'Package': 'musl',
            'Vulnerability ID': 'CVE-2026-2000',
            'Fix Available': 'Yes',
            'Fixed Versions': '1.2.5-r4',
            'Grype Fixed Versions': '1.2.5-r4',
            'Trivy Fixed Versions': '1.2.5-r4',
        }
        rows = [
            agreed,
            {**agreed, 'Vulnerability ID': 'CVE-2026-2001', 'Severity': 'Medium'},
            {
                **agreed,
                'Package': 'disagree',
                'Trivy Fixed Versions': '1.2.5-r5',
                'Fix Available': 'Conflicting',
            },
            {**agreed, 'Package': 'several', 'Grype Fixed Versions': '1.3, 1.4'},
            {**agreed, 'Package': 'grype-only', 'Trivy Fixed Versions': ''},
            {
                **base,
                'Package': 'busybox',
                'Vulnerability ID': 'CVE-2026-2002',
                'Fix Available': 'Unknown',
            },
            {
                **base,
                'Package': 'libdeb',
                'Package Type': 'deb',
                'Vulnerability ID': 'CVE-2026-2003',
                'Fix Available': 'No',
                'Vendor Status': 'No Debian fix confirmed',
            },
            {
                **base,
                'Package': 'undetermined',
                'Vulnerability ID': 'CVE-2026-2004',
                'Vendor Status': 'Applicability undetermined',
            },
        ]
        with self.config.scan_results_file.open(newline='', encoding='utf-8') as source:
            header = next(csv.reader(source))
        with self.config.scan_results_file.open(
            'a', newline='', encoding='utf-8'
        ) as output:
            csv.DictWriter(output, fieldnames=header).writerows(rows)
        inventory = self.config.scan_results_file.with_suffix('.json')
        inventory.write_text(
            json.dumps(
                {'artifacts': [{'name': 'musl', 'type': 'apk', 'version': '1.2.5-r3'}]}
            ),
            encoding='utf-8',
        )

        generate_excel_report(
            self.config, self.stats, syft_inventories={base['Image']: inventory}
        )

        workbook = self.open_report()
        fixes = list(workbook['Developer Fix List'].values)
        self.assertEqual(fixes[0][2], 'Fixed Version')
        self.assertEqual(fixes[0][10], 'Fix Evidence')
        (fix,) = fixes[1:]
        self.assertEqual(fix[0:3], ('musl', '1.2.5-r3', '1.2.5-r4'))
        self.assertEqual(
            fix[3], 'Apply the fix both scanners report, then rebuild and rescan'
        )
        self.assertEqual(fix[4], 'CVE-2026-2000, CVE-2026-2001')
        self.assertEqual(fix[7], 'Detailed Results')
        self.assertEqual(fix[10], 'Grype and Trivy agree')
        self.assertEqual(
            workbook['Developer Fix List']['H2'].hyperlink.location,
            "'Detailed Results'!A2",
        )
        review = [row[0] for row in list(workbook['Needs Review'].values)[1:]]
        self.assertEqual(review, ['disagree', 'several', 'grype-only', 'undetermined'])
        no_fix = list(workbook['No Fix Available'].values)[1:]
        self.assertEqual([row[0] for row in no_fix], ['busybox', 'libdeb'])
        self.assertEqual(
            [row[5] for row in no_fix],
            ['Neither scanner reports a fix', 'Debian has not released a fix'],
        )
        self.assertTrue(all(row[6].startswith('No fix released yet') for row in no_fix))
        summary = dict(workbook['Summary'].values)
        self.assertEqual(summary['Findings with confirmed fixes'], 0)
        self.assertEqual(summary['Findings with fixes both scanners agree on'], 2)
        self.assertEqual(summary['Update actions'], 1)
        self.assertEqual(summary['Findings needing review'], 4)
        self.assertEqual(summary['Findings with no fix available'], 2)

    def test_incomplete_scan_opens_on_summary(self):
        generate_excel_report(self.config, self.stats, complete=False)
        workbook = self.open_report()
        self.assertEqual(workbook.active.title, 'Summary')
        self.assertIn('Incomplete', workbook.active['B2'].value)

    def test_workbook_overflow_exports_findings_and_links_the_correct_sheet(self):
        with self.config.scan_results_file.open(newline='', encoding='utf-8') as source:
            header = next(csv.reader(source))
        with self.config.scan_results_file.open(
            'a', newline='', encoding='utf-8'
        ) as output:
            csv.DictWriter(output, fieldnames=header).writerows(
                {'Package': 'example', 'Severity': 'High', 'Vulnerability ID': advisory}
                for advisory in ('CVE-2026-1000', 'CVE-2026-1001')
            )
        with patch('containerscan_excel._EXCEL_DATA_ROWS', 1):
            generate_excel_report(self.config, self.stats)
        workbook = self.open_report()
        overflow = workbook['Needs Review 2']
        self.assertEqual(overflow['C2'].value, 'CVE-2026-1001')
        self.assertEqual(overflow['J2'].hyperlink.location, "'Detailed Results 2'!A2")
        self.assertEqual(overflow.auto_filter.ref, 'A1:L2')

    def test_malformed_csv_fails_without_publishing_a_workbook(self):
        for data, expected in (
            ('Unexpected header\nvalue\n', 'missing its report headers'),
            ('Severity,Vulnerability ID\nHigh\n', 'incomplete row'),
        ):
            with self.subTest(data=data):
                self.config.scan_results_file.write_text(data)
                with self.assertRaisesRegex(ValueError, expected):
                    generate_excel_report(self.config, self.stats)
                self.assertFalse(self.config.excel_results_file.exists())

    def test_write_failure_propagates_without_a_partial_workbook(self):
        with (
            patch('containerscan_excel.Workbook.save', side_effect=PermissionError),
            self.assertRaises(PermissionError),
        ):
            generate_excel_report(self.config, self.stats)
        self.assertFalse(self.config.excel_results_file.exists())
        self.assertEqual(list(self.config.excel_results_file.parent.glob('*.xlsx')), [])

    def test_duplicate_matches_produce_identical_csv_excel_and_policy_evidence(self):
        cve, alias = 'CVE-2026-1000', 'GHSA-aaaa-bbbb-cccc'
        repository = 'registry.example.org/team/demo'
        deployed = f"{repository}@sha256:{'a' * 64}"
        candidate = f"{repository}@sha256:{'b' * 64}"
        artifact = {'id': 'pkg', 'name': 'demo', 'version': '1.0', 'type': 'deb'}
        sbom = {'artifacts': [artifact]}

        def match(identifier, severity, fix, aliases=()):
            return {
                'artifact': artifact,
                'vulnerability': {'id': identifier, 'severity': severity, 'fix': fix},
                'relatedVulnerabilities': [{'id': value} for value in aliases],
            }

        grype_matches = [
            match(cve, 'Critical', {'versions': ['2.0']}),
            match(cve, 'Low', {'versions': ['3.0']}, (alias,)),
        ]
        trivy = scan._report_matches(
            [match(alias, 'High', {'versions': ['2.0']})],
            {},
            candidate,
            scanner='trivy',
            comparison=True,
        )
        baseline_dir = self.config.scan_results_file.parent / 'baseline'
        baseline_dir.mkdir()
        baseline = ReleasePolicy.prepare(
            'report',
            [deployed],
            baseline_dir,
            PolicyInputs(allowed_registries=('registry.example.org',)),
        )
        baseline.evaluate(self.config.scan_results_file)
        policy = ReleasePolicy.prepare(
            'enforce',
            [candidate],
            self.config.scan_results_file.parent,
            PolicyInputs(
                baseline=baseline_dir / 'release-baseline.json',
                baseline_sha256=hashlib.sha256(
                    (baseline_dir / 'release-baseline.json').read_bytes()
                ).hexdigest(),
                allowed_registries=('registry.example.org',),
            ),
        )
        expected_fields = {
            'Severity': 'Critical',
            'Fix Available': 'Conflicting',
            'Fixed Versions': '',
            'Grype Fixed Versions': '2.0, 3.0',
            'Trivy Fixed Versions': '2.0',
            'Next Action': 'Check the vendor advisory and resolve the fix conflict',
        }
        csv_reports = []
        for matches in (grype_matches, grype_matches[::-1]):
            grype = scan.parse_and_enrich_vulnerabilities_sbom_only(
                {'matches': matches}, sbom, candidate, comparison=True
            )
            combined = merge_scanner_results(grype, trivy)
            initialize_csv_file(self.config)
            write_results(
                candidate,
                combined,
                csv_file=self.config.scan_results_file,
                comparison=True,
            )
            csv_reports.append(self.config.scan_results_file.read_bytes())
            with self.config.scan_results_file.open(
                newline='', encoding='utf-8'
            ) as report:
                (row,) = csv.DictReader(report)
            self.assertEqual(
                {key: row[key] for key in expected_fields}, expected_fields
            )
            self.assertIn('Grype matches disagree on a fix', row['Review'])

            decision = policy.evaluate(self.config.scan_results_file)
            (finding,) = decision['critical_findings']
            self.assertEqual(decision['decision'], 'review_required')
            self.assertEqual(finding['baseline_status'], 'new')
            self.assertEqual(finding['scanner_review'], row['Review'])
            self.assertEqual(finding['reported_fixed_versions'], '')
            self.assertIsNone(finding['verified_fix'])
            self.assertFalse(finding['would_block'])

            generate_excel_report(self.config, self.stats, decision=decision)
            workbook = load_workbook(self.config.excel_results_file)
            try:
                header, detail = workbook['Detailed Results'].values
                cells = dict(zip(header, detail, strict=True))
                for name, value in {**expected_fields, 'Review': row['Review']}.items():
                    self.assertEqual(cells[name] or '', value)
                self.assertEqual(workbook['Developer Fix List'].max_row, 1)
            finally:
                workbook.close()

        self.assertEqual(*csv_reports)

        self.config.scanner = 'grype'
        initialize_csv_file(self.config)
        write_results(candidate, grype, csv_file=self.config.scan_results_file)
        with self.config.scan_results_file.open(newline='', encoding='utf-8') as report:
            (row,) = csv.DictReader(report)
        self.assertEqual(row['Fix Available'], 'Conflicting')
        self.assertEqual(row['Fixed Versions'], '2.0, 3.0')
        self.assertEqual(
            row['Next Action'], 'Check the vendor advisory and resolve the fix conflict'
        )
