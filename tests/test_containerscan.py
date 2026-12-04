import csv
import json
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import containerscan as scan
import containerscan_enrichment as enrichment
import containerscan_tools as scanner_tools
from containerscan_compare import merge_duplicate_matches, merge_scanner_results
from containerscan_trivy import normalize_trivy_matches
from smoke_test import check_scanner_coverage


def read_report(path):
    with path.open(newline='', encoding='utf-8') as report:
        return list(csv.DictReader(report))


class ScanLifecycleTests(unittest.TestCase):
    def test_config_rejects_an_unknown_scanner_from_direct_callers(self):
        args = scan._build_parser().parse_args([])
        args.scanner = 'unknown'
        with self.assertRaisesRegex(ValueError, 'Scanner must be'):
            scan.ScanConfig(args)

    def test_combined_scope_defaults_to_final_filesystem(self):
        parser = scan._build_parser()
        for options, scope in (
            ([], 'squashed'),
            (['--release-policy', 'report'], 'squashed'),
            (['--scanner', 'grype'], 'all-layers'),
            (['--sbom-scope', 'all-layers'], 'all-layers'),
        ):
            with self.subTest(options=options):
                self.assertEqual(
                    scan.ScanConfig(parser.parse_args(options)).sbom_scope, scope
                )

    def test_unfinished_scan_requires_resume_or_explicit_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            parser = scan._build_parser()
            options = ['--output-dir', directory]
            args = parser.parse_args(options)
            config = scan.ScanConfig(args)
            checkpoint = Path(config.progress_file)
            report = Path(config.scan_results_file)
            workbook = Path(config.excel_results_file)
            checkpoint.write_text('unfinished checkpoint')
            report.write_text('existing CSV')
            workbook.write_bytes(b'existing workbook')

            with self.assertRaisesRegex(scan.DataValidationError, 'Unfinished scan'):
                scan._run_cli(args)
            self.assertEqual(checkpoint.read_text(), 'unfinished checkpoint')
            self.assertEqual(report.read_text(), 'existing CSV')
            self.assertEqual(workbook.read_bytes(), b'existing workbook')

            restarted = scan.ScanConfig(parser.parse_args([*options, '--restart']))
            completed, pending, size = scan._initialize_scan(
                restarted, ['image'], scan.ScanStats()
            )
            self.assertEqual((completed, pending), ([], ['image']))
            self.assertEqual(scan.load_progress(restarted), ([], size))
            self.assertEqual(read_report(report), [])

    def test_pre_normalization_combined_checkpoint_requires_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            image = 'example/demo@sha256:' + 'a' * 64
            image_list = Path(directory) / 'images.txt'
            image_list.write_text(f'{image}\n')
            args = scan._build_parser().parse_args(
                ['--output-dir', directory, '--image-list', str(image_list), '--resume']
            )
            config = scan.ScanConfig(args)
            config.resume_identity = scan._scan_identity(config, [image], {})
            del config.resume_identity['merge_revision']
            scan.save_progress(config, [image], 100)
            workbook = Path(config.excel_results_file)
            workbook.write_bytes(b'partial workbook')
            with (
                patch.object(scan, 'check_dependencies', return_value={}),
                patch.object(
                    scan, 'scanner_database_dates', return_value={'grype': 'date'}
                ),
                self.assertRaisesRegex(
                    scan.DataValidationError, 'matching has changed'
                ),
            ):
                scan._run_cli(args)
            self.assertEqual(workbook.read_bytes(), b'partial workbook')

    def test_bad_syft_output_preserves_previously_valid_sbom(self):
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.dict(os.environ, {'SCAN_OUTPUT_DIR': directory}),
        ):
            path = Path(scan.save_sbom('image', '{"artifacts": []}'))

            def write_bad_output(*args, stdout, **kwargs):
                stdout.write('{"artifacts": "invalid"}')

            with (
                patch.object(scan.subprocess, 'run', side_effect=write_bad_output),
                self.assertRaises(scan.SBOMGenerationError),
            ):
                scan._generate_sbom('image', 'all-layers', 'syft-json', 10)
            self.assertEqual(json.loads(path.read_text()), {'artifacts': []})
            self.assertEqual(list(path.parent.iterdir()), [path])

    def test_rate_limiter_records_time_after_waiting(self):
        limiter = enrichment.RateLimiter(1, 10)
        with (
            patch.object(enrichment.time, 'monotonic', side_effect=[0, 1, 10, 11, 20]),
            patch.object(enrichment.time, 'sleep') as sleep,
        ):
            for _ in range(3):
                limiter.wait_if_needed()
        self.assertEqual([call.args for call in sleep.call_args_list], [(9,), (9,)])

    def test_nvd_cache_is_private_to_each_client(self):
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(enrichment.tempfile, 'gettempdir', return_value=directory),
            patch.object(enrichment, 'nvdlib', Mock()) as provider,
        ):
            first = enrichment.NVDClient()
            data = {'id': 'CVE-2026-0001', 'published': '2026-01-05'}
            first._cache_cve(data['id'], data)
            second = enrichment.NVDClient()
            provider.searchCVE.return_value = []
            self.assertIsNone(second.get_cve_details(data['id']))
            self.assertNotEqual(
                Path(first.cache_db_path).parent, Path(second.cache_db_path).parent
            )
            provider.searchCVE.assert_called_once()
            first.close()
            second.close()


class ScannerUpdateTests(unittest.TestCase):
    def test_only_outdated_tool_is_upgraded_and_verified(self):
        installed = {'syft': '1.4.0', 'grype': '0.120.1'}
        latest = {'syft': 'v1.4.0', 'grype': 'v0.121.0'}

        def upgrade(tool):
            installed[tool] = '0.121.0'
            return True

        with (
            patch.object(
                scanner_tools,
                '_installed_scanner_version',
                side_effect=installed.__getitem__,
            ),
            patch.object(
                scanner_tools, '_latest_scanner_version', side_effect=latest.__getitem__
            ),
            patch.object(
                scanner_tools, '_upgrade_homebrew_scanner', side_effect=upgrade
            ) as install,
            self.assertLogs(level='INFO') as logs,
        ):
            scan.check_dependencies(auto_update=True)
        install.assert_called_once_with('grype')
        self.assertIn('grype now running 0.121.0', '\n'.join(logs.output))

    def test_report_only_and_unavailable_lookup_keep_scan_usable(self):
        latest = {'syft': None, 'grype': 'v0.121.0'}
        with (
            patch.object(
                scanner_tools, '_installed_scanner_version', return_value='0.120.0'
            ),
            patch.object(
                scanner_tools, '_latest_scanner_version', side_effect=latest.__getitem__
            ),
            patch.object(scanner_tools, '_upgrade_homebrew_scanner') as install,
            self.assertLogs(level='WARNING') as logs,
        ):
            scan.check_dependencies()
        install.assert_not_called()
        output = '\n'.join(logs.output)
        self.assertIn('Could not check the latest release', output)
        self.assertIn('https://github.com/anchore/grype/releases/latest', output)

    def test_brew_only_upgrades_binaries_under_its_formula_cellar(self):
        with tempfile.TemporaryDirectory() as directory:
            cellar = Path(directory) / 'Cellar' / 'syft'
            for managed in (True, False):
                with self.subTest(managed=managed):
                    executable = (
                        cellar / '1.4.0' / 'bin' / 'syft'
                        if managed
                        else Path(directory) / 'bin' / 'syft'
                    )
                    with (
                        patch.object(
                            scanner_tools,
                            'which',
                            side_effect=['brew', str(executable)],
                        ),
                        patch.object(
                            scanner_tools.subprocess,
                            'run',
                            return_value=SimpleNamespace(stdout=str(cellar)),
                        ) as run,
                    ):
                        self.assertEqual(
                            scanner_tools._upgrade_homebrew_scanner('syft'), managed
                        )
                    self.assertEqual(run.call_count, 2 if managed else 1)
                    if managed:
                        self.assertEqual(
                            run.call_args.args[0],
                            ['brew', 'upgrade', '--formula', 'syft'],
                        )


class CombinedScannerTests(unittest.TestCase):
    def _package(
        self, name, path, vulnerability, *, engine, severity, fixed='', aliases=()
    ):
        return {
            'name': name,
            'version': '1.0',
            'type': 'npm',
            'source_path': path,
            'vulns': {
                vulnerability: {
                    'data_source': f'{engine}-sbom',
                    'severity': severity,
                    'fixed_versions': fixed,
                    'fix_available': 'Yes' if fixed else 'Unknown',
                    'aliases': aliases,
                }
            },
        }

    def test_merges_aliases_and_keeps_scanner_specific_severity_and_fixes(self):
        ghsa = 'GHSA-aaaa-bbbb-cccc'
        cve = 'CVE-2026-1000'
        grype = {
            ('a',): self._package(
                'demo',
                '/app/package.json',
                ghsa,
                engine='grype',
                severity='Critical',
                fixed='1.1',
                aliases=(cve,),
            )
        }
        trivy = {
            ('b',): self._package(
                'demo',
                'app/package.json',
                cve,
                engine='trivy',
                severity='Medium',
                fixed='2.0, 1.1',
                aliases=(ghsa,),
            )
        }
        merged = merge_scanner_results(grype, trivy)
        (package,) = merged.values()
        self.assertEqual(list(package['vulns']), [cve])
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / 'report.csv'
            scan.initialize_csv_file(
                SimpleNamespace(scan_results_file=report, scanner='both')
            )
            scan.write_results('image', merged, csv_file=report, comparison=True)
            (row,) = read_report(report)
        self.assertEqual(row['Detected By'], 'grype+trivy (SBOM)')
        self.assertEqual(row['Severity'], 'Critical')
        self.assertEqual(row['Fixed Versions'], '1.1')
        self.assertEqual(row['Grype ID'], ghsa)
        self.assertEqual(row['Trivy Fixed Versions'], '2.0, 1.1')
        self.assertEqual(row['Review'], 'Severity differs; Fixed versions differ')

    def test_keeps_distinct_install_locations_and_distinct_cves(self):
        cve = 'CVE-2026-1000'
        separate_cve = 'CVE-2026-1001'
        grype = {
            ('a',): self._package(
                'demo', '/app/a/package.json', cve, engine='grype', severity='High'
            ),
            ('b',): self._package(
                'demo', '/app/b/package.json', cve, engine='grype', severity='High'
            ),
        }
        grype[('a',)]['vulns'][separate_cve] = grype[('a',)]['vulns'][cve].copy()
        trivy = {
            ('c',): self._package(
                'demo', 'app/a/package.json', cve, engine='trivy', severity='Low'
            )
        }
        merged = merge_scanner_results(grype, trivy)
        self.assertEqual(sum(len(p['vulns']) for p in merged.values()), 3)
        self.assertEqual(
            merged['grype', ('a',)]['vulns'][cve]['detected_by'], 'grype+trivy (SBOM)'
        )
        self.assertEqual(
            set(merged['grype', ('b',)]['vulns'][cve]['comparison']), {'grype'}
        )

    def test_retains_ambiguous_aliases_and_does_not_choose_disjoint_fixes(self):
        ghsa = 'GHSA-aaaa-bbbb-cccc'
        cve = 'CVE-2026-1000'
        grype = {
            ('a',): self._package(
                'demo',
                '/app/package.json',
                ghsa,
                engine='grype',
                severity='High',
                fixed='1.1',
                aliases=(cve, 'CVE-2026-1001'),
            )
        }
        trivy = {
            ('b',): self._package(
                'demo',
                'app/package.json',
                cve,
                engine='trivy',
                severity='High',
                fixed='1.2',
            )
        }
        merged = merge_scanner_results(grype, trivy)
        self.assertEqual(len(merged), 2)
        grype[('a',)]['vulns'][ghsa]['aliases'] = (cve,)
        merged = merge_scanner_results(grype, trivy)
        (package,) = merged.values()
        self.assertEqual(package['vulns'][cve]['fixed_versions'], '')
        self.assertIn('Fixed versions differ', package['vulns'][cve]['review'])

    def test_combined_mode_enriches_once_after_merging_and_checks_image_id(self):
        ghsa, cve = 'GHSA-aaaa-bbbb-cccc', 'CVE-2026-1000'
        artifact = {
            'id': 'demo-1.0',
            'name': 'demo',
            'version': '1.0',
            'type': 'npm',
            'locations': [{'path': '/app/package.json'}],
        }
        syft = {'artifacts': [artifact], 'source': {'metadata': {'imageID': 'a'}}}
        image_id = {'name': 'aquasecurity:trivy:ImageID', 'value': 'a'}
        trivy_sbom = {'metadata': {'component': {'properties': [image_id]}}}
        grype = {
            'matches': [
                {
                    'artifact': artifact,
                    'relatedVulnerabilities': [{'id': cve}],
                    'vulnerability': {'id': ghsa, 'severity': 'High'},
                }
            ]
        }
        trivy = {
            'SchemaVersion': 2,
            'Results': [
                {
                    'Type': 'npm',
                    'Vulnerabilities': [
                        {
                            'VulnerabilityID': cve,
                            'VendorIDs': [ghsa],
                            'PkgName': 'demo',
                            'InstalledVersion': '1.0',
                            'PkgPath': 'app/package.json',
                            'Severity': 'HIGH',
                        }
                    ],
                }
            ],
        }
        enricher = Mock()
        enricher.enrich_vulnerability.return_value = (
            {'published': '2026-01-01'},
            'nvd',
        )
        with (
            patch.object(
                scan,
                '_generate_sbom',
                side_effect=[('syft.json', syft), ('trivy.json', trivy_sbom)],
            ),
            patch.object(scan, '_scan_sbom', side_effect=[grype, trivy]),
            patch.object(
                scan,
                'get_global_enricher',
                return_value=enricher,
            ),
        ):
            paths, merged = scan._scan_image_findings(
                'demo', 'all-layers', 'syft-json', 10, 'both'
            )
        enricher.enrich_vulnerability.assert_called_once_with({'id': cve})
        self.assertEqual(paths, ['syft.json', 'trivy.json'])
        (package,) = merged.values()
        self.assertEqual(package['vulns'][cve]['published'], '2026-01-01')
        image_id['value'] = 'b'
        with self.assertRaises(scan.DataValidationError):
            scan._verify_image_identity(syft['source']['metadata'], trivy_sbom)

    def test_failure_of_either_scanner_leaves_image_incomplete(self):
        syft = {'artifacts': [], 'source': {'metadata': {'imageID': 'same'}}}
        trivy = {
            'bomFormat': 'CycloneDX',
            'metadata': {
                'component': {
                    'properties': [
                        {'name': 'aquasecurity:trivy:ImageID', 'value': 'same'},
                    ]
                }
            },
        }
        with (
            patch.dict(os.environ, {'SCAN_MAX_RETRIES': '1'}),
            patch.object(
                scan,
                '_generate_sbom',
                side_effect=[('syft.json', syft), ('trivy.json', trivy)],
            ),
            patch.object(
                scan,
                '_scan_sbom',
                side_effect=[
                    {'matches': []},
                    scan.VulnerabilityScannerError('Trivy failed'),
                ],
            ),
            patch.object(scan, 'write_results') as writer,
        ):
            result = scan.process_image('image', scanner='both')
        self.assertFalse(result['success'])
        self.assertIn('Trivy failed', result['error'])
        writer.assert_not_called()

    def test_matches_native_application_coordinates_without_changing_report_fields(
        self,
    ):
        cve = 'CVE-2026-1000'
        for left, right in (
            (('python', 'Demo_Pkg', ''), ('pypi', 'demo-pkg', '')),
            (
                ('java-archive', 'demo', 'pkg:maven/org.example/demo@1.0'),
                ('maven', 'org.example:demo', ''),
            ),
            (
                ('go-module', 'example.com/demo', ''),
                ('golang', 'demo', 'pkg:golang/example.com/demo@1.0'),
            ),
            (('rust-crate', 'demo', ''), ('cargo', 'demo', '')),
        ):
            with self.subTest(left=left, right=right):
                grype = self._package(
                    left[1],
                    '/app/package',
                    cve,
                    engine='grype',
                    severity='High',
                    fixed='1.1',
                )
                trivy = self._package(
                    right[1],
                    'app/package',
                    cve,
                    engine='trivy',
                    severity='Low',
                    fixed='1.2',
                )
                grype['type'], grype['purl'] = left[0], left[2]
                trivy['type'], trivy['purl'] = right[0], right[2]
                merged = merge_scanner_results({('a',): grype}, {('b',): trivy})
                (package,) = merged.values()
                self.assertEqual((package['type'], package['name']), left[:2])
                evidence = package['vulns'][cve]['comparison']
                self.assertEqual(evidence['grype']['fixed_versions'], '1.1')
                self.assertEqual(evidence['trivy']['fixed_versions'], '1.2')

    def test_keeps_distinct_application_groups_and_installations(self):
        cve = 'CVE-2026-1000'
        grype = self._package(
            'demo', '/app/a.jar', cve, engine='grype', severity='High'
        )
        trivy = self._package('demo', '/app/b.jar', cve, engine='trivy', severity='Low')
        grype.update(type='java-archive', purl='pkg:maven/org.example/demo@1.0')
        trivy.update(type='maven', purl='pkg:maven/org.other/demo@1.0')
        self.assertEqual(
            len(merge_scanner_results({('a',): grype}, {('b',): trivy})), 2
        )
        trivy['source_path'] = grype['source_path']
        self.assertEqual(
            len(merge_scanner_results({('a',): grype}, {('b',): trivy})), 2
        )
        trivy['purl'] = grype['purl']
        trivy['source_path'] = '/app/b.jar'
        self.assertEqual(
            len(merge_scanner_results({('a',): grype}, {('b',): trivy})), 2
        )


class TrivyReportingTests(unittest.TestCase):
    def test_trivy_keeps_fixed_versions_provenance_and_package_instances(self):
        finding = {
            'VulnerabilityID': 'CVE-2026-1000',
            'PkgID': 'demo@1',
            'PkgName': '@scope/demo',
            'InstalledVersion': '1',
            'FixedVersion': '1.5, 2.0',
            'Severity': 'HIGH',
            'PrimaryURL': 'https://example.com/advisory',
            'PublishedDate': '2026-01-05T16:00:00Z',
            'SeveritySource': 'nvd',
            'CVSS': {'nvd': {'V3Score': 7.2}, 'other': {'V3Score': 8.0}},
            'PkgIdentifier': {'PURL': 'pkg:npm/%40scope/demo@1'},
        }
        native = {
            'SchemaVersion': 2,
            'Results': [
                {
                    'Target': path,
                    'Type': 'npm',
                    'Class': 'lang-pkgs',
                    'Vulnerabilities': [finding],
                }
                for path in ('/app/a/package-lock.json', '/app/b/package-lock.json')
            ],
        }
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(
                scan,
                'get_global_enricher',
                return_value=None,
            ),
        ):
            report = Path(directory) / 'trivy.csv'
            scan.initialize_csv_file(SimpleNamespace(scan_results_file=report))
            findings = scan._report_matches(
                normalize_trivy_matches(native), {}, 'test-image', scanner='trivy'
            )
            scan.write_results('test-image', findings, csv_file=report)
            rows = read_report(report)

        self.assertEqual(
            [row['Source'] for row in rows],
            ['/app/a/package-lock.json', '/app/b/package-lock.json'],
        )
        self.assertEqual({row['Package'] for row in rows}, {"'@scope/demo"})
        self.assertEqual({row['Fixed Versions'] for row in rows}, {'1.5, 2.0'})
        self.assertEqual({row['Detected By'] for row in rows}, {'trivy (SBOM)'})
        self.assertEqual({row['CVSS Base Score'] for row in rows}, {'7.2'})
        self.assertEqual({row['Published'] for row in rows}, {'2026-01-05T16:00:00Z'})
        self.assertEqual({row['RISK'] for row in rows}, {''})

    def test_trivy_rejects_malformed_reports_and_accepts_no_findings(self):
        no_findings = {'SchemaVersion': 2, 'Results': [{'Vulnerabilities': None}]}
        self.assertEqual(normalize_trivy_matches(no_findings), [])
        with self.assertRaises(ValueError):
            normalize_trivy_matches({})
        with self.assertRaises(TypeError):
            normalize_trivy_matches({'SchemaVersion': 2, 'Results': {'invalid': []}})

    def test_resume_rejects_a_checkpoint_from_another_scanner(self):
        with tempfile.TemporaryDirectory() as directory:
            config = SimpleNamespace(
                output_dir=directory,
                progress_file=Path(directory) / 'progress.json',
                scanner='trivy',
            )
            scan.save_progress(config, ['image'], 100)
            self.assertEqual(scan.load_progress(config), (['image'], 100))
            config.scanner = 'grype'
            with self.assertRaises(scan.DataValidationError):
                scan.load_progress(config)

    def test_resume_rejects_changed_scope_and_image_list(self):
        with tempfile.TemporaryDirectory() as directory:
            config = SimpleNamespace(
                output_dir=directory,
                progress_file=Path(directory) / 'progress.json',
                scanner='both',
                resume_identity={'images': ['image'], 'scope': 'squashed'},
            )
            scan.save_progress(config, ['image'], 100)
            for identity in (
                {'images': ['another'], 'scope': 'squashed'},
                {'images': ['image'], 'scope': 'all-layers'},
            ):
                config.resume_identity = identity
                with self.assertRaises(scan.DataValidationError):
                    scan.load_progress(config)

    def test_retry_rejects_database_change_and_clears_old_failures_when_matched(self):
        with tempfile.TemporaryDirectory() as directory:
            image = 'example/demo@sha256:' + 'a' * 64
            args = scan._build_parser().parse_args(
                ['--output-dir', directory, '--resume']
            )
            config = scan.ScanConfig(args)
            tools = {'syft': '1', 'grype': '1', 'trivy': '1'}
            config.resume_identity = scan._scan_identity(config, [image], tools)
            original_dates = {'grype': 'build-date-a', 'trivy': 'build-date-b'}
            config.resume_identity['database_dates'] = original_dates
            scan.initialize_csv_file(config)
            scan.save_progress(
                config, [image], Path(config.scan_results_file).stat().st_size
            )
            failed_scans = Path(config.failed_scans_file)
            failed_scans.write_text(f'{image}: previous timeout\n')
            with (
                patch.object(
                    scan,
                    'scanner_database_dates',
                    return_value={**original_dates, 'grype': 'new-date'},
                ),
                patch.object(scan, '_prepare_vulnerability_databases') as prepare,
                self.assertRaisesRegex(scan.DataValidationError, 'original image list'),
            ):
                scan.run_scan(config, [image], scan.ScanStats())
            prepare.assert_not_called()
            self.assertIn('previous timeout', failed_scans.read_text())

            with patch.object(
                scan, 'scanner_database_dates', return_value=original_dates
            ):
                self.assertTrue(scan.run_scan(config, [image], scan.ScanStats()))
            self.assertEqual(failed_scans.read_text(), '')

    def test_new_cli_names_keep_legacy_aliases(self):
        parser = scan._build_parser()
        pairs = (
            ('--enable-osv', '--enable-fallback'),
            ('--disable-osv', '--disable-fallback'),
            ('--keep-highest-severity-per-package', '--deduplicate-cves'),
            ('--keep-all-cves', '--no-deduplicate-cves'),
            ('--skip-scanner-version-check', '--skip-update-check'),
        )
        for preferred, legacy in pairs:
            self.assertEqual(
                parser.parse_args([preferred]), parser.parse_args([legacy])
            )

    def test_smoke_coverage_rejects_unrepresented_scanner_advisory(self):
        row = {
            'Package': 'demo',
            'Package Type': 'npm',
            'Version': '1.0',
            'Grype ID': 'CVE-2026-1000',
            'Grype Severity': 'High',
            'Grype Fixed Versions': '',
        }
        metadata = {('high', frozenset())}
        evidence = {('demo', '1.0', 'CVE-2026-1000'): metadata}
        check_scanner_coverage([row], 'Grype', evidence)
        evidence[('demo', '1.0', 'CVE-2026-1001')] = metadata
        with self.assertRaisesRegex(RuntimeError, 'Missing 1'):
            check_scanner_coverage([row], 'Grype', evidence)


class PackageReportingTests(unittest.TestCase):
    def test_distinct_package_instances_and_scoped_names(self):
        packages = [
            {
                'id': artifact_id,
                'name': '@scope/demo',
                'version': '1.0',
                'type': 'npm',
                'locations': [{'path': path}],
            }
            for artifact_id, path in [('first', '/app/a'), ('second', '/app/b')]
        ]
        matches = [
            {
                'artifact': {
                    key: value for key, value in package.items() if key != 'locations'
                },
                'vulnerability': {'id': 'CVE-2026-1000', 'severity': 'High'},
            }
            for package in packages
        ]
        matches.append(
            {
                'artifact': packages[0],
                'vulnerability': {'id': 'CVE-2026-1001', 'severity': 'Low'},
            }
        )
        for deduplicate in (True, False):
            with (
                self.subTest(deduplicate=deduplicate),
                tempfile.TemporaryDirectory() as directory,
            ):
                config = SimpleNamespace(
                    scan_results_file=Path(directory) / 'scan_results.csv'
                )
                with (
                    patch.dict(
                        os.environ,
                        {
                            'SCAN_OUTPUT_DIR': directory,
                            'DEDUPLICATE_CVES': str(deduplicate).lower(),
                            'CONSOLIDATE_CVES': 'false',
                        },
                    ),
                    patch.object(scan, 'get_global_enricher', return_value=None),
                ):
                    findings = scan.parse_and_enrich_vulnerabilities_sbom_only(
                        {'matches': matches},
                        {'artifacts': packages},
                        'test-image',
                    )
                    scan.initialize_csv_file(config)
                    scan.write_results('test-image', findings)
                rows = read_report(config.scan_results_file)
                self.assertEqual(
                    [row['Source'] for row in rows],
                    (
                        ['/app/a', '/app/b']
                        if deduplicate
                        else ['/app/a', '/app/a', '/app/b']
                    ),
                )
                self.assertEqual({row['Package'] for row in rows}, {"'@scope/demo"})

    def test_locations_distinguish_artifacts_without_ids(self):
        first = {'name': 'demo', 'version': '1', 'locations': [{'path': '/a'}]}
        second = dict(first, locations=[{'path': '/b'}])
        self.assertNotEqual(scan._package_key(first), scan._package_key(second))


class ScoreReportingTests(unittest.TestCase):
    def test_report_uses_grype_scores_and_retains_advisory_url(self):
        vuln_id = 'CVE-2026-1000'
        url = 'https://security.alpinelinux.org/vuln/CVE-2026-1000'
        extra_url = 'https://example.com/advisory'
        match = {
            'artifact': {
                'id': 'example',
                'name': 'demo',
                'type': 'apk',
                'version': '1',
            },
            'vulnerability': {
                'id': vuln_id,
                'severity': 'High',
                'cvss': [
                    {
                        'version': '3.1',
                        'type': 'Primary',
                        'metrics': {'baseScore': 9.1},
                    },
                    {
                        'version': '4.0',
                        'type': 'Secondary',
                        'metrics': {'baseScore': 8.3},
                    },
                ],
                'epss': [
                    {'cve': 'CVE-2026-1001', 'date': '2026-01-02', 'epss': 0.97},
                    {'cve': vuln_id, 'date': '2026-01-01', 'epss': 0.00224},
                    {'cve': vuln_id, 'date': '2026-01-02', 'epss': 0},
                ],
                'risk': 0,
                'dataSource': url,
            },
        }
        enricher = Mock()
        enricher.enrich_vulnerability.return_value = (
            {
                'urls': [extra_url, url],
                'cvss_base_score': 9.1,
                'cvss_exploitability_score': 3.9,
                'cvss_impact_score': 5.2,
            },
            'nvd',
        )
        finding = scan._process_vulnerability_match(match, {}, enricher)
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.dict(os.environ, {'SCAN_OUTPUT_DIR': directory}),
        ):
            config = SimpleNamespace(
                scan_results_file=Path(directory) / 'scan_results.csv'
            )
            scan.initialize_csv_file(config)
            scan.write_results('image', scan._convert_to_merged_format([finding]))
            (row,) = read_report(config.scan_results_file)
        self.assertEqual(row['CVSS Base Score'], '8.3')
        self.assertEqual(row['CVSS Exploitability Score'], '')
        self.assertEqual(row['CVSS Impact Score'], '')
        self.assertEqual(row['EPSS%'], '0.000')
        self.assertEqual(row['RISK'], '0.0')
        self.assertEqual(row['URLs'], f'{url}; {extra_url}')

    def test_nvd_supplies_cvss_when_grype_has_no_record(self):
        match = {
            'artifact': {'name': 'demo', 'type': 'apk', 'version': '1'},
            'vulnerability': {'id': 'CVE-2026-1000', 'severity': 'High'},
        }
        enricher = Mock()
        enricher.enrich_vulnerability.return_value = (
            {
                'cvss_base_score': '9.1',
                'cvss_exploitability_score': '3.9',
                'cvss_impact_score': '5.2',
            },
            'nvd',
        )
        finding = scan._process_vulnerability_match(match, {}, enricher)[
            'vulnerability_data'
        ]
        self.assertEqual(finding['cvss_base_score'], 9.1)
        self.assertEqual(finding['cvss_exploitability_score'], 3.9)
        self.assertEqual(finding['cvss_impact_score'], 5.2)
        self.assertEqual(finding['epss_percent'], '')
        self.assertIsNone(finding['risk'])


class FixReportingTests(unittest.TestCase):
    def test_single_scanner_consolidation_keeps_strongest_evidence_and_fix_conflicts(
        self,
    ):
        first = {
            'severity': 'High',
            'data_source': 'grype-sbom',
            'urls': ['https://example.org/advisory-a'],
            'fix_available': 'Yes',
            'fixed_versions': '2.0',
            'cvss_base_score': '7.9',
            'epss_percent': '8.100',
            'risk': 20.0,
            'published': '2026-01-04',
        }
        second = {
            'severity': 'Critical',
            'data_source': 'grype-sbom',
            'urls': [
                'https://example.org/advisory-a',
                'https://example.org/advisory-b',
            ],
            'fix_available': 'Conflicting',
            'reported_fixed_versions': '3.0',
            'cvss_base_score': '9.0',
            'epss_percent': '20.020',
            'risk': 8.0,
            'published': '2026-01-05',
        }
        matches = {'CVE-2026-1000': first, 'CVE-2026-1001': second}
        package_key = ('deb', 'example', '1.0')
        findings = {
            package_key: {
                'name': 'example',
                'version': '1.0',
                'type': 'deb',
                'vulns': matches,
            }
        }
        unchanged = scan.consolidate_package_vulnerabilities(findings)
        self.assertEqual(unchanged[package_key]['vulns'], matches)
        combined = scan.consolidate_package_vulnerabilities(findings, True)
        summary = combined[package_key]['vulns']['CONSOLIDATED-2-CVES']
        self.assertEqual(summary['fix_available'], 'Conflicting')
        self.assertEqual(summary['fixed_versions'], '2.0; 3.0')
        self.assertEqual(summary['severity'], 'Critical')
        self.assertEqual(summary['cvss_base_score'], 9.0)
        self.assertEqual(summary['epss_percent'], '20.020')
        self.assertEqual(summary['risk'], 20.0)
        self.assertEqual(summary['published'], '2026-01-04; 2026-01-05')
        self.assertEqual(summary['all_cve_ids'], 'CVE-2026-1000, CVE-2026-1001')
        self.assertCountEqual(summary['urls'], second['urls'])

    def test_duplicate_fix_reports_use_shared_versions_and_flag_opposition(self):
        known = {
            'severity': 'High',
            'data_source': 'grype-sbom',
            'fix_available': 'Yes',
            'fixed_versions': '2.0, 3.0',
        }
        for other, expected in (
            ({'fixed_versions': '3.0, 4.0'}, ('Yes', '3.0', '2.0, 3.0, 4.0')),
            (
                {'fix_available': 'Unknown', 'fixed_versions': ''},
                ('Yes', '2.0, 3.0', '2.0, 3.0'),
            ),
            (
                {'fix_available': 'No', 'fixed_versions': ''},
                ('Conflicting', '', '2.0, 3.0'),
            ),
        ):
            with self.subTest(other=other):
                result = merge_duplicate_matches([known, {**known, **other}], 'grype')
                self.assertEqual(
                    (
                        result['fix_available'],
                        result['fixed_versions'],
                        result['reported_fixed_versions'],
                    ),
                    expected,
                )

    def test_fixed_versions_and_unknown_state(self):
        examples = [
            (
                {'versions': ['1.2-r3', '1.2-r4'], 'state': 'fixed'},
                ('Yes', '1.2-r3, 1.2-r4'),
            ),
            (
                {'available': [{'version': '1.2-r4'}], 'state': 'fixed'},
                ('Yes', '1.2-r4'),
            ),
            ({'versions': [], 'state': 'fixed'}, ('Yes', '')),
            ({'versions': [], 'state': 'not-fixed'}, ('No', '')),
            ({'versions': [], 'state': 'wont-fix'}, ('No', '')),
            ({'versions': [], 'state': ''}, ('Unknown', '')),
        ]
        for fix, expected in examples:
            with self.subTest(fix=fix):
                self.assertEqual(
                    scan.extract_fix_information({'fix': fix}, {}), expected
                )


class EnrichmentTests(unittest.TestCase):
    def test_cve_uses_osv_if_nvd_is_disabled_unavailable_or_has_no_result(self):
        published = '2026-01-04T12:00:00Z'
        for disabled, available in [('true', True), ('false', False), ('false', True)]:
            with self.subTest(disabled=disabled, available=available):
                client = Mock() if available else None
                if client is not None:
                    client.get_cve_details.return_value = None
                fallback = Mock()
                fallback.get_osv_data.return_value = {
                    'published': published,
                    'summary': 'OSV description',
                }
                enricher = scan.VulnerabilityEnricher(client, fallback, True)
                with patch.dict(os.environ, {'DISABLE_NVD': disabled}):
                    details, provider = enricher.enrich_vulnerability(
                        {'id': 'CVE-2026-1000'}
                    )
                self.assertEqual(provider, 'osv')
                self.assertEqual(details['published'], published)
                fallback.get_osv_data.assert_called_once_with('CVE-2026-1000')
                if client is not None and disabled == 'true':
                    client.get_cve_details.assert_not_called()

    def test_worker_can_initialize_osv_without_nvd(self):
        fallback = Mock()
        with (
            patch.dict(os.environ, {'NVD_API_KEY': '', 'ENABLE_FALLBACK': 'true'}),
            patch.object(enrichment, '_global_enricher', None),
            patch.object(enrichment, 'nvdlib', None),
            patch.object(enrichment, 'requests', Mock()),
            patch.object(enrichment, 'FallbackSources', return_value=fallback),
        ):
            self.assertIs(scan.get_global_enricher().fallback_sources, fallback)

    def test_nvd_preserves_publication_date_and_has_priority(self):
        published = '2026-01-04T12:00:00.000'
        cve = SimpleNamespace(id='CVE-2026-1000', published=published)
        client = object.__new__(scan.NVDClient)
        metadata = client._convert_cve_to_dict(cve)
        provider = Mock()
        provider.get_cve_details.return_value = metadata
        fallback = Mock()
        enricher = scan.VulnerabilityEnricher(provider, fallback, True)
        with patch.dict(os.environ, {'DISABLE_NVD': 'false'}):
            details, source = enricher.enrich_vulnerability({'id': cve.id})
        self.assertEqual(source, 'nvd')
        self.assertEqual(details['published'], published)
        fallback.get_osv_data.assert_not_called()


class PublicationReportingTests(unittest.TestCase):
    def test_window_uses_publication_dates_and_survives_resume(self):
        records = {
            'package': {
                'name': 'demo',
                'type': 'npm',
                'version': '1.0',
                'vulns': {
                    'CVE-2025-1000': {
                        'severity': 'High',
                        'published': '2026-01-04T13:00:00+01:00',
                    },
                    'CVE-2026-1001': {
                        'severity': 'Low',
                        'published': '2025-12-01T00:00:00Z',
                    },
                    'CVE-2026-1002': {'severity': 'Low'},
                    'CVE-2026-1003': {
                        'severity': 'Low',
                        'published': '2026-01-06T00:00:00Z',
                    },
                    'GHSA-abcd-efgh-ijkl': {
                        'severity': 'Low',
                        'published': '2026-01-04T12:00:00Z',
                    },
                    'CVE-2026-1004': {'severity': 'Low', 'published': 'invalid'},
                },
            },
        }
        scan_time = datetime(2026, 1, 5, 12, tzinfo=timezone.utc)
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.dict(os.environ, {'SCAN_OUTPUT_DIR': directory}),
        ):
            config = SimpleNamespace(
                scan_results_file=Path(directory) / 'scan_results.csv'
            )
            scan.initialize_csv_file(config)
            scan.write_results('image', records)
            for days, count in [(0, 0), (1, 1), (40, 2)]:
                with self.subTest(days=days):
                    live = scan.ScanStats(days)
                    live.scan_time = scan_time
                    live.update_from_vulns(records)
                    resumed = scan.ScanStats(days)
                    resumed.scan_time = scan_time
                    resumed.restore_from_report(config.scan_results_file, {'image'})
                    self.assertEqual(live.recent_cves, count)
                    self.assertEqual(resumed.recent_cves, count)

    def test_resume_upgrades_old_report_and_recovers_uncommitted_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            config = SimpleNamespace(
                output_dir=directory,
                progress_file=Path(directory) / 'progress.json',
                scan_results_file=Path(directory) / 'scan_results.csv',
                resume=True,
            )
            config.scan_results_file.write_text(
                'Image,Vulnerability ID,Severity,Data Source\nimage,CVE-2026-1000,High,grype\n',
                encoding='utf-8',
            )
            scan.save_progress(
                config, ['image'], config.scan_results_file.stat().st_size
            )
            with config.scan_results_file.open('a', encoding='utf-8') as report:
                report.write('uncommitted,truncated')
            stats = scan.ScanStats()
            self.assertTrue(scan.run_scan(config, ['image'], stats))
            self.assertEqual(stats.successful_scans, 1)
            self.assertEqual(stats.total_vulnerabilities, 1)
            self.assertEqual(stats.recent_cves, 0)
            self.assertEqual(
                [row['Published'] for row in read_report(config.scan_results_file)],
                [''],
            )
            checkpoint = json.loads(config.progress_file.read_text(encoding='utf-8'))
            self.assertEqual(
                checkpoint['csv_size'], config.scan_results_file.stat().st_size
            )

    def test_resume_adds_vendor_columns_to_committed_combined_report(self):
        with tempfile.TemporaryDirectory() as directory:
            config = SimpleNamespace(
                output_dir=directory,
                progress_file=Path(directory) / 'progress.json',
                scan_results_file=Path(directory) / 'scan_results.csv',
                resume=True,
                scanner='both',
            )
            scan.initialize_csv_file(config)
            with config.scan_results_file.open(newline='', encoding='utf-8') as report:
                header = next(csv.reader(report))
            legacy_header = [
                name
                for name in header
                if not name.startswith('Vendor ') and name != 'Next Action'
            ]
            finding = {
                'Image': 'image',
                'Severity': 'Critical',
                'Vulnerability ID': 'CVE-2026-1000',
                'Fix Available': 'Conflicting',
                'Grype Fixed Versions': '1.2',
                'Trivy Fixed Versions': '1.3',
            }
            with config.scan_results_file.open(
                'w', newline='', encoding='utf-8'
            ) as report:
                writer = csv.DictWriter(report, fieldnames=legacy_header)
                writer.writeheader()
                writer.writerow(finding)
            scan.save_progress(
                config, ['image'], config.scan_results_file.stat().st_size
            )
            with config.scan_results_file.open('a', encoding='utf-8') as report:
                report.write('uncommitted,truncated')

            self.assertTrue(scan.run_scan(config, ['image'], scan.ScanStats()))
            (row,) = read_report(config.scan_results_file)
            self.assertEqual(list(row), header)
            self.assertEqual({column: row[column] for column in finding}, finding)
            self.assertEqual(row['Vendor Fixed Version'], '')
            self.assertEqual(
                row['Vendor Status'], 'Vendor review unavailable for this checkpoint'
            )
            self.assertEqual(
                row['Next Action'],
                'Check the vendor advisory and resolve the fix conflict',
            )


if __name__ == '__main__':
    unittest.main()
