import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

import containerscan as scan
import containerscan_sbom as sbom
from containerscan_grype import syft_sbom_command
from containerscan_trivy import trivy_image_sbom_command


class ScanExecutionTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        args = scan._build_parser().parse_args(
            ['--output-dir', directory.name, '--processes', '1', '--skip-vendor-review']
        )
        self.config = scan.ScanConfig(args)

    def test_sbom_filename_uses_sha256_image_fingerprint(self):
        image = 'registry.example/team/image@sha256:' + 'a' * 64
        fingerprint = hashlib.sha256(image.encode()).hexdigest()[:12]
        filename = scan._sbom_filename(image, 'grype', 'squashed', 'syft-json')
        self.assertIn(f'_{fingerprint}_', filename)

    def test_partial_run_checkpoints_success_then_resumes_only_failed_image(self):
        config = self.config
        images = [
            'registry.example/a@sha256:' + 'a' * 64,
            'registry.example/b@sha256:' + 'b' * 64,
        ]
        config.resume_identity = scan._scan_identity(
            config, images, {'grype': '1', 'trivy': '2', 'syft': '3'}
        )
        dates = {'grype': 'first', 'trivy': 'second'}
        first = {'image': images[0], 'success': True, 'vulns': {}}
        second = {'image': images[1], 'success': True, 'vulns': {}}
        failed = {'image': images[1], 'success': False, 'error': 'image unavailable'}
        results = Mock()
        results.next.side_effect = [failed, first, second]

        with (
            patch.object(scan, 'Pool') as pool_factory,
            patch.object(scan, 'scanner_database_dates', return_value=dates),
            patch.object(scan, '_prepare_vulnerability_databases') as prepare,
        ):
            pool = pool_factory.return_value.__enter__.return_value
            pool.imap_unordered.return_value = results
            first_stats = scan.ScanStats()
            self.assertFalse(scan.run_scan(config, images, first_stats))
            self.assertEqual(
                (first_stats.successful_scans, first_stats.failed_scans), (1, 1)
            )
            self.assertEqual(scan.load_progress(config)[0], [images[0]])
            self.assertIn(
                'image unavailable', Path(config.failed_scans_file).read_text()
            )
            config.resume = True
            second_stats = scan.ScanStats()
            self.assertTrue(scan.run_scan(config, images, second_stats))
            self.assertEqual(
                (second_stats.successful_scans, second_stats.failed_scans), (2, 0)
            )
            self.assertEqual(
                scan.load_progress(config),
                (images, Path(config.scan_results_file).stat().st_size),
            )
            self.assertEqual(Path(config.failed_scans_file).read_text(), '')
            self.assertEqual(
                [call.args[1] for call in pool.imap_unordered.call_args_list],
                [images, [images[1]]],
            )
            prepare.assert_called_once_with(config)
            self.assertEqual(pool.join.call_count, 2)

    def test_partial_csv_write_rolls_back_without_advancing_checkpoint(self):
        config = self.config
        completed, _, committed_size = scan._initialize_scan(
            config, ['image'], scan.ScanStats()
        )
        report = Path(config.scan_results_file)
        original_bytes = report.read_bytes()
        checkpoint = Path(config.progress_file).read_bytes()

        def fail_after_write(*args, **kwargs):
            with report.open('ab') as output:
                output.write(b'uncommitted finding\n')
            raise OSError('disk full')

        stats = scan.ScanStats()
        with patch.object(scan, 'write_results', side_effect=fail_after_write):
            result_size = scan._commit_image_result(
                config,
                {'image': 'image', 'success': True, 'vulns': {}},
                scan.VendorReview(enabled=False),
                stats,
                completed,
                committed_size,
            )
        self.assertEqual(result_size, committed_size)
        self.assertEqual(report.read_bytes(), original_bytes)
        self.assertEqual(Path(config.progress_file).read_bytes(), checkpoint)
        self.assertEqual(completed, [])
        self.assertEqual(stats.failed_scans, 1)
        self.assertIn('disk full', Path(config.failed_scans_file).read_text())

    def test_image_list_resource_limits_fail_before_scanning(self):
        image_list = self.root / 'images.txt'
        image_list.write_text('image-a\nimage-b\n')
        self.config.image_list_file = str(image_list)
        self.config.max_images = 1
        with self.assertRaisesRegex(scan.DataValidationError, 'configured limit'):
            scan.load_image_list(self.config)
        image_list.write_text('x' * 2049)
        self.config.max_images = 1
        with self.assertRaisesRegex(scan.DataValidationError, '2048 characters'):
            scan.load_image_list(self.config)

    def test_image_list_rejects_references_that_look_like_options(self):
        image_list = self.root / 'images.txt'
        image_list.write_text('alpine:3.20\n--output=json=/tmp/stolen\n')
        self.config.image_list_file = str(image_list)
        with self.assertRaisesRegex(scan.DataValidationError, 'cannot start with'):
            scan.load_image_list(self.config)

    def test_scanner_commands_end_options_before_the_image(self):
        for command in (
            syft_sbom_command('-x', 'squashed', 'syft-json', '/safe/syft.yaml'),
            trivy_image_sbom_command('-x', 300),
        ):
            self.assertEqual(command[-2:], ['--', '-x'])

    def test_scanner_commands_disable_workspace_configuration(self):
        syft = syft_sbom_command('image', 'squashed', 'syft-json', '/safe/syft.yaml')
        trivy = trivy_image_sbom_command('image', 300)
        self.assertEqual(syft[syft.index('--config') + 1], '/safe/syft.yaml')
        self.assertEqual(trivy[trivy.index('--config') + 1], '')

    def test_scanner_environment_removes_policy_overrides(self):
        with patch.dict(
            os.environ,
            {
                'GRYPE_EXCLUDE': '**',
                'GRYPE_DB_CACHE_DIR': '/untrusted',
                'SAFE_VALUE': 'kept',
            },
            clear=True,
        ):
            environment = sbom._scanner_environment('grype')
        self.assertNotIn('GRYPE_EXCLUDE', environment)
        self.assertNotIn('GRYPE_DB_CACHE_DIR', environment)
        self.assertEqual(environment['GRYPE_CHECK_FOR_APP_UPDATE'], 'false')
        self.assertEqual(environment['SAFE_VALUE'], 'kept')

    def test_database_refresh_uses_valid_grype_cache_then_prepares_trivy(self):
        with (
            patch.dict(os.environ, {'GRYPE_DB_AUTO_UPDATE': 'true'}),
            patch.object(
                scan.subprocess, 'run', side_effect=[OSError('offline'), None]
            ) as run,
            patch.object(
                scan, 'scanner_database_dates', return_value={'grype': 'cached build'}
            ),
            self.assertLogs(scan.logger, level='WARNING') as logs,
        ):
            scan._prepare_vulnerability_databases(self.config)
        grype_command = run.call_args_list[0].args[0]
        self.assertEqual(grype_command[:2], ['grype', '--config'])
        self.assertEqual(grype_command[-2:], ['db', 'update'])
        self.assertNotIn('GRYPE_DB_AUTO_UPDATE', run.call_args_list[0].kwargs['env'])
        self.assertIn('--download-db-only', run.call_args_list[1].args[0])
        self.assertIn('--config', run.call_args_list[1].args[0])
        self.assertIn('using the cached database', ' '.join(logs.output))

    def test_enforcement_rejects_failed_update_with_usable_grype_cache(self):
        self.config.enforce_release_policy = True
        self.config.require_fresh_databases = True
        with (
            patch.dict(os.environ, {'GRYPE_DB_AUTO_UPDATE': 'true'}),
            patch.object(scan.subprocess, 'run', side_effect=OSError('offline')),
            patch.object(scan, 'scanner_database_dates') as cached,
            self.assertRaisesRegex(OSError, 'offline'),
        ):
            scan._prepare_vulnerability_databases(self.config)
        cached.assert_not_called()

    def test_enforcement_validates_real_database_timestamp_formats(self):
        recent = datetime.now(timezone.utc) - timedelta(minutes=1)
        fresh = {
            'grype': recent.isoformat().replace('+00:00', 'Z'),
            'trivy': recent.strftime('%Y-%m-%d %H:%M:%S.%f +0000 UTC'),
        }
        scan._require_fresh_databases(fresh)
        old = (recent - timedelta(days=3)).isoformat()
        for scanner in fresh:
            with (
                self.subTest(scanner=scanner),
                self.assertRaisesRegex(
                    scan.DataValidationError, f'{scanner}.*48 hours'
                ),
            ):
                scan._require_fresh_databases({**fresh, scanner: old})
        with self.assertRaisesRegex(scan.DataValidationError, 'known trivy'):
            scan._require_fresh_databases({**fresh, 'trivy': 'Unknown'})

    def test_enforcement_rejects_stale_checkpoint_before_scanning(self):
        config = self.config
        config.enforce_release_policy = True
        config.require_fresh_databases = True
        config.resume = True
        config.resume_identity = scan._scan_identity(config, ['image'], {'grype': '1'})
        Path(config.progress_file).touch()
        old = datetime.now(timezone.utc) - timedelta(days=3)
        with (
            patch.object(scan, '_prepare_vulnerability_databases') as refresh,
            patch.object(scan, '_initialize_scan') as initialize,
            patch.object(
                scan, 'scanner_database_dates', return_value={'grype': old.isoformat()}
            ),
            self.assertRaisesRegex(scan.DataValidationError, 'grype.*48 hours'),
        ):
            scan.run_scan(config, ['image'], scan.ScanStats())
        refresh.assert_not_called()
        initialize.assert_not_called()

    def test_report_policy_also_rejects_stale_database_before_scanning(self):
        args = scan._build_parser().parse_args(
            [
                '--output-dir',
                str(self.root / 'report-policy'),
                '--processes',
                '1',
                '--release-policy',
                'report',
            ]
        )
        config = scan.ScanConfig(args)
        config.resume_identity = scan._scan_identity(config, ['image'], {'grype': '1'})
        old = datetime.now(timezone.utc) - timedelta(days=3)
        with (
            patch.object(scan, '_prepare_vulnerability_databases'),
            patch.object(
                scan, 'scanner_database_dates', return_value={'grype': old.isoformat()}
            ),
            patch.object(scan, '_initialize_scan') as initialize,
            self.assertRaisesRegex(scan.DataValidationError, 'grype.*48 hours'),
        ):
            scan.run_scan(config, ['image'], scan.ScanStats())
        self.assertTrue(config.require_fresh_databases)
        self.assertFalse(config.enforce_release_policy)
        initialize.assert_not_called()

    def test_fresh_scan_rejects_unknown_database_provenance_before_scanning(self):
        config = self.config
        config.resume_identity = scan._scan_identity(config, ['image'], {'grype': '1'})
        with (
            patch.object(scan, '_prepare_vulnerability_databases') as prepare,
            patch.object(
                scan, 'scanner_database_dates', return_value={'grype': 'Unknown'}
            ),
            patch.object(scan, '_initialize_scan') as initialize,
            self.assertRaisesRegex(
                scan.DataValidationError, 'database provenance is unavailable'
            ),
        ):
            scan.run_scan(config, ['image'], scan.ScanStats())
        prepare.assert_called_once_with(config)
        initialize.assert_not_called()

    def test_database_refresh_stops_if_update_and_cache_are_unavailable(self):
        with (
            patch.dict(os.environ, {'GRYPE_DB_AUTO_UPDATE': 'true'}),
            patch.object(scan.subprocess, 'run', side_effect=OSError('offline')) as run,
            patch.object(
                scan, 'scanner_database_dates', return_value={'grype': 'Unknown'}
            ),
            self.assertRaisesRegex(OSError, 'offline'),
        ):
            scan._prepare_vulnerability_databases(self.config)
        self.assertEqual(run.call_count, 1)

    def test_idle_worker_deadline_survives_transient_wait_but_bounds_a_stall(self):
        results = Mock()
        results.next.side_effect = [scan.WorkerWaitTimeout(), {'image': 'image'}]
        with patch.object(scan.time, 'monotonic', side_effect=[0.0, 1.0, 2.0]):
            self.assertEqual(
                list(scan._worker_results(results, 1, 10)), [{'image': 'image'}]
            )
        results.next.side_effect = scan.WorkerWaitTimeout()
        with (
            patch.object(scan.time, 'monotonic', side_effect=[0.0, 11.0]),
            self.assertRaisesRegex(scan.VulnerabilityScannerError, 'stopped producing'),
        ):
            list(scan._worker_results(results, 1, 10))

    def test_sbom_generation_publishes_valid_documents_and_preserves_them_on_failure(
        self,
    ):
        for scanner, document, malformed in (
            ('grype', {'artifacts': []}, {'artifacts': None}),
            (
                'trivy',
                {'bomFormat': 'CycloneDX', 'components': []},
                {'bomFormat': 'CycloneDX', 'components': {}},
            ),
        ):
            with (
                self.subTest(scanner=scanner),
                patch.dict(os.environ, {'SCAN_OUTPUT_DIR': str(self.root)}),
            ):

                def generate(payload):
                    return lambda *args, stdout, **kwargs: stdout.write(payload)

                with patch.object(
                    scan.subprocess, 'run', side_effect=generate(json.dumps(document))
                ):
                    path, parsed = scan._generate_sbom(
                        'image', 'squashed', 'syft-json', 30, scanner=scanner
                    )
                self.assertEqual(parsed, document)
                for failure in [
                    generate(json.dumps(malformed)),
                    generate('invalid json'),
                    subprocess.CalledProcessError(2, scanner, stderr='command failed'),
                ]:
                    with (
                        patch.object(scan.subprocess, 'run', side_effect=failure),
                        self.assertRaises(scan.SBOMGenerationError),
                    ):
                        scan._generate_sbom(
                            'image', 'squashed', 'syft-json', 30, scanner=scanner
                        )
                    self.assertEqual(json.loads(Path(path).read_text()), document)

    def test_scanner_failures_have_scanner_context_and_trivy_warnings_are_visible(self):
        for scanner in ('grype', 'trivy'):
            with (
                self.subTest(scanner=scanner),
                patch.object(
                    scan.subprocess,
                    'run',
                    side_effect=subprocess.CalledProcessError(
                        1, scanner, stderr='unreadable SBOM'
                    ),
                ),
                self.assertRaisesRegex(
                    scan.VulnerabilityScannerError, f'{scanner} failed: unreadable SBOM'
                ),
            ):
                scan._scan_sbom('inventory', 10, scanner=scanner)
            with (
                self.subTest(scanner=scanner),
                patch.object(
                    scan.subprocess,
                    'run',
                    return_value=subprocess.CompletedProcess([], 0, 'invalid', ''),
                ),
                self.assertRaisesRegex(
                    scan.DataValidationError, f'Could not parse {scanner} output'
                ),
            ):
                scan._scan_sbom('inventory', 10, scanner=scanner)
        response = subprocess.CompletedProcess(
            [], 0, '{"Results": []}', 'date\tINFO\ta\ndate\tWARN\tadvisory feed stale'
        )
        with (
            patch.object(scan.subprocess, 'run', return_value=response),
            self.assertLogs(sbom.logger, level='WARNING') as logs,
        ):
            self.assertEqual(
                scan._scan_sbom('inventory', 10, scanner='trivy'), {'Results': []}
            )
        self.assertIn('Trivy: advisory feed stale', ' '.join(logs.output))

    def test_process_image_retries_a_timeout_and_reports_exhaustion(self):
        timeout = subprocess.TimeoutExpired(['grype', 'sbom'], 10)
        with (
            patch.dict(os.environ, {'SCAN_MAX_RETRIES': '2', 'SCAN_TIMEOUT': '10'}),
            patch.object(
                scan,
                '_scan_image_findings',
                side_effect=[timeout, (['inventory.json'], {})],
            ) as scanner,
        ):
            result = scan.process_image('image', persist_results=False)
            self.assertTrue(result['success'])
            self.assertEqual(result['sbom_files'], ['inventory.json'])
            self.assertEqual(scanner.call_count, 2)
        with (
            patch.dict(os.environ, {'SCAN_MAX_RETRIES': '2', 'SCAN_TIMEOUT': '10'}),
            patch.object(scan, '_scan_image_findings', side_effect=timeout),
        ):
            failure = scan.process_image('image', persist_results=False)
        self.assertEqual(
            failure,
            {
                'image': 'image',
                'success': False,
                'error': 'grype timed out after 10 seconds',
            },
        )

    def test_database_change_prevents_publication_and_keeps_checkpoint(self):
        config = self.config
        config.resume_identity = scan._scan_identity(config, ['image'], {'grype': '1'})
        config.resume_identity['database_dates'] = {'grype': 'earlier'}
        scan.save_progress(config, [], None)
        policy = Mock()
        with (
            patch.object(scan, 'run_scan', return_value=True),
            patch.object(
                scan, 'scanner_database_dates', return_value={'grype': 'later'}
            ),
            self.assertRaisesRegex(scan.DataValidationError, 'changed during the run'),
        ):
            scan._scan_and_report(config, ['image'], {'grype': '1'}, policy)
        self.assertTrue(Path(config.progress_file).exists())
        self.assertFalse(Path(config.excel_results_file).exists())
        policy.assess.assert_not_called()
        policy.publish.assert_not_called()

    def test_partial_report_is_readable_and_policy_stays_unpublished(self):
        from openpyxl import load_workbook

        config = self.config
        scan._initialize_scan(config, ['image'], scan.ScanStats())
        policy = Mock()
        with (
            patch.object(scan, 'run_scan', return_value=False),
            patch.object(scan, 'scanner_database_dates', return_value={}),
        ):
            self.assertEqual(scan._scan_and_report(config, ['image'], {}, policy), 1)
        book = load_workbook(config.excel_results_file, read_only=True)
        self.addCleanup(book.close)
        self.assertEqual(book.active.title, 'Summary')
        self.assertEqual(
            dict(book.active.values)['Scan outcome'], 'Incomplete — partial results'
        )
        self.assertTrue(Path(config.progress_file).exists())
        policy.publish.assert_not_called()

    def test_invalid_scan_settings_are_rejected_before_starting_scanners(self):
        for args, error in (
            (['--processes', '0'], 'Processes'),
            (['--recent-cve-days', '-1'], 'Recent CVE days'),
            (['--max-retries', '0'], 'Max retries'),
            (['--timeout', '0'], 'Timeout'),
            (['--cache-expiry-hours', '0'], 'Cache expiry'),
            (['--consolidate-cves'], 'per-package filtering'),
            (['--baseline', 'baseline.json'], 'require --release-policy'),
            (['--scanner', 'grype', '--release-policy', 'report'], 'combined scanner'),
            (
                ['--release-policy', 'enforce', '--skip-vendor-review'],
                'needs --verified-fixes',
            ),
        ):
            with self.subTest(args=args), self.assertRaisesRegex(ValueError, error):
                scan._run_cli(scan._build_parser().parse_args(args))

    def test_resume_requires_a_pinned_reference_and_existing_checkpoint(self):
        image_list = self.root / 'images.txt'
        args = scan._build_parser().parse_args(
            [
                '--resume',
                '--output-dir',
                str(self.root),
                '--image-list',
                str(image_list),
            ]
        )
        for image, error in (
            ('registry.example/a:latest', 'digest-pinned'),
            ('registry.example/a@sha256:' + 'a' * 64, 'No progress checkpoint'),
        ):
            with self.subTest(image=image):
                image_list.write_text(image)
                with self.assertRaisesRegex(scan.DataValidationError, error):
                    scan._run_cli(args)
        self.assertFalse(Path(self.config.scan_results_file).exists())

    def test_unreadable_progress_never_truncates_the_report(self):
        config = self.config
        config.resume = True
        scan.initialize_csv_file(config)
        report = Path(config.scan_results_file)
        original = report.read_bytes()
        for state, error in (
            ([], 'Invalid progress'),
            ({'scanner': 'both', 'completed': [42]}, 'completed image list'),
            ({'scanner': 'both', 'completed': [], 'csv_size': False}, 'CSV size'),
            (
                {'scanner': 'both', 'completed': ['other'], 'csv_size': 1},
                'outside the current image list',
            ),
            (
                {'scanner': 'both', 'completed': [], 'csv_size': len(original) + 1},
                'shorter than the saved checkpoint',
            ),
        ):
            with self.subTest(state=state):
                Path(config.progress_file).write_text(json.dumps(state))
                with self.assertRaisesRegex(scan.DataValidationError, error):
                    scan._initialize_scan(config, ['image'], scan.ScanStats())
                self.assertEqual(report.read_bytes(), original)
