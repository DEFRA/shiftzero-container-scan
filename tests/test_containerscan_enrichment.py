"""Offline checks for optional advisory services and their cached evidence."""

import os
import sqlite3
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import requests

import containerscan_enrichment as enrichment


class NVDCacheTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.library = Mock()
        self.library_patch = patch.object(enrichment, 'nvdlib', self.library)
        self.library_patch.start()
        self.addCleanup(self.library_patch.stop)
        self.temp_patch = patch.object(
            enrichment.tempfile, 'gettempdir', return_value=directory.name
        )
        self.temp_patch.start()
        self.addCleanup(self.temp_patch.stop)
        self.client = enrichment.NVDClient('test-key', cache_expiry_hours=1)
        self.addCleanup(self.client.close)
        self.client.rate_limiter = Mock()

    def test_cache_is_private_regular_and_owner_only(self):
        path = Path(self.client.cache_db_path)
        directory = path.parent.stat()
        database = path.stat()
        self.assertEqual(stat.S_IMODE(directory.st_mode), 0o700)
        self.assertTrue(stat.S_ISREG(database.st_mode))
        self.assertEqual(stat.S_IMODE(database.st_mode), 0o600)
        self.assertEqual(database.st_nlink, 1)
        if hasattr(os, 'getuid'):
            self.assertEqual(database.st_uid, os.getuid())

    def test_cached_lookup_avoids_service_and_expired_entry_refreshes(self):
        identifier = 'CVE-2026-1000'
        cached = {'id': identifier, 'published': '2026-01-01'}
        with patch.object(enrichment.time, 'time', return_value=10000):
            self.client._cache_cve(identifier, cached)
        with patch.object(enrichment.time, 'time', return_value=10001):
            self.assertEqual(self.client.get_cve_details(identifier), cached)
        self.library.searchCVE.assert_not_called()
        self.client.rate_limiter.wait_if_needed.assert_not_called()

        self.library.searchCVE.return_value = [
            SimpleNamespace(id=identifier, published='2026-02-02')
        ]
        with patch.object(enrichment.time, 'time', return_value=13601):
            refreshed = self.client.get_cve_details(identifier)
            self.assertEqual(self.client._get_cached_cve(identifier), refreshed)
        self.assertEqual(refreshed['published'], '2026-02-02')
        self.library.searchCVE.assert_called_once_with(cveId=identifier, key='test-key')

    def test_corrupt_or_incomplete_cache_entries_are_ignored(self):
        for data in ('invalid json', '[]', '{"id": "CVE-2026-1000"}'):
            with self.subTest(data=data):
                with self.client._cache_connection() as connection:
                    connection.execute(
                        'INSERT OR REPLACE INTO cve_cache VALUES (?, ?, ?)',
                        ('CVE-2026-1000', data, 10000),
                    )
                with patch.object(enrichment.time, 'time', return_value=10001):
                    self.assertIsNone(self.client._get_cached_cve('CVE-2026-1000'))

    def test_future_wrong_id_and_empty_published_entries_are_ignored(self):
        entries = (
            ({'id': 'CVE-2026-1000', 'published': '2026-01-01'}, 10002),
            ({'id': 'CVE-2026-9999', 'published': '2026-01-01'}, 9999),
            ({'id': 'CVE-2026-1000', 'published': '  '}, 9999),
        )
        for data, timestamp in entries:
            with self.subTest(data=data, timestamp=timestamp):
                with self.client._cache_connection() as connection:
                    connection.execute(
                        'INSERT OR REPLACE INTO cve_cache VALUES (?, ?, ?)',
                        ('CVE-2026-1000', enrichment.json.dumps(data), timestamp),
                    )
                with patch.object(enrichment.time, 'time', return_value=10000):
                    self.assertIsNone(self.client._get_cached_cve('CVE-2026-1000'))

    def test_symlink_replacement_is_ignored_and_live_lookup_continues(self):
        cache = Path(self.client.cache_db_path)
        replacement = self.directory / 'replacement.db'
        replacement.touch()
        cache.unlink()
        cache.symlink_to(replacement)
        self.library.searchCVE.return_value = [
            SimpleNamespace(id='CVE-2026-1000', published='2026-01-01')
        ]
        details = self.client.get_cve_details('CVE-2026-1000')
        self.assertEqual(details['id'], 'CVE-2026-1000')
        self.library.searchCVE.assert_called_once()

    def test_cache_failures_leave_live_lookup_available(self):
        self.client.cache_db_path = str(self.directory / 'missing/cache.db')
        self.library.searchCVE.return_value = [
            SimpleNamespace(id='CVE-2026-1000', published='2026-01-01')
        ]
        details = self.client.get_cve_details('CVE-2026-1000')
        self.assertEqual(details['id'], 'CVE-2026-1000')
        self.library.searchCVE.assert_called_once()

    def test_disabled_cache_and_nonserializable_values_are_safe(self):
        self.client._cache_cve('CVE-2026-1000', {'published': object()})
        self.assertIsNone(self.client._get_cached_cve('CVE-2026-1000'))
        self.client.cache_db_path = None
        self.client._cache_cve('CVE-2026-1000', {'published': '2026-01-01'})
        self.assertIsNone(self.client._get_cached_cve('CVE-2026-1000'))
        with (
            self.assertRaises(sqlite3.OperationalError),
            self.client._cache_connection(),
        ):
            pass

    def test_unavailable_cache_at_startup_disables_cache(self):
        with patch.object(
            enrichment.NVDClient, '_init_cache', side_effect=sqlite3.OperationalError
        ):
            client = enrichment.NVDClient('test-key')
        self.assertIsNone(client.cache_db_path)

    def test_service_empty_response_and_exception_preserve_absence(self):
        self.library.searchCVE.return_value = []
        self.assertIsNone(self.client.get_cve_details('CVE-2026-1000'))
        self.library.searchCVE.side_effect = RuntimeError('service unavailable')
        self.assertIsNone(self.client.get_cve_details('CVE-2026-1001'))

    def test_missing_library_has_clear_error(self):
        with (
            patch.object(enrichment, 'nvdlib', None),
            self.assertRaisesRegex(ImportError, 'nvdlib'),
        ):
            enrichment.NVDClient()

    def test_conversion_prefers_english_and_latest_available_cvss(self):
        cve = SimpleNamespace(
            id='CVE-2026-1000',
            published=None,
            descriptions=[
                {'lang': 'fr', 'value': 'French description'},
                SimpleNamespace(lang='en', value=' English description '),
            ],
            url='https://example.org/advisory',
            references=[
                {'url': 'https://example.org/advisory'},
                SimpleNamespace(url='https://example.org/details'),
                {},
            ],
            v40score=9.1,
            v40exploitability=None,
            v40impactScore=4.2,
            v31score=7.5,
        )
        converted = self.client._convert_cve_to_dict(cve)
        self.assertEqual(converted['published'], '')
        self.assertEqual(
            converted['descriptions'], [{'lang': 'en', 'value': 'English description'}]
        )
        self.assertEqual(len(converted['references']), 2)
        self.assertEqual(set(converted['metrics']), {'cvssMetricV40'})
        self.assertEqual(
            converted['metrics']['cvssMetricV40'][0]['cvssData']['baseScore'], 9.1
        )

    def test_description_falls_back_to_legacy_field_then_identifier(self):
        cve = SimpleNamespace(id='CVE-2026-1000', description=' Legacy description ')
        self.assertEqual(self.client._extract_description(cve), 'Legacy description')
        del cve.description
        self.assertIn('CVE-2026-1000', self.client._extract_description(cve))


class AdvisoryEnrichmentTests(unittest.TestCase):
    def setUp(self):
        self.environment = patch.dict(os.environ, {'DISABLE_NVD': 'false'})
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.nvd = Mock()
        self.osv = Mock()
        self.enricher = enrichment.VulnerabilityEnricher(self.nvd, self.osv, True)

    def test_nvd_evidence_prevents_fallback_and_preserves_input(self):
        original = {'id': 'CVE-2026-1000', 'description': 'Scanner description'}
        self.nvd.get_cve_details.return_value = {
            'id': original['id'],
            'published': '2026-01-01',
            'descriptions': [{'lang': 'en', 'value': 'Vendor description'}],
            'metrics': {'cvssMetricV31': [{'cvssData': {'baseScore': '9.8'}}]},
        }
        result, source = self.enricher.enrich_vulnerability(original)
        self.assertEqual(source, 'nvd')
        self.assertEqual(result['description'], 'Vendor description')
        self.assertEqual(result['cvss_base_score'], 9.8)
        self.assertEqual(original['description'], 'Scanner description')
        self.osv.get_osv_data.assert_not_called()

    def test_failed_nvd_uses_osv_details_and_reference_urls(self):
        self.nvd.get_cve_details.return_value = None
        self.osv.get_osv_data.return_value = {
            'id': 'CVE-2026-1000',
            'summary': '',
            'details': ' OSV description ',
            'references': [
                {'url': 'https://example.org/advisory'},
                'invalid reference',
                {'url': None},
            ],
        }
        result, source = self.enricher.enrich_vulnerability({'id': 'CVE-2026-1000'})
        self.assertEqual(source, 'osv')
        self.assertEqual(result['description'], 'OSV description')
        self.assertEqual(result['urls'], ['https://example.org/advisory'])

    def test_ghsa_uses_unique_cve_aliases_only_for_scores(self):
        self.osv.get_osv_data.return_value = {
            'id': 'GHSA-aaaa-bbbb-cccc',
            'summary': 'OSV description',
            'aliases': ['OTHER-1', 'CVE-2026-1000', 'CVE-2026-1000', None],
            'database_specific': {'cve_ids': ['CVE-2026-1001']},
        }
        self.nvd.get_cve_details.side_effect = [
            None,
            {
                'id': 'CVE-2026-1001',
                'descriptions': [{'lang': 'en', 'value': 'NVD description'}],
                'metrics': {'cvssMetricV2': [{'cvssData': {'baseScore': 5.0}}]},
            },
        ]
        result, source = self.enricher.enrich_vulnerability(
            {'id': 'GHSA-aaaa-bbbb-cccc'}
        )
        self.assertEqual(source, 'osv+nvd')
        self.assertEqual(result['description'], 'OSV description')
        self.assertEqual(result['cvss_base_score'], 5.0)
        self.assertEqual(
            [call.args[0] for call in self.nvd.get_cve_details.call_args_list],
            ['CVE-2026-1000', 'CVE-2026-1001'],
        )

    def test_ghsa_without_available_alias_keeps_osv_evidence(self):
        self.osv.get_osv_data.return_value = {
            'id': 'GHSA-aaaa-bbbb-cccc',
            'aliases': ['CVE-2026-1000'],
            'database_specific': 'invalid',
        }
        self.nvd.get_cve_details.return_value = None
        result, source = self.enricher.enrich_vulnerability(
            {'id': 'GHSA-aaaa-bbbb-cccc'}
        )
        self.assertEqual(source, 'osv')
        self.assertIn('GHSA-aaaa-bbbb-cccc', result['description'])

    def test_disabled_nvd_does_not_request_alias_scores(self):
        self.osv.get_osv_data.return_value = {
            'id': 'GHSA-aaaa-bbbb-cccc',
            'database_specific': {'description': ' Database description '},
        }
        with patch.dict(os.environ, {'DISABLE_NVD': 'true'}):
            result, source = self.enricher.enrich_vulnerability(
                {'id': 'GHSA-aaaa-bbbb-cccc'}
            )
        self.assertEqual(source, 'osv')
        self.assertEqual(result['description'], 'Database description')
        self.nvd.get_cve_details.assert_not_called()

    def test_disabled_or_unavailable_fallback_preserves_scanner_data(self):
        original = {'id': 'CVE-2026-1000', 'description': 'Scanner description'}
        self.nvd.get_cve_details.return_value = None
        for fallback_enabled, fallback in ((False, self.osv), (True, None)):
            with self.subTest(fallback_enabled=fallback_enabled, fallback=fallback):
                service = enrichment.VulnerabilityEnricher(
                    self.nvd, fallback, fallback_enabled
                )
                self.assertEqual(
                    service.enrich_vulnerability(original), (original, 'grype')
                )
        self.osv.get_osv_data.return_value = None
        self.assertEqual(
            self.enricher.enrich_vulnerability(original), (original, 'grype')
        )
        self.assertEqual(
            self.enricher.enrich_vulnerability({'id': 'OTHER-1'}),
            ({'id': 'OTHER-1'}, 'grype'),
        )

    def test_numeric_score_rejects_invalid_and_nonfinite_values(self):
        for value in (None, True, 'invalid', float('nan'), float('inf'), {}):
            with self.subTest(value=value):
                self.assertIsNone(enrichment._numeric_score(value))
        self.assertEqual(enrichment._numeric_score('0'), 0)
        self.assertEqual(enrichment._numeric_score('9.8'), 9.8)

    def test_missing_and_nonenglish_descriptions_retain_useful_fallback(self):
        self.assertIsNone(enrichment._select_description('invalid'))
        self.assertIsNone(enrichment._select_description([{}, {'value': ' '}]))
        self.assertEqual(
            enrichment._select_description([{'lang': 'fr', 'value': 'French'}]),
            'French',
        )
        self.assertEqual(enrichment._reference_urls({}), [])
        evidence = self.enricher._extract_nvd_data({'id': 'CVE-2026-1000'})
        self.assertIn('CVE-2026-1000', evidence['description'])
        self.assertNotIn('description', self.enricher._extract_nvd_data({}))


class FallbackSessionTests(unittest.TestCase):
    def test_osv_session_configures_retries_and_handles_http_failures(self):
        fallback = enrichment.FallbackSources()
        self.addCleanup(fallback.session.close)
        fallback.rate_limiter = Mock()
        adapter = fallback.session.get_adapter('https://')
        self.assertEqual(adapter.max_retries.total, 3)
        self.assertIn(429, adapter.max_retries.status_forcelist)
        with patch.object(fallback.session, 'get') as request:
            request.return_value.status_code = 200
            request.return_value.json.return_value = {'id': 'CVE-2026-1000'}
            self.assertEqual(
                fallback.get_osv_data('CVE-2026-1000'), {'id': 'CVE-2026-1000'}
            )
            request.assert_called_with(
                'https://api.osv.dev/v1/vulns/CVE-2026-1000', timeout=30
            )
            request.return_value.status_code = 404
            self.assertIsNone(fallback.get_osv_data('CVE-2026-1000'))
            request.side_effect = requests.Timeout('offline')
            self.assertIsNone(fallback.get_osv_data('CVE-2026-1000'))

    def test_global_services_reuse_and_cleanup_the_owned_session(self):
        fallback = Mock()
        with (
            patch.dict(os.environ, {'ENABLE_FALLBACK': 'true', 'DISABLE_NVD': 'true'}),
            patch.object(enrichment, '_global_enricher', None),
            patch.object(enrichment, 'FallbackSources', return_value=fallback),
            patch.object(enrichment, 'NVDClient') as client,
        ):
            first = enrichment.get_global_enricher()
            self.assertIs(first, enrichment.get_global_enricher())
            client.assert_not_called()
            enrichment.cleanup_global_enricher()
            fallback.session.close.assert_called_once()
            self.assertIsNone(enrichment._global_enricher)

    def test_global_cleanup_removes_private_nvd_cache(self):
        client = Mock()
        service = enrichment.VulnerabilityEnricher(client, None)
        with patch.object(enrichment, '_global_enricher', service):
            enrichment.cleanup_global_enricher()
        client.close.assert_called_once()

    def test_global_service_initialization_failure_retains_scanner_enrichment(self):
        with (
            patch.dict(
                os.environ,
                {
                    'ENABLE_FALLBACK': 'true',
                    'DISABLE_NVD': 'false',
                    'NVD_API_KEY': 'test-key',
                },
            ),
            patch.object(enrichment, '_global_enricher', None),
            patch.object(enrichment, 'NVDClient', side_effect=OSError('unavailable')),
            patch.object(
                enrichment, 'FallbackSources', side_effect=OSError('unavailable')
            ),
        ):
            service = enrichment.get_global_enricher()
            self.assertIsNone(service.nvd_client)
            self.assertIsNone(service.fallback_sources)
            self.assertEqual(
                service.enrich_vulnerability({'id': 'CVE-2026-1000'}),
                ({'id': 'CVE-2026-1000'}, 'grype'),
            )

    def test_session_close_failure_still_clears_global_reference(self):
        fallback = Mock()
        fallback.session.close.side_effect = requests.RequestException('closed')
        service = enrichment.VulnerabilityEnricher(None, fallback)
        with patch.object(enrichment, '_global_enricher', service):
            enrichment.cleanup_global_enricher()
            self.assertIsNone(enrichment._global_enricher)


class RateLimiterTests(unittest.TestCase):
    def test_waits_until_oldest_request_leaves_sliding_window(self):
        limiter = enrichment.RateLimiter(max_requests=1, time_window=30)
        with (
            patch.object(enrichment.time, 'monotonic', side_effect=[100, 110, 130]),
            patch.object(enrichment.time, 'sleep') as sleep,
        ):
            limiter.wait_if_needed()
            sleep.assert_not_called()
            limiter.wait_if_needed()
        sleep.assert_called_once_with(20)
        self.assertEqual(list(limiter._requests), [130])
