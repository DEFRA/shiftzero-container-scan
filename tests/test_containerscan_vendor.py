import unittest
from unittest.mock import MagicMock, patch

import containerscan_vendor as vendor
from containerscan_vendor import VendorReview, attach_debian_context

CVE = 'CVE-2026-1000'
FIX = '1:1.2-1+deb13u1'


class VendorReviewTests(unittest.TestCase):
    def finding(self, *, release='trixie', installed='1:1.2-1~rc1', source='curl'):
        package = {
            'type': 'deb',
            'name': 'libcurl-demo',
            'version': installed + '+b1',
            'vulns': {CVE: {'review': 'Severity differs'}},
        }
        findings = {'package': package}
        attach_debian_context(
            findings,
            {
                'distro': {'id': 'debian', 'versionCodename': release},
                'artifacts': [
                    {
                        **package,
                        'metadata': {'source': source, 'sourceVersion': installed},
                    }
                ],
            },
        )
        return findings, package['vulns'][CVE]

    def feeds(self, *, urgency='not yet assigned'):
        return (
            {
                'curl': {
                    CVE: {
                        'releases': {
                            'trixie': {
                                'status': 'resolved',
                                'fixed_version': FIX,
                                'urgency': urgency,
                            },
                            'bookworm': {'status': 'open', 'fixed_version': '0'},
                        }
                    }
                }
            },
            [{'aliases': [CVE], 'database_specific': {'severity': 'Low'}}],
        )

    def test_uses_exact_release_and_source_version_and_caches_feeds(self):
        trixie, affected = self.finding()
        bookworm, unaffected = self.finding(release='bookworm')
        upgraded, fixed = self.finding(installed=FIX)
        with patch('containerscan_vendor._load_feed', side_effect=self.feeds()) as feed:
            reviewer = VendorReview()
            for findings in (trixie, bookworm, upgraded):
                reviewer.add_evidence(findings)
        self.assertEqual(feed.call_count, 2)
        self.assertRegex(
            reviewer.feed_checks['Debian tracker'], r'sha256=[0-9a-f]{64}$'
        )
        self.assertEqual(affected['vendor']['fixed_version'], FIX)
        self.assertEqual(affected['vendor']['severity'], 'Low')
        self.assertEqual(affected['vendor']['status'], 'Fix available')
        self.assertEqual(
            affected['vendor']['severity_url'], f'https://curl.se/docs/{CVE}.html'
        )
        self.assertTrue(affected['vendor']['advisory_url'].endswith(CVE))
        self.assertEqual(unaffected['vendor']['status'], 'Not affected')
        self.assertEqual(unaffected['vendor']['fixed_version'], '')
        self.assertEqual(fixed['vendor']['status'], 'Already fixed')
        self.assertEqual(fixed['vendor']['fixed_version'], '')

    def test_keeps_both_sources_when_severities_conflict(self):
        findings, finding = self.finding()
        with patch(
            'containerscan_vendor._load_feed', side_effect=self.feeds(urgency='high')
        ):
            VendorReview().add_evidence(findings)
        self.assertEqual(finding['vendor']['severity'], 'Conflicting')
        self.assertIn('security-tracker.debian.org', finding['vendor']['severity_url'])
        self.assertIn('curl.se', finding['vendor']['severity_url'])
        self.assertIn('Vendor severities differ', finding['review'])

    def test_unavailable_feed_leaves_unknown_evidence_and_skip_avoids_lookup(self):
        findings, finding = self.finding(source='demo')
        with patch('containerscan_vendor._load_feed', return_value=None) as feed:
            VendorReview(enabled=False).add_evidence(findings)
            self.assertEqual(finding['vendor']['status'], 'Review disabled')
            feed.assert_not_called()
            VendorReview().add_evidence(findings)
        self.assertEqual(finding['vendor']['status'], 'Debian feed unavailable')
        self.assertEqual(finding['vendor']['fixed_version'], '')
        self.assertEqual(finding['vendor']['severity'], '')
        self.assertIn('Vendor severity unavailable', finding['review'])

    def test_unavailable_curl_feed_preserves_debian_fix_and_requires_review(self):
        findings, finding = self.finding()
        debian, _ = self.feeds(urgency='high')
        with patch('containerscan_vendor._load_feed', side_effect=[debian, None]):
            reviewer = VendorReview()
            reviewer.add_evidence(findings)

        self.assertEqual(finding['vendor']['status'], 'Fix available')
        self.assertEqual(finding['vendor']['severity'], 'High')
        self.assertIn(vendor.CURL_FEED_UNAVAILABLE, finding['review'])
        self.assertTrue(
            reviewer.feed_checks['curl advisories'].startswith('unavailable at ')
        )


class VendorFeedTests(unittest.TestCase):
    def response(self, *chunks):
        response = MagicMock()
        response.__enter__.return_value = response
        response.iter_content.return_value = iter(chunks)
        return response

    def test_feed_is_read_in_chunks_and_parsed(self):
        response = self.response(b'{"curl": ', b'{"CVE-2026-1000": {}}}')
        with patch('containerscan_vendor.requests.get', return_value=response) as get:
            data = vendor._load_feed('https://example.org/feed.json', dict)
        self.assertEqual(data, {'curl': {'CVE-2026-1000': {}}})
        self.assertTrue(get.call_args.kwargs['stream'])

    def test_oversized_feed_stops_reading_at_the_limit(self):
        chunks = iter([b'{', b'x' * 8, b'never read'])
        response = self.response()
        response.iter_content.return_value = chunks
        with (
            patch.object(vendor, '_MAX_VENDOR_FEED_BYTES', 4),
            patch('containerscan_vendor.requests.get', return_value=response),
        ):
            self.assertIsNone(vendor._load_feed('https://example.org/feed.json', dict))
        self.assertEqual(list(chunks), [b'never read'])

    def test_unexpected_or_malformed_feed_data_fails_closed(self):
        for body in (b'[]', b'{not-json'):
            with (
                self.subTest(body=body),
                patch(
                    'containerscan_vendor.requests.get',
                    return_value=self.response(body),
                ),
            ):
                self.assertIsNone(
                    vendor._load_feed('https://example.org/feed.json', dict)
                )
