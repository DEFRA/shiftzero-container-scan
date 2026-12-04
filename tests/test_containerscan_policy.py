import base64
import csv
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import containerscan as scan
import containerscan_policy as policy
from containerscan_policy import PolicyInputs, ReleasePolicy, ReleasePolicyError

REPOSITORY = 'registry.example.com/team/app'
BASELINE = f"{REPOSITORY}@sha256:{'a' * 64}"
CANDIDATE = f"{REPOSITORY}@sha256:{'b' * 64}"


class ReleasePolicyTests(unittest.TestCase):
    def prepare(self, mode, images, output, baseline, fixes):
        secure = {
            'baseline': baseline,
            'verified_fixes': fixes,
            'allowed_registries': ('registry.example.com',),
        }
        if mode == 'enforce':
            secure.update(
                {
                    'baseline_sha256': (
                        hashlib.sha256(baseline.read_bytes()).hexdigest()
                        if baseline is not None and baseline.is_file()
                        else None
                    ),
                    'verified_fixes_sha256': (
                        hashlib.sha256(fixes.read_bytes()).hexdigest()
                        if fixes is not None and fixes.is_file()
                        else None
                    ),
                }
            )
        return ReleasePolicy.prepare(mode, images, output, PolicyInputs(**secure))

    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.directory = Path(workspace.name)
        self.baseline_dir = self.directory / 'baseline'
        self.baseline_dir.mkdir()
        self.baseline = self.baseline_dir / 'release-baseline.json'
        report = self.baseline_dir / 'scan_results.csv'
        self.write_findings(
            report,
            BASELINE,
            [
                {'id': 'CVE-2026-1000', 'severity': 'High', 'version': '1.0'},
                {'id': 'GHSA-aaaa-bbbb-cccc', 'severity': 'High', 'version': '1.0'},
            ],
        )
        self.prepare('report', [BASELINE], self.baseline_dir, None, None).evaluate(
            report
        )
        self.fixes = self.directory / 'verified.json'
        self.fixes.write_text(
            json.dumps(
                [
                    {
                        'repository': REPOSITORY,
                        'package_type': 'deb',
                        'package': 'demo',
                        'installed_version': '1.1',
                        'vulnerability_id': 'CVE-2026-1002',
                        'fixed_version': '1.2',
                        'vendor_severity': 'Critical',
                        'advisory_url': 'https://example.org/security/CVE-2026-1002',
                    }
                ]
            )
        )
        self.current = [
            {'id': 'CVE-2026-1000', 'severity': 'Critical', 'version': '1.1'},
            {
                'id': 'CVE-2026-1001',
                'severity': 'Critical',
                'version': '1.1',
                'alias': 'GHSA-aaaa-bbbb-cccc',
            },
            {'id': 'CVE-2026-1002', 'severity': 'Critical', 'version': '1.1'},
            {'id': 'CVE-2026-1003', 'severity': 'Critical', 'version': '1.1'},
            {'id': 'CVE-2026-1004', 'severity': 'High', 'version': '1.1'},
        ]

    def write_findings(self, path, image, findings):
        fields = [
            'Image',
            'Package Type',
            'Package',
            'Version',
            'Vulnerability ID',
            'Severity',
            'Fixed Versions',
            'Grype ID',
            'Trivy ID',
            'Vendor Severity',
            'Vendor Severity URL',
            'Vendor Fixed Version',
            'Vendor Advisory URL',
            'Vendor Status',
            'Review',
        ]
        with path.open('w', newline='', encoding='utf-8') as output:
            writer = csv.DictWriter(output, fieldnames=fields)
            writer.writeheader()
            for entry in findings:
                writer.writerow(
                    {
                        'Image': image,
                        'Package Type': 'deb',
                        'Package': 'demo',
                        'Version': entry['version'],
                        'Vulnerability ID': entry['id'],
                        'Severity': entry['severity'],
                        'Fixed Versions': '1.3',
                        'Grype ID': entry.get('alias', entry['id']),
                        'Trivy ID': entry['id'],
                        **entry.get('vendor', {}),
                        'Review': entry.get('review', ''),
                    }
                )

    def evaluate(self, mode, image=CANDIDATE):
        folder = self.directory / mode
        folder.mkdir()
        report = folder / 'scan_results.csv'
        self.write_findings(report, image, self.current)
        policy = self.prepare(mode, [image], folder, self.baseline, self.fixes)
        policy.mark_started()
        self.assertEqual(
            json.loads((folder / 'release-policy.json').read_text())['decision'],
            'scan_incomplete',
        )
        return policy.evaluate(report)

    def test_report_only_shows_verified_regression_without_blocking(self):
        result = self.evaluate('report')
        self.assertEqual(result['decision'], 'report_only')
        self.assertEqual(
            result['summary'],
            {
                'critical_findings': 4,
                'new_critical_findings': 2,
                'vendor_confirmed_critical_findings': 1,
                'would_block': 1,
                'critical_review_required': 3,
                'vendor_lookup_unavailable': 0,
            },
        )
        findings = {
            entry['vulnerability_id']: entry for entry in result['critical_findings']
        }
        self.assertEqual(
            findings['CVE-2026-1000']['baseline_status'],
            'existing_advisory_changed_package',
        )
        self.assertEqual(
            findings['CVE-2026-1001']['baseline_status'],
            'existing_advisory_changed_package',
        )
        self.assertEqual(
            findings['CVE-2026-1002']['verified_fix']['fixed_version'], '1.2'
        )
        self.assertFalse(findings['CVE-2026-1003']['would_block'])
        self.assertTrue(result['baseline_exported'])

    def test_enforce_fails_only_for_verified_new_critical_findings(self):
        result = self.evaluate('enforce')
        self.assertEqual(result['decision'], 'fail')
        self.assertEqual(result['summary']['would_block'], 1)
        self.assertFalse((self.directory / 'enforce/release-baseline.json').exists())

    def test_unchanged_critical_in_deployed_baseline_does_not_hold_release(self):
        deployed = self.directory / 'deployed'
        deployed.mkdir()
        report = deployed / 'scan_results.csv'
        critical = {'id': 'CVE-2026-1200', 'severity': 'Critical', 'version': '1.1'}
        self.write_findings(report, BASELINE, [critical])
        self.prepare('report', [BASELINE], deployed, None, None).evaluate(report)
        self.baseline = deployed / 'release-baseline.json'
        self.current = [critical]

        result = self.evaluate('enforce')

        self.assertEqual(result['decision'], 'pass')
        (finding,) = result['critical_findings']
        self.assertEqual(finding['baseline_status'], 'existing')
        self.assertFalse(finding['review_required'])
        self.assertEqual(result['summary']['critical_review_required'], 0)

    def test_enforce_clean_scan_passes(self):
        self.current = []
        result = self.evaluate('enforce')
        self.assertEqual(result['decision'], 'pass')
        self.assertEqual(result['summary']['critical_review_required'], 0)

    def test_new_vendor_resolutions_require_review_and_remain_in_evidence(self):
        advisory = 'https://security.example.org/advisory'
        self.current = [
            {
                'id': 'CVE-2026-1101',
                'severity': 'Critical',
                'version': '1.1',
                'vendor': {
                    'Vendor Status': 'Already fixed',
                    'Vendor Severity': 'Critical',
                    'Vendor Severity URL': advisory,
                    'Vendor Advisory URL': advisory,
                },
            },
            {
                'id': 'CVE-2026-1102',
                'severity': 'Critical',
                'version': '1.1',
                'vendor': {
                    'Vendor Status': 'Not affected',
                    'Vendor Advisory URL': advisory,
                },
            },
        ]
        result = self.evaluate('enforce')
        self.assertEqual(result['decision'], 'review_required')
        self.assertEqual(result['summary']['critical_findings'], 2)
        self.assertEqual(result['summary']['critical_review_required'], 2)
        for row in result['critical_findings']:
            self.assertTrue(row['review_required'])
            self.assertFalse(row['would_block'])
            self.assertIsNone(row['verified_fix'])

    def test_incomplete_resolution_and_conflicting_evidence_require_review(self):
        advisory = 'https://security.example.org/advisory'
        vendor = {
            'Vendor Status': 'Not affected',
            'Vendor Severity': 'Low',
            'Vendor Severity URL': advisory,
            'Vendor Advisory URL': advisory,
        }
        cases = [
            {'Vendor Advisory URL': ''},
            {'Vendor Advisory URL': 'https://[malformed'},
            {'Vendor Advisory URL': 'https://security.example.org:bad/advisory'},
            {'Vendor Fixed Version': '1.2'},
            {'Vendor Status': 'Applicability undetermined'},
            {'Vendor Severity': 'Conflicting', 'Vendor Severity URL': ''},
        ]
        self.current = [
            {
                'id': f'CVE-2026-{number}',
                'severity': 'Critical',
                'version': '1.1',
                'vendor': {**vendor, **override},
            }
            for number, override in enumerate(cases, 1101)
        ]
        self.current.append(
            {
                'id': 'CVE-2026-1002',
                'severity': 'Medium',
                'version': '1.1',
                'vendor': vendor,
            }
        )
        result = self.evaluate('enforce')
        self.assertEqual(result['decision'], 'review_required')
        self.assertEqual(
            result['summary']['critical_review_required'], len(self.current)
        )
        self.assertEqual(result['summary']['would_block'], 0)
        self.assertTrue(result['critical_findings'][-1]['vendor_evidence_conflict'])

    def test_baseline_provenance_is_persisted_compared_and_optional(self):
        report = self.baseline_dir / 'scan_results.csv'
        provenance = {
            'containerscan_version': '2.1.0',
            'scope': 'squashed',
            'tool_versions': {'syft': '3.0', 'grype': '1.0', 'trivy': '2.0'},
            'database_dates': {'grype': '2026-11-30', 'trivy': '2026-11-30'},
            'vendor_feed_checks': {'Debian': 'retrieved yesterday'},
        }
        candidate = self.prepare(
            'report', [BASELINE], self.directory, self.baseline, None
        )
        self.assertEqual(
            candidate.assess(report, provenance=provenance).decision[
                'baseline_comparison'
            ]['status'],
            'unavailable',
        )

        deployed = self.prepare('report', [BASELINE], self.baseline_dir, None, None)
        deployed.publish(deployed.assess(report, provenance=provenance))
        self.assertEqual(
            json.loads(self.baseline.read_text())['provenance'], provenance
        )
        candidate = self.prepare(
            'report', [BASELINE], self.directory, self.baseline, None
        )
        self.assertEqual(
            candidate.assess(report, provenance=provenance).decision[
                'baseline_comparison'
            ]['status'],
            'match',
        )
        changed = {
            **provenance,
            'scope': 'all-layers',
            'vendor_feed_checks': {'Debian': 'retrieved today'},
        }
        decision = candidate.assess(report, provenance=changed).decision
        self.assertEqual(
            decision['baseline_comparison'],
            {'status': 'different', 'differences': ['Syft scan scope']},
        )
        self.assertEqual(decision['baseline_provenance'], provenance)
        incomplete = {
            **provenance,
            'tool_versions': {'grype': '1.1', 'trivy': '2.0'},
            'database_dates': {'grype': 'Unknown', 'trivy': '2026-12-01'},
        }
        decision = candidate.assess(report, provenance=incomplete).decision
        self.assertEqual(
            decision['baseline_comparison'],
            {
                'status': 'unavailable',
                'differences': ['Scanner versions', 'Database timestamps'],
            },
        )

    def test_new_database_detection_on_same_digest_is_not_a_regression(self):
        result = self.evaluate('enforce', BASELINE)
        self.assertEqual(result['decision'], 'review_required')
        finding = next(
            item
            for item in result['critical_findings']
            if item['vulnerability_id'] == 'CVE-2026-1002'
        )
        self.assertEqual(finding['baseline_status'], 'newly_detected_on_same_image')
        self.assertFalse(finding['would_block'])

    def test_finding_changes_include_noncritical_advisories(self):
        self.current = [
            {'id': 'CVE-2026-1000', 'severity': 'High', 'version': '1.0'},
            {'id': 'CVE-2026-1100', 'severity': 'Low', 'version': '1.0'},
        ]
        result = self.evaluate('report', BASELINE)
        self.assertEqual(result['summary']['critical_findings'], 0)
        self.assertEqual(
            result['finding_changes'],
            {'existing': 1, 'newly_detected_on_same_image': 1},
        )

    def test_enforce_requires_baseline_and_repository_coverage(self):
        with self.assertRaises(ReleasePolicyError):
            self.prepare('enforce', [CANDIDATE], self.directory, None, None)
        with self.assertRaises(ReleasePolicyError):
            self.prepare(
                'enforce',
                ['registry.example.com/other/app:1'],
                self.directory,
                self.baseline,
                self.fixes,
            )

    def test_one_candidate_image_per_repository(self):
        # Two digests for one repository would make the baseline comparison ambiguous.
        with self.assertRaisesRegex(ReleasePolicyError, 'one candidate image'):
            self.prepare(
                'report', [CANDIDATE, BASELINE], self.directory, self.baseline, None
            )

    def test_enforce_rejects_untrusted_evidence_and_unapproved_registry(self):
        with self.assertRaisesRegex(ReleasePolicyError, 'SHA-256 mismatch'):
            ReleasePolicy.prepare(
                'enforce',
                [CANDIDATE],
                self.directory,
                PolicyInputs(
                    baseline=self.baseline,
                    verified_fixes=self.fixes,
                    baseline_sha256='0' * 64,
                    verified_fixes_sha256=hashlib.sha256(
                        self.fixes.read_bytes()
                    ).hexdigest(),
                    allowed_registries=('registry.example.com',),
                ),
            )

    def test_trusted_evidence_rejects_invalid_missing_and_oversized_inputs(self):
        digest = hashlib.sha256(self.baseline.read_bytes()).hexdigest()
        cases = (
            (
                'invalid digest',
                self.baseline,
                'not-a-digest',
                None,
                'lowercase SHA-256',
            ),
            (
                'missing evidence',
                self.directory / 'missing.json',
                '0' * 64,
                None,
                'Unable to read baseline evidence',
            ),
            ('oversized evidence', self.baseline, digest, 1, 'exceeds the 64 MiB'),
        )
        for name, baseline, baseline_digest, limit, diagnostic in cases:
            with (
                self.subTest(name=name),
                self.assertRaisesRegex(ReleasePolicyError, diagnostic),
            ):
                context = (
                    patch.object(policy, '_MAX_POLICY_INPUT_BYTES', limit)
                    if limit is not None
                    else patch.object(
                        policy,
                        '_MAX_POLICY_INPUT_BYTES',
                        policy._MAX_POLICY_INPUT_BYTES,
                    )
                )
                with context:
                    ReleasePolicy.prepare(
                        'enforce',
                        [CANDIDATE],
                        self.directory,
                        PolicyInputs(
                            baseline=baseline,
                            baseline_sha256=baseline_digest,
                            allowed_registries=('registry.example.com',),
                        ),
                    )

    def test_normalizes_docker_hub_references_before_policy_comparison(self):
        expected = 'docker.io/library/nginx'
        for image in (
            'nginx',
            'nginx:1.29',
            'docker:nginx@sha256:' + 'a' * 64,
            'index.docker.io/nginx:1.29',
            'registry-1.docker.io/library/nginx:1.29',
        ):
            with self.subTest(image=image):
                self.assertEqual(policy._repository(image), expected)

        with self.assertRaisesRegex(ReleasePolicyError, 'repository name'):
            policy._repository('sha256:' + 'a' * 64)
        with self.assertRaisesRegex(ReleasePolicyError, 'Invalid image reference'):
            policy._repository('registry.example.com//app:1')

    def test_rejects_malformed_verified_fix_manifests(self):
        valid = json.loads(self.fixes.read_text())[0]
        cases = (
            ({}, 'JSON list'),
            ([{}], 'requires'),
            ([{**valid, 'fixed_version': ''}], 'fixed_version'),
            ([{**valid, 'fixed_version': valid['installed_version']}], 'must differ'),
            ([{**valid, 'advisory_url': 'http://example.org/advisory'}], 'HTTPS'),
            ([valid, valid], 'Duplicate verified fix'),
            ([{**valid, 'vendor_severity': 'Unknown'}], 'vendor_severity'),
        )
        for document, diagnostic in cases:
            with self.subTest(diagnostic=diagnostic):
                self.fixes.write_text(json.dumps(document))
                with self.assertRaisesRegex(ReleasePolicyError, diagnostic):
                    self.prepare(
                        'report', [CANDIDATE], self.directory, self.baseline, self.fixes
                    )

    def test_policy_inputs_cannot_overwrite_generated_evidence(self):
        output = self.directory / 'candidate'
        output.mkdir()
        for field, path in (
            ('baseline', output / 'release-baseline.json'),
            ('verified_fixes', output / 'release-policy.json'),
        ):
            inputs = {
                'baseline': None,
                'verified_fixes': None,
                'allowed_registries': ('registry.example.com',),
            }
            inputs[field] = path
            with (
                self.subTest(field=field),
                self.assertRaisesRegex(ReleasePolicyError, 'separate'),
            ):
                ReleasePolicy.prepare(
                    'report', [CANDIDATE], output, PolicyInputs(**inputs)
                )
        with self.assertRaisesRegex(ReleasePolicyError, 'not approved'):
            ReleasePolicy.prepare(
                'enforce',
                [CANDIDATE],
                self.directory,
                PolicyInputs(
                    baseline=self.baseline,
                    verified_fixes=self.fixes,
                    baseline_sha256=hashlib.sha256(
                        self.baseline.read_bytes()
                    ).hexdigest(),
                    verified_fixes_sha256=hashlib.sha256(
                        self.fixes.read_bytes()
                    ).hexdigest(),
                    allowed_registries=('approved.example.org',),
                ),
            )

    def test_report_policy_requires_an_approved_registry(self):
        with self.assertRaisesRegex(ReleasePolicyError, 'allowed-registry'):
            ReleasePolicy.prepare('report', [CANDIDATE], self.directory, PolicyInputs())

    def test_policy_rejects_an_unknown_mode_from_direct_callers(self):
        with self.assertRaisesRegex(ReleasePolicyError, 'mode must be'):
            ReleasePolicy.prepare(
                'unknown',
                [CANDIDATE],
                self.directory,
                PolicyInputs(allowed_registries=('registry.example.com',)),
            )

    def test_enforce_records_the_trusted_evidence_digests(self):
        result = self.evaluate('enforce')
        self.assertEqual(
            result['evidence_digests']['baseline_sha256'],
            hashlib.sha256(self.baseline.read_bytes()).hexdigest(),
        )
        self.assertEqual(
            result['evidence_digests']['verified_fixes_sha256'],
            hashlib.sha256(self.fixes.read_bytes()).hexdigest(),
        )

    def test_rejects_incompatible_or_corrupt_baseline_snapshots(self):
        original = json.loads(self.baseline.read_text())
        invalid_snapshots = (
            [],
            {**original, 'schema_version': 2},
            {**original, 'images': []},
            {**original, 'findings': {}},
            {**original, 'images': {'wrong.example.org/app': BASELINE}},
            {
                **original,
                'findings': [{**original['findings'][0], 'repository': 'other'}],
            },
            {
                **original,
                'findings': [{**original['findings'][0], 'aliases': 'CVE-123'}],
            },
            {**original, 'provenance': {'scope': 'squashed'}},
        )
        for snapshot in invalid_snapshots:
            with self.subTest(snapshot=snapshot):
                self.baseline.write_text(json.dumps(snapshot))
                with self.assertRaisesRegex(ReleasePolicyError, 'Baseline'):
                    self.prepare(
                        'enforce', [CANDIDATE], self.directory, self.baseline, None
                    )

    def test_scanner_critical_with_fix_and_missing_vendor_severity_requires_review(
        self,
    ):
        entries = json.loads(self.fixes.read_text())
        del entries[0]['vendor_severity']
        self.fixes.write_text(json.dumps(entries))
        result = self.evaluate('enforce')
        self.assertEqual(result['decision'], 'review_required')
        self.assertEqual(result['summary']['new_critical_findings'], 2)
        self.assertEqual(result['summary']['vendor_confirmed_critical_findings'], 0)

    def test_curl_feed_outage_requires_review_with_other_vendor_evidence(self):
        self.current = [
            {
                'id': 'CVE-2026-2000',
                'severity': 'Critical',
                'version': '1.1',
                'review': policy.CURL_FEED_UNAVAILABLE,
                'vendor': {
                    'Vendor Severity': 'High',
                    'Vendor Severity URL': (
                        'https://security-tracker.debian.org/tracker/CVE-2026-2000'
                    ),
                    'Vendor Fixed Version': '1.2',
                    'Vendor Advisory URL': (
                        'https://security-tracker.debian.org/tracker/CVE-2026-2000'
                    ),
                    'Vendor Status': 'Fix available',
                },
            }
        ]

        result = self.evaluate('enforce')

        self.assertEqual(result['decision'], 'review_required')
        self.assertEqual(result['summary']['critical_review_required'], 1)
        self.assertEqual(result['summary']['vendor_lookup_unavailable'], 1)

    def test_vendor_critical_with_applicable_fix_blocks_without_manual_manifest(self):
        report = self.directory / 'scan_results.csv'
        advisory = 'https://security-tracker.debian.org/tracker/CVE-2026-1002'
        self.write_findings(
            report,
            CANDIDATE,
            [
                {
                    'id': 'CVE-2026-1002',
                    'severity': 'Medium',
                    'version': '1.1',
                    'vendor': {
                        'Vendor Severity': 'Critical',
                        'Vendor Severity URL': advisory,
                        'Vendor Fixed Version': '1.2',
                        'Vendor Advisory URL': advisory,
                        'Vendor Status': 'Fix available',
                    },
                }
            ],
        )
        result = self.prepare(
            'enforce', [CANDIDATE], self.directory, self.baseline, None
        ).evaluate(report)
        self.assertEqual(result['decision'], 'fail')
        self.assertEqual(result['summary']['would_block'], 1)

    def test_conflicting_manual_and_automatic_evidence_requires_review(self):
        next(row for row in self.current if row['id'] == 'CVE-2026-1002')['vendor'] = {
            'Vendor Severity': 'Low',
            'Vendor Severity URL': 'https://example.org/security/CVE-2026-1002',
        }
        result = self.evaluate('enforce')
        self.assertEqual(result['decision'], 'review_required')
        conflict = next(
            row
            for row in result['critical_findings']
            if row['vulnerability_id'] == 'CVE-2026-1002'
        )
        self.assertTrue(conflict['vendor_evidence_conflict'])

    def test_local_docker_image_ids_require_matching_digest_and_layers(self):
        syft = {
            'imageID': 'config-id',
            'repoDigests': [BASELINE],
            'config': base64.b64encode(
                json.dumps(
                    {
                        'rootfs': {'diff_ids': ['layer-a', 'layer-b']},
                    }
                ).encode()
            ).decode(),
        }
        layers = [
            {'name': 'aquasecurity:trivy:DiffID', 'value': layer}
            for layer in ('layer-b', 'layer-a')
        ]
        trivy = {
            'metadata': {
                'component': {
                    'properties': [
                        {
                            'name': 'aquasecurity:trivy:ImageID',
                            'value': 'repository-id',
                        },
                        {'name': 'aquasecurity:trivy:RepoDigest', 'value': BASELINE},
                        *layers,
                    ]
                }
            }
        }
        scan._verify_image_identity(syft, trivy)
        layers[0]['value'] = 'different-layer'
        with self.assertRaises(scan.DataValidationError):
            scan._verify_image_identity(syft, trivy)

    def test_missing_trivy_image_id_does_not_accept_mismatched_digests(self):
        trivy = {
            'metadata': {
                'component': {
                    'properties': [
                        {'name': 'aquasecurity:trivy:RepoDigest', 'value': CANDIDATE},
                    ]
                }
            }
        }
        with self.assertRaises(scan.DataValidationError):
            scan._verify_image_identity({'repoDigests': [BASELINE]}, trivy, BASELINE)

    def test_registry_index_identity_accepts_the_selected_platform_manifest(self):
        config_digest = 'sha256:' + 'c' * 64
        selected = CANDIDATE.partition('@')[2]
        syft = {
            'imageID': config_digest,
            'repoDigests': [BASELINE],
            'manifestDigest': selected,
        }
        trivy = {
            'metadata': {
                'component': {
                    'properties': [
                        {'name': 'aquasecurity:trivy:ImageID', 'value': config_digest},
                        {'name': 'aquasecurity:trivy:RepoDigest', 'value': CANDIDATE},
                    ]
                }
            }
        }
        scan._verify_image_identity(syft, trivy, BASELINE)

    def test_cli_writes_policy_and_returns_exit_two_for_blocked_release(self):
        image_list = self.directory / 'images.txt'
        image_list.write_text(CANDIDATE + '\n')
        output = self.directory / 'cli'
        argv = [
            'containerscan.py',
            '--image-list',
            str(image_list),
            '--output-dir',
            str(output),
            '--release-policy',
            'enforce',
            '--baseline',
            str(self.baseline),
            '--baseline-sha256',
            hashlib.sha256(self.baseline.read_bytes()).hexdigest(),
            '--allowed-registry',
            'registry.example.com',
            '--verified-fixes',
            str(self.fixes),
            '--verified-fixes-sha256',
            hashlib.sha256(self.fixes.read_bytes()).hexdigest(),
        ]

        def completed_scan(config, images, stats):
            self.write_findings(Path(config.scan_results_file), images[0], self.current)
            Path(config.progress_file).touch()
            return True

        with (
            patch.object(sys, 'argv', argv),
            patch.object(scan, 'check_dependencies', return_value={}),
            patch.object(
                scan,
                'generate_excel_report',
            ),
            patch.object(scan, 'run_scan', side_effect=completed_scan),
            self.assertRaises(SystemExit) as failure,
        ):
            scan.main()
        self.assertEqual(failure.exception.code, 2)
        decision = json.loads((output / 'release-policy.json').read_text())
        self.assertEqual(decision['decision'], 'fail')
        self.assertFalse((output / 'progress.json').exists())

    def test_workbook_failure_keeps_policy_incomplete_and_clears_stale_baseline(self):
        image_list = self.directory / 'images.txt'
        image_list.write_text(CANDIDATE + '\n')
        output = self.directory / 'cli'
        output.mkdir()
        (output / 'release-baseline.json').write_text('old baseline')
        (output / 'scan_results.xlsx').write_text('old workbook')
        argv = [
            'containerscan.py',
            '--image-list',
            str(image_list),
            '--output-dir',
            str(output),
            '--release-policy',
            'enforce',
            '--baseline',
            str(self.baseline),
            '--baseline-sha256',
            hashlib.sha256(self.baseline.read_bytes()).hexdigest(),
            '--allowed-registry',
            'registry.example.com',
        ]

        def completed_scan(config, images, _stats):
            self.write_findings(Path(config.scan_results_file), images[0], [])
            Path(config.progress_file).touch()
            return True

        with (
            patch.object(sys, 'argv', argv),
            patch.object(scan, 'check_dependencies', return_value={}),
            patch.object(
                scan,
                'generate_excel_report',
                side_effect=PermissionError('test export failure'),
            ),
            patch.object(scan, 'run_scan', side_effect=completed_scan),
            self.assertRaises(SystemExit) as failure,
        ):
            scan.main()
        self.assertEqual(failure.exception.code, 1)
        decision = json.loads((output / 'release-policy.json').read_text())
        self.assertEqual(decision['decision'], 'scan_incomplete')
        self.assertFalse((output / 'release-baseline.json').exists())
        self.assertFalse((output / 'scan_results.xlsx').exists())
        self.assertTrue((output / 'progress.json').exists())
