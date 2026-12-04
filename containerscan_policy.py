"""Evaluate a report-only or enforcing CI release policy on completed scans."""

from __future__ import annotations

import csv
import hashlib
import json
import re
import tempfile
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Mapping, cast

from containerscan_report import spreadsheet_original_text
from containerscan_types import (
    BaselineComparison,
    BaselineFinding,
    BaselineSnapshot,
    BaselineStatus,
    CriticalFinding,
    FindingIdentity,
    PolicyAssessment,
    PolicySummary,
    ReleaseDecision,
    ReportedFinding,
    ReportProvenance,
    VerifiedFix,
)
from containerscan_vendor import (
    CURL_FEED_UNAVAILABLE,
    RESOLVED_VENDOR_STATUSES,
    SEVERITIES,
    valid_advisory_url,
    vendor_resolution_confirmed,
)

_SCHEMA_VERSION = 1
_IMAGE_DIGEST = re.compile(r'(?:sha256:[a-f0-9]{64}|sha512:[a-f0-9]{128})')
_FINDING_FIELDS = (
    'repository',
    'package_type',
    'package',
    'installed_version',
    'vulnerability_id',
)
_REPORT_FIELDS = (
    'Image',
    'Package Type',
    'Package',
    'Version',
    'Vulnerability ID',
    'Severity',
    'Fixed Versions',
)
_DOCKER_HUB_NAMES = {'docker.io', 'index.docker.io', 'registry-1.docker.io'}
_APPLICABILITY_STATUSES = RESOLVED_VENDOR_STATUSES | {'Applicability undetermined'}
_SHA256 = re.compile(r'[a-f0-9]{64}')
_MAX_POLICY_INPUT_BYTES = 64 * 1024 * 1024


def _review_flags(value: str) -> set[str]:
    return {flag.strip() for flag in value.split(';') if flag.strip()}


class ReleasePolicyError(ValueError):
    """Release policy inputs cannot be evaluated safely."""


def _verify_file_digest(path: Path, expected: str | None, label: str) -> str:
    if expected is None or not _SHA256.fullmatch(expected):
        raise ReleasePolicyError(
            f'Enforcement requires --{label}-sha256 with a lowercase SHA-256 digest'
        )
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise ReleasePolicyError(
            f'Unable to read {label.replace("-", " ")} evidence: {exc}'
        ) from exc
    if size > _MAX_POLICY_INPUT_BYTES:
        raise ReleasePolicyError(
            f'{label.replace("-", " ").title()} exceeds the 64 MiB safety limit'
        )
    with path.open('rb') as source:
        actual = hashlib.file_digest(source, 'sha256').hexdigest()
    if actual != expected:
        raise ReleasePolicyError(f'{label.replace("-", " ").title()} SHA-256 mismatch')
    return actual


def _repository(image: str) -> str:
    source, separator, value = image.partition(':')
    if separator and source in {'registry', 'docker', 'podman', 'containerd'}:
        image = value
    if _IMAGE_DIGEST.fullmatch(image):
        raise ReleasePolicyError(
            "Release policy needs an image repository name, with a tag or digest"
        )
    repository = image.partition('@')[0]
    leaf = repository.rsplit('/', 1)[-1]
    if ':' in leaf:
        repository = repository.rsplit(':', 1)[0]
    if not repository or any(part in {'', '.', '..'} for part in repository.split('/')):
        raise ReleasePolicyError(f"Invalid image reference for release policy: {image}")
    host, slash, path = repository.partition('/')
    if not slash or not ('.' in host or ':' in host or host == 'localhost'):
        host, path = 'docker.io', repository
    elif host in _DOCKER_HUB_NAMES:
        host = 'docker.io'
    if host == 'docker.io' and '/' not in path:
        path = f'library/{path}'
    return f'{host}/{path}'


def _scan_images(images: list[str]) -> dict[str, str]:
    repositories: dict[str, str] = {}
    for image in images:
        repository = _repository(image)
        if repository in repositories and repositories[repository] != image:
            raise ReleasePolicyError(
                f"Release policy needs one candidate image per repository: {repository}"
            )
        repositories[repository] = image
    return repositories


def validate_registry_allowlist(
    images: list[str], allowed_registries: tuple[str, ...], *, required: bool
) -> None:
    allowed = {
        registry.strip().lower() for registry in allowed_registries if registry.strip()
    }
    if required and not allowed:
        raise ReleasePolicyError('Remote scans require at least one --allowed-registry')
    if not allowed:
        return
    unexpected = sorted(
        {
            repository.partition('/')[0].lower()
            for repository in _scan_images(images)
            if repository.partition('/')[0].lower() not in allowed
        }
    )
    if unexpected:
        raise ReleasePolicyError(
            'Image registry is not approved for this scan: ' + ', '.join(unexpected)
        )


def _finding_key(
    finding: FindingIdentity, repository: str | None = None
) -> tuple[str, ...]:
    return (
        repository or finding['repository'],
        finding['package_type'],
        finding['package'],
        finding['installed_version'],
        finding['vulnerability_id'],
    )


def _component(finding: FindingIdentity) -> tuple[str, str, str]:
    return finding['repository'], finding['package_type'], finding['package']


def _same_advisory(current: BaselineFinding, previous: BaselineFinding) -> bool:
    current_id, previous_id = current['vulnerability_id'], previous['vulnerability_id']
    if current_id == previous_id:
        return True
    if current_id.startswith('CVE-') and previous_id.startswith('CVE-'):
        return False
    return bool(
        {current_id, *current.get('aliases', [])}
        & {previous_id, *previous.get('aliases', [])}
    )


def _read_snapshot(path: Path) -> BaselineSnapshot:
    with path.open(encoding='utf-8') as source:
        data = json.load(source)
    if (
        not isinstance(data, dict)
        or data.get('schema_version') != _SCHEMA_VERSION
        or data.get('scanner') != 'both'
    ):
        raise ReleasePolicyError(
            "Baseline must be a release-baseline.json from a completed combined scan"
        )
    images = _snapshot_images(data.get('images'))
    _validate_snapshot_findings(data.get('findings'), images)
    if not _valid_snapshot_provenance(data.get('provenance')):
        raise ReleasePolicyError("Baseline contains invalid scan provenance")
    return cast(BaselineSnapshot, data)


def _snapshot_images(value: object) -> dict[str, str]:
    images = value
    if not isinstance(images, dict):
        raise ReleasePolicyError("Baseline is missing its image list or findings")
    if any(
        not isinstance(repository, str)
        or not isinstance(image, str)
        or _repository(image) != repository
        for repository, image in images.items()
    ):
        raise ReleasePolicyError("Baseline contains an invalid image reference")
    return cast(dict[str, str], images)


def _validate_snapshot_findings(value: object, images: dict[str, str]) -> None:
    findings = value
    if not isinstance(images, dict) or not isinstance(findings, list):
        raise ReleasePolicyError("Baseline is missing its image list or findings")
    for finding in findings:
        _validate_finding(finding, 'Baseline')
        if finding['repository'] not in images:
            raise ReleasePolicyError("Baseline finding has no corresponding image")
        aliases = finding.get('aliases', [])
        if not isinstance(aliases, list) or any(
            not isinstance(alias, str) for alias in aliases
        ):
            raise ReleasePolicyError("Baseline finding has invalid advisory aliases")


def _valid_snapshot_provenance(provenance: object) -> bool:
    if provenance is None:
        return True
    return not (
        not isinstance(provenance, dict)
        or any(
            not isinstance(provenance.get(key), str)
            for key in ('containerscan_version', 'scope')
        )
        or any(
            not isinstance(fields, dict)
            or not all(isinstance(value, str) for value in fields.values())
            for fields in (
                provenance.get('tool_versions'),
                provenance.get('database_dates'),
                provenance.get('vendor_feed_checks'),
            )
        )
    )


def _compare_baseline_provenance(
    baseline: BaselineSnapshot | None, current: ReportProvenance
) -> BaselineComparison:
    if baseline is None:
        return {'status': 'not-supplied', 'differences': []}
    previous = baseline.get('provenance')
    if previous is None:
        return {'status': 'unavailable', 'differences': []}
    differences = []
    unknown = False
    for label, pairs in (
        (
            'ContainerScan version',
            [(previous['containerscan_version'], current['containerscan_version'])],
        ),
        ('Syft scan scope', [(previous['scope'], current['scope'])]),
        (
            'Scanner versions',
            [
                (
                    previous['tool_versions'].get(tool, ''),
                    current['tool_versions'].get(tool, ''),
                )
                for tool in ('syft', 'grype', 'trivy')
            ],
        ),
        (
            'Database timestamps',
            [
                (
                    previous['database_dates'].get(tool, ''),
                    current['database_dates'].get(tool, ''),
                )
                for tool in ('grype', 'trivy')
            ],
        ),
    ):
        known = [
            (before, after)
            for before, after in pairs
            if all(
                value.strip().casefold() not in ('', 'unknown')
                for value in (before, after)
            )
        ]
        unknown |= len(known) != len(pairs)
        if any(before != after for before, after in known):
            differences.append(label)
    if unknown:
        return {'status': 'unavailable', 'differences': differences}
    return {
        'status': 'different' if differences else 'match',
        'differences': differences,
    }


def _validate_finding(finding: dict, label: str) -> None:
    if not isinstance(finding, dict) or any(
        not isinstance(finding.get(field), str) or not finding[field].strip()
        for field in _FINDING_FIELDS
    ):
        raise ReleasePolicyError(
            f"{label} finding requires: {', '.join(_FINDING_FIELDS)}"
        )


def _read_verified_fixes(path: Path) -> dict[tuple[str, ...], VerifiedFix]:
    with path.open(encoding='utf-8') as source:
        entries = json.load(source)
    if not isinstance(entries, list):
        raise ReleasePolicyError("Verified fixes must be a JSON list")
    fixes: dict[tuple[str, ...], VerifiedFix] = {}
    for entry in entries:
        _validate_finding(entry, 'Verified fix')
        version, url = entry.get('fixed_version'), entry.get('advisory_url')
        if (
            not isinstance(version, str)
            or not version.strip()
            or not isinstance(url, str)
        ):
            raise ReleasePolicyError(
                "Every verified fix needs a fixed_version and an advisory_url"
            )
        if version.strip() == entry['installed_version']:
            raise ReleasePolicyError(
                "A verified fixed version must differ from the affected installed version"
            )
        if not valid_advisory_url(url):
            raise ReleasePolicyError(
                "The advisory_url must be a public-facing HTTPS advisory URL"
            )
        key = _finding_key(
            cast(FindingIdentity, entry), _repository(entry['repository'])
        )
        if key in fixes:
            raise ReleasePolicyError(
                f"Duplicate verified fix for {entry['package']} {entry['vulnerability_id']}"
            )
        fix: VerifiedFix = {'fixed_version': version.strip(), 'advisory_url': url}
        if 'vendor_severity' in entry:
            label = entry['vendor_severity']
            if not isinstance(label, str) or label.strip().lower() not in SEVERITIES:
                raise ReleasePolicyError("Invalid vendor_severity in verified fixes")
            fix['vendor_severity'] = label.strip().title()
        fixes[key] = fix
    return fixes


def _report_findings(path: Path, images: dict[str, str]) -> list[ReportedFinding]:
    findings: list[ReportedFinding] = []
    with path.open(newline='', encoding='utf-8') as source:
        rows = csv.DictReader(source)
        required = {*_REPORT_FIELDS, 'Grype ID', 'Trivy ID'}
        if rows.fieldnames is None or not required.issubset(rows.fieldnames):
            raise ReleasePolicyError(
                "Release policy requires a combined scanner report"
            )
        for raw_row in rows:
            row: dict[str, str] = {
                key: spreadsheet_original_text(value) for key, value in raw_row.items()
            }
            repository = _repository(row['Image'])
            if images.get(repository) != row['Image']:
                raise ReleasePolicyError(
                    "Report contains results for an image outside the current image list"
                )
            aliases = list(
                dict.fromkeys(
                    identifier.strip()
                    for field in ('Grype ID', 'Trivy ID')
                    for identifier in row[field].split(',')
                    if identifier.strip()
                )
            )
            finding: ReportedFinding = {
                'repository': repository,
                'package_type': row['Package Type'],
                'package': row['Package'],
                'installed_version': row['Version'],
                'vulnerability_id': row['Vulnerability ID'],
                'aliases': aliases,
                'severity': row['Severity'],
                'reported_fixed_versions': row['Fixed Versions'],
                'source': row.get('Source', ''),
                'scanner_review': row.get('Review', ''),
                'vendor_severity': row.get('Vendor Severity') or '',
                'vendor_fixed_version': row.get('Vendor Fixed Version') or '',
                'vendor_advisory_url': row.get('Vendor Advisory URL') or '',
                'vendor_severity_url': row.get('Vendor Severity URL') or '',
                'vendor_status': row.get('Vendor Status') or '',
            }
            _validate_finding(dict(finding), 'Scan report')
            findings.append(finding)
    return findings


def _vendor_evidence(
    entry: ReportedFinding, manual: VerifiedFix | None
) -> tuple[str, VerifiedFix | None, bool]:
    reported_severity = entry['vendor_severity'].strip()
    explicit_conflict = reported_severity.casefold() == 'conflicting'
    severity = (
        reported_severity
        if explicit_conflict or valid_advisory_url(entry['vendor_severity_url'])
        else ''
    )
    manual_severity = manual.get('vendor_severity', '') if manual else ''
    available = entry['vendor_status'] == 'Fix available'
    automatic: VerifiedFix | None = None
    if (
        available
        and entry['vendor_fixed_version'].strip()
        and valid_advisory_url(entry['vendor_advisory_url'])
    ):
        automatic = {
            'fixed_version': entry['vendor_fixed_version'],
            'advisory_url': entry['vendor_advisory_url'],
        }
    verified = automatic or manual

    conflict = explicit_conflict or bool(
        severity and manual_severity and severity.lower() != manual_severity.lower()
    )
    if automatic and manual and automatic['fixed_version'] != manual['fixed_version']:
        conflict = True
    if entry['vendor_status'] in _APPLICABILITY_STATUSES:
        conflict = conflict or manual is not None
        return severity or manual_severity, None, conflict
    return severity or manual_severity, verified, conflict


def _same_digest(current: str, previous: str) -> bool:
    digest = pinned_image_digest(current)
    return digest is not None and digest == pinned_image_digest(previous)


def pinned_image_digest(image: str) -> str | None:
    digest = image.rpartition('@')[2]
    source, _, name = digest.partition(':')
    if source in {'docker', 'containerd', 'podman'}:
        digest = name
    return digest if _IMAGE_DIGEST.fullmatch(digest) else None


def _write_json(path: Path, data: Mapping[str, object]) -> None:
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode='w',
            encoding='utf-8',
            dir=path.parent,
            delete=False,
        ) as handle:
            temporary = Path(handle.name)
            json.dump(data, handle, indent=2)
            handle.write('\n')
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


@dataclass(frozen=True)
class PolicyEvaluation:
    decision: ReleaseDecision
    findings: list[ReportedFinding]


@dataclass(frozen=True)
class PolicyInputs:
    """Trusted and untrusted inputs used to construct a release policy."""

    baseline: Path | None = None
    verified_fixes: Path | None = None
    baseline_sha256: str | None = None
    verified_fixes_sha256: str | None = None
    allowed_registries: tuple[str, ...] = ()


def _validate_policy_paths(output: Path, inputs: PolicyInputs) -> None:
    baseline = inputs.baseline
    fixes = inputs.verified_fixes
    if (
        baseline is not None
        and baseline.resolve() == (output / 'release-baseline.json').resolve()
    ):
        raise ReleasePolicyError(
            "Keep the deployed baseline separate from the candidate output"
        )
    if fixes is not None and fixes.resolve() in {
        (output / 'release-baseline.json').resolve(),
        (output / 'release-policy.json').resolve(),
    }:
        raise ReleasePolicyError(
            "Keep the verified-fixes input separate from generated policy files"
        )


def _trusted_evidence(mode: str, inputs: PolicyInputs) -> dict[str, str]:
    if mode == 'enforce' and inputs.baseline is None:
        raise ReleasePolicyError("Enforcement needs --baseline")
    evidence: dict[str, str] = {}
    if inputs.baseline is not None and (
        mode == 'enforce' or inputs.baseline_sha256 is not None
    ):
        evidence['baseline_sha256'] = _verify_file_digest(
            inputs.baseline, inputs.baseline_sha256, 'baseline'
        )
    if inputs.verified_fixes is not None and (
        mode == 'enforce' or inputs.verified_fixes_sha256 is not None
    ):
        evidence['verified_fixes_sha256'] = _verify_file_digest(
            inputs.verified_fixes,
            inputs.verified_fixes_sha256,
            'verified-fixes',
        )
    return evidence


def _policy_summary(
    critical: list[CriticalFinding],
    blocking: int,
    pending_review: int,
    unavailable: int,
) -> PolicySummary:
    return {
        'critical_findings': len(critical),
        'new_critical_findings': sum(
            item['baseline_status'] == 'new' for item in critical
        ),
        'vendor_confirmed_critical_findings': sum(
            item['effective_vendor_severity'].lower() == 'critical'
            and not item['vendor_evidence_conflict']
            for item in critical
        ),
        'would_block': blocking,
        'critical_review_required': pending_review,
        'vendor_lookup_unavailable': unavailable,
    }


@dataclass
class ReleasePolicy:
    mode: str
    images: dict[str, str]
    baseline: BaselineSnapshot | None
    verified_fixes: dict[tuple[str, ...], VerifiedFix]
    output_dir: Path
    evidence_digests: dict[str, str]

    @classmethod
    def prepare(
        cls,
        mode: str,
        images: list[str],
        output_dir: str | Path,
        inputs: PolicyInputs,
    ) -> ReleasePolicy:
        if mode not in {'report', 'enforce'}:
            raise ReleasePolicyError("Release policy mode must be report or enforce")
        baseline = inputs.baseline
        verified_fixes = inputs.verified_fixes
        repositories = _scan_images(images)
        output = Path(output_dir)
        validate_registry_allowlist(images, inputs.allowed_registries, required=True)
        _validate_policy_paths(output, inputs)
        evidence_digests = _trusted_evidence(mode, inputs)

        # Parse policy evidence only after any supplied trust anchor has been
        # checked, so malformed or substituted content cannot influence a gate.
        previous = _read_snapshot(baseline) if baseline is not None else None
        fixes = (
            _read_verified_fixes(verified_fixes) if verified_fixes is not None else {}
        )
        if mode == 'enforce':
            if previous is None:
                raise ReleasePolicyError("Enforcement requires a baseline")
            missing = repositories.keys() - previous['images'].keys()
            if missing:
                raise ReleasePolicyError(
                    f"Baseline is missing repositories: {', '.join(sorted(missing))}"
                )
        return cls(mode, repositories, previous, fixes, output, evidence_digests)

    def mark_started(self) -> None:
        self._write_decision({'decision': 'scan_incomplete'})
        (self.output_dir / 'release-baseline.json').unlink(missing_ok=True)

    def assess(
        self, report: str | Path, *, provenance: ReportProvenance | None = None
    ) -> PolicyEvaluation:
        findings = _report_findings(Path(report), self.images)
        previous_images = self.baseline['images'] if self.baseline else {}
        previous_findings: defaultdict[tuple[str, str, str], list[BaselineFinding]] = (
            defaultdict(list)
        )
        for entry in self.baseline['findings'] if self.baseline else []:
            previous_findings[_component(entry)].append(entry)

        critical = self._critical_findings(findings, previous_images, previous_findings)
        blocking = sum(item['would_block'] for item in critical)
        pending_review = sum(item['review_required'] for item in critical)
        unavailable = sum(
            item['vendor_status']
            in {'Debian feed unavailable', 'Debian version comparison unavailable'}
            or CURL_FEED_UNAVAILABLE in _review_flags(item['scanner_review'])
            for item in findings
        )
        assessment: PolicyAssessment = 'pass'
        if blocking:
            assessment = 'fail'
        elif pending_review or unavailable:
            assessment = 'review_required'
        decision: PolicyAssessment | Literal['report_only'] = (
            assessment if self.mode == 'enforce' else 'report_only'
        )
        result: ReleaseDecision = {
            'decision': decision,
            'assessment': assessment,
            'baseline_coverage': sorted(self.images.keys() & previous_images.keys()),
            'summary': _policy_summary(critical, blocking, pending_review, unavailable),
            'critical_findings': critical,
            'baseline_exported': decision != 'fail',
        }
        if self.evidence_digests:
            result['evidence_digests'] = self.evidence_digests
        if provenance is not None:
            result['provenance'] = provenance
            result['baseline_comparison'] = _compare_baseline_provenance(
                self.baseline, provenance
            )
            if self.baseline and (previous := self.baseline.get('provenance')):
                result['baseline_provenance'] = previous
        if self.baseline is not None:
            result['finding_changes'] = dict(
                Counter(
                    self._baseline_status(
                        entry,
                        previous_images,
                        previous_findings.get(_component(entry), []),
                    )
                    for entry in findings
                )
            )
        return PolicyEvaluation(result, findings)

    def publish(self, evaluation: PolicyEvaluation) -> None:
        decision = evaluation.decision
        baseline_path = self.output_dir / 'release-baseline.json'
        if decision['baseline_exported']:
            snapshot: dict[str, object] = {
                'schema_version': _SCHEMA_VERSION,
                'scanner': 'both',
                'images': self.images,
                'findings': evaluation.findings,
            }
            if 'provenance' in decision:
                snapshot['provenance'] = decision['provenance']
            _write_json(baseline_path, snapshot)
        else:
            baseline_path.unlink(missing_ok=True)
        try:
            self._write_decision(decision)
        except OSError:
            baseline_path.unlink(missing_ok=True)
            raise

    def evaluate(self, report: str | Path) -> ReleaseDecision:
        """Assess and publish a standalone policy run."""
        evaluation = self.assess(report)
        self.publish(evaluation)
        return evaluation.decision

    def _critical_findings(
        self,
        findings: list[ReportedFinding],
        previous_images: dict[str, str],
        previous_findings: Mapping[tuple[str, str, str], list[BaselineFinding]],
    ) -> list[CriticalFinding]:
        critical: list[CriticalFinding] = []
        for entry in findings:
            manual = self.verified_fixes.get(_finding_key(entry))
            vendor_severity, verified, conflict = _vendor_evidence(entry, manual)
            manual_severity = manual.get('vendor_severity', '') if manual else ''
            if 'critical' not in {
                entry['severity'].casefold(),
                entry['vendor_severity'].strip().casefold(),
                manual_severity.casefold(),
            }:
                continue
            status = self._baseline_status(
                entry, previous_images, previous_findings.get(_component(entry), [])
            )
            resolved = vendor_resolution_confirmed(
                entry['vendor_status'],
                entry['vendor_advisory_url'],
                entry['vendor_fixed_version'],
                entry['vendor_severity'],
            )
            new_vendor_downgrade = resolved and status == 'new'
            # Already in production unchanged; holding this release would not remove it.
            review_required = status != 'existing' and (
                new_vendor_downgrade
                or conflict
                or (
                    not resolved
                    and (
                        entry['vendor_status'] in _APPLICABILITY_STATUSES
                        or CURL_FEED_UNAVAILABLE
                        in _review_flags(entry['scanner_review'])
                        or not vendor_severity
                        or (
                            vendor_severity.casefold() == 'critical'
                            and verified is None
                        )
                    )
                )
            )
            critical.append(
                {
                    **entry,
                    'baseline_status': status,
                    'effective_vendor_severity': vendor_severity,
                    'verified_fix': verified,
                    'vendor_evidence_conflict': conflict,
                    'review_required': review_required,
                    'would_block': (
                        status == 'new'
                        and vendor_severity.lower() == 'critical'
                        and verified is not None
                        and not conflict
                    ),
                }
            )
        return critical

    def _baseline_status(
        self,
        entry: ReportedFinding,
        previous_images: dict[str, str],
        previous_findings: list[BaselineFinding],
    ) -> BaselineStatus:
        repository = entry['repository']
        if repository not in previous_images:
            return 'baseline_unavailable'
        matches = [
            previous
            for previous in previous_findings
            if _same_advisory(entry, previous)
        ]
        current_source = entry.get('source')
        if any(
            entry['installed_version'] == previous['installed_version']
            and (
                current_source in (None, '', 'unknown')
                or previous.get('source') in (None, '', 'unknown')
                or current_source == previous.get('source')
            )
            for previous in matches
        ):
            return 'existing'
        if _same_digest(self.images[repository], previous_images[repository]):
            return 'newly_detected_on_same_image'
        if matches:
            return 'existing_advisory_changed_package'
        return 'new'

    def _write_decision(self, result: Mapping[str, object]) -> None:
        _write_json(
            self.output_dir / 'release-policy.json',
            {
                'schema_version': _SCHEMA_VERSION,
                'mode': self.mode,
                'images': self.images,
                **result,
            },
        )
