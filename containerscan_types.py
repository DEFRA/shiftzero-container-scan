"""Typed records exchanged between scanners, reporting, and release policy."""

from __future__ import annotations

from typing import Literal, NotRequired, TypeAlias, TypedDict

PackageKey: TypeAlias = tuple[object, ...]
Score: TypeAlias = float | str | None
PolicyAssessment: TypeAlias = Literal['pass', 'fail', 'review_required']
BaselineStatus: TypeAlias = Literal[
    'baseline_unavailable',
    'existing',
    'newly_detected_on_same_image',
    'existing_advisory_changed_package',
    'new',
]


class ScannerEvidence(TypedDict):
    id: str
    severity: str
    fixed_versions: str


class VendorEvidence(TypedDict):
    status: str
    severity: NotRequired[str]
    fixed_version: NotRequired[str]
    advisory_url: NotRequired[str]
    severity_url: NotRequired[str]


class CvssScores(TypedDict, total=False):
    cvss_base_score: Score
    cvss_exploitability_score: Score
    cvss_impact_score: Score


class FindingData(CvssScores):
    severity: str
    data_source: str
    aliases: list[str]
    description: str
    published: str
    urls: list[str]
    epss_percent: str
    risk: float | None
    fix_available: str
    fixed_versions: str
    reported_fixed_versions: NotRequired[str]
    reported_ids: NotRequired[str]
    comparison: NotRequired[dict[str, ScannerEvidence]]
    vendor: NotRequired[VendorEvidence]
    detected_by: NotRequired[str]
    review: NotRequired[str]
    cve_count: NotRequired[int]
    all_cve_ids: NotRequired[str]


class PackageDetails(TypedDict):
    name: str
    version: str
    type: str
    locations: NotRequired[list[dict[str, object]]]
    architecture: str
    cataloger: str
    source_path: str
    comparison_path: str
    purl: NotRequired[str]


class PackageFindings(PackageDetails):
    vulns: dict[str, FindingData]
    debian_release: NotRequired[str]
    debian_origin: NotRequired[tuple[str, str] | None]


Findings: TypeAlias = dict[PackageKey, PackageFindings]


class NormalizedMatch(TypedDict):
    package_key: PackageKey
    package_name: str
    package_version: str
    package_type: str
    cataloger: str
    source_path: str
    architecture: str
    comparison_path: str
    purl: NotRequired[str]
    vulnerability_id: str
    vulnerability_data: FindingData


class ScanSuccess(TypedDict):
    success: Literal[True]
    image: str
    vulns: Findings
    sbom_file: str
    sbom_files: list[str]


class ScanFailure(TypedDict):
    success: Literal[False]
    image: str
    error: str


ImageScanResult: TypeAlias = ScanSuccess | ScanFailure


class FindingIdentity(TypedDict):
    repository: str
    package_type: str
    package: str
    installed_version: str
    vulnerability_id: str


class BaselineFinding(FindingIdentity, total=False):
    source: str
    aliases: list[str]


class ReportedFinding(BaselineFinding):
    severity: str
    reported_fixed_versions: str
    scanner_review: str
    vendor_severity: str
    vendor_fixed_version: str
    vendor_advisory_url: str
    vendor_severity_url: str
    vendor_status: str


class BaselineSnapshot(TypedDict):
    images: dict[str, str]
    findings: list[BaselineFinding]
    schema_version: int
    scanner: str
    provenance: NotRequired[ReportProvenance]


class VerifiedFix(TypedDict):
    fixed_version: str
    advisory_url: str
    vendor_severity: NotRequired[str]


class CriticalFinding(ReportedFinding):
    baseline_status: BaselineStatus
    effective_vendor_severity: str
    verified_fix: VerifiedFix | None
    vendor_evidence_conflict: bool
    review_required: bool
    would_block: bool


class PolicySummary(TypedDict):
    critical_findings: int
    new_critical_findings: int
    vendor_confirmed_critical_findings: int
    would_block: int
    critical_review_required: int
    vendor_lookup_unavailable: int


class ReleaseDecision(TypedDict):
    decision: PolicyAssessment | Literal['report_only']
    assessment: PolicyAssessment
    baseline_coverage: list[str]
    summary: PolicySummary
    critical_findings: list[CriticalFinding]
    baseline_exported: bool
    provenance: NotRequired[ReportProvenance]
    baseline_provenance: NotRequired[ReportProvenance]
    baseline_comparison: NotRequired[BaselineComparison]
    finding_changes: NotRequired[dict[BaselineStatus, int]]
    evidence_digests: NotRequired[dict[str, str]]


class BaselineComparison(TypedDict):
    status: Literal['not-supplied', 'unavailable', 'match', 'different']
    differences: list[str]


class ResumeIdentity(TypedDict):
    images: list[str]
    tool_versions: dict[str, str]
    scope: str
    format: str
    vendor_review: bool
    nvd: bool
    fallback: bool
    deduplicate_cves: bool
    consolidate_cves: bool
    cache_expiry_hours: int
    platform: str
    platform_settings: dict[str, str]
    database_dates: NotRequired[dict[str, str]]
    merge_revision: NotRequired[int]


class ReportProvenance(TypedDict):
    containerscan_version: str
    scope: str
    tool_versions: dict[str, str]
    database_dates: dict[str, str]
    vendor_feed_checks: dict[str, str]
