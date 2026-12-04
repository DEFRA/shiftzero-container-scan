"""CSV and Excel reporting for ContainerScan."""

from __future__ import annotations

import csv
import logging
import os
import threading
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, overload

from containerscan_actions import NEXT_ACTION_COLUMN
from containerscan_actions import remediation_action as remediation_action
from containerscan_actions import spreadsheet_original_text as spreadsheet_original_text
from containerscan_actions import spreadsheet_safe_text as spreadsheet_safe_text
from containerscan_types import (
    FindingData,
    Findings,
    PackageFindings,
    ReleaseDecision,
    ReportProvenance,
)

logger = logging.getLogger(__name__)

if TYPE_CHECKING:
    from containerscan import ScanConfig


class ScanStats:
    def __init__(self, recent_cve_days: int = 30):
        self.recent_cve_days = recent_cve_days
        self.scan_time = datetime.now(timezone.utc)
        self.total_images = 0
        self.successful_scans = 0
        self.failed_scans = 0
        self.total_vulnerabilities = 0
        self.nvd_enriched = 0
        self.fallback_enriched = 0
        self.recent_cves = 0
        self.severity_counts = {
            'critical': 0,
            'high': 0,
            'medium': 0,
            'low': 0,
            'negligible': 0,
            'unknown': 0,
        }
        self._stats_lock = threading.Lock()

    def update_from_vulns(self, merged_vulns: Findings) -> None:
        with self._stats_lock:
            for info in merged_vulns.values():
                for vuln_id, vuln_data in info['vulns'].items():
                    self._count_finding(
                        vuln_id,
                        vuln_data.get('severity', 'unknown'),
                        vuln_data.get('data_source', 'grype'),
                        vuln_data.get('published', ''),
                    )

    def _count_finding(
        self, vuln_id: str, severity: str, source: str, published: str = ''
    ) -> None:
        self.total_vulnerabilities += 1
        severity = severity.lower()
        if severity in self.severity_counts:
            self.severity_counts[severity] += 1
        if published and vuln_id.startswith(('CVE-', 'CONSOLIDATED-')):
            self.recent_cves += sum(
                self._is_recent_cve(value.strip()) for value in published.split(';')
            )
        sources = {item.removeprefix('trivy+') for item in source.split('; ')}
        if sources & {'nvd', 'nvd-sbom', 'osv+nvd-sbom'}:
            self.nvd_enriched += 1
        if sources & {'osv', 'osv-sbom', 'osv+nvd-sbom'}:
            self.fallback_enriched += 1

    def restore_from_report(self, csv_file: str, completed: set[str]) -> None:
        self.successful_scans = len(completed)
        with open(csv_file, newline='', encoding='utf-8') as report:
            for row in csv.DictReader(report):
                row = {
                    key: spreadsheet_original_text(value) for key, value in row.items()
                }
                if row['Image'] in completed:
                    self._count_finding(
                        row['Vulnerability ID'],
                        row['Severity'],
                        row['Data Source'],
                        row.get('Published') or '',
                    )

    def increment_successful_scans(self) -> None:
        """Count an image that scanned successfully."""
        with self._stats_lock:
            self.successful_scans += 1

    def increment_failed_scans(self) -> None:
        """Count an image that failed to scan."""
        with self._stats_lock:
            self.failed_scans += 1

    def _is_recent_cve(self, published: str) -> bool:
        if not published or self.recent_cve_days == 0:
            return False
        if published.endswith('Z'):
            published = published[:-1] + '+00:00'
        try:
            timestamp = datetime.fromisoformat(published)
        except ValueError:
            return False
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        age = self.scan_time - timestamp
        return 0 <= age.total_seconds() <= self.recent_cve_days * 86400

    def log_summary(self) -> None:
        logger.info("=== SCAN SUMMARY ===")
        logger.info("Total Images: %d", self.total_images)
        logger.info("Successful Scans: %d", self.successful_scans)
        logger.info("Failed Scans: %d", self.failed_scans)
        logger.info("Total Vulnerabilities: %d", self.total_vulnerabilities)
        logger.info("Recent CVEs: %d", self.recent_cves)
        logger.info("NVD Enriched: %d", self.nvd_enriched)
        logger.info("Fallback Enriched: %d", self.fallback_enriched)

        logger.info("Severity Distribution:")
        for severity, count in self.severity_counts.items():
            if count > 0:
                logger.info("  %s: %d", severity.capitalize(), count)


@overload
def fix_single_url(url: str) -> str: ...


@overload
def fix_single_url(url: object) -> object: ...


def fix_single_url(url: object) -> object:
    """Rejoin a URL that an older report format stored as '; '-separated characters."""
    if not isinstance(url, str) or not url.strip():
        return url

    url = url.strip()
    if (
        '; ' in url
        and len(url) > 50
        and url.count('; ') > 10
        and (url.startswith(('h; t; t; p', 'f; t; p')))
    ):
        fixed_url = url.replace('; ', '')
        logger.info("Fixed character-split URL: %s... -> %s", url[:80], fixed_url)
        return fixed_url

    return url


def ensure_proper_url_format(urls_data: object) -> list[str]:
    """Return a clean list of URLs from a string, a list or nothing."""
    if urls_data is None:
        return []

    if isinstance(urls_data, str):
        if urls_data.strip():
            return [fix_single_url(urls_data.strip())]
        return []

    if isinstance(urls_data, list):
        return [
            fix_single_url(url.strip())
            for url in urls_data
            if isinstance(url, str) and url.strip()
        ]

    return []


_csv_write_lock = threading.Lock()


def _ensure_description_quality(description: str, vuln_id: str, pkg_name: str) -> str:
    """Give every finding a one-line description a developer can read."""
    if not description or description.strip() == '':
        return f"Security vulnerability {vuln_id} affecting {pkg_name}"

    cleaned = description.replace('\n', ' ').replace('\r', ' ').strip()
    if cleaned.startswith('http') and len(cleaned.split()) == 1:
        return f"Security vulnerability {vuln_id} - See {cleaned} for details"
    if len(cleaned) < 20 and vuln_id not in cleaned:
        return f"{cleaned} - Vulnerability {vuln_id}"

    return cleaned


def _fixed_versions_for_report(
    finding: FindingData, vuln_id: str, *, comparison: bool
) -> tuple[str, str]:
    """Return the raw and display values for the report's fixed-version column."""
    fixed_versions = finding.get('fixed_versions', '')
    if not comparison and finding.get('fix_available') == 'Conflicting':
        fixed_versions = finding.get('reported_fixed_versions', fixed_versions)
    if not fixed_versions or fixed_versions.strip() == '':
        return fixed_versions, ''

    cleaned = fixed_versions.replace('\n', ' ').replace('\r', ' ').strip()
    if ',' in cleaned:
        versions = (item.strip() for item in cleaned.split(','))
        cleaned = ', '.join(dict.fromkeys(version for version in versions if version))
    if cleaned:
        logger.debug("Fixed versions for %s: %s", vuln_id, cleaned)

    return fixed_versions, cleaned


_DETECTORS = {
    'grype-sbom': 'grype (SBOM)',
    'trivy-sbom': 'trivy (SBOM)',
    'trivy+nvd-sbom': 'trivy+nvd (SBOM)',
    'trivy+osv-sbom': 'trivy+osv (SBOM)',
    'trivy+osv+nvd-sbom': 'trivy+osv+nvd (SBOM)',
    'nvd-sbom': 'grype+nvd (SBOM)',
    'osv-sbom': 'grype+osv (SBOM)',
    'osv+nvd-sbom': 'grype+osv+nvd (SBOM)',
    'nvd': 'grype+nvd',
    'osv': 'grype+osv',
}


_COMPARISON_COLUMNS = [
    'Grype ID',
    'Grype Severity',
    'Grype Fixed Versions',
    'Trivy ID',
    'Trivy Severity',
    'Trivy Fixed Versions',
    'Review',
]


_VENDOR_COLUMNS = {
    'Vendor Severity': 'severity',
    'Vendor Fixed Version': 'fixed_version',
    'Vendor Advisory URL': 'advisory_url',
    'Vendor Severity URL': 'severity_url',
    'Vendor Status': 'status',
}


def _action_for_finding(
    finding: FindingData, fixed_versions: str, *, comparison: bool
) -> str:
    vendor = finding.get('vendor') if comparison else None
    evidence = {
        'Fix Available': finding.get('fix_available', ''),
        'Fixed Versions': fixed_versions,
    }
    if vendor is not None:
        evidence.update(
            {
                'Vendor Status': vendor['status'],
                'Vendor Severity': vendor.get('severity', ''),
                'Vendor Fixed Version': vendor.get('fixed_version', ''),
                'Vendor Advisory URL': vendor.get('advisory_url', ''),
            }
        )
    return remediation_action(evidence)


def missing_report_columns(header: list[str], scanner: str) -> list[str]:
    expected = ['Published']
    if scanner == 'both':
        expected.extend(_COMPARISON_COLUMNS)
        expected.extend(_VENDOR_COLUMNS)
    expected.append(NEXT_ACTION_COLUMN)
    return [column for column in expected if column not in header]


def _comparison_values(finding: FindingData) -> list[str]:
    sources = finding.get('comparison', {})
    values: list[str] = []
    for scanner in ('grype', 'trivy'):
        evidence = sources.get(scanner)
        values.extend(
            (evidence['id'], evidence['severity'], evidence['fixed_versions'])
            if evidence is not None
            else ('', '', '')
        )
    vendor = finding.get('vendor')
    if vendor is None:
        return [*values, finding.get('review', ''), *('' for _ in _VENDOR_COLUMNS)]
    return [
        *values,
        finding.get('review', ''),
        vendor.get('severity', ''),
        vendor.get('fixed_version', ''),
        vendor.get('advisory_url', ''),
        vendor.get('severity_url', ''),
        vendor['status'],
    ]


def _reported_package_name(pkg_key: object, package: PackageFindings) -> str:
    name = package.get('name')
    if name is not None:
        return name
    name = str(pkg_key)
    suffix = f"@{package['version']}"
    return name.removesuffix(suffix)


def _finding_row(
    image: str,
    package_name: str,
    package: PackageFindings,
    vulnerability_id: str,
    finding: FindingData,
    *,
    comparison: bool,
) -> list[object]:
    description = _ensure_description_quality(
        finding.get('description', ''), vulnerability_id, package_name
    )
    raw_versions, fixed_versions = _fixed_versions_for_report(
        finding, vulnerability_id, comparison=comparison
    )
    if (
        not finding.get('description', '').strip()
        or len(finding.get('description', '').strip()) < 10
    ):
        logger.debug("Short/missing description for %s", vulnerability_id)
    if finding.get('fix_available') == 'Yes' and not fixed_versions:
        logger.debug(
            "Missing fixed versions for %s: %r", vulnerability_id, raw_versions
        )
    data_source = finding.get('data_source', 'grype-sbom')
    base_source = data_source.split('; ', 1)[0]
    row: list[object] = [
        image,
        package_name,
        package['version'],
        package['type'],
        package.get('cataloger', 'unknown'),
        package.get('source_path', 'unknown'),
        vulnerability_id,
        finding['severity'],
        data_source,
        description,
        '; '.join(ensure_proper_url_format(finding.get('urls', []))),
        finding.get('cvss_base_score'),
        finding.get('cvss_exploitability_score'),
        finding.get('cvss_impact_score'),
        finding.get('epss_percent', ''),
        finding.get('risk'),
        finding.get('fix_available', 'Unknown'),
        fixed_versions,
        finding.get('detected_by') or _DETECTORS.get(base_source, base_source),
        (
            'OS Package'
            if package.get('type', '').lower() in {'deb', 'rpm', 'apk'}
            else 'Application Package'
        ),
        finding.get('published', ''),
    ]
    if comparison:
        row.extend(_comparison_values(finding))
    row.append(_action_for_finding(finding, fixed_versions, comparison=comparison))
    return row


def write_results(
    image: str,
    merged_vulns: Findings,
    *,
    csv_file: str | Path | None = None,
    comparison: bool = False,
) -> None:
    if csv_file is None:
        csv_file = os.path.join(
            os.environ.get('SCAN_OUTPUT_DIR', 'output'), 'scan_results.csv'
        )

    rows_to_write: list[list[object]] = []
    for pkg_key, pkg_info in merged_vulns.items():
        package_name = _reported_package_name(pkg_key, pkg_info)
        for vuln_id, vuln_data in pkg_info['vulns'].items():
            rows_to_write.append(
                _finding_row(
                    image,
                    package_name,
                    pkg_info,
                    vuln_id,
                    vuln_data,
                    comparison=comparison,
                )
            )
    if rows_to_write:
        with (
            _csv_write_lock,
            open(csv_file, 'a', newline='', encoding='utf-8') as csvfile,
        ):
            csv.writer(csvfile).writerows(
                [
                    spreadsheet_safe_text(value) if isinstance(value, str) else value
                    for value in row
                ]
                for row in rows_to_write
            )
        logger.debug("Wrote %d vulnerability records for %s", len(rows_to_write), image)


def initialize_csv_file(config: ScanConfig) -> None:
    with open(config.scan_results_file, "w", newline="", encoding='utf-8') as csvfile:
        writer = csv.writer(csvfile)
        columns = [
            "Image",
            "Package",
            "Version",
            "Package Type",
            "Cataloger",
            "Source",
            "Vulnerability ID",
            "Severity",
            "Data Source",
            "Description",
            "URLs",
            "CVSS Base Score",
            "CVSS Exploitability Score",
            "CVSS Impact Score",
            "EPSS%",
            "RISK",
            "Fix Available",
            "Fixed Versions",
            "Detected By",
            "Package Responsible",
            "Published",
        ]
        if getattr(config, 'scanner', 'grype') == 'both':
            columns.extend(_COMPARISON_COLUMNS)
            columns.extend(_VENDOR_COLUMNS)
        columns.append(NEXT_ACTION_COLUMN)
        writer.writerow(columns)


def generate_excel_report(
    config: ScanConfig,
    stats: ScanStats,
    *,
    images: Sequence[str] = (),
    decision: ReleaseDecision | None = None,
    complete: bool = True,
    provenance: ReportProvenance | None = None,
    syft_inventories: Mapping[str, Path] | None = None,
) -> None:
    """Build the workbook. The import is late because the Excel module imports this one."""
    from containerscan_excel import generate_excel_report as generate

    generate(
        config,
        stats,
        images=images,
        decision=decision,
        complete=complete,
        provenance=provenance,
        syft_inventories=syft_inventories,
    )
