"""Normalise, enrich, filter and consolidate scanner findings."""

from __future__ import annotations

import logging
import os
from collections import defaultdict
from urllib.parse import parse_qs

from containerscan_compare import merge_duplicate_matches
from containerscan_enrichment import (
    VulnerabilityEnricher,
    _numeric_score,
    get_global_enricher,
)
from containerscan_errors import DataValidationError
from containerscan_grype import (
    extract_fix_information,
    match_cvss_scores,
    match_epss_percent,
    normalize_grype_matches,
)
from containerscan_report import ensure_proper_url_format
from containerscan_types import (
    FindingData,
    Findings,
    NormalizedMatch,
    PackageDetails,
    PackageKey,
)

logger = logging.getLogger(__name__)


def _determine_cataloger(pkg_type: str, source_path: str) -> str:
    """Infer a Syft cataloger when the artifact omits its cataloger name."""
    if pkg_type == 'deb' or '/var/lib/dpkg/' in source_path:
        return 'dpkg-cataloger'
    if pkg_type == 'rpm' or '/var/lib/rpm/' in source_path:
        return 'rpm-cataloger'
    if pkg_type == 'apk' or '/lib/apk/' in source_path:
        return 'apk-cataloger'
    if 'java' in pkg_type.lower():
        return 'java-cataloger'
    if 'python' in pkg_type.lower():
        return 'python-cataloger'
    if 'node' in pkg_type.lower() or 'npm' in pkg_type.lower():
        return 'npm-cataloger'
    return f"{pkg_type}-cataloger"


def _package_key(artifact: dict) -> PackageKey:
    if artifact.get('id'):
        return ('id', artifact['id'])
    locations = tuple(
        sorted(
            (
                location.get('path') or '',
                location.get('accessPath') or '',
                location.get('layerID') or '',
            )
            for location in (artifact.get('locations') or [])
        )
    )
    return (
        'coordinates',
        artifact.get('name'),
        artifact.get('version'),
        artifact.get('type'),
        artifact.get('purl'),
        artifact.get('architecture'),
        locations,
    )


def _package_details(artifact: dict) -> PackageDetails:
    locations = artifact.get('locations') or []
    first_location = locations[0] if locations else {}
    source_path = (
        first_location.get('path') or first_location.get('accessPath') or 'unknown'
    )
    package_type = artifact.get('type', 'unknown')
    qualifiers = parse_qs(
        (artifact.get('purl') or '').split('?', 1)[-1].split('#', 1)[0]
    )
    architecture = (qualifiers.get('arch') or [artifact.get('architecture') or ''])[0]
    architecture = {'aarch64': 'arm64', 'x86_64': 'amd64'}.get(
        architecture, architecture
    )
    return {
        'name': artifact.get('name', 'unknown'),
        'version': artifact.get('version', 'unknown'),
        'type': package_type,
        'locations': locations,
        'architecture': architecture,
        'comparison_path': artifact.get('comparison_path', source_path),
        'purl': artifact.get('purl') or '',
        'cataloger': artifact.get('foundBy')
        or _determine_cataloger(package_type, source_path),
        'source_path': source_path,
    }


def _build_package_catalog(sbom_data: dict) -> dict[PackageKey, PackageDetails]:
    return {
        _package_key(artifact): _package_details(artifact)
        for artifact in sbom_data['artifacts']
        if isinstance(artifact, dict)
    }


def _match_documents(match: dict) -> tuple[dict, dict]:
    if not isinstance(match, dict):
        raise DataValidationError(
            f"Vulnerability match must be a dict, got {type(match)}"
        )
    artifact = match.get('artifact')
    vulnerability = match.get('vulnerability')
    if not isinstance(artifact, dict) or not isinstance(vulnerability, dict):
        raise DataValidationError(
            "Vulnerability match must include an artifact and a vulnerability"
        )
    return artifact, vulnerability


def _base_finding(
    match: dict, vulnerability: dict, vulnerability_id: str, scanner: str
) -> FindingData:
    urls = ensure_proper_url_format(vulnerability.get('urls', []))
    source_url = vulnerability.get('dataSource')
    if isinstance(source_url, str) and source_url.startswith(('https://', 'http://')):
        urls = [*dict.fromkeys([source_url, *urls])]
    description = (vulnerability.get('description') or '').strip()
    if not description:
        namespace = vulnerability.get('namespace')
        description = (
            f"Vulnerability in {namespace} namespace"
            if namespace
            else f"Security vulnerability {vulnerability_id}"
        )
    fix_available, fixed_versions = extract_fix_information(vulnerability, match)
    finding: FindingData = {
        'severity': vulnerability.get('severity', 'unknown'),
        'published': vulnerability.get('published', ''),
        'description': description,
        'urls': urls,
        'data_source': f'{scanner}-sbom',
        'epss_percent': match_epss_percent(vulnerability.get('epss'), vulnerability_id),
        'risk': _numeric_score(vulnerability.get('risk')),
        'aliases': [
            alias
            for related in match.get('relatedVulnerabilities') or []
            if isinstance(related, dict) and isinstance(alias := related.get('id'), str)
        ],
        'fix_available': fix_available,
        'fixed_versions': fixed_versions,
    }
    scores = match_cvss_scores(vulnerability.get('cvss'))
    finding['cvss_base_score'] = scores.get('cvss_base_score')
    finding['cvss_exploitability_score'] = scores.get('cvss_exploitability_score')
    finding['cvss_impact_score'] = scores.get('cvss_impact_score')
    return finding


def _process_vulnerability_match(
    match: dict,
    package_catalog: dict[PackageKey, PackageDetails],
    enricher: VulnerabilityEnricher | None,
    *,
    scanner: str = 'grype',
) -> NormalizedMatch:
    """Process one normalised match and optionally enrich its metadata."""
    artifact, vulnerability = _match_documents(match)
    vuln_id = vulnerability.get('id', 'unknown')
    pkg_key = _package_key(artifact)
    pkg_info = package_catalog.get(pkg_key) or _package_details(artifact)
    vuln_info = _base_finding(match, vulnerability, vuln_id, scanner)
    _enrich_finding(vuln_id, vuln_info, enricher, scanner=scanner)
    return {
        'package_key': pkg_key,
        'package_name': pkg_info['name'],
        'package_version': pkg_info['version'],
        'package_type': pkg_info['type'],
        'cataloger': pkg_info['cataloger'],
        'source_path': pkg_info['source_path'],
        'architecture': pkg_info['architecture'],
        'comparison_path': pkg_info['comparison_path'],
        'purl': pkg_info.get('purl') or artifact.get('purl') or '',
        'vulnerability_id': vuln_id,
        'vulnerability_data': vuln_info,
    }


def _enrich_finding(
    vuln_id: str,
    finding: FindingData,
    enricher: VulnerabilityEnricher | None,
    *,
    scanner: str,
) -> None:
    if not enricher:
        return
    try:
        enriched, source = enricher.enrich_vulnerability({'id': vuln_id})
        if source == 'grype':
            return
        if scanner == 'both':
            finding['data_source'] += f'; {source}-sbom'
        elif scanner == 'grype':
            finding['data_source'] = f'{source}-sbom'
        else:
            finding['data_source'] = f'{scanner}+{source}-sbom'
        urls = ensure_proper_url_format(enriched.get('urls', []))
        finding.update(
            {
                'published': finding['published'] or enriched.get('published', ''),
                'description': (enriched.get('description') or '').strip()
                or finding['description'],
                'urls': list(dict.fromkeys([*finding['urls'], *urls])),
            }
        )
        if finding.get('cvss_base_score') is None:
            finding['cvss_base_score'] = _numeric_score(enriched.get('cvss_base_score'))
            finding['cvss_exploitability_score'] = _numeric_score(
                enriched.get('cvss_exploitability_score')
            )
            finding['cvss_impact_score'] = _numeric_score(
                enriched.get('cvss_impact_score')
            )
    except (AttributeError, KeyError, TypeError, ValueError) as e:
        logger.warning("Enrichment failed for %s: %s", vuln_id, e)


def _convert_to_merged_format(
    all_vulnerabilities: list[NormalizedMatch], *, scanner: str = 'grype'
) -> Findings:
    """Group vulnerability records by package instance and vulnerability ID."""
    merged_vulns: Findings = {}
    matches: defaultdict[tuple[PackageKey, str], list[FindingData]] = defaultdict(list)
    for vuln_record in all_vulnerabilities:
        pkg_name = vuln_record['package_name']
        pkg_version = vuln_record['package_version']
        vuln_id = vuln_record['vulnerability_id']
        pkg_key = vuln_record['package_key']

        if pkg_key not in merged_vulns:
            merged_vulns[pkg_key] = {
                'name': pkg_name,
                'version': pkg_version,
                'type': vuln_record['package_type'],
                'locations': [],
                'cataloger': vuln_record['cataloger'],
                'source_path': vuln_record['source_path'],
                'architecture': vuln_record.get('architecture', ''),
                'comparison_path': vuln_record.get(
                    'comparison_path', vuln_record['source_path']
                ),
                'purl': vuln_record.get('purl', ''),
                'vulns': {},
            }

        matches[pkg_key, vuln_id].append(vuln_record['vulnerability_data'])

    for (pkg_key, vuln_id), findings in matches.items():
        merged_vulns[pkg_key]['vulns'][vuln_id] = merge_duplicate_matches(
            findings, scanner
        )

    return merged_vulns


def deduplicate_vulnerabilities_by_severity(
    merged_vulns: Findings, enable_dedup: bool = True
) -> Findings:
    """Keep the strongest finding for each package in single-scanner mode."""
    if not enable_dedup:
        return merged_vulns
    dedup_stats = {'packages_processed': 0, 'cves_removed': 0}
    for pkg_key, pkg_info in merged_vulns.items():
        findings = pkg_info['vulns']
        if len(findings) <= 1:
            continue
        kept_id, kept = max(findings.items(), key=_finding_priority)
        removed = [identifier for identifier in findings if identifier != kept_id]
        pkg_info['vulns'] = {kept_id: kept}
        dedup_stats['packages_processed'] += 1
        dedup_stats['cves_removed'] += len(removed)
        logger.info(
            "Deduplicated %s: kept %s (%s, CVSS: %s), removed: %s",
            pkg_key,
            kept_id,
            kept['severity'],
            kept.get('cvss_base_score', 'N/A'),
            ', '.join(removed),
        )
    if dedup_stats['packages_processed'] > 0:
        logger.info(
            "Deduplication summary: %d packages processed, %d CVEs removed",
            dedup_stats['packages_processed'],
            dedup_stats['cves_removed'],
        )
    return merged_vulns


_SEVERITY_ORDER = {
    'critical': 4,
    'high': 3,
    'medium': 2,
    'low': 1,
    'negligible': 0,
    'unknown': 0,
}


def _finding_priority(item: tuple[str, FindingData]) -> tuple[int, float, str]:
    identifier, finding = item
    return (
        _SEVERITY_ORDER.get(finding['severity'].lower(), 0),
        float(finding.get('cvss_base_score', '0') or '0'),
        identifier,
    )


def _consolidated_fix(vulnerabilities: list[FindingData]) -> tuple[str, str]:
    states = {finding.get('fix_available', 'Unknown') for finding in vulnerabilities}
    state = next(
        (
            candidate
            for candidate in ('Conflicting', 'Yes', 'Unknown')
            if candidate in states
        ),
        'No',
    )
    versions = sorted(
        {
            value
            for finding in vulnerabilities
            if (
                value := (
                    finding.get('reported_fixed_versions', '')
                    if finding.get('fix_available') == 'Conflicting'
                    else finding.get('fixed_versions', '')
                )
            )
        }
    )
    return state, '; '.join(versions)


def _consolidated_finding(
    identifiers: list[str], vulnerabilities: list[FindingData]
) -> FindingData:
    severity = max(
        vulnerabilities,
        key=lambda finding: _SEVERITY_ORDER.get(finding['severity'].lower(), 0),
    )['severity']
    scores = [
        _numeric_score(finding.get('cvss_base_score')) for finding in vulnerabilities
    ]
    fix_available, fixed_versions = _consolidated_fix(vulnerabilities)
    return {
        'severity': severity,
        'aliases': identifiers,
        'description': f"Multiple vulnerabilities found: {', '.join(identifiers)}",
        'urls': list(
            dict.fromkeys(
                url for finding in vulnerabilities for url in finding.get('urls', [])
            )
        ),
        'cvss_base_score': max(
            (score for score in scores if score is not None), default=None
        ),
        'cvss_exploitability_score': '',
        'cvss_impact_score': '',
        'epss_percent': max(
            (
                finding['epss_percent']
                for finding in vulnerabilities
                if finding.get('epss_percent') not in (None, '')
            ),
            key=float,
            default='',
        ),
        'risk': max(
            (
                risk
                for finding in vulnerabilities
                if (risk := finding.get('risk')) is not None
            ),
            default=None,
        ),
        'fix_available': fix_available,
        'fixed_versions': fixed_versions,
        'data_source': vulnerabilities[0]['data_source'],
        'cve_count': len(identifiers),
        'all_cve_ids': ', '.join(identifiers),
        'published': '; '.join(
            finding['published']
            for identifier, finding in zip(identifiers, vulnerabilities, strict=True)
            if identifier.startswith('CVE-') and finding.get('published')
        ),
    }


def consolidate_package_vulnerabilities(
    merged_vulns: Findings, enable_consolidation: bool = False
) -> Findings:
    """Consolidate package findings for the optional single-scanner view."""
    if not enable_consolidation:
        return merged_vulns
    for pkg_key, pkg_info in merged_vulns.items():
        if len(pkg_info['vulns']) <= 1:
            continue
        identifiers = list(pkg_info['vulns'])
        consolidated = _consolidated_finding(
            identifiers, list(pkg_info['vulns'].values())
        )
        key = f"CONSOLIDATED-{len(identifiers)}-CVES"
        pkg_info['vulns'] = {key: consolidated}
        logger.info(
            "Consolidated %s: %d CVEs → %s (%s, max CVSS: %s)",
            pkg_key,
            len(identifiers),
            key,
            consolidated['severity'],
            consolidated.get('cvss_base_score'),
        )
    return merged_vulns


def parse_and_enrich_vulnerabilities_sbom_only(
    vuln_data: dict,
    sbom_data: dict,
    image: str,
    *,
    comparison: bool = False,
) -> Findings:
    """Process Grype matches using the corresponding SBOM package catalog."""
    try:
        matches = normalize_grype_matches(vuln_data, sbom_data)
    except ValueError as exc:
        raise DataValidationError(str(exc)) from exc
    return _report_matches(
        matches,
        _build_package_catalog(sbom_data) if matches else {},
        image,
        comparison=comparison,
    )


def _report_matches(
    matches: list[dict],
    package_catalog: dict[PackageKey, PackageDetails],
    image: str,
    *,
    scanner: str = 'grype',
    comparison: bool = False,
) -> Findings:
    if not matches:
        return {}
    enricher = None if comparison else get_global_enricher()
    all_vulnerabilities = [
        _process_vulnerability_match(match, package_catalog, enricher, scanner=scanner)
        for match in matches
    ]
    logger.info(
        "%s: Processed %d vulnerability matches", image, len(all_vulnerabilities)
    )
    merged_vulns = _convert_to_merged_format(all_vulnerabilities, scanner=scanner)
    if comparison:
        return merged_vulns
    enable_dedup = os.environ.get('DEDUPLICATE_CVES', 'true').lower() == 'true'
    enable_consolidation = os.environ.get('CONSOLIDATE_CVES', 'false').lower() == 'true'
    if enable_consolidation:
        return consolidate_package_vulnerabilities(merged_vulns, enable_consolidation)
    if enable_dedup:
        return deduplicate_vulnerabilities_by_severity(merged_vulns, enable_dedup)
    return merged_vulns
