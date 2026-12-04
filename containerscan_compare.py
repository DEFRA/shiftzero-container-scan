"""Reconcile Grype and Trivy findings for the same image."""

from __future__ import annotations

import json
import posixpath
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from urllib.parse import unquote

from containerscan_types import FindingData, Findings, PackageFindings, PackageKey

SEVERITY_RANK = {
    'unknown': 0,
    'negligible': 1,
    'low': 2,
    'medium': 3,
    'high': 4,
    'critical': 5,
}
OS_PACKAGE_TYPES = {'apk', 'deb', 'rpm'}
_APPLICATION_ECOSYSTEMS = {
    'python': 'pypi',
    'python-pkg': 'pypi',
    'pypi': 'pypi',
    'java-archive': 'maven',
    'jar': 'maven',
    'maven': 'maven',
    'go-module': 'golang',
    'gomod': 'golang',
    'gobinary': 'golang',
    'golang': 'golang',
    'rust-crate': 'cargo',
    'cargo': 'cargo',
}
_PYTHON_NAME_SEPARATOR = re.compile(r'[-_.]+')
_CVE = re.compile(r'CVE-\d{4}-\d+')
_GHSA = re.compile(r'GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}')


@dataclass(frozen=True)
class Finding:
    package_key: PackageKey
    identifier: str
    data: FindingData
    package: PackageFindings


def _cve_aliases(findings: list[Finding]) -> dict[str, str]:
    candidates: defaultdict[str, set[str]] = defaultdict(set)
    for finding in findings:
        identifier = finding.identifier
        aliases = finding.data.get('aliases', ())
        if _GHSA.fullmatch(identifier):
            candidates[identifier].update(
                alias for alias in aliases if _CVE.fullmatch(alias)
            )
        elif _CVE.fullmatch(identifier):
            for alias in aliases:
                if _GHSA.fullmatch(alias):
                    candidates[alias].add(identifier)
    return {
        alias: next(iter(ids)) for alias, ids in candidates.items() if len(ids) == 1
    }


def _package_path(package: PackageFindings) -> str:
    path = package.get('comparison_path', package.get('source_path'))
    return (
        posixpath.normpath('/' + path.lstrip('/')) if path and path != 'unknown' else ''
    )


def _package_identity(package: PackageFindings) -> tuple[str, str]:
    native_type = package['type']
    ecosystem = _APPLICATION_ECOSYSTEMS.get(native_type)
    name = package['name']
    if ecosystem is None:
        return native_type, name

    # The package URL carries the Maven group and the full Go module path.
    prefix = f'pkg:{ecosystem}/'
    purl = package.get('purl', '')
    if ecosystem == 'maven':
        name = name.replace(':', '/', 1)
    if purl.startswith(prefix):
        coordinates = purl[len(prefix) :].split('?', 1)[0].split('#', 1)[0]
        name = unquote(coordinates.split('@', 1)[0]) or name
    if ecosystem == 'pypi':
        name = _PYTHON_NAME_SEPARATOR.sub('-', name.lower())
    return ecosystem, name


def _same_instance(
    left: PackageFindings, right: PackageFindings, unambiguous: bool
) -> bool:
    left_arch, right_arch = left.get('architecture'), right.get('architecture')
    if left_arch and right_arch and left_arch != right_arch:
        return False
    if left['type'] in OS_PACKAGE_TYPES:
        return unambiguous or bool(left_arch and left_arch == right_arch)
    left_path, right_path = _package_path(left), _package_path(right)
    if left_path and right_path:
        return left_path == right_path
    return unambiguous


def _versions(data: FindingData) -> set[str]:
    return {
        part.strip()
        for part in data.get('fixed_versions', '').split(',')
        if part.strip()
    }


def _fix_consensus(findings: list[FindingData]) -> tuple[str, str]:
    version_sets = [versions for data in findings if (versions := _versions(data))]
    shared = set.intersection(*version_sets) if version_sets else set()
    states = {data.get('fix_available', 'Unknown') for data in findings}
    if (
        'Conflicting' in states
        or ('No' in states and ('Yes' in states or bool(version_sets)))
        or (version_sets and not shared)
    ):
        return 'Conflicting', ''
    if shared or 'Yes' in states:
        return 'Yes', ', '.join(sorted(shared))
    return ('No' if states == {'No'} else 'Unknown'), ''


def _reported_versions(data: FindingData) -> str:
    return data.get('reported_fixed_versions', data.get('fixed_versions', ''))


def _review_notes(findings: list[FindingData]) -> set[str]:
    return {
        note for data in findings for note in data.get('review', '').split('; ') if note
    }


def merge_duplicate_matches(findings: list[FindingData], scanner: str) -> FindingData:
    """Summarise same-scanner evidence for one installed package and advisory."""
    if len(findings) == 1:
        return findings[0]

    result = max(
        findings,
        key=lambda data: (
            SEVERITY_RANK.get(data['severity'].lower(), 0),
            data.get('cvss_base_score') is not None,
            json.dumps(data, sort_keys=True),
        ),
    ).copy()
    result['aliases'] = sorted(
        {alias for data in findings for alias in data.get('aliases', [])}
    )
    result['urls'] = sorted({url for data in findings for url in data.get('urls', [])})
    result['fix_available'], result['fixed_versions'] = _fix_consensus(findings)
    reported = {
        version.strip()
        for data in findings
        for version in _reported_versions(data).split(',')
        if version.strip()
    }
    result['reported_fixed_versions'] = ', '.join(sorted(reported))
    notes = _review_notes(findings)
    if result.get('fix_available') == 'Conflicting':
        notes.add(f'{scanner.title()} matches disagree on a fix')
    elif result.get('fixed_versions') and reported != _versions(result):
        notes.add(f'{scanner.title()} matches report different fixed versions')
    result['review'] = '; '.join(sorted(notes))
    return result


def _merge_finding(grype: Finding | None, trivy: Finding | None) -> FindingData:
    available = [item.data for item in (grype, trivy) if item is not None]
    result = available[0].copy()
    result['comparison'] = {
        name: {
            'id': item.data.get('reported_ids', item.identifier),
            'severity': item.data['severity'],
            'fixed_versions': _reported_versions(item.data),
        }
        for name, item in (('grype', grype), ('trivy', trivy))
        if item is not None
    }
    if len(available) == 1:
        return result

    left, right = available
    result['data_source'] = '; '.join(
        dict.fromkeys(data['data_source'] for data in available)
    )
    result['detected_by'] = 'grype+trivy (SBOM)'
    result['severity'] = max(
        (left['severity'], right['severity']),
        key=lambda severity: SEVERITY_RANK.get(severity.lower(), 0),
    )
    result['urls'] = list(
        dict.fromkeys([*left.get('urls', []), *right.get('urls', [])])
    )
    result['published'] = left.get('published') or right.get('published', '')
    if left.get('cvss_base_score') is None:
        result['cvss_base_score'] = right.get('cvss_base_score')
        result['cvss_exploitability_score'] = right.get('cvss_exploitability_score')
        result['cvss_impact_score'] = right.get('cvss_impact_score')
    if right.get('description') and not left.get('description'):
        result['description'] = right.get('description', '')

    notes = sorted(_review_notes(available))
    if left['severity'].lower() != right['severity'].lower():
        notes.append('Severity differs')
    left_fixes, right_fixes = _versions(left), _versions(right)
    if left_fixes != right_fixes:
        notes.append('Fixed versions differ')
    if left.get('fix_available') != right.get('fix_available'):
        notes.append('Fix availability differs')
    result['fix_available'], result['fixed_versions'] = _fix_consensus(available)
    result['review'] = '; '.join(notes)
    return result


def _unique_instances(findings: list[Finding], scanner: str) -> list[Finding]:
    instances = defaultdict(list)
    for finding in findings:
        instances[finding.package_key].append(finding)
    unique = []
    for items in instances.values():
        if len(items) == 1:
            unique.append(items[0])
            continue
        primary = min(items, key=lambda item: item.identifier)
        reported_ids = ', '.join(sorted({item.identifier for item in items}))
        unique.append(
            Finding(
                primary.package_key,
                primary.identifier,
                {
                    **merge_duplicate_matches([item.data for item in items], scanner),
                    'reported_ids': reported_ids,
                },
                primary.package,
            )
        )
    return unique


def merge_scanner_results(grype: Findings, trivy: Findings) -> Findings:
    """Merge unambiguous matches and retain separate package instances."""
    indexed = {}
    for scanner, packages in (('grype', grype), ('trivy', trivy)):
        indexed[scanner] = [
            Finding(package_key, identifier, data, package)
            for package_key, package in packages.items()
            for identifier, data in package['vulns'].items()
        ]
    aliases = _cve_aliases([item for items in indexed.values() for item in items])
    groups: defaultdict[tuple[str, str, str, str], dict[str, list[Finding]]] = (
        defaultdict(lambda: {'grype': [], 'trivy': []})
    )
    for scanner, items in indexed.items():
        for item in items:
            package = item.package
            canonical = aliases.get(item.identifier, item.identifier) or item.identifier
            group_key = (
                *_package_identity(package),
                package['version'],
                canonical,
            )
            groups[group_key][scanner].append(item)

    combined: Findings = {}
    for group_key, scanners in groups.items():
        canonical = group_key[-1]
        left = _unique_instances(scanners['grype'], 'grype')
        right = _unique_instances(scanners['trivy'], 'trivy')
        for grype_item, trivy_item in _match_instances(left, right):
            primary = grype_item or trivy_item
            if primary is None:
                raise ValueError("Scanner matching produced an empty finding pair")
            # Keep engine-local identities distinct if more than one instance remains.
            engine = 'grype' if grype_item else 'trivy'
            identity = (engine, primary.package_key)
            if identity not in combined:
                combined[identity] = {**primary.package, 'vulns': {}}
            findings = combined[identity]['vulns']
            findings[canonical] = _merge_finding(grype_item, trivy_item)
    return combined


def _match_instances(
    left: list[Finding], right: list[Finding]
) -> list[tuple[Finding | None, Finding | None]]:
    unambiguous = len(left) == len(right) == 1
    candidates = {
        gi: [
            ti
            for ti, trivy_item in enumerate(right)
            if _same_instance(grype_item.package, trivy_item.package, unambiguous)
        ]
        for gi, grype_item in enumerate(left)
    }
    incoming = Counter(
        candidate for options in candidates.values() for candidate in options
    )
    pairs = {
        gi: options[0]
        for gi, options in candidates.items()
        if len(options) == 1 and incoming[options[0]] == 1
    }
    matches: list[tuple[Finding | None, Finding | None]] = [
        (item, right[pairs[i]] if i in pairs else None) for i, item in enumerate(left)
    ]
    matches.extend(
        (None, item) for i, item in enumerate(right) if i not in pairs.values()
    )
    return matches
