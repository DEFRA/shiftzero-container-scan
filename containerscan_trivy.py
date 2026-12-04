"""Build Trivy commands and normalise findings to the shared match format."""

from __future__ import annotations

import json

_OS_PACKAGE_TYPES = {
    'alpine': 'apk',
    'debian': 'deb',
    'ubuntu': 'deb',
    'redhat': 'rpm',
    'centos': 'rpm',
    'fedora': 'rpm',
    'rocky': 'rpm',
    'alma': 'rpm',
    'amazon': 'rpm',
    'oracle': 'rpm',
    'suse': 'rpm',
}


def trivy_image_sbom_command(image: str, timeout: int) -> list[str]:
    command = [
        'trivy',
        '--config',
        '',
        'image',
        '--cache-backend',
        'memory',
        '--no-progress',
        '--skip-version-check',
        '--timeout',
        f'{timeout}s',
        '--format',
        'cyclonedx',
    ]
    if image.startswith('registry:'):
        command.extend(('--image-src', 'remote'))
        image = image.removeprefix('registry:')
    return [*command, '--', image]


def trivy_sbom_scan_command(path: str, timeout: int) -> list[str]:
    return [
        'trivy',
        '--config',
        '',
        'sbom',
        '--scanners',
        'vuln',
        '--format',
        'json',
        '--skip-db-update',
        '--no-progress',
        '--skip-version-check',
        '--timeout',
        f'{timeout}s',
        path,
    ]


def _trivy_cvss(entry: dict) -> list[dict]:
    records = []
    preferred_source = entry.get('SeveritySource')
    for source, scores in (entry.get('CVSS') or {}).items():
        for label, version in (('V2', '2.0'), ('V3', '3.1'), ('V4', '4.0')):
            score = scores.get(f'{label}Score')
            if score is None:
                continue
            vector = scores.get(f'{label}Vector') or ''
            if label == 'V3' and vector.startswith('CVSS:3.0/'):
                version = '3.0'
            records.append(
                {
                    'version': version,
                    'type': 'Primary' if source == preferred_source else 'Secondary',
                    'metrics': {'baseScore': score},
                }
            )
    return records


def normalize_trivy_matches(report: dict) -> list[dict]:
    if not isinstance(report, dict) or report.get('SchemaVersion') != 2:
        raise ValueError("Trivy output must be a schema version 2 JSON report")
    results = report.get('Results', [])
    if not isinstance(results, list):
        raise TypeError("Trivy Results must be a list")

    matches: list[dict] = []
    for index, result in enumerate(results):
        if not isinstance(result, dict):
            raise TypeError("Each Trivy result must be an object")
        vulnerabilities = result.get('Vulnerabilities', [])
        if vulnerabilities is None:
            continue
        if not isinstance(vulnerabilities, list):
            raise TypeError("Trivy Vulnerabilities must be a list")

        matches.extend(
            _normalize_trivy_finding(entry, result, index) for entry in vulnerabilities
        )
    return matches


def _normalize_trivy_finding(entry: object, result: dict, index: int) -> dict:
    required = ('PkgName', 'InstalledVersion', 'VulnerabilityID')
    if not isinstance(entry, dict) or any(
        not isinstance(entry.get(field), str) or not entry[field] for field in required
    ):
        raise ValueError(
            "A Trivy finding is missing its package, version, or vulnerability ID"
        )

    name, version, vulnerability_id = (entry[field] for field in required)
    artifact = _trivy_artifact(entry, result, index, name, version)
    return {
        'artifact': artifact,
        'relatedVulnerabilities': [
            {'id': alias} for alias in entry.get('VendorIDs') or []
        ],
        'vulnerability': _trivy_vulnerability(entry, vulnerability_id),
    }


def _trivy_artifact(
    entry: dict, result: dict, index: int, name: str, version: str
) -> dict:
    identifier = entry.get('PkgIdentifier') or {}
    purl = identifier.get('PURL') or ''
    ecosystem = result.get('Type') or 'unknown'
    package_type = (
        purl[4:].partition('/')[0]
        if purl.startswith('pkg:')
        else _OS_PACKAGE_TYPES.get(ecosystem, ecosystem)
    )
    comparison_path = entry.get('PkgPath') or ''
    path = comparison_path
    if not path and result.get('Class') == 'lang-pkgs':
        path = result.get('Target') or ''
    package_id = json.dumps(
        [
            index,
            name,
            version,
            entry.get('PkgID'),
            identifier.get('BOMRef'),
            purl,
            path,
        ]
    )
    return {
        'id': package_id,
        'name': name,
        'version': version,
        'type': package_type,
        'foundBy': 'trivy',
        'purl': purl,
        'comparison_path': comparison_path,
        'locations': [{'path': path}] if path else [],
    }


def _trivy_vulnerability(entry: dict, vulnerability_id: str) -> dict:
    fixed_versions = [
        part.strip()
        for part in (entry.get('FixedVersion') or '').split(',')
        if part.strip()
    ]
    state = entry.get('Status') or ''
    if state == 'will_not_fix':
        state = 'wont-fix'

    return {
        'id': vulnerability_id,
        'severity': (entry.get('Severity') or 'unknown').title(),
        'description': entry.get('Description') or entry.get('Title'),
        'dataSource': entry.get('PrimaryURL'),
        'urls': entry.get('References') or [],
        'published': entry.get('PublishedDate') or '',
        'cvss': _trivy_cvss(entry),
        'fix': {'versions': fixed_versions, 'state': state},
    }
