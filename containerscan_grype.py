"""Build Syft and Grype commands and read the Grype match format."""

from __future__ import annotations

from operator import itemgetter

from containerscan_enrichment import _cvss_fields, _numeric_score
from containerscan_types import CvssScores


def syft_sbom_command(
    image: str, scope: str, output_format: str, config_path: str
) -> list[str]:
    # '--' stops an image name that starts with '-' being read as a Syft option.
    return [
        'syft',
        '--config',
        config_path,
        '--scope',
        scope,
        '-o',
        output_format,
        '--',
        image,
    ]


def grype_sbom_scan_command(path: str, config_path: str) -> list[str]:
    return ['grype', '--config', config_path, f'sbom:{path}', '-o', 'json']


def extract_fix_information(vulnerability: dict, match: dict) -> tuple[str, str]:
    """Return the reported fix status and package versions for this match."""
    fix_available = 'Unknown'
    artifact = match.get('artifact') or {}
    fix_records = (vulnerability.get('fix'), match.get('fix'), artifact.get('fix'))
    for fix in fix_records:
        if not isinstance(fix, dict):
            continue
        versions = fix.get('versions')
        if not isinstance(versions, list):
            versions = []
        if not versions:
            available = fix.get('available')
            if isinstance(available, list):
                versions = [
                    entry.get('version')
                    for entry in available
                    if isinstance(entry, dict)
                ]
        versions = list(
            dict.fromkeys(
                version.strip()
                for version in versions
                if isinstance(version, str) and version.strip()
            )
        )
        if versions:
            return 'Yes', ', '.join(versions)
        state = fix.get('state')
        if state == 'fixed':
            fix_available = 'Yes'
        elif state in ('not-fixed', 'wont-fix') and fix_available == 'Unknown':
            fix_available = 'No'
    fixed_in_version = vulnerability.get('fixedInVersion')
    if isinstance(fixed_in_version, str) and fixed_in_version.strip():
        return 'Yes', fixed_in_version.strip()
    return fix_available, ''


def normalize_grype_matches(vuln_data: dict, sbom_data: dict) -> list[dict]:
    """Require Grype matches and Syft artifacts before processing findings."""
    if not isinstance(vuln_data, dict):
        raise ValueError(f"vuln_data must be a dict, got {type(vuln_data)}")

    if not isinstance(sbom_data, dict):
        raise ValueError(f"sbom_data must be a dict, got {type(sbom_data)}")

    artifacts = sbom_data.get('artifacts')
    if not isinstance(artifacts, list):
        raise ValueError(f"SBOM artifacts must be a list, got {type(artifacts)}")

    matches = vuln_data.get('matches')
    if not isinstance(matches, list):
        raise ValueError(f"Vulnerability matches must be a list, got {type(matches)}")
    return matches


def match_cvss_scores(entries: object) -> CvssScores:
    """Pick the best CVSS record in the normalised match format."""
    cvss_versions = {'2': 1, '2.0': 1, '3.0': 2, '3.1': 3, '4.0': 4}
    candidates = []
    if isinstance(entries, list):
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(
                entry.get('metrics'), dict
            ):
                continue
            scores = _cvss_fields(entry['metrics'])
            if scores.get('cvss_base_score') is not None:
                priority = (
                    cvss_versions.get(str(entry.get('version')), 0),
                    str(entry.get('type', '')).lower() == 'primary',
                )
                candidates.append((priority, scores))
    if candidates:
        return max(candidates, key=itemgetter(0))[1]
    return _cvss_fields({})


def match_epss_percent(entries: object, vulnerability_id: str) -> str:
    """Choose an EPSS record for the advisory and return it as a percent."""
    if isinstance(entries, dict):
        entries = [entries]
    if not isinstance(entries, list):
        return ''
    candidates = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        score = _numeric_score(
            entry.get('epss', entry.get('score', entry.get('probability')))
        )
        if score is not None and 0 <= score <= 1:
            candidates.append(
                (
                    entry.get('cve') == vulnerability_id,
                    str(entry.get('date') or ''),
                    score,
                )
            )
    if not candidates:
        return ''
    return f"{max(candidates)[2] * 100:.3f}"
