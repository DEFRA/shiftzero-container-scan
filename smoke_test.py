"""Run ContainerScan against three digest-pinned generic images using local Docker."""

from __future__ import annotations

import csv
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, TypeAlias

from containerscan_grype import extract_fix_information

DEBIAN = (
    'debian@sha256:b1a741487078b369e78119849663d7f1a5341ef2768798f7b7406c4240f86aef'
)
ALPINE = (
    'alpine@sha256:8a1f59ffb675680d47db6337b49d22281a139e9d709335b492be023728e11715'
)
PYTHON = 'python:3.11.18-slim-trixie@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34'
REQUESTS_WHEEL = '70761cfe03c773ceb22aa2f671b4757976145175cdfca038c02654d061d6dcc6'
TRIVY_FLAGS = (
    '--scanners',
    'vuln',
    '--format',
    'json',
    '--skip-db-update',
    '--skip-java-db-update',
    '--offline-scan',
    '--skip-version-check',
    '--no-progress',
    '--cache-backend',
    'memory',
)


EvidenceKey: TypeAlias = tuple[str, str, str]
EvidenceValue: TypeAlias = tuple[str, frozenset[str]]
Evidence: TypeAlias = dict[EvidenceKey, set[EvidenceValue]]


def check(condition: object, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def run(*args: str, **kwargs: Any) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, text=True, check=True, timeout=600, **kwargs)


def capture(*args: str) -> str:
    return run(*args, stdout=subprocess.PIPE).stdout


def scan_json(
    folder: Path, filename: str, *command: str, **kwargs: Any
) -> dict[str, Any]:
    file = folder / filename
    with file.open('w', encoding='utf-8') as output:
        run(*command, stdout=output, **kwargs)
    return json.loads(file.read_text(encoding='utf-8'))


def versions(value: str) -> frozenset[str]:
    return frozenset(part.strip() for part in value.split(',') if part.strip())


def evidence_package_name(name: str, package_type: str) -> str:
    if package_type in {'python', 'python-pkg', 'pypi'}:
        return re.sub(r'[-_.]+', '-', name).lower()
    return name


def trivy_evidence(
    report: dict[str, Any], image: str
) -> tuple[
    Counter[tuple[str, str]], Counter[tuple[str, EvidenceKey, EvidenceValue]], Evidence
]:
    check(
        image in report['Metadata']['RepoDigests'],
        f'Trivy image digest mismatch for {image}',
    )
    inventory: Counter[tuple[str, str]] = Counter()
    findings: Counter[tuple[str, EvidenceKey, EvidenceValue]] = Counter()
    evidence: Evidence = defaultdict(set)
    for result in report['Results']:
        ecosystem = result['Type']
        for package in result.get('Packages') or []:
            identifier = package.get('Identifier', {}).get('PURL')
            if not identifier:
                raise RuntimeError(f'Missing package URL for {package["Name"]}')
            inventory[ecosystem, identifier] += 1
        for finding in result.get('Vulnerabilities') or []:
            package_name = finding['PkgName']
            native_key = (
                package_name,
                finding['InstalledVersion'],
                finding['VulnerabilityID'],
            )
            metadata = (
                finding['Severity'].lower(),
                versions(finding.get('FixedVersion', '')),
            )
            findings[(ecosystem, native_key, metadata)] += 1
            evidence_key = (
                evidence_package_name(package_name, ecosystem),
                *native_key[1:],
            )
            evidence[evidence_key].add(metadata)
    return inventory, findings, evidence


def grype_evidence(report: dict[str, Any]) -> Evidence:
    evidence: Evidence = defaultdict(set)
    for match in report['matches']:
        package, advisory = match['artifact'], match['vulnerability']
        key = (
            evidence_package_name(package['name'], package['type']),
            package['version'],
            advisory['id'],
        )
        _, fixes = extract_fix_information(advisory, match)
        evidence[key].add((advisory['severity'].lower(), versions(fixes)))
    return evidence


def check_scanner_coverage(
    rows: list[dict[str, str]], scanner: str, evidence: Evidence
) -> None:
    observed: set[EvidenceKey] = set()
    for row in rows:
        reported = row[f'{scanner} ID']
        if not reported:
            continue
        prefix = (
            evidence_package_name(row['Package'], row['Package Type']),
            row['Version'],
        )
        metadata = (
            row[f'{scanner} Severity'].lower(),
            versions(row[f'{scanner} Fixed Versions']),
        )
        keys = {(*prefix, identifier.strip()) for identifier in reported.split(',')}
        check(
            any(metadata in evidence.get(key, set()) for key in keys),
            f'{scanner} severity or fix evidence differs for {prefix} {reported}',
        )
        observed.update(keys)
    missing = evidence.keys() - observed
    unexpected = observed - evidence.keys()
    check(
        not (missing or unexpected),
        f'{scanner} finding coverage differs. Missing {len(missing)} {sorted(missing)[:3]}; '
        f'unexpected {len(unexpected)} {sorted(unexpected)[:3]}',
    )


def check_report(
    rows: list[dict[str, str]],
    grype: Evidence,
    trivy: Evidence,
    outside_vendor_scope: bool,
) -> int:
    check(rows, 'Missing combined findings')
    shared = [row for row in rows if row['Grype ID'] and row['Trivy ID']]
    check(shared, 'No cross-scanner finding was merged')
    counts = Counter(
        (
            row['Package Type'],
            row['Package'],
            row['Version'],
            row['Source'],
            row['Vulnerability ID'],
        )
        for row in rows
    )
    check(
        max(counts.values()) == 1,
        'Duplicate package-instance finding in combined report',
    )
    check_scanner_coverage(rows, 'Grype', grype)
    check_scanner_coverage(rows, 'Trivy', trivy)
    for row in rows:
        outside = outside_vendor_scope or row['Package Type'] != 'deb'
        check(
            (row['Vendor Status'] == 'Package outside Debian review scope') == outside
            and row['Vendor Status'],
            f'Unexpected vendor scope for {row["Package"]} {row["Version"]}',
        )
    return len(shared)


def build_python_fixture(folder: Path) -> str:
    context = folder / 'fixture'
    context.mkdir()
    (context / 'requirements.txt').write_text(
        f'requests==2.32.3 --hash=sha256:{REQUESTS_WHEEL}\n', encoding='utf-8'
    )
    (context / 'Dockerfile').write_text(
        f'FROM {PYTHON}\n'
        'COPY requirements.txt /tmp/smoke-requirements.txt\n'
        'RUN python -m pip install --no-deps --only-binary=:all: --require-hashes '
        '--no-cache-dir -r /tmp/smoke-requirements.txt\n',
        encoding='utf-8',
    )
    tag = 'containerscan-smoke-python:requests-2.32.3'
    run('docker', 'build', '--tag', tag, str(context))
    return capture(
        'docker', 'image', 'inspect', '--format', '{{index .RepoDigests 0}}', tag
    ).strip()


def main() -> None:
    base = Path('output')
    base.mkdir(exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix='smoke-', dir=base))
    print(f'Smoke test output in {folder}', flush=True)
    for image in (DEBIAN, ALPINE):
        run('docker', 'pull', image)
    images = {
        'debian': DEBIAN,
        'alpine': ALPINE,
        'python': build_python_fixture(folder),
    }
    check(
        all('@sha256:' in image for image in images.values()),
        'Expected digest-pinned fixtures',
    )
    image_list = folder / 'images.txt'
    image_list.write_text('\n'.join(images.values()) + '\n', encoding='utf-8')
    run(
        sys.executable,
        'containerscan.py',
        '--image-list',
        str(image_list),
        '--allowed-registry',
        'docker.io',
        '--output-dir',
        str(folder),
        '--skip-update-check',
        '--disable-nvd',
        '--disable-fallback',
        '--processes',
        '2',
        '--max-retries',
        '1',
        '--release-policy',
        'report',
    )
    with (folder / 'scan_results.csv').open(encoding='utf-8', newline='') as report:
        all_rows = list(csv.DictReader(report))
    check(
        not (folder / 'failed_scans.txt').read_text().strip(),
        'ContainerScan reported failed images',
    )
    check((folder / 'scan_results.xlsx').stat().st_size > 0, 'Missing Excel report')
    policy = json.loads((folder / 'release-policy.json').read_text(encoding='utf-8'))
    check(policy['decision'] == 'report_only', 'Unexpected release policy decision')
    check(
        {r['Image'] for r in all_rows} == set(images.values()),
        'Combined report image coverage differs',
    )
    trivy_version = capture('trivy', '--version')
    summary = {}
    for name, image in images.items():
        print(f'Checking raw scanner output for {name}', flush=True)
        sboms = folder / 'sboms'
        # ContainerScan uses the complete reference to disambiguate SBOM filenames.
        marker = image.partition('@sha256:')[2]
        (syft_path,) = sboms.glob(f'*{marker}*_syft-json.json')
        (trivy_path,) = sboms.glob(f'*{marker}*_trivy.cdx.json')
        native = scan_json(
            folder,
            f'{name}-trivy-image.json',
            'trivy',
            'image',
            *TRIVY_FLAGS,
            '--image-src',
            'docker',
            '--',
            image,
        )
        from_sbom = scan_json(
            folder,
            f'{name}-trivy-sbom.json',
            'trivy',
            'sbom',
            *TRIVY_FLAGS,
            '--',
            str(trivy_path),
        )
        direct_packages, direct_findings, _ = trivy_evidence(native, image)
        sbom_packages, sbom_findings, trivy = trivy_evidence(from_sbom, image)
        check(
            direct_packages == sbom_packages,
            f'{name}: Trivy package inventories differ',
        )
        check(
            direct_findings == sbom_findings,
            f'{name}: Trivy findings differ; inspect the raw JSON reports in {folder}',
        )
        grype = scan_json(
            folder,
            f'{name}-grype-sbom.json',
            'grype',
            f'sbom:{syft_path}',
            '-o',
            'json',
            env=os.environ | {'GRYPE_DB_AUTO_UPDATE': 'false'},
        )
        rows = [row for row in all_rows if row['Image'] == image]
        merged = check_report(rows, grype_evidence(grype), trivy, name == 'alpine')
        if name == 'python':
            check(
                any(
                    r['Package'] == 'requests'
                    and r['Version'] == '2.32.3'
                    and r['Grype ID']
                    and r['Trivy ID']
                    for r in rows
                ),
                'No Python application finding was merged across scanners',
            )
        summary[name] = {
            'image': image,
            'combined_findings': len(rows),
            'merged_findings': merged,
            'trivy_packages': sum(direct_packages.values()),
            'trivy_findings': sum(direct_findings.values()),
        }
    check(
        capture('trivy', '--version') == trivy_version,
        'Trivy version or database changed during comparison',
    )
    results = {'trivy_version': trivy_version.splitlines(), 'images': summary}
    (folder / 'summary.json').write_text(
        json.dumps(results, indent=2) + '\n', encoding='utf-8'
    )
    print(json.dumps(results, indent=2))


if __name__ == '__main__':
    main()
