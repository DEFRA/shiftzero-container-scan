"""Apply Debian branch-specific evidence and upstream curl severity to scan reports."""

from __future__ import annotations

import hashlib
import json
import logging
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import cached_property
from typing import TypeVar
from urllib.parse import urlsplit

import requests
from debian.debian_support import Version

from containerscan_types import FindingData, Findings

logger = logging.getLogger(__name__)
_DEBIAN_FEED = 'https://security-tracker.debian.org/tracker/data/json'
_CURL_FEED = 'https://curl.se/docs/vuln.json'
_DEBIAN_RELEASES = {'10': 'buster', '11': 'bullseye', '12': 'bookworm', '13': 'trixie'}
_ADVISORY_ID = re.compile(r'(?:CVE-\d{4}-\d+|TEMP-\d+-[A-Z0-9]+)')
SEVERITIES = {'critical', 'high', 'medium', 'low', 'unimportant'}
RESOLVED_VENDOR_STATUSES = {'Already fixed', 'Not affected'}
CURL_FEED_UNAVAILABLE = 'Curl advisory feed unavailable'
_MAX_VENDOR_FEED_MIB = 128
_MAX_VENDOR_FEED_BYTES = _MAX_VENDOR_FEED_MIB * 1024 * 1024


def valid_advisory_url(value: str) -> bool:
    if not value or any(
        char.isspace() or ord(char) < 32 or char == '\\' for char in value
    ):
        return False
    try:
        url = urlsplit(value)
        return bool(
            url.scheme == 'https'
            and url.hostname
            and url.username is None
            and url.port != 0
        )
    except ValueError:
        return False


def vendor_resolution_confirmed(
    status: str, advisory_url: str, fixed_version: str, severity: str
) -> bool:
    return (
        status in RESOLVED_VENDOR_STATUSES
        and not fixed_version.strip()
        and severity.strip().casefold() != 'conflicting'
        and valid_advisory_url(advisory_url)
    )


@dataclass(frozen=True)
class DebianImage:
    release: str
    packages: dict[tuple[str, str], tuple[str, str]]


def debian_image(sbom: dict) -> DebianImage | None:
    distro = sbom.get('distro') or {}
    if distro.get('id') != 'debian':
        return None
    release = distro.get('versionCodename') or _DEBIAN_RELEASES.get(
        str(distro.get('versionId') or distro.get('version') or '')
        .split('.', 1)[0]
        .split(' ', 1)[0],
        '',
    )
    packages: dict[tuple[str, str], tuple[str, str]] = {}
    ambiguous = set()
    for artifact in sbom.get('artifacts', []):
        if not isinstance(artifact, dict) or artifact.get('type') != 'deb':
            continue
        name, version = artifact.get('name'), artifact.get('version')
        if not isinstance(name, str) or not isinstance(version, str):
            continue
        metadata = artifact.get('metadata') or {}
        origin = (
            metadata.get('source') or name,
            metadata.get('sourceVersion') or version,
        )
        key = (name, version)
        if key in packages and packages[key] != origin:
            ambiguous.add(key)
        packages[key] = origin
    for key in ambiguous:
        del packages[key]
    return DebianImage(release, packages)


def attach_debian_context(findings: Findings, sbom: dict) -> None:
    image = debian_image(sbom)
    if image is None:
        return
    for package in findings.values():
        if package['type'] == 'deb':
            package['debian_release'] = image.release
            package['debian_origin'] = image.packages.get(
                (package['name'], package['version'])
            )


Feed = TypeVar('Feed', dict, list)


def _load_feed(url: str, content_type: type[Feed]) -> Feed | None:
    try:
        with requests.get(url, timeout=20, stream=True) as response:
            response.raise_for_status()
            body = bytearray()
            # Stop reading as soon as the limit is passed, not after the download.
            for chunk in response.iter_content(chunk_size=1024 * 1024):
                body.extend(chunk)
                if len(body) > _MAX_VENDOR_FEED_BYTES:
                    raise ValueError(
                        f'vendor feed exceeds the {_MAX_VENDOR_FEED_MIB} MiB safety limit'
                    )
        data = json.loads(body)
    except (requests.RequestException, ValueError) as e:
        logger.warning("Vendor feed unavailable at %s: %s", url, e)
        return None
    if not isinstance(data, content_type) or not data:
        logger.warning("Vendor feed returned unexpected data at %s", url)
        return None
    return data


def _severity(value: object) -> str:
    label = value.strip().lower() if isinstance(value, str) else ''
    return label.title() if label in SEVERITIES else ''


def _debian_fix(release: dict, installed_version: str) -> tuple[str, str]:
    fixed_version = release.get('fixed_version')
    if fixed_version == '0':
        return 'Not affected', ''
    if (
        release.get('status') != 'resolved'
        or not isinstance(fixed_version, str)
        or not fixed_version
    ):
        status = (
            'Applicability undetermined'
            if release.get('status') == 'undetermined'
            else 'No Debian fix confirmed'
        )
        return status, ''
    try:
        if Version(installed_version) >= Version(fixed_version):
            return 'Already fixed', ''
    except (TypeError, ValueError):
        return 'Debian version comparison unavailable', ''
    return 'Fix available', fixed_version


class VendorReview:
    """Load each public feed once, and evaluate each Debian package against its release."""

    def __init__(self, *, enabled: bool = True):
        self.enabled = enabled
        self.feed_checks: dict[str, str] = {}

    def _fetch(self, label: str, url: str, content_type: type[Feed]) -> Feed | None:
        data = _load_feed(url, content_type)
        checked = datetime.now(timezone.utc).isoformat(timespec='seconds')
        status = 'retrieved' if data is not None else 'unavailable'
        digest = ''
        if data is not None:
            encoded = json.dumps(
                data, sort_keys=True, separators=(',', ':'), ensure_ascii=False
            ).encode()
            digest = f' sha256={hashlib.sha256(encoded).hexdigest()}'
        self.feed_checks[label] = f'{status} at {checked}{digest}'
        return data

    @cached_property
    def debian(self) -> dict | None:
        return self._fetch('Debian tracker', _DEBIAN_FEED, dict)

    @cached_property
    def curl(self) -> dict[str, str] | None:
        raw = self._fetch('curl advisories', _CURL_FEED, list)
        if raw is None:
            return None
        return {
            cve: entry['database_specific']['severity']
            for entry in raw
            if isinstance(entry, dict)
            and isinstance(entry.get('database_specific'), dict)
            and _severity(entry['database_specific'].get('severity'))
            for cve in entry.get('aliases') or []
            if isinstance(cve, str) and cve.startswith('CVE-')
        }

    def add_evidence(self, findings: Findings) -> None:
        for package in findings.values():
            release = package.get('debian_release')
            origin = package.get('debian_origin')
            for advisory, finding in package['vulns'].items():
                if not self.enabled:
                    finding['vendor'] = {'status': 'Review disabled'}
                elif release is None:
                    finding['vendor'] = {
                        'status': 'Package outside Debian review scope'
                    }
                elif not origin or not release:
                    finding['vendor'] = {
                        'status': 'Debian package or release metadata unavailable'
                    }
                    self._flag(finding, finding['vendor']['status'])
                else:
                    self._review(finding, advisory, release, *origin)

    def _review(
        self,
        finding: FindingData,
        advisory: str,
        release: str,
        source: str,
        version: str,
    ) -> None:
        if not _ADVISORY_ID.fullmatch(advisory):
            finding['vendor'] = {'status': 'Debian advisory ID unavailable'}
            self._flag(finding, finding['vendor']['status'])
            return
        db = self.debian
        debian_url = f'https://security-tracker.debian.org/tracker/{advisory}'
        entry = (
            db.get(source, {}).get(advisory, {}).get('releases', {}).get(release)
            if db
            else None
        )
        if entry is None:
            status, fixed_version = (
                (
                    'Debian feed unavailable'
                    if db is None
                    else 'No Debian advisory for this package and release'
                ),
                '',
            )
        else:
            status, fixed_version = _debian_fix(entry, version)

        severity = _severity(entry.get('urgency')) if entry else ''
        severity_url = debian_url if severity else ''
        curl_evidence = self.curl if source == 'curl' else {}
        curl_severity = _severity((curl_evidence or {}).get(advisory))
        if severity and curl_severity and severity != curl_severity:
            severity_url += f'; https://curl.se/docs/{advisory}.html'
            severity = 'Conflicting'
            self._flag(finding, 'Vendor severities differ')
        elif curl_severity:
            severity = curl_severity
            severity_url = f'https://curl.se/docs/{advisory}.html'

        finding['vendor'] = {
            'severity': severity,
            'fixed_version': fixed_version,
            'advisory_url': debian_url if entry is not None else '',
            'severity_url': severity_url,
            'status': status,
        }
        if not severity and not severity_url:
            self._flag(finding, 'Vendor severity unavailable')
        if entry is None or status in {
            'Debian version comparison unavailable',
            'Applicability undetermined',
        }:
            self._flag(finding, status)
        if source == 'curl' and curl_evidence is None:
            self._flag(finding, CURL_FEED_UNAVAILABLE)

    @staticmethod
    def _flag(finding: FindingData, message: str) -> None:
        finding['review'] = '; '.join(filter(None, (finding.get('review'), message)))
