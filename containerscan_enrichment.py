"""NVD and OSV enrichment, including the local CVE cache."""

from __future__ import annotations

import json
import logging
import math
import os
import sqlite3
import stat
import tempfile
import threading
import time
from collections import deque
from collections.abc import Iterator
from contextlib import contextmanager
from math import isfinite
from typing import SupportsFloat, SupportsIndex, cast

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from containerscan_report import ensure_proper_url_format
from containerscan_types import CvssScores

logger = logging.getLogger(__name__)


try:
    import nvdlib
except ImportError:
    nvdlib = None


def _numeric_score(value: object) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        score = float(cast(str | bytes | SupportsFloat | SupportsIndex, value))
    except (TypeError, ValueError, OverflowError):
        return None
    return score if isfinite(score) else None


def _cvss_fields(metrics: dict) -> CvssScores:
    return {
        'cvss_base_score': _numeric_score(metrics.get('baseScore')),
        'cvss_exploitability_score': _numeric_score(metrics.get('exploitabilityScore')),
        'cvss_impact_score': _numeric_score(metrics.get('impactScore')),
    }


class RateLimiter:
    """Limit requests in a sliding time window using a monotonic clock."""

    def __init__(self, max_requests: int, time_window: int):
        self.max_requests = max_requests
        self.time_window = time_window
        self._requests: deque[float] = deque()
        self._lock = threading.Lock()

    def wait_if_needed(self) -> None:
        with self._lock:
            while True:
                now = time.monotonic()
                cutoff = now - self.time_window
                while self._requests and self._requests[0] <= cutoff:
                    self._requests.popleft()
                if len(self._requests) < self.max_requests:
                    self._requests.append(now)
                    return
                time.sleep(self._requests[0] + self.time_window - now)


class NVDClient:
    def __init__(self, api_key: str | None = None, cache_expiry_hours: int = 24):
        if nvdlib is None:
            raise ImportError("nvdlib library required")
        self.nvdlib = nvdlib
        self.api_key = api_key or os.getenv('NVD_API_KEY')
        self.rate_limiter = RateLimiter(50 if self.api_key else 5, 30)
        self.cache_expiry_seconds = cache_expiry_hours * 3600
        self._cache_directory: tempfile.TemporaryDirectory[str] | None = None
        self.cache_db_path: str | None = None
        try:
            self._cache_directory = tempfile.TemporaryDirectory(
                prefix='containerscan-nvd-'
            )
            os.chmod(self._cache_directory.name, 0o700)
            self.cache_db_path = os.path.join(self._cache_directory.name, 'cache.db')
            flags = os.O_CREAT | os.O_EXCL | os.O_RDWR
            if hasattr(os, 'O_NOFOLLOW'):
                flags |= os.O_NOFOLLOW
            descriptor = os.open(self.cache_db_path, flags, 0o600)
            os.close(descriptor)
            self._init_cache()
        except (OSError, sqlite3.Error) as e:
            logger.warning("NVD cache unavailable: %s", e)
            self.close()

    def _validate_cache_file(self) -> None:
        if self.cache_db_path is None:
            raise sqlite3.OperationalError('NVD cache unavailable')
        metadata = os.lstat(self.cache_db_path)
        owner = getattr(os, 'getuid', lambda: metadata.st_uid)()
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_uid != owner
            or stat.S_IMODE(metadata.st_mode) & 0o077
        ):
            raise sqlite3.OperationalError('Unsafe NVD cache file')

    @contextmanager
    def _cache_connection(self) -> Iterator[sqlite3.Connection]:
        if self.cache_db_path is None:
            raise sqlite3.OperationalError('NVD cache unavailable')
        self._validate_cache_file()
        conn = sqlite3.connect(self.cache_db_path, timeout=5)
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_cache(self) -> None:
        with self._cache_connection() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS cve_cache (
                    cve_id TEXT PRIMARY KEY,
                    data TEXT,
                    timestamp REAL
                )
            """)
            cutoff = time.time() - max(self.cache_expiry_seconds, 7 * 86400)
            conn.execute("DELETE FROM cve_cache WHERE timestamp < ?", (cutoff,))

    def _get_cached_cve(self, cve_id: str) -> dict | None:
        if self.cache_db_path is None:
            return None
        try:
            with self._cache_connection() as conn:
                row = conn.execute(
                    "SELECT data, timestamp FROM cve_cache WHERE cve_id = ?",
                    (cve_id,),
                ).fetchone()
            age = time.time() - row[1] if row else math.inf
            if row and math.isfinite(age) and 0 <= age < self.cache_expiry_seconds:
                cached = json.loads(row[0])
                if (
                    isinstance(cached, dict)
                    and cached.get('id') == cve_id
                    and isinstance(cached.get('published'), str)
                    and cached['published'].strip()
                ):
                    return cached
        except (OSError, sqlite3.Error, TypeError, ValueError) as e:
            logger.debug("NVD cache read failed for %s: %s", cve_id, e)
        return None

    def _cache_cve(self, cve_id: str, data: dict) -> None:
        if self.cache_db_path is None:
            return
        try:
            with self._cache_connection() as conn:
                conn.execute(
                    "INSERT OR REPLACE INTO cve_cache (cve_id, data, timestamp) VALUES (?, ?, ?)",
                    (cve_id, json.dumps(data), time.time()),
                )
        except (OSError, sqlite3.Error, TypeError, ValueError) as e:
            logger.debug("NVD cache write failed for %s: %s", cve_id, e)

    def close(self) -> None:
        """Remove the private cache owned by this client."""
        directory, self._cache_directory = self._cache_directory, None
        self.cache_db_path = None
        if directory is not None:
            directory.cleanup()

    def get_cve_details(self, cve_id: str) -> dict | None:
        cached = self._get_cached_cve(cve_id)
        if cached is not None:
            return cached

        self.rate_limiter.wait_if_needed()
        try:
            results = self.nvdlib.searchCVE(cveId=cve_id, key=self.api_key)
            if not results:
                return None
            data = self._convert_cve_to_dict(results[0])
        except (
            requests.RequestException,
            AttributeError,
            OSError,
            RuntimeError,
            TypeError,
            ValueError,
        ) as e:
            logger.warning("NVD lookup failed for %s: %s", cve_id, e)
            return None
        self._cache_cve(cve_id, data)
        return data

    def _extract_description(self, cve: object) -> str:
        descriptions = []
        for entry in getattr(cve, 'descriptions', None) or []:
            if isinstance(entry, dict):
                descriptions.append(entry)
            else:
                descriptions.append(
                    {
                        'lang': getattr(entry, 'lang', None),
                        'value': getattr(entry, 'value', None),
                    }
                )
        return (
            _select_description(descriptions)
            or getattr(cve, 'description', None)
            or f"Vulnerability {getattr(cve, 'id', 'unknown')} - See NVD for details"
        ).strip()

    def _convert_cve_to_dict(self, cve: object) -> dict:
        """Convert an nvdlib CVE object into the dictionary the cache stores."""
        urls = ensure_proper_url_format(getattr(cve, 'url', []))
        for reference in getattr(cve, 'references', None) or []:
            url = (
                reference.get('url')
                if isinstance(reference, dict)
                else getattr(reference, 'url', None)
            )
            if isinstance(url, str):
                urls.extend(ensure_proper_url_format(url))
        cve_dict = {
            'id': getattr(cve, 'id'),
            'published': str(getattr(cve, 'published', '') or ''),
            'descriptions': [{'lang': 'en', 'value': self._extract_description(cve)}],
            'references': [{'url': url} for url in dict.fromkeys(urls)],
            'metrics': {},
        }

        for metric_key, prefix in (
            ('cvssMetricV40', 'v40'),
            ('cvssMetricV31', 'v31'),
            ('cvssMetricV30', 'v30'),
            ('cvssMetricV2', 'v2'),
        ):
            score = getattr(cve, f'{prefix}score', None)
            if score is not None:
                cve_dict['metrics'][metric_key] = [
                    {
                        'cvssData': {
                            'baseScore': score,
                            'exploitabilityScore': getattr(
                                cve, f'{prefix}exploitability', ''
                            ),
                            'impactScore': getattr(cve, f'{prefix}impactScore', ''),
                        },
                    }
                ]
                break
        return cve_dict


class FallbackSources:
    def __init__(self) -> None:
        self.session = self._create_session()
        self.rate_limiter = RateLimiter(60, 60)

    def _create_session(self) -> requests.Session:
        """Retry rate-limited and server errors, as OSV asks clients to."""
        session = requests.Session()
        retry_strategy = Retry(
            total=3,
            backoff_factor=1,
            status_forcelist=[429, 500, 502, 503, 504],
        )

        adapter = HTTPAdapter(
            max_retries=retry_strategy, pool_connections=10, pool_maxsize=20
        )

        session.mount("https://", adapter)

        session.headers.update({'User-Agent': 'Container-Vulnerability-Scanner/2.0'})

        return session

    def get_osv_data(self, vuln_id: str) -> dict | None:
        self.rate_limiter.wait_if_needed()
        try:
            response = self.session.get(
                f"https://api.osv.dev/v1/vulns/{vuln_id}", timeout=30
            )
            if response.status_code == 200:
                return response.json()
            logger.debug(
                "OSV API returned status %s for %s", response.status_code, vuln_id
            )
            return None
        except requests.exceptions.RequestException as e:
            logger.debug("OSV lookup failed for %s: %s", vuln_id, e)
            return None


class VulnerabilityEnricher:
    def __init__(
        self,
        nvd_client: NVDClient | None,
        fallback_sources: FallbackSources | None,
        enable_fallback: bool = False,
    ):
        self.nvd_client = nvd_client
        self.fallback_sources = fallback_sources
        self.enable_fallback = enable_fallback

    def enrich_vulnerability(self, vuln_data: dict) -> tuple[dict, str]:
        identifier = vuln_data.get('id', '')
        enriched = vuln_data.copy()
        disable_nvd = os.environ.get('DISABLE_NVD', 'false').lower() == 'true'
        nvd_client = None if disable_nvd else self.nvd_client
        if identifier.startswith('CVE-') and nvd_client:
            nvd_data = nvd_client.get_cve_details(identifier)
            if nvd_data:
                enriched.update(self._extract_nvd_data(nvd_data))
                return enriched, 'nvd'
        if not (
            identifier.startswith(('CVE-', 'GHSA-'))
            and self.enable_fallback
            and self.fallback_sources
        ):
            return enriched, 'grype'
        osv_data = self.fallback_sources.get_osv_data(identifier)
        if not osv_data:
            return enriched, 'grype'
        enriched.update(self._extract_osv_data(osv_data))
        if identifier.startswith('GHSA-') and nvd_client:
            scores = self._nvd_scores_for_aliases(nvd_client, osv_data)
            if scores is not None:
                enriched.update(scores)
                return enriched, 'osv+nvd'
        return enriched, 'osv'

    def _nvd_scores_for_aliases(
        self,
        nvd_client: NVDClient,
        osv_data: dict,
    ) -> dict[str, object] | None:
        for alias in self._extract_cves_from_osv(osv_data):
            nvd_data = nvd_client.get_cve_details(alias)
            if nvd_data:
                evidence = self._extract_nvd_data(nvd_data)
                return {
                    field: evidence.get(field, '')
                    for field in (
                        'cvss_base_score',
                        'cvss_exploitability_score',
                        'cvss_impact_score',
                    )
                }
        return None

    def _extract_nvd_data(self, nvd_data: dict) -> dict:
        extracted = {
            'published': nvd_data.get('published', ''),
            'urls': _reference_urls(nvd_data.get('references')),
        }
        metrics = nvd_data.get('metrics', {})
        for version in ('V40', 'V31', 'V30', 'V2'):
            entries = metrics.get(f'cvssMetric{version}')
            if entries:
                extracted.update(_cvss_fields(entries[0]['cvssData']))
                break

        description = _select_description(nvd_data.get('descriptions'))
        if description:
            extracted['description'] = description
        elif nvd_data.get('id'):
            extracted['description'] = (
                f"Vulnerability {nvd_data['id']} - See NVD for details"
            )
        return extracted

    def _extract_cves_from_osv(self, osv_data: dict) -> list[str]:
        specific = osv_data.get('database_specific')
        additional_ids = (
            specific.get('cve_ids', []) if isinstance(specific, dict) else []
        )
        cve_ids = [
            value
            for group in (osv_data.get('aliases'), additional_ids)
            if isinstance(group, list)
            for value in group
            if isinstance(value, str) and value.startswith('CVE-')
        ]
        return list(dict.fromkeys(cve_ids))

    def _extract_osv_data(self, osv_data: dict) -> dict:
        specific = osv_data.get('database_specific')
        specific_description = (
            specific.get('description') if isinstance(specific, dict) else None
        )
        description = next(
            (
                value.strip()
                for value in (
                    osv_data.get('summary'),
                    osv_data.get('details'),
                    specific_description,
                )
                if isinstance(value, str) and value.strip()
            ),
            f"Vulnerability {osv_data.get('id', 'Unknown')} - See OSV for details",
        )
        return {
            'description': description,
            'urls': _reference_urls(osv_data.get('references')),
            'published': osv_data.get('published', ''),
        }


def _select_description(entries: object) -> str | None:
    if not isinstance(entries, list):
        return None
    available = [
        (entry.get('lang'), entry['value'].strip())
        for entry in entries
        if isinstance(entry, dict)
        and isinstance(entry.get('value'), str)
        and entry['value'].strip()
    ]
    if available:
        return next((text for lang, text in available if lang == 'en'), available[0][1])
    return None


def _reference_urls(references: object) -> list[str]:
    if not isinstance(references, list):
        return []
    return ensure_proper_url_format(
        [
            reference.get('url')
            for reference in references
            if isinstance(reference, dict)
        ]
    )


# One enricher per worker process, so its HTTP session and rate limit are shared.
_global_enricher = None
_enricher_lock = threading.Lock()


def get_global_enricher() -> VulnerabilityEnricher:
    """Create the enrichment client on the first use in this process."""
    global _global_enricher

    with _enricher_lock:
        if _global_enricher is not None:
            return _global_enricher

        nvd_api_key = os.environ.get('NVD_API_KEY')
        enable_fallback = os.environ.get('ENABLE_FALLBACK', 'false').lower() == 'true'
        disable_nvd = os.environ.get('DISABLE_NVD', 'false').lower() == 'true'
        cache_expiry_hours = int(os.environ.get('CACHE_EXPIRY_HOURS', '24'))
        nvd_client = None
        if not disable_nvd and nvdlib and nvd_api_key:
            try:
                nvd_client = NVDClient(nvd_api_key, cache_expiry_hours)
            except (ImportError, ValueError, OSError) as e:
                logger.warning("Could not initialise NVD enrichment: %s", e)
        fallback_sources = None
        if enable_fallback:
            try:
                fallback_sources = FallbackSources()
            except (ImportError, ValueError, OSError) as e:
                logger.warning("Could not initialise OSV enrichment: %s", e)
        _global_enricher = VulnerabilityEnricher(
            nvd_client, fallback_sources, enable_fallback
        )
        return _global_enricher


def cleanup_global_enricher() -> None:
    """Release the enrichment session owned by this process."""
    global _global_enricher

    with _enricher_lock:
        enricher, _global_enricher = _global_enricher, None
    if enricher and enricher.nvd_client:
        enricher.nvd_client.close()
    if enricher and enricher.fallback_sources:
        try:
            enricher.fallback_sources.session.close()
        except requests.exceptions.RequestException as e:
            logger.debug("OSV session close failed: %s", e)
