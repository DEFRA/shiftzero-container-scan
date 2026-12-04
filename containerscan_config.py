"""Validated runtime configuration for ContainerScan."""

from __future__ import annotations

import argparse
import os
from dataclasses import dataclass, field

from containerscan_types import ResumeIdentity

_DEFAULT_LIMITS = {
    'max_images': 100,
    'max_findings_per_image': 100_000,
    'max_sbom_bytes': 256 * 1024 * 1024,
    'max_report_bytes': 256 * 1024 * 1024,
}
_OPTION_LABELS = {
    'recent_cve_days': 'Recent CVE days',
    'cache_expiry_hours': 'Cache expiry hours',
}


def _option_label(name: str) -> str:
    return _OPTION_LABELS.get(name, name.replace('_', ' ').capitalize())


def _positive(args: argparse.Namespace, name: str, default: int) -> int:
    value = getattr(args, name, default)
    if value <= 0:
        raise ValueError(f"{_option_label(name)} must be > 0")
    return value


def _nonnegative(args: argparse.Namespace, name: str, default: int) -> int:
    value = getattr(args, name, default)
    if value < 0:
        raise ValueError(f"{_option_label(name)} must be >= 0")
    return value


@dataclass(init=False)
class ScanConfig:
    """Validated scan settings plus derived output paths."""

    processes: int
    image_list_file: str
    scanner: str
    output_dir: str
    enable_fallback: bool
    recent_cve_days: int
    nvd_api_key: str | None
    max_retries: int
    timeout: int
    resume: bool
    restart: bool
    cache_expiry_hours: int
    max_images: int
    max_findings_per_image: int
    max_sbom_bytes: int
    max_report_bytes: int
    sbom_scope: str
    sbom_format: str
    deduplicate_cves: bool
    consolidate_cves: bool
    enforce_release_policy: bool
    require_fresh_databases: bool
    disable_nvd: bool
    skip_vendor_review: bool
    resume_identity: ResumeIdentity | None
    vendor_feed_checks: dict[str, str] = field(default_factory=dict)

    def __init__(self, args: argparse.Namespace) -> None:
        self.processes = _positive(args, 'processes', 4)
        self.recent_cve_days = _nonnegative(args, 'recent_cve_days', 30)
        self.max_retries = _positive(args, 'max_retries', 3)
        self.timeout = _positive(args, 'timeout', 300)
        self.cache_expiry_hours = _positive(args, 'cache_expiry_hours', 24)
        for name, default in _DEFAULT_LIMITS.items():
            setattr(self, name, _positive(args, name, default))
        self._set_scan_options(args)
        self._set_output_paths()

    def _set_scan_options(self, args: argparse.Namespace) -> None:
        self.image_list_file = args.image_list
        self.scanner = getattr(args, 'scanner', 'grype')
        if self.scanner not in {'both', 'grype', 'trivy'}:
            raise ValueError("Scanner must be both, grype, or trivy")
        default_output = {
            'both': 'output/both',
            'trivy': 'output/trivy',
            'grype': 'output',
        }[self.scanner]
        self.output_dir = os.path.abspath(args.output_dir or default_output)
        self.enable_fallback = args.enable_fallback
        self.nvd_api_key = getattr(args, 'nvd_api_key', None) or os.getenv(
            'NVD_API_KEY'
        )
        self.resume = getattr(args, 'resume', False)
        self.restart = getattr(args, 'restart', False)
        self.sbom_scope = getattr(args, 'sbom_scope', None) or (
            'squashed' if self.scanner == 'both' else 'all-layers'
        )
        self.sbom_format = getattr(args, 'sbom_format', 'syft-json')
        deduplicate = getattr(args, 'deduplicate_cves', None)
        self.deduplicate_cves = (
            self.scanner != 'both' if deduplicate is None else deduplicate
        )
        self.consolidate_cves = getattr(args, 'consolidate_cves', False)
        if self.scanner == 'both' and (self.deduplicate_cves or self.consolidate_cves):
            raise ValueError(
                "Use --scanner grype or --scanner trivy for per-package filtering"
            )
        release_policy = getattr(args, 'release_policy', None)
        self.enforce_release_policy = release_policy == 'enforce'
        self.require_fresh_databases = release_policy is not None
        self.disable_nvd = getattr(args, 'disable_nvd', False)
        self.skip_vendor_review = getattr(args, 'skip_vendor_review', False)
        self.resume_identity = None
        self.vendor_feed_checks = {}

    def _set_output_paths(self) -> None:
        self.sbom_dir = os.path.join(self.output_dir, "sboms")
        self.scan_results_file = os.path.join(self.output_dir, "scan_results.csv")
        self.excel_results_file = os.path.join(self.output_dir, "scan_results.xlsx")
        self.failed_scans_file = os.path.join(self.output_dir, "failed_scans.txt")
        self.progress_file = os.path.join(self.output_dir, "progress.json")
