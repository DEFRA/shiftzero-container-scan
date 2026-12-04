"""Command-line interface definition for ContainerScan."""

from __future__ import annotations

import argparse
from pathlib import Path


def _add_scan_inputs(parser: argparse.ArgumentParser) -> None:
    parser.add_argument('--processes', type=int, default=4, help='Number of processes')
    parser.add_argument('--image-list', default='images.txt', help='Image list file')
    parser.add_argument(
        '--output-dir',
        help='Output directory (default: output/both, output for Grype, output/trivy for Trivy)',
    )
    parser.add_argument(
        '--scanner',
        choices=['both', 'grype', 'trivy'],
        default='both',
        help='Use both scanners and merge duplicate findings (default), or select one scanner',
    )
    parser.add_argument(
        '--recent-cve-days',
        type=int,
        default=30,
        help='Count CVEs published within this many days (0 disables the count)',
    )
    parser.add_argument(
        '--max-retries', type=int, default=3, help='Maximum attempts per image'
    )
    parser.add_argument(
        '--timeout', type=int, default=300, help='Scanner timeout in seconds'
    )
    parser.add_argument(
        '--max-images', type=int, default=100, help='Maximum image-list entries'
    )
    parser.add_argument(
        '--max-findings-per-image',
        type=int,
        default=100_000,
        help='Per-image finding safety limit',
    )
    parser.add_argument(
        '--max-sbom-bytes',
        type=int,
        default=256 * 1024 * 1024,
        help='Maximum generated SBOM size',
    )
    parser.add_argument(
        '--max-report-bytes',
        type=int,
        default=256 * 1024 * 1024,
        help='Maximum scanner and combined report size',
    )


def _add_enrichment_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        '--enable-osv',
        '--enable-fallback',
        dest='enable_fallback',
        action='store_true',
        default=False,
        help='Enable optional OSV lookups for CVE enrichment',
    )
    parser.add_argument(
        '--disable-osv',
        '--disable-fallback',
        dest='enable_fallback',
        action='store_false',
        help='Disable optional OSV enrichment',
    )
    parser.add_argument(
        '--disable-nvd', action='store_true', help='Disable NVD enrichment'
    )
    parser.add_argument('--nvd-api-key', help='NVD API key')
    parser.add_argument(
        '--cache-expiry-hours', type=int, default=24, help='NVD cache lifetime'
    )


def _add_policy_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        '--release-policy',
        choices=['report', 'enforce'],
        help='Report or enforce the release policy',
    )
    parser.add_argument('--baseline', type=Path, help='Deployed release baseline JSON')
    parser.add_argument(
        '--verified-fixes', type=Path, help='Reviewer-confirmed fixes JSON'
    )
    parser.add_argument('--baseline-sha256', help='Trusted baseline SHA-256')
    parser.add_argument('--verified-fixes-sha256', help='Trusted fixes-file SHA-256')
    parser.add_argument(
        '--allowed-registry',
        action='append',
        default=[],
        help='Exact approved registry hostname (repeatable)',
    )
    parser.add_argument(
        '--skip-vendor-review',
        action='store_true',
        help='Skip Debian and curl vendor evidence',
    )


def _add_recovery_and_update_options(parser: argparse.ArgumentParser) -> None:
    recovery = parser.add_mutually_exclusive_group()
    recovery.add_argument(
        '--resume', action='store_true', help='Resume an interrupted scan'
    )
    recovery.add_argument(
        '--restart', action='store_true', help='Replace an unfinished scan'
    )
    updates = parser.add_mutually_exclusive_group()
    updates.add_argument(
        '--auto-update',
        action='store_true',
        help='Allow Homebrew-managed scanner upgrades',
    )
    updates.add_argument(
        '--no-auto-update',
        dest='auto_update',
        action='store_false',
        help='Report updates without installing them',
    )
    parser.set_defaults(auto_update=False)
    parser.add_argument(
        '--skip-scanner-version-check',
        '--skip-update-check',
        dest='skip_update_check',
        action='store_true',
        help='Skip scanner release checks',
    )


def _add_sbom_and_filter_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        '--sbom-scope', choices=['squashed', 'all-layers'], help='Syft package scope'
    )
    parser.add_argument(
        '--sbom-format',
        default='syft-json',
        choices=['json', 'syft-json'],
        help='Syft output format',
    )
    parser.add_argument(
        '--keep-highest-severity-per-package',
        '--deduplicate-cves',
        dest='deduplicate_cves',
        action='store_true',
        default=None,
        help='Keep only the strongest finding per package in single-scanner mode',
    )
    parser.add_argument(
        '--keep-all-cves',
        '--no-deduplicate-cves',
        dest='deduplicate_cves',
        action='store_false',
        help='Keep every distinct advisory in single-scanner mode',
    )
    parser.add_argument(
        '--consolidate-cves',
        action='store_true',
        default=False,
        help='Consolidate package advisories in single-scanner mode',
    )


def build_parser(version: str) -> argparse.ArgumentParser:
    """Build the public CLI without importing scan execution code."""
    parser = argparse.ArgumentParser(
        description='ContainerScan — SBOM-based vulnerability scanning with Grype and Trivy'
    )
    parser.add_argument(
        '--version', action='version', version=f'ContainerScan {version}'
    )
    parser.add_argument('--debug', action='store_true', help='Debug logging')
    _add_scan_inputs(parser)
    _add_enrichment_options(parser)
    _add_policy_options(parser)
    _add_recovery_and_update_options(parser)
    _add_sbom_and_filter_options(parser)
    return parser
