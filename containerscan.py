#!/usr/bin/env python3
"""Scan container SBOMs with Grype and Trivy and export vulnerability reports."""

from __future__ import annotations

import argparse
import base64
import csv
import json
import logging
import os
import platform
import signal
import subprocess
import sys
import tempfile
import time
from collections import Counter
from collections.abc import Iterable, Iterator
from functools import partial
from multiprocessing import Pool
from multiprocessing import TimeoutError as WorkerWaitTimeout
from multiprocessing.util import Finalize
from pathlib import Path
from types import FrameType
from typing import Any, Protocol, TypeGuard, TypeVar, cast

from containerscan_cli import build_parser
from containerscan_compare import merge_scanner_results
from containerscan_config import ScanConfig
from containerscan_enrichment import (
    NVDClient as NVDClient,  # noqa: PLC0414 (compatibility export)
)
from containerscan_enrichment import (
    VulnerabilityEnricher as VulnerabilityEnricher,  # noqa: PLC0414 (compatibility export)
)
from containerscan_enrichment import (
    cleanup_global_enricher,
    get_global_enricher,
    nvdlib,
)
from containerscan_errors import DataValidationError as DataValidationError
from containerscan_errors import SBOMGenerationError as SBOMGenerationError
from containerscan_errors import (
    VulnerabilityScannerError as VulnerabilityScannerError,
)
from containerscan_findings import (
    _convert_to_merged_format as _convert_to_merged_format,
)
from containerscan_findings import (
    _enrich_finding,
    _report_matches,
    parse_and_enrich_vulnerabilities_sbom_only,
)
from containerscan_findings import _package_key as _package_key
from containerscan_findings import (
    _process_vulnerability_match as _process_vulnerability_match,
)
from containerscan_findings import (
    consolidate_package_vulnerabilities as consolidate_package_vulnerabilities,
)
from containerscan_grype import (
    extract_fix_information as extract_fix_information,
)
from containerscan_policy import (
    PolicyInputs,
    ReleasePolicy,
    pinned_image_digest,
    validate_registry_allowlist,
)
from containerscan_report import (
    NEXT_ACTION_COLUMN,
    ScanStats,
    generate_excel_report,
    initialize_csv_file,
    missing_report_columns,
    remediation_action,
    write_results,
)
from containerscan_sbom import _generate_sbom as _generate_sbom
from containerscan_sbom import _sbom_filename as _sbom_filename
from containerscan_sbom import _scan_sbom as _scan_sbom
from containerscan_sbom import save_sbom as save_sbom
from containerscan_tools import (
    check_dependencies,
    scanner_database_dates,
    scanner_environment,
)
from containerscan_tools import require_fresh_databases as _require_fresh_databases
from containerscan_trivy import (
    normalize_trivy_matches,
)
from containerscan_types import (
    Findings,
    ImageScanResult,
    ReleaseDecision,
    ReportProvenance,
    ResumeIdentity,
    ScanFailure,
    ScanSuccess,
)
from containerscan_vendor import VendorReview, attach_debian_context

logger = logging.getLogger(__name__)
VERSION = '1.0.0'
FINDING_MERGE_REVISION = 3


try:
    from tqdm import tqdm as _progress
except ImportError:
    _progress = None

Item = TypeVar('Item')


def tqdm(iterable: Iterable[Item], *args: Any, **kwargs: Any) -> Iterable[Item]:
    """Use tqdm when installed and otherwise preserve the iterable unchanged."""
    return _progress(iterable, *args, **kwargs) if _progress else iterable


def configure_logging(level: int) -> None:
    logging.basicConfig(level=level, format='%(asctime)s - %(levelname)s - %(message)s')


def _scan_image_findings(
    image: str, scope: str, output_format: str, timeout: int, scanner: str
) -> tuple[list[str], Findings]:
    if scanner == 'trivy':
        path, _ = _generate_sbom(image, scope, output_format, timeout, scanner='trivy')
        matches = normalize_trivy_matches(_scan_sbom(path, timeout, scanner='trivy'))
        return [path], _report_matches(matches, {}, image, scanner='trivy')

    grype_path, syft_sbom = _generate_sbom(image, scope, output_format, timeout)
    grype_raw = _scan_sbom(grype_path, timeout)
    if scanner == 'grype':
        return [grype_path], parse_and_enrich_vulnerabilities_sbom_only(
            grype_raw, syft_sbom, image
        )

    metadata = (syft_sbom.get('source') or {}).get('metadata') or {}
    digests = metadata.get('repoDigests') or []
    reference = None
    if image.startswith('registry:') and digests:
        repository, _, digest = digests[0].partition('@')
        manifest = metadata.get('manifestDigest') or digest
        reference = f'registry:{repository}@{manifest}'
    trivy_path, trivy_sbom = _generate_sbom(
        image,
        scope,
        output_format,
        timeout,
        scanner='trivy',
        reference=reference,
    )
    _verify_image_identity(metadata, trivy_sbom, image)
    trivy_matches = normalize_trivy_matches(
        _scan_sbom(trivy_path, timeout, scanner='trivy')
    )
    grype = parse_and_enrich_vulnerabilities_sbom_only(
        grype_raw, syft_sbom, image, comparison=True
    )
    trivy = _report_matches(trivy_matches, {}, image, scanner='trivy', comparison=True)
    findings = merge_scanner_results(grype, trivy)
    attach_debian_context(findings, syft_sbom)
    if findings:
        enricher = get_global_enricher()
        for package in findings.values():
            for vuln_id, finding in package['vulns'].items():
                _enrich_finding(vuln_id, finding, enricher, scanner='both')
    return [grype_path, trivy_path], findings


def _verify_image_identity(
    syft_metadata: dict, trivy_sbom: dict, image: str = ''
) -> None:
    syft_id = syft_metadata.get('imageID')
    component = (trivy_sbom.get('metadata') or {}).get('component') or {}
    properties = [
        prop for prop in component.get('properties') or [] if isinstance(prop, dict)
    ]
    trivy_id = _trivy_property(properties, 'aquasecurity:trivy:ImageID')
    syft_digests, trivy_digests = _repository_digests(syft_metadata, properties)
    manifest_digest = syft_metadata.get('manifestDigest')
    same_manifest = bool(manifest_digest and manifest_digest in trivy_digests)
    shared_reference = bool(syft_digests & trivy_digests) or same_manifest
    expected_digest = image.partition('@')[2]
    if expected_digest and not _matches_requested_digest(
        expected_digest,
        syft_digests | {syft_id, manifest_digest},
        trivy_digests | {trivy_id},
        same_manifest,
    ):
        raise DataValidationError(
            "Scanner evidence does not match the requested image digest"
        )
    if (
        syft_id
        and syft_id == trivy_id
        and (not (syft_digests and trivy_digests) or shared_reference)
    ):
        return
    if shared_reference and _matching_layers(syft_metadata, properties):
        return
    raise DataValidationError(
        "Syft and Trivy resolved different images. Use an image digest."
    )


def _trivy_property(properties: list[dict], name: str) -> object:
    return next(
        (prop.get('value') for prop in properties if prop.get('name') == name), None
    )


def _matches_requested_digest(
    expected: str, syft_digests: set, trivy_digests: set, same_manifest: bool
) -> bool:
    return expected in syft_digests and (expected in trivy_digests or same_manifest)


def _matching_layers(syft_metadata: dict, properties: list[dict]) -> bool:
    trivy_layers = [
        prop.get('value')
        for prop in properties
        if prop.get('name') == 'aquasecurity:trivy:DiffID'
    ]
    syft_layers = _syft_layers(syft_metadata)
    # Trivy sorts CycloneDX properties, so DiffIDs only corroborate the digest.
    return bool(syft_layers and Counter(syft_layers) == Counter(trivy_layers))


def _repository_digests(
    syft_metadata: dict, properties: list[dict]
) -> tuple[set[str], set[str]]:
    """Extract repository digests reported by each scanner."""
    syft = {
        reference.partition('@')[2]
        for reference in syft_metadata.get('repoDigests') or []
        if isinstance(reference, str) and '@' in reference
    }
    trivy = {
        prop['value'].partition('@')[2]
        for prop in properties
        if prop.get('name') == 'aquasecurity:trivy:RepoDigest'
        and isinstance(prop.get('value'), str)
        and '@' in prop['value']
    }
    return syft, trivy


def _syft_layers(metadata: dict) -> list[str]:
    try:
        raw_config = metadata.get('config')
        config = (
            json.loads(base64.b64decode(raw_config, validate=True))
            if raw_config
            else {}
        )
        layers = (config.get('rootfs') or {}).get('diff_ids') or []
        return layers if isinstance(layers, list) else []
    except (AttributeError, TypeError, ValueError):
        return []


def process_image(
    image: str, *, persist_results: bool = True, scanner: str = 'grype'
) -> ImageScanResult:
    max_retries = int(os.environ.get('SCAN_MAX_RETRIES', '3'))
    timeout = int(os.environ.get('SCAN_TIMEOUT', '300'))
    scope = os.environ.get(
        'SBOM_SCOPE', 'squashed' if scanner == 'both' else 'all-layers'
    )
    output_format = os.environ.get('SBOM_FORMAT', 'syft-json')

    error = 'Max retries exceeded'
    try:
        for attempt in range(1, max_retries + 1):
            logger.info("Processing %s (attempt %d/%d)", image, attempt, max_retries)
            try:
                sbom_paths, vulnerabilities = _scan_image_findings(
                    image, scope, output_format, timeout, scanner
                )
                if persist_results and vulnerabilities:
                    if scanner == 'both':
                        VendorReview().add_evidence(vulnerabilities)
                    write_results(image, vulnerabilities, comparison=scanner == 'both')
            except subprocess.TimeoutExpired as e:
                error = f"{e.cmd[0]} timed out after {timeout} seconds"
            except (
                VulnerabilityScannerError,
                csv.Error,
                KeyError,
                OSError,
                RuntimeError,
                TypeError,
                ValueError,
            ) as e:
                # Expected per-image failures must not stop other worker results.
                error = str(e)
                logger.debug("Error processing %s", image, exc_info=True)
                if attempt < max_retries:
                    time.sleep(2 ** (attempt - 1))
            else:
                count = sum(
                    len(package['vulns']) for package in vulnerabilities.values()
                )
                finding_limit = int(os.environ.get('MAX_FINDINGS_PER_IMAGE', '100000'))
                if count > finding_limit:
                    return {
                        'success': False,
                        'image': image,
                        'error': (
                            'Finding count exceeds the per-image limit of '
                            f'{finding_limit}'
                        ),
                    }
                logger.info("Scanned %s: %d findings", image, count)
                return {
                    'success': True,
                    'image': image,
                    'vulns': vulnerabilities,
                    'sbom_file': sbom_paths[0],
                    'sbom_files': sbom_paths,
                }
            logger.warning("Attempt %d failed for %s: %s", attempt, image, error)
        return {'success': False, 'image': image, 'error': error}
    finally:
        if persist_results:
            cleanup_global_enricher()


def _stop_worker(signum: int, _frame: FrameType | None) -> None:
    raise SystemExit(128 + signum)


def _initialize_worker(log_level: int, settings: dict[str, str]) -> None:
    # Only the parent saves the checkpoint, so workers leave Ctrl-C to it.
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, _stop_worker)
    configure_logging(log_level)
    cleanup_global_enricher()
    os.environ.update(settings)
    Finalize(None, cleanup_global_enricher, exitpriority=10)


def setup_directories(config: ScanConfig) -> None:
    Path(config.output_dir).mkdir(parents=True, exist_ok=True)
    Path(config.sbom_dir).mkdir(parents=True, exist_ok=True)


def load_image_list(config: ScanConfig) -> list[str]:
    if not Path(config.image_list_file).exists():
        logger.error("Image list file not found: %s", config.image_list_file)
        sys.exit(1)

    image_list = Path(config.image_list_file)
    if image_list.stat().st_size > 1024 * 1024:
        raise DataValidationError('Image list exceeds the 1 MiB safety limit')
    with image_list.open(encoding='utf-8') as f:
        images = [
            line.strip()
            for line in f
            if line.strip() and not line.lstrip().startswith('#')
        ]

    if not images:
        logger.error("No images found in %s", config.image_list_file)
        sys.exit(1)

    if len(images) > config.max_images:
        raise DataValidationError(
            f'Image list exceeds the configured limit of {config.max_images}'
        )
    if any(len(image) > 2048 for image in images):
        raise DataValidationError('An image reference exceeds 2048 characters')
    if any(image.startswith('-') for image in images):
        raise DataValidationError('An image reference cannot start with "-"')

    return images


def save_progress(
    config: ScanConfig, completed: list[str], csv_size: int | None
) -> None:
    """Atomically record the completed images and the corresponding CSV length."""
    temp_file = None
    try:
        with tempfile.NamedTemporaryFile(
            mode='w', encoding='utf-8', dir=config.output_dir, delete=False
        ) as checkpoint:
            temp_file = checkpoint.name
            json.dump(
                {
                    'completed': completed,
                    'scanner': getattr(config, 'scanner', 'grype'),
                    'csv_size': csv_size,
                    'timestamp': time.time(),
                    'identity': getattr(config, 'resume_identity', None),
                },
                checkpoint,
            )
        os.replace(temp_file, config.progress_file)
        temp_file = None
    finally:
        if temp_file is not None:
            Path(temp_file).unlink(missing_ok=True)


def load_progress(config: ScanConfig) -> tuple[list[str], int | None]:
    try:
        with open(config.progress_file, encoding='utf-8') as checkpoint:
            data = json.load(checkpoint)
    except FileNotFoundError:
        return [], None
    if not isinstance(data, dict):
        raise DataValidationError("Invalid progress file")
    if data.get('scanner', 'grype') != getattr(config, 'scanner', 'grype'):
        raise DataValidationError(
            "Resume with the same --scanner used to create the checkpoint"
        )
    saved_identity = data.get('identity')
    current_identity = getattr(config, 'resume_identity', None)
    if (
        current_identity
        and 'merge_revision' in current_identity
        and (
            not isinstance(saved_identity, dict)
            or saved_identity.get('merge_revision')
            != current_identity['merge_revision']
        )
    ):
        raise DataValidationError(
            "Finding matching has changed. Use a new --output-dir or --restart."
        )
    if saved_identity != current_identity:
        raise DataValidationError(
            "Resume requires the original image list, platform, scanner versions, databases, and scan settings"
        )
    completed = data.get('completed')
    csv_size = data.get('csv_size')
    if not isinstance(completed, list) or any(
        not isinstance(image, str) for image in completed
    ):
        raise DataValidationError("Invalid completed image list in progress file")
    if csv_size is not None and (type(csv_size) is not int or csv_size <= 0):
        raise DataValidationError("Invalid CSV size in progress file")
    return completed, csv_size


def restore_scan_report(
    config: ScanConfig, completed: set[str], csv_size: int | None
) -> None:
    if csv_size is not None:
        with open(config.scan_results_file, 'r+b') as report:
            if os.fstat(report.fileno()).st_size < csv_size:
                raise DataValidationError(
                    "Scan results CSV is shorter than the saved checkpoint"
                )
            report.truncate(csv_size)
        return
    # Older checkpoints did not record the committed CSV length.
    temp_file = None
    try:
        with open(config.scan_results_file, newline='', encoding='utf-8') as report:
            rows = csv.reader(report)
            header = next(rows)
            additions = missing_report_columns(
                header, getattr(config, 'scanner', 'grype')
            )
            defaults = {
                'Vendor Status': 'Vendor review unavailable for this checkpoint'
            }
            with tempfile.NamedTemporaryFile(
                mode='w',
                newline='',
                encoding='utf-8',
                dir=config.output_dir,
                delete=False,
            ) as recovered:
                temp_file = recovered.name
                writer = csv.writer(recovered)
                writer.writerow(header + additions)
                for row in rows:
                    if row and row[0] in completed:
                        values = dict(zip(header, row, strict=True))
                        writer.writerow(
                            row
                            + [
                                (
                                    remediation_action(values)
                                    if field == NEXT_ACTION_COLUMN
                                    else defaults.get(field, '')
                                )
                                for field in additions
                            ]
                        )
        os.replace(temp_file, config.scan_results_file)
        temp_file = None
    finally:
        if temp_file is not None:
            Path(temp_file).unlink()


class WorkerResults(Protocol):
    def next(self, timeout: float) -> ImageScanResult: ...


def _worker_results(
    results: WorkerResults, count: int, idle_limit: float
) -> Iterator[ImageScanResult]:
    deadline = time.monotonic() + idle_limit
    while count:
        try:
            result = results.next(timeout=0.5)
        except WorkerWaitTimeout as exc:
            # Return control to the parent regularly so Ctrl-C can interrupt an idle wait.
            if time.monotonic() >= deadline:
                raise VulnerabilityScannerError(
                    "Scan workers stopped producing results"
                ) from exc
            continue
        count -= 1
        yield result
        deadline = time.monotonic() + idle_limit


def _check_checkpoint_options(config: ScanConfig) -> None:
    if Path(config.progress_file).exists() and not (
        config.resume or getattr(config, 'restart', False)
    ):
        raise DataValidationError(
            "Unfinished scan found. Use --resume, choose a new --output-dir, "
            "or pass --restart to replace the unfinished run."
        )


def _initialize_scan(
    config: ScanConfig,
    images: list[str],
    stats: ScanStats,
) -> tuple[list[str], list[str], int]:
    completed: list[str] = []
    _check_checkpoint_options(config)
    if config.resume and Path(config.progress_file).exists():
        completed, csv_size = load_progress(config)
        completed_set = set(completed)
        if not completed_set.issubset(images):
            raise DataValidationError(
                "Checkpoint includes images outside the current image list"
            )
        restore_scan_report(config, completed_set, csv_size)
        with open(config.scan_results_file, newline='', encoding='utf-8') as report:
            additions = missing_report_columns(
                next(csv.reader(report)), getattr(config, 'scanner', 'grype')
            )
        if additions:
            # Adding columns rewrites the CSV, so the saved byte length no longer applies.
            save_progress(config, completed, None)
            restore_scan_report(config, completed_set, None)
        stats.restore_from_report(config.scan_results_file, completed_set)
        images = [image for image in images if image not in completed_set]
        logger.info(
            "Resuming: %d completed, %d remaining", stats.successful_scans, len(images)
        )
    elif config.resume and Path(config.scan_results_file).exists():
        raise DataValidationError(
            "No progress checkpoint found for the existing scan results"
        )
    else:
        Path(config.progress_file).unlink(missing_ok=True)
        initialize_csv_file(config)
    failures_path = getattr(
        config, 'failed_scans_file', Path(config.output_dir) / 'failed_scans.txt'
    )
    Path(failures_path).write_text('', encoding='utf-8')
    csv_size = Path(config.scan_results_file).stat().st_size
    save_progress(config, completed, csv_size)
    return completed, images, csv_size


def _worker_environment(config: ScanConfig) -> dict[str, str]:
    return {
        'SCAN_OUTPUT_DIR': config.output_dir,
        'NVD_API_KEY': config.nvd_api_key or '',
        'ENABLE_FALLBACK': str(config.enable_fallback).lower(),
        'DISABLE_NVD': str(getattr(config, 'disable_nvd', False)).lower(),
        'SCAN_MAX_RETRIES': str(config.max_retries),
        'SCAN_TIMEOUT': str(config.timeout),
        'CACHE_EXPIRY_HOURS': str(config.cache_expiry_hours),
        'SBOM_SCOPE': config.sbom_scope,
        'SBOM_FORMAT': config.sbom_format,
        'DEDUPLICATE_CVES': str(config.deduplicate_cves).lower(),
        'GRYPE_DB_AUTO_UPDATE': 'false',
        'CONSOLIDATE_CVES': str(config.consolidate_cves).lower(),
        'MAX_FINDINGS_PER_IMAGE': str(config.max_findings_per_image),
        'MAX_SBOM_BYTES': str(config.max_sbom_bytes),
        'MAX_REPORT_BYTES': str(config.max_report_bytes),
    }


def _prepare_vulnerability_databases(config: ScanConfig) -> None:
    scanner = getattr(config, 'scanner', 'grype')
    with tempfile.TemporaryDirectory(dir=config.output_dir) as directory:
        grype_config = Path(directory) / 'grype.json'
        grype_config.write_text('{}\n', encoding='utf-8')
        if scanner in ('grype', 'both') and os.environ.get(
            'GRYPE_DB_AUTO_UPDATE', 'true'
        ).lower() not in {'false', '0'}:
            logger.info("Preparing the Grype vulnerability database")
            try:
                subprocess.run(
                    ['grype', '--config', str(grype_config), 'db', 'update'],
                    check=True,
                    timeout=config.timeout,
                    cwd=directory,
                    env=scanner_environment('grype'),
                )
            except (OSError, subprocess.SubprocessError):
                if config.require_fresh_databases or (
                    scanner_database_dates({'grype': ''})['grype'] == 'Unknown'
                ):
                    raise
                logger.warning(
                    "The Grype database update failed; using the cached database"
                )
    if scanner in ('trivy', 'both'):
        logger.info("Preparing the Trivy vulnerability database")
        subprocess.run(
            [
                'trivy',
                '--config',
                '',
                'image',
                '--download-db-only',
                '--no-progress',
                '--skip-version-check',
                '--timeout',
                f'{config.timeout}s',
            ],
            check=True,
            timeout=config.timeout,
            env=scanner_environment('trivy'),
        )


def _commit_image_result(
    config: ScanConfig,
    result: ImageScanResult,
    reviewer: VendorReview,
    stats: ScanStats,
    completed: list[str],
    csv_size: int,
) -> int:
    image = result['image']
    if _scan_succeeded(result):
        try:
            if config.scanner == 'both':
                reviewer.add_evidence(result['vulns'])
            write_results(
                image,
                result['vulns'],
                csv_file=config.scan_results_file,
                comparison=config.scanner == 'both',
            )
            if Path(config.scan_results_file).stat().st_size > config.max_report_bytes:
                raise DataValidationError(
                    f'Report exceeds the {config.max_report_bytes}-byte safety limit'
                )
        except (OSError, csv.Error, ValueError, TypeError, KeyError) as exc:
            with open(config.scan_results_file, 'r+b') as report:
                report.truncate(csv_size)
            error = f"Could not write scan results: {exc}"
        else:
            completed.append(image)
            csv_size = Path(config.scan_results_file).stat().st_size
            save_progress(config, completed, csv_size)
            stats.increment_successful_scans()
            stats.update_from_vulns(result['vulns'])
            return csv_size
    else:
        error = cast(ScanFailure, result)['error']
    stats.increment_failed_scans()
    logger.error("Failed to process %s: %s", image, error)
    with open(config.failed_scans_file, 'a', encoding='utf-8') as failures:
        failures.write(f"{image}: {error}\n")
    return csv_size


def _scan_succeeded(result: ImageScanResult) -> TypeGuard[ScanSuccess]:
    return result['success']


def run_scan(config: ScanConfig, images: list[str], stats: ScanStats) -> bool:
    identity = getattr(config, 'resume_identity', None)
    resuming = config.resume and Path(config.progress_file).exists()
    if identity is not None:
        if not resuming:
            _prepare_vulnerability_databases(config)
        database_dates = scanner_database_dates(identity['tool_versions'])
        if not database_dates or 'Unknown' in database_dates.values():
            raise DataValidationError(
                'Scanner database provenance is unavailable. Start a fresh scan after checking the scanner databases.'
            )
        if config.require_fresh_databases:
            _require_fresh_databases(database_dates)
        identity['database_dates'] = database_dates
    completed, images, csv_size = _initialize_scan(config, images, stats)
    if not images:
        logger.info("No images to scan")
        return True
    logger.info("Scanning %d images with %d processes", len(images), config.processes)
    if identity is None and not resuming:
        _prepare_vulnerability_databases(config)
    scanner = getattr(config, 'scanner', 'grype')
    vendor_reviewer = VendorReview(
        enabled=not getattr(config, 'skip_vendor_review', False)
    )
    scan_image = partial(process_image, persist_results=False, scanner=scanner)
    with Pool(
        processes=config.processes,
        initializer=_initialize_worker,
        initargs=(logging.getLogger().getEffectiveLevel(), _worker_environment(config)),
    ) as pool:
        results = pool.imap_unordered(scan_image, images)
        for result in tqdm(
            _worker_results(
                results, len(images), config.timeout * config.max_retries * 6
            ),
            total=len(images),
            desc="Scanning",
        ):
            csv_size = _commit_image_result(
                config, result, vendor_reviewer, stats, completed, csv_size
            )
        pool.close()
        pool.join()

    config.vendor_feed_checks = vendor_reviewer.feed_checks
    return stats.failed_scans == 0


def _build_parser() -> argparse.ArgumentParser:
    return build_parser(VERSION)


def _log_scan_options(config: ScanConfig) -> None:
    logger.info("ContainerScan %s", VERSION)
    if config.scanner == 'both':
        logger.info(
            "Scanners: Grype and Trivy with a combined, deduplicated report (Syft scope=%s)",
            config.sbom_scope,
        )
        if config.sbom_scope == 'all-layers':
            logger.warning(
                "Syft all-layers can include removed packages. Trivy scans the final filesystem."
            )
    elif config.scanner == 'trivy':
        logger.info("Scanner: Trivy with a native CycloneDX SBOM")
    else:
        logger.info(
            "Scanner: Grype with a Syft SBOM (scope=%s, format=%s)",
            config.sbom_scope,
            config.sbom_format,
        )
    logger.info("NVD API: %s", 'Configured' if config.nvd_api_key else 'Not configured')
    logger.info("Fallback: %s", 'Enabled' if config.enable_fallback else 'Disabled')
    if not nvdlib:
        logger.warning("nvdlib not available - NVD integration disabled")


def _validate_policy_options(args: argparse.Namespace, config: ScanConfig) -> None:
    if (args.baseline or args.verified_fixes) and not args.release_policy:
        raise ValueError("--baseline and --verified-fixes require --release-policy")
    if (args.baseline_sha256 or args.verified_fixes_sha256) and not args.release_policy:
        raise ValueError('Evidence digests require --release-policy')
    if args.release_policy and config.scanner != 'both':
        raise ValueError("Release policy requires the combined scanner")
    if (
        args.release_policy == 'enforce'
        and config.skip_vendor_review
        and not args.verified_fixes
    ):
        raise ValueError("Enforcement with --skip-vendor-review needs --verified-fixes")


def _scan_identity(
    config: ScanConfig,
    images: list[str],
    tool_versions: dict[str, str],
) -> ResumeIdentity:
    identity: ResumeIdentity = {
        'images': images,
        'tool_versions': tool_versions,
        'scope': config.sbom_scope,
        'format': config.sbom_format,
        'vendor_review': not config.skip_vendor_review,
        'nvd': bool(config.nvd_api_key) and not config.disable_nvd,
        'fallback': config.enable_fallback,
        'deduplicate_cves': config.deduplicate_cves,
        'consolidate_cves': config.consolidate_cves,
        'cache_expiry_hours': config.cache_expiry_hours,
        'platform': f'{platform.system()}/{platform.machine()}',
        'platform_settings': {
            name: os.environ[name]
            for name in (
                'DOCKER_DEFAULT_PLATFORM',
                'DOCKER_CONTEXT',
                'SYFT_PLATFORM',
                'TRIVY_PLATFORM',
            )
            if name in os.environ
        },
    }
    identity['merge_revision'] = FINDING_MERGE_REVISION
    return identity


def _scan_and_report(
    config: ScanConfig,
    images: list[str],
    tool_versions: dict[str, str],
    policy: ReleasePolicy | None,
) -> int:
    stats = ScanStats(config.recent_cve_days)
    stats.total_images = len(images)
    start_time = time.monotonic()
    complete = run_scan(config, images, stats)
    stats.log_summary()
    logger.info("Scan completed in %.2fs", time.monotonic() - start_time)
    database_dates = scanner_database_dates(tool_versions)
    identity = config.resume_identity
    if (
        complete
        and identity
        and ('database_dates' in identity)
        and identity['database_dates'] != database_dates
    ):
        raise DataValidationError(
            'A scanner database changed during the run. Start a fresh scan.'
        )
    provenance = _report_provenance(config, tool_versions, database_dates)
    evaluation = (
        policy.assess(config.scan_results_file, provenance=provenance)
        if policy is not None and complete
        else None
    )
    decision = evaluation.decision if evaluation is not None else None
    _write_scan_workbook(config, stats, images, decision, complete, provenance)
    if not complete:
        logger.error("Scan incomplete. Use --resume to retry pending images.")
        return 1
    if policy is not None and evaluation is not None:
        policy.publish(evaluation)
    Path(config.progress_file).unlink()
    if decision is not None:
        logger.info(
            "Release policy: %s (%d verified new Critical findings)",
            decision['decision'],
            decision['summary']['would_block'],
        )
        if decision['decision'] == 'fail':
            return 2
    return 0


def _report_provenance(
    config: ScanConfig,
    tool_versions: dict[str, str],
    database_dates: dict[str, str],
) -> ReportProvenance:
    return {
        'containerscan_version': VERSION,
        'scope': config.sbom_scope,
        'tool_versions': tool_versions,
        'database_dates': database_dates,
        'vendor_feed_checks': config.vendor_feed_checks,
    }


def _write_scan_workbook(
    config: ScanConfig,
    stats: ScanStats,
    images: list[str],
    decision: ReleaseDecision | None,
    complete: bool,
    provenance: ReportProvenance,
) -> None:
    generate_excel_report(
        config,
        stats,
        images=images,
        decision=decision,
        complete=complete,
        syft_inventories={
            image: Path(config.sbom_dir)
            / _sbom_filename(image, 'grype', config.sbom_scope, config.sbom_format)
            for image in images
            if config.scanner == 'both'
        },
        provenance=provenance,
    )


def _run_cli(args: argparse.Namespace) -> int:
    config = ScanConfig(args)
    _log_scan_options(config)
    _validate_policy_options(args, config)
    _check_checkpoint_options(config)
    images = list(dict.fromkeys(load_image_list(config)))
    validate_registry_allowlist(
        images,
        tuple(args.allowed_registry),
        required=bool(args.release_policy)
        or any(image.startswith('registry:') for image in images),
    )
    if config.resume and any(pinned_image_digest(image) is None for image in images):
        raise DataValidationError(
            'Resume requires digest-pinned image references. Start a fresh scan with image digests.'
        )
    if config.resume and not Path(config.progress_file).is_file():
        raise DataValidationError('No progress checkpoint found. Start a fresh scan.')
    logger.info("Loaded %d images", len(images))
    policy = None
    if args.release_policy:
        policy = ReleasePolicy.prepare(
            args.release_policy,
            images,
            config.output_dir,
            PolicyInputs(
                baseline=args.baseline,
                verified_fixes=args.verified_fixes,
                baseline_sha256=args.baseline_sha256,
                verified_fixes_sha256=args.verified_fixes_sha256,
                allowed_registries=tuple(args.allowed_registry),
            ),
        )
    setup_directories(config)
    if policy is not None:
        policy.mark_started()
    if not config.resume:
        Path(config.excel_results_file).unlink(missing_ok=True)
    tool_versions = check_dependencies(
        scanner=config.scanner,
        check_updates=not (args.skip_update_check or config.resume),
        auto_update=args.auto_update and not config.enforce_release_policy,
    )
    config.resume_identity = _scan_identity(config, images, tool_versions)
    return _scan_and_report(config, images, tool_versions, policy)


def main() -> None:
    args = _build_parser().parse_args()
    configure_logging(logging.DEBUG if args.debug else logging.INFO)
    try:
        exit_code = _run_cli(args)
    except (
        VulnerabilityScannerError,
        OSError,
        ValueError,
        subprocess.SubprocessError,
    ) as exc:
        logger.error("Scan failed: %s", exc)
        exit_code = 1
    except KeyboardInterrupt:
        logger.info(
            "Scan interrupted. Use --resume to continue from the last checkpoint."
        )
        exit_code = 130
    finally:
        cleanup_global_enricher()
    if exit_code:
        sys.exit(exit_code)


if __name__ == "__main__":
    main()
