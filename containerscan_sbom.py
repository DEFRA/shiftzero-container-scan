"""SBOM file lifecycle and scanner execution helpers."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import subprocess
import tempfile
from pathlib import Path

from containerscan_errors import (
    DataValidationError,
    SBOMGenerationError,
    VulnerabilityScannerError,
)
from containerscan_grype import grype_sbom_scan_command, syft_sbom_command
from containerscan_trivy import trivy_image_sbom_command, trivy_sbom_scan_command

logger = logging.getLogger(__name__)


def _scanner_environment(prefix: str) -> dict[str, str]:
    """Remove ambient scanner settings that could weaken a protected scan."""
    marker = f'{prefix.upper()}_'
    environment = {
        key: value
        for key, value in os.environ.items()
        if not key.upper().startswith(marker)
    }
    if prefix == 'grype':
        environment['GRYPE_CHECK_FOR_APP_UPDATE'] = 'false'
    return environment


def _safe_config(directory: Path, scanner: str) -> Path:
    path = directory / f'{scanner}-config.yaml'
    path.write_text('{}\n', encoding='utf-8')
    return path


def sanitize_image_name(image: str) -> str:
    return re.sub(r'[^a-zA-Z0-9._-]', '_', image)


def save_sbom_path(
    image: str, scanner: str = 'grype', *, scope: str | None = None
) -> str:
    """Return where this image's SBOM is saved, creating the folder if needed."""
    output_dir = os.environ.get('SCAN_OUTPUT_DIR', 'output')
    sbom_format = os.environ.get('SBOM_FORMAT', 'syft-json')
    sbom_scope = (
        scope if scope is not None else os.environ.get('SBOM_SCOPE', 'all-layers')
    )
    sbom_dir = Path(output_dir) / 'sboms'
    sbom_dir.mkdir(parents=True, exist_ok=True)
    return str(sbom_dir / _sbom_filename(image, scanner, sbom_scope, sbom_format))


def _sbom_filename(image: str, scanner: str, scope: str, output_format: str) -> str:
    safe_name = sanitize_image_name(image)
    image_hash = hashlib.sha256(image.encode()).hexdigest()[:12]
    if scanner == 'trivy':
        return f'{safe_name}_{image_hash}_trivy.cdx.json'
    extension = 'json' if output_format in ('json', 'syft-json') else 'txt'
    return f'{safe_name}_{image_hash}_{scope}_{output_format}.{extension}'


def save_sbom(image: str, sbom_data: str) -> str:
    """Write a pre-generated SBOM to the same path used by the scanner."""
    path = save_sbom_path(image)
    Path(path).write_text(sbom_data, encoding='utf-8')
    return path


def _load_generated_sbom(path: Path, scanner: str) -> tuple[dict, list]:
    limit = int(os.environ.get('MAX_SBOM_BYTES', str(256 * 1024 * 1024)))
    if path.stat().st_size > limit:
        raise SBOMGenerationError(f'SBOM exceeds the {limit}-byte safety limit')
    with path.open(encoding='utf-8') as generated:
        sbom = json.load(generated)
    if scanner == 'trivy':
        if (
            not isinstance(sbom, dict)
            or sbom.get('bomFormat') != 'CycloneDX'
            or not isinstance(sbom.get('components', []), list)
        ):
            raise SBOMGenerationError("Trivy output must contain a CycloneDX SBOM")
        return sbom, sbom.get('components', [])
    if not isinstance(sbom, dict) or not isinstance(sbom.get('artifacts'), list):
        raise SBOMGenerationError("Syft output must contain an artifacts list")
    return sbom, sbom['artifacts']


def _generate_sbom(
    image: str,
    scope: str,
    output_format: str,
    timeout: int,
    *,
    scanner: str = 'grype',
    reference: str | None = None,
) -> tuple[str, dict]:
    path = Path(save_sbom_path(image, scanner, scope=scope))
    temporary_path = None
    try:
        with tempfile.TemporaryDirectory(
            prefix='.scanner-', dir=path.parent
        ) as runtime:
            runtime_path = Path(runtime)
            if scanner == 'trivy':
                command = trivy_image_sbom_command(reference or image, timeout)
                environment = _scanner_environment('trivy')
            else:
                config = _safe_config(runtime_path, 'syft')
                command = syft_sbom_command(image, scope, output_format, str(config))
                environment = _scanner_environment('syft')
            with tempfile.NamedTemporaryFile(
                mode='w',
                dir=path.parent,
                encoding='utf-8',
                delete=False,
            ) as output:
                temporary_path = Path(output.name)
                subprocess.run(
                    command,
                    cwd=runtime_path,
                    env=environment,
                    stdout=output,
                    stderr=subprocess.PIPE,
                    check=True,
                    text=True,
                    timeout=timeout,
                )
        sbom, packages = _load_generated_sbom(temporary_path, scanner)
        temporary_path.replace(path)
    except subprocess.CalledProcessError as e:
        raise SBOMGenerationError(f"{command[0]} failed: {e.stderr.strip()}") from e
    except (OSError, ValueError) as e:
        raise SBOMGenerationError(f"Could not generate SBOM: {e}") from e
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)

    logger.info("Saved SBOM with %d packages to %s", len(packages), path)
    return str(path), sbom


def _scan_sbom(path: str, timeout: int, *, scanner: str = 'grype') -> dict:
    temporary_path = None
    try:
        parent = Path(path).parent
        with tempfile.TemporaryDirectory(prefix='.scanner-', dir=parent) as runtime:
            runtime_path = Path(runtime)
            if scanner == 'trivy':
                command = trivy_sbom_scan_command(path, timeout)
                environment = _scanner_environment('trivy')
            else:
                config = _safe_config(runtime_path, 'grype')
                command = grype_sbom_scan_command(path, str(config))
                environment = _scanner_environment('grype')
            with tempfile.NamedTemporaryFile(
                mode='w',
                dir=parent,
                encoding='utf-8',
                delete=False,
            ) as output:
                temporary_path = Path(output.name)
                result = subprocess.run(
                    command,
                    cwd=runtime_path,
                    env=environment,
                    stdout=output,
                    stderr=subprocess.PIPE,
                    check=True,
                    text=True,
                    timeout=timeout,
                )
        if isinstance(result.stdout, str) and result.stdout:
            temporary_path.write_text(result.stdout, encoding='utf-8')
        if scanner == 'trivy':
            for line in result.stderr.splitlines():
                if '\tWARN\t' in line:
                    logger.warning("Trivy: %s", line.split('\tWARN\t', 1)[1])
        limit = int(os.environ.get('MAX_REPORT_BYTES', str(256 * 1024 * 1024)))
        if temporary_path.stat().st_size > limit:
            raise DataValidationError(
                f'{scanner} output exceeds the {limit}-byte safety limit'
            )
        with temporary_path.open(encoding='utf-8') as generated:
            return json.load(generated)
    except subprocess.CalledProcessError as e:
        raise VulnerabilityScannerError(f"{scanner} failed: {e.stderr.strip()}") from e
    except json.JSONDecodeError as e:
        raise DataValidationError(f"Could not parse {scanner} output: {e}") from e
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
