"""Check scanner versions and upgrade Homebrew-managed tools."""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from http.client import HTTPException
from pathlib import Path
from shutil import which
from urllib.request import Request, urlopen

from containerscan_errors import DataValidationError

logger = logging.getLogger(__name__)

_DATABASE_STATUS_TIMEOUT_SECONDS = 30


_SCANNER_REPOS = {
    'syft': 'anchore/syft',
    'grype': 'anchore/grype',
    'trivy': 'aquasecurity/trivy',
}


_SCANNER_VERSION_PATTERN = re.compile(
    r'v?(\d+)\.(\d+)\.(\d+)(-[0-9a-z.-]+)?(?:\+[0-9a-z.-]+)?',
    re.IGNORECASE,
)


def scanner_environment(prefix: str) -> dict[str, str]:
    """Return the process environment without scanner policy overrides."""
    marker = f'{prefix.upper()}_'
    return {
        key: value for key, value in os.environ.items() if not key.startswith(marker)
    }


def _scanner_version_key(version: str) -> tuple | None:
    match = _SCANNER_VERSION_PATTERN.fullmatch(version)
    if not match:
        return None
    major, minor, patch, prerelease = match.groups()
    return int(major), int(minor), int(patch), prerelease is None


def _installed_scanner_version(tool: str) -> str:
    result = subprocess.run(
        [tool, '--version'],
        capture_output=True,
        check=True,
        text=True,
        timeout=5,
    )
    for line in (result.stdout + '\n' + result.stderr).splitlines():
        version = re.sub(
            rf'^(?:version:\s*|{tool}\s+(?:version\s+)?)',
            '',
            line.strip(),
            flags=re.IGNORECASE,
        )
        if _scanner_version_key(version) is not None:
            return version
    return ''


def _latest_scanner_version(tool: str) -> str | None:
    request = Request(
        f'https://api.github.com/repos/{_SCANNER_REPOS[tool]}/releases/latest',
        headers={
            'Accept': 'application/vnd.github+json',
            'User-Agent': 'ContainerScan',
        },
    )
    try:
        # The repository is selected from _SCANNER_REPOS and the URL is always HTTPS.
        with urlopen(request, timeout=4) as response:  # nosec B310
            release = json.load(response)
        version = release.get('tag_name') if isinstance(release, dict) else None
        if isinstance(version, str) and _scanner_version_key(version) is not None:
            return version
    except (OSError, HTTPException, ValueError) as e:
        logger.debug("%s release lookup failed: %s", tool, e)
    return None


def _upgrade_homebrew_scanner(tool: str) -> bool:
    brew = which('brew')
    executable = which(tool)
    if not brew or not executable:
        return False

    try:
        cellar = subprocess.run(
            [brew, '--cellar', tool],
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        ).stdout.strip()
        if (
            not cellar
            or Path(cellar).resolve() not in Path(executable).resolve().parents
        ):
            return False
    except (OSError, subprocess.SubprocessError) as e:
        logger.debug("Could not verify Homebrew ownership of %s: %s", tool, e)
        return False

    logger.info("Upgrading %s with Homebrew", tool)
    try:
        subprocess.run(
            [brew, 'upgrade', '--formula', tool],
            env=os.environ
            | {
                'HOMEBREW_NO_ASK': '1',
                'HOMEBREW_NO_INSTALL_CLEANUP': '1',
                'HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK': '1',
            },
            stdin=subprocess.DEVNULL,
            check=True,
            timeout=300,
        )
    except (OSError, subprocess.SubprocessError) as e:
        logger.warning("Homebrew could not finish upgrading %s: %s", tool, e)
    return True


def check_dependencies(
    *, scanner: str = 'grype', check_updates: bool = True, auto_update: bool = False
) -> dict[str, str]:
    tools = {
        'grype': ('syft', 'grype'),
        'trivy': ('trivy',),
        'both': ('syft', 'grype', 'trivy'),
    }[scanner]
    installed = {}
    for tool in tools:
        try:
            installed[tool] = _installed_scanner_version(tool)
        except (OSError, subprocess.SubprocessError) as e:
            logger.error("Could not run %s --version: %s", tool, e)
            if tool == 'trivy':
                logger.info("Install Trivy with ./setup.sh")

    if len(installed) != len(tools):
        sys.exit(1)

    if not check_updates:
        for tool, version in installed.items():
            logger.info(
                "%s installed %s (release check skipped)", tool, version or 'unknown'
            )
        return installed

    with ThreadPoolExecutor(max_workers=len(tools)) as executor:
        latest_versions = list(executor.map(_latest_scanner_version, tools))

    for tool, latest in zip(tools, latest_versions):
        installed[tool] = _check_scanner_update(
            tool, installed[tool], latest, auto_update
        )
    return installed


def _check_scanner_update(
    tool: str,
    version: str,
    latest: str | None,
    auto_update: bool,
) -> str:
    if not latest or (latest_key := _scanner_version_key(latest)) is None:
        logger.warning(
            "%s installed %s. Could not check the latest release.",
            tool,
            version or 'unknown',
        )
        return version
    logger.info("%s installed %s, latest stable %s", tool, version or 'unknown', latest)
    current_key = _scanner_version_key(version)
    if current_key is None:
        logger.warning("Could not compare the installed %s version.", tool)
        return version
    if current_key >= latest_key:
        return version
    if auto_update and _upgrade_homebrew_scanner(tool):
        version = _installed_scanner_version(tool)
        result = _scanner_version_key(version)
        if result is not None and result >= latest_key:
            logger.info("%s now running %s", tool, version)
            return version
    logger.warning(
        "%s update available. Using %s. https://github.com/%s/releases/latest",
        tool,
        version or 'unknown',
        _SCANNER_REPOS[tool],
    )
    return version


def scanner_database_dates(tools: dict[str, str]) -> dict[str, str]:
    dates = {}
    with tempfile.TemporaryDirectory() as directory:
        config = Path(directory) / 'grype.json'
        config.write_text('{}\n', encoding='utf-8')
        for scanner, command in (
            ('grype', ['grype', '--config', str(config), 'db', 'status', '-o', 'json']),
            ('trivy', ['trivy', '--config', '', '--version']),
        ):
            if scanner not in tools:
                continue
            try:
                result = subprocess.run(
                    command,
                    capture_output=True,
                    text=True,
                    check=True,
                    timeout=_DATABASE_STATUS_TIMEOUT_SECONDS,
                    cwd=directory,
                    env=scanner_environment(scanner),
                )
                if scanner == 'grype':
                    metadata = json.loads(result.stdout)
                    built = metadata.get('built') if metadata.get('valid') else None
                else:
                    built = next(
                        (
                            line.partition(':')[2].strip()
                            for line in result.stdout.splitlines()
                            if line.strip().startswith('UpdatedAt:')
                        ),
                        '',
                    )
                dates[scanner] = built or 'Unknown'
            except (OSError, subprocess.SubprocessError, ValueError, AttributeError):
                dates[scanner] = 'Unknown'
    return dates


def require_fresh_databases(database_dates: dict[str, str]) -> None:
    """Require known vulnerability databases built within the last 48 hours."""
    now = datetime.now(timezone.utc)
    for scanner in ('grype', 'trivy'):
        try:
            # Trivy prints a Go time with a numeric UTC offset and a zone name.
            timestamp = database_dates.get(scanner, '').removesuffix(' UTC')
            built = datetime.fromisoformat(timestamp)
        except ValueError as exc:
            raise DataValidationError(
                f'Enforcement requires a known {scanner} database build time.'
            ) from exc
        if built.tzinfo is None or not now - timedelta(
            hours=48
        ) <= built <= now + timedelta(minutes=5):
            raise DataValidationError(
                f'Enforcement requires the {scanner} database to have been built in the last 48 hours.'
            )
