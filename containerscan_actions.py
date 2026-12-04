"""Shared report-safety and remediation decisions."""

from collections.abc import Mapping

from containerscan_vendor import (
    RESOLVED_VENDOR_STATUSES,
    valid_advisory_url,
    vendor_resolution_confirmed,
)

_FORMULA_PREFIXES = ('=', '+', '-', '@')
NEXT_ACTION_COLUMN = 'Next Action'
OUTSIDE_VENDOR_REVIEW = 'Package outside Debian review scope'
_NO_FIX_STATUSES = {'No Debian fix confirmed', OUTSIDE_VENDOR_REVIEW}
SCANNER_AGREED_FIX_ACTION = (
    'Apply the fix both scanners report, then rebuild and rescan'
)
NO_FIX_ACTION = (
    'No fix released yet. Mitigate if the risk is unacceptable and rescan later'
)
_ACTION_BY_VENDOR_STATUS = {
    'Already fixed': 'Record the vendor evidence that the installed version is fixed',
    'Not affected': 'Record the vendor evidence that this package is not affected',
    'No Debian fix confirmed': 'Check the Debian advisory for a fix or mitigation',
}


def spreadsheet_safe_text(value: str) -> str:
    """Keep untrusted text literal in CSV and spreadsheet applications."""
    stripped = value.lstrip()
    if stripped.startswith(_FORMULA_PREFIXES):
        return "'" + value
    return value


def spreadsheet_original_text(value: str | None) -> str:
    """Restore a value previously escaped by :func:`spreadsheet_safe_text`."""
    if (
        value
        and value.startswith("'")
        and value[1:].lstrip().startswith(_FORMULA_PREFIXES)
    ):
        return value[1:]
    return value or ''


def has_confirmed_resolution(row: Mapping[str, str]) -> bool:
    return vendor_resolution_confirmed(
        row.get('Vendor Status', ''),
        row.get('Vendor Advisory URL', ''),
        row.get('Vendor Fixed Version', ''),
        row.get('Vendor Severity', ''),
    )


def has_confirmed_fix(row: Mapping[str, str]) -> bool:
    return (
        row.get('Vendor Status') == 'Fix available'
        and bool(row.get('Vendor Fixed Version', '').strip())
        and valid_advisory_url(row.get('Vendor Advisory URL', ''))
    )


def _single_version(value: str) -> str:
    version = value.strip()
    return version if version and ',' not in version else ''


def scanner_agreed_fix(row: Mapping[str, str]) -> str:
    """Return the fix both scanners report for a package without vendor review."""
    if (
        row.get('Vendor Status') != OUTSIDE_VENDOR_REVIEW
        or row.get('Fix Available') != 'Yes'
    ):
        return ''
    grype = _single_version(row.get('Grype Fixed Versions', ''))
    trivy = _single_version(row.get('Trivy Fixed Versions', ''))
    return grype if grype and grype == trivy else ''


def has_no_known_fix(row: Mapping[str, str]) -> bool:
    """True when neither the vendor nor either scanner reports a fix."""
    return (
        row.get('Vendor Status') in _NO_FIX_STATUSES
        and row.get('Fix Available') not in ('Yes', 'Conflicting')
        and not any(
            row.get(column, '').strip()
            for column in (
                'Fixed Versions',
                'Grype Fixed Versions',
                'Trivy Fixed Versions',
                'Vendor Fixed Version',
            )
        )
    )


def remediation_action(row: Mapping[str, str]) -> str:
    """Turn report evidence into a developer action without guessing a fix."""
    if has_confirmed_fix(row):
        return 'Apply the vendor-confirmed fix, then rebuild and rescan'
    if scanner_agreed_fix(row):
        return SCANNER_AGREED_FIX_ACTION
    if has_no_known_fix(row):
        return NO_FIX_ACTION
    vendor_status = row.get('Vendor Status', '')
    if vendor_status in _ACTION_BY_VENDOR_STATUS and (
        vendor_status not in RESOLVED_VENDOR_STATUSES or has_confirmed_resolution(row)
    ):
        return _ACTION_BY_VENDOR_STATUS[vendor_status]
    if row.get('Fix Available') == 'Conflicting':
        return 'Check the vendor advisory and resolve the fix conflict'
    if row.get('Fixed Versions'):
        return 'Validate the scanner-reported fix against the vendor advisory'
    return 'Check vendor guidance for a fix or mitigation'
