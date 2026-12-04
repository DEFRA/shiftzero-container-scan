"""Excel workbook presentation for ContainerScan reports."""

from __future__ import annotations

import csv
import json
import logging
import tempfile
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, cast

from openpyxl import Workbook
from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE, Cell
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.hyperlink import Hyperlink
from openpyxl.worksheet.worksheet import Worksheet

from containerscan_actions import (
    NEXT_ACTION_COLUMN,
    has_no_known_fix,
    remediation_action,
    scanner_agreed_fix,
    spreadsheet_original_text,
)
from containerscan_actions import has_confirmed_fix as _has_confirmed_fix
from containerscan_actions import (
    has_confirmed_resolution as _has_confirmed_resolution,
)
from containerscan_types import ReleaseDecision, ReportProvenance
from containerscan_vendor import (
    RESOLVED_VENDOR_STATUSES,
    valid_advisory_url,
)

if TYPE_CHECKING:
    from containerscan_config import ScanConfig
    from containerscan_report import ScanStats

logger = logging.getLogger(__name__)

_EXCEL_DATA_ROWS = 1_048_575
_FINDING_SEVERITIES = ('Critical', 'High', 'Medium', 'Low', 'Negligible', 'Unknown')
_VENDOR_LINK_COLUMNS = ('Vendor Advisory URL', 'Vendor Severity URL')
_FIX_SHEET = 'Developer Fix List'
_REVIEW_SHEET = 'Needs Review'
_NO_FIX_SHEET = 'No Fix Available'
_VENDOR_EVIDENCE = 'Vendor advisory'
_SCANNER_EVIDENCE = 'Grype and Trivy agree'
_DETAILS_SHEET = 'Detailed Results'
_FIX_COLUMNS = (
    'Package',
    'Installed Version',
    'Fixed Version',
    NEXT_ACTION_COLUMN,
    'Advisories Addressed',
    'Highest Severity',
    'Highest EPSS (%)',
    'Evidence',
    'Image',
    'Package Source',
    'Fix Evidence',
)
_REVIEW_COLUMNS = (
    'Package',
    'Installed Version',
    'Vulnerability ID',
    'Severity',
    'EPSS (%)',
    'Reason for Review',
    NEXT_ACTION_COLUMN,
    'Grype Fixed Versions',
    'Trivy Fixed Versions',
    'Evidence',
    'Image',
    'Package Source',
)
_NO_FIX_COLUMNS = (
    'Package',
    'Installed Version',
    'Vulnerability ID',
    'Severity',
    'EPSS (%)',
    'Fix Status',
    NEXT_ACTION_COLUMN,
    'Evidence',
    'Image',
    'Package Source',
)
_SEVERITY_ORDER = {level: index for index, level in enumerate(_FINDING_SEVERITIES)}
PackageIdentity = tuple[str, str, str]
FixIdentity = tuple[str, PackageIdentity, str]


def _append_text_row(
    sheet: Worksheet, values: Iterable[str | int | float | None]
) -> None:
    cells: list[Cell | int | float | None] = []
    for value in values:
        if isinstance(value, str):
            cell = Cell(
                sheet, row=1, column=1, value=ILLEGAL_CHARACTERS_RE.sub('', value)
            )
            cell.data_type = 's'
            cells.append(cell)
        else:
            cells.append(value)
    sheet.append(cells)


def _cell(sheet: Worksheet, row: int, column: int) -> Cell:
    return cast(Cell, sheet.cell(row, column))


def _make_advisory_link(cell: Cell) -> None:
    if isinstance(cell.value, str) and valid_advisory_url(cell.value):
        cell.hyperlink = cell.value
        cell.style = 'Hyperlink'


def _format_sheet(sheet: Worksheet, *, filter_rows: bool = False) -> None:
    sheet.freeze_panes = 'A2'
    if filter_rows:
        sheet.auto_filter.ref = sheet.dimensions
    for column_index, cell in enumerate(sheet[1], start=1):
        cell.font = Font(color='FFFFFF', bold=True)
        cell.fill = PatternFill('solid', fgColor='23465C')
        value = str(cell.value or '')
        width = max(16, len(value) + 2)
        if value in (
            'Image',
            'Description',
            'URLs',
            'Vendor Advisory URL',
            'Vendor Severity URL',
            NEXT_ACTION_COLUMN,
        ):
            width = 64
        if value in ('Advisories Addressed', 'Reason for Review'):
            width = 38
        if value == 'Package Source':
            width = 32
        if value in ('Evidence', 'Fix Evidence'):
            width = 24
        sheet.column_dimensions[get_column_letter(column_index)].width = width


def _reported_severity(row: Mapping[str, str]) -> str:
    severity = row['Severity'].title()
    return severity if severity in _SEVERITY_ORDER else 'Unknown'


def _epss_fraction(value: str) -> float | None:
    try:
        percent = float(value)
    except ValueError:
        return None
    return percent / 100 if 0 <= percent <= 100 else None


def _link_to_sheet(cell: Cell, sheet: str, row: int = 1) -> None:
    cell.hyperlink = Hyperlink(ref=cell.coordinate, location=f"'{sheet}'!A{row}")
    cell.style = 'Hyperlink'


def _unique_inventory_packages(path: Path) -> set[PackageIdentity]:
    try:
        with path.open(encoding='utf-8') as inventory:
            data = json.load(inventory)
    except (OSError, ValueError) as error:
        logger.warning('Package inventory unavailable for Excel grouping: %s', error)
        return set()
    artifacts = data.get('artifacts') if isinstance(data, dict) else None
    if not isinstance(artifacts, list):
        return set()
    counts: Counter[PackageIdentity] = Counter()
    for artifact in artifacts:
        if isinstance(artifact, dict):
            package_type = artifact.get('type')
            name = artifact.get('name')
            version = artifact.get('version')
            if (
                isinstance(package_type, str)
                and isinstance(name, str)
                and isinstance(version, str)
            ):
                counts[(package_type, name, version)] += 1
    return {package for package, count in counts.items() if count == 1}


@dataclass
class WorkbookCounts:
    vendor: Counter[str] = field(default_factory=Counter)
    severity: Counter[str] = field(default_factory=Counter)
    advisories: set[str] = field(default_factory=set)
    confirmed_fixes: int = 0
    agreed_fixes: int = 0
    update_actions: int = 0
    needs_review: int = 0
    no_fix: int = 0
    vendor_resolved: int = 0
    ungrouped_fixes: int = 0

    def record(self, row: Mapping[str, str]) -> None:
        self.severity[_reported_severity(row)] += 1
        self.advisories.add(row['Vulnerability ID'])
        status = row.get('Vendor Status')
        if status:
            self.vendor[status] += 1
            vendor_severity = row.get('Vendor Severity')
            if vendor_severity == 'Conflicting':
                self.vendor['Conflicting vendor severity'] += 1
            elif not vendor_severity:
                self.vendor['Vendor severity unavailable'] += 1


@dataclass
class FixAction:
    identity: FixIdentity
    detail_sheet: str
    detail_row: int
    advisories: dict[str, str] = field(default_factory=dict)
    sources: set[str] = field(default_factory=set)
    severity: str = 'Unknown'
    epss: float | None = None
    action: str = ''
    fix_evidence: str = _VENDOR_EVIDENCE

    def record(self, row: Mapping[str, str]) -> None:
        self.advisories[row['Vulnerability ID']] = row['Vendor Advisory URL']
        if source := row.get('Source'):
            self.sources.add(source)
        severity = _reported_severity(row)
        if _SEVERITY_ORDER[severity] < _SEVERITY_ORDER[self.severity]:
            self.severity = severity
        epss = _epss_fraction(row.get('EPSS%', ''))
        if epss is not None and (self.epss is None or epss > self.epss):
            self.epss = epss
        self.action = row[NEXT_ACTION_COLUMN]

    def priority(self) -> tuple[int, float, FixIdentity, tuple[str, ...]]:
        epss = self.epss if self.epss is not None else -1
        return (
            _SEVERITY_ORDER[self.severity],
            -epss,
            self.identity,
            tuple(self.advisories),
        )


def _sheet_for_next_row(
    workbook: Workbook,
    sheet: Worksheet,
    first_title: str,
    columns: Sequence[str],
    data_rows: int,
) -> Worksheet:
    if data_rows and data_rows % _EXCEL_DATA_ROWS == 0:
        _format_sheet(sheet, filter_rows=True)
        sheet = workbook.create_sheet(
            f'{first_title} {data_rows // _EXCEL_DATA_ROWS + 1}'
        )
        _append_text_row(sheet, columns)
    return sheet


def _append_fix(sheet: Worksheet, fix: FixAction, row: int) -> None:
    image, (_, package, version), fixed_version = fix.identity
    _append_text_row(
        sheet,
        (
            package,
            version,
            fixed_version,
            fix.action,
            ', '.join(sorted(fix.advisories)),
            fix.severity,
            fix.epss,
            'Vendor advisory' if len(fix.advisories) == 1 else 'Detailed Results',
            image,
            ', '.join(sorted(fix.sources)),
            fix.fix_evidence,
        ),
    )
    _cell(sheet, row, 5).alignment = Alignment(wrap_text=True, vertical='top')
    _cell(sheet, row, 7).number_format = '0.000%'
    evidence = _cell(sheet, row, 8)
    advisory_urls = list(fix.advisories.values())
    if len(advisory_urls) == 1 and valid_advisory_url(advisory_urls[0]):
        evidence.hyperlink = advisory_urls[0]
        evidence.style = 'Hyperlink'
    else:
        evidence.value = 'Detailed Results'
        _link_to_sheet(evidence, fix.detail_sheet, fix.detail_row)


def _append_review(
    sheet: Worksheet,
    row: Mapping[str, str],
    row_index: int,
    detail_sheet: str,
    detail_index: int,
) -> None:
    status = row.get('Vendor Status', '')
    if (
        status in RESOLVED_VENDOR_STATUSES
        and row.get('Vendor Severity', '').strip().casefold() == 'conflicting'
    ):
        status = 'Conflicting vendor severity'
    elif status in RESOLVED_VENDOR_STATUSES or status == 'Fix available':
        status = 'Vendor evidence incomplete'
    reason = ' | '.join(filter(None, (status, row.get('Review'))))
    _append_text_row(
        sheet,
        (
            row.get('Package', ''),
            row.get('Version', ''),
            row['Vulnerability ID'],
            _reported_severity(row),
            _epss_fraction(row.get('EPSS%', '')),
            reason or 'Vendor fix unconfirmed',
            row[NEXT_ACTION_COLUMN],
            row.get('Grype Fixed Versions', ''),
            row.get('Trivy Fixed Versions', ''),
            'Detailed Results',
            row.get('Image', ''),
            row.get('Source', ''),
        ),
    )
    _cell(sheet, row_index, 5).number_format = '0.000%'
    _cell(sheet, row_index, 6).alignment = Alignment(wrap_text=True, vertical='top')
    _link_to_sheet(_cell(sheet, row_index, 10), detail_sheet, detail_index)


def _append_no_fix(
    sheet: Worksheet,
    row: Mapping[str, str],
    row_index: int,
    detail_sheet: str,
    detail_index: int,
) -> None:
    status = row.get('Vendor Status', '')
    _append_text_row(
        sheet,
        (
            row.get('Package', ''),
            row.get('Version', ''),
            row['Vulnerability ID'],
            _reported_severity(row),
            _epss_fraction(row.get('EPSS%', '')),
            (
                'Debian has not released a fix'
                if status == 'No Debian fix confirmed'
                else 'Neither scanner reports a fix'
            ),
            row[NEXT_ACTION_COLUMN],
            'Detailed Results',
            row.get('Image', ''),
            row.get('Source', ''),
        ),
    )
    _cell(sheet, row_index, 5).number_format = '0.000%'
    _link_to_sheet(_cell(sheet, row_index, 8), detail_sheet, detail_index)


def _finding_rows(
    report: Iterable[str],
) -> tuple[Sequence[str], Iterable[dict[str, str]]]:
    rows = csv.DictReader(report)
    columns = rows.fieldnames
    if not columns or not {'Vulnerability ID', 'Severity'}.issubset(columns):
        raise ValueError('Scan results CSV is missing its report headers')
    if NEXT_ACTION_COLUMN not in columns:
        columns = [*columns, NEXT_ACTION_COLUMN]

    def restored_rows() -> Iterable[dict[str, str]]:
        for row in rows:
            if None in row or any(value is None for value in row.values()):
                raise ValueError('Scan results CSV contains an incomplete row')
            yield {key: spreadsheet_original_text(value) for key, value in row.items()}

    return columns, restored_rows()


def _record_confirmed_fix(
    row: dict[str, str],
    details: Worksheet,
    detail_index: int,
    syft_inventories: Mapping[str, Path],
    inventories: dict[str, set[PackageIdentity]],
    grouped: dict[FixIdentity, FixAction],
    separate: list[FixAction],
) -> str:
    """Add a vendor-confirmed or scanner-agreed fix and return its evidence."""
    if _has_confirmed_fix(row):
        fixed_version, fix_evidence = row['Vendor Fixed Version'], _VENDOR_EVIDENCE
    elif agreed := scanner_agreed_fix(row):
        fixed_version, fix_evidence = agreed, _SCANNER_EVIDENCE
    else:
        return ''
    image = row.get('Image', '')
    package = (
        row.get('Package Type', ''),
        row.get('Package', ''),
        row.get('Version', ''),
    )
    identity = (image, package, fixed_version)
    if image not in inventories:
        path = syft_inventories.get(image)
        inventories[image] = _unique_inventory_packages(path) if path else set()
    action = FixAction(identity, details.title, detail_index)
    action.fix_evidence = fix_evidence
    if package in inventories[image]:
        action = grouped.setdefault(identity, action)
    else:
        separate.append(action)
    action.record(row)
    if fix_evidence not in action.fix_evidence:
        action.fix_evidence = f'{action.fix_evidence}; {fix_evidence}'
    return fix_evidence


def _populate_finding_sheets(
    workbook: Workbook,
    report_path: Path,
    syft_inventories: Mapping[str, Path],
) -> WorkbookCounts:
    counts = WorkbookCounts()
    grouped_fixes: dict[FixIdentity, FixAction] = {}
    separate_fixes: list[FixAction] = []
    inventories: dict[str, set[PackageIdentity]] = {}
    details = workbook[_DETAILS_SHEET]
    review = workbook[_REVIEW_SHEET]
    _append_text_row(review, _REVIEW_COLUMNS)
    no_fix = workbook[_NO_FIX_SHEET]
    _append_text_row(no_fix, _NO_FIX_COLUMNS)
    with report_path.open(newline='', encoding='utf-8') as report:
        columns, rows = _finding_rows(report)
        _append_text_row(details, columns)
        link_columns = [
            columns.index(col) + 1 for col in _VENDOR_LINK_COLUMNS if col in columns
        ]
        for row_number, row in enumerate(rows):
            row[NEXT_ACTION_COLUMN] = remediation_action(row)
            details = _sheet_for_next_row(
                workbook, details, _DETAILS_SHEET, columns, row_number
            )
            detail_index = row_number % _EXCEL_DATA_ROWS + 2
            _append_text_row(details, (row[column] for column in columns))
            for column in link_columns:
                _make_advisory_link(_cell(details, detail_index, column))
            counts.record(row)
            fix_evidence = _record_confirmed_fix(
                row,
                details,
                detail_index,
                syft_inventories,
                inventories,
                grouped_fixes,
                separate_fixes,
            )
            if fix_evidence == _VENDOR_EVIDENCE:
                counts.confirmed_fixes += 1
            elif fix_evidence:
                counts.agreed_fixes += 1
            elif _has_confirmed_resolution(row):
                counts.vendor_resolved += 1
            elif has_no_known_fix(row):
                no_fix = _sheet_for_next_row(
                    workbook, no_fix, _NO_FIX_SHEET, _NO_FIX_COLUMNS, counts.no_fix
                )
                _append_no_fix(
                    no_fix,
                    row,
                    counts.no_fix % _EXCEL_DATA_ROWS + 2,
                    details.title,
                    detail_index,
                )
                counts.no_fix += 1
            else:
                review = _sheet_for_next_row(
                    workbook,
                    review,
                    _REVIEW_SHEET,
                    _REVIEW_COLUMNS,
                    counts.needs_review,
                )
                _append_review(
                    review,
                    row,
                    counts.needs_review % _EXCEL_DATA_ROWS + 2,
                    details.title,
                    detail_index,
                )
                counts.needs_review += 1
    _finish_finding_sheets(
        workbook, (details, review, no_fix), counts, grouped_fixes, separate_fixes
    )
    return counts


def _finish_finding_sheets(
    workbook: Workbook,
    sheets: Iterable[Worksheet],
    counts: WorkbookCounts,
    grouped: Mapping[FixIdentity, FixAction],
    separate: list[FixAction],
) -> None:
    for sheet in sheets:
        _format_sheet(sheet, filter_rows=True)
    _populate_fix_sheets(workbook, [*grouped.values(), *separate])
    counts.update_actions = len(grouped) + len(separate)
    counts.ungrouped_fixes = len(separate)


def _populate_fix_sheets(workbook: Workbook, actions: list[FixAction]) -> None:
    fixes = workbook[_FIX_SHEET]
    _append_text_row(fixes, _FIX_COLUMNS)
    for index, action in enumerate(sorted(actions, key=FixAction.priority)):
        fixes = _sheet_for_next_row(workbook, fixes, _FIX_SHEET, _FIX_COLUMNS, index)
        _append_fix(fixes, action, index % _EXCEL_DATA_ROWS + 2)
    _format_sheet(fixes, filter_rows=True)


def _provenance_rows(provenance: ReportProvenance) -> list[tuple[str, str | int]]:
    fields: list[tuple[str, str | int]] = []
    fields.extend(
        [
            ('ContainerScan version', provenance['containerscan_version']),
            ('Syft scan scope', provenance['scope']),
        ]
    )
    fields.extend(
        (f'{tool} version', version or 'Unknown')
        for tool, version in provenance['tool_versions'].items()
    )
    fields.extend(
        (f'{tool} database timestamp', timestamp)
        for tool, timestamp in provenance['database_dates'].items()
    )
    fields.extend(provenance['vendor_feed_checks'].items())
    return fields


def _policy_summary_rows(
    decision: ReleaseDecision,
) -> list[tuple[str, str | int]]:
    fields: list[tuple[str, str | int]] = [
        ('Policy assessment', decision['assessment'].replace('_', ' ').capitalize()),
        ('Policy rule', 'New vendor-confirmed, fixable Critical findings'),
        (
            'Baseline repositories',
            ', '.join(decision.get('baseline_coverage', [])) or 'None compared',
        ),
        ('Would block release', decision['summary']['would_block']),
        (
            'Critical findings needing review',
            decision['summary'].get('critical_review_required', 0),
        ),
    ]
    comparison = decision.get('baseline_comparison')
    if comparison:
        fields.append(
            (
                'Baseline scan comparison',
                comparison['status'].replace('-', ' ').capitalize(),
            )
        )
        if comparison['differences']:
            fields.append(
                ('Baseline scan differences', ', '.join(comparison['differences']))
            )
    return fields


def _grouping_summary_rows(counts: WorkbookCounts) -> list[tuple[str, str | int]]:
    if not counts.ungrouped_fixes:
        return []
    return [
        ('Confirmed findings listed individually', counts.ungrouped_fixes),
        (
            'Grouping evidence',
            'A unique package installation could not be confirmed for those findings.',
        ),
    ]


def _summary_rows(
    stats: ScanStats,
    counts: WorkbookCounts,
    complete: bool,
    decision: ReleaseDecision | None,
    provenance: ReportProvenance | None,
) -> list[tuple[str, str | int]]:
    fields: list[tuple[str, str | int]] = [
        ('Scan outcome', 'Complete' if complete else 'Incomplete — partial results'),
        (
            'Release decision',
            (
                decision['decision'].replace('_', ' ').capitalize()
                if decision is not None
                else 'Not evaluated'
            ),
        ),
        ('Scan started (UTC)', stats.scan_time.isoformat(timespec='seconds')),
        ('Images requested', stats.total_images),
        ('Images scanned', stats.successful_scans),
        ('Images failed', stats.failed_scans),
        ('Findings', sum(counts.severity.values())),
        ('Distinct advisory IDs', len(counts.advisories)),
        ('Findings with confirmed fixes', counts.confirmed_fixes),
        ('Findings with fixes both scanners agree on', counts.agreed_fixes),
        ('Update actions', counts.update_actions),
        ('Findings needing review', counts.needs_review),
        ('Findings with no fix available', counts.no_fix),
        ('Findings already fixed or not affected', counts.vendor_resolved),
        ('Recent CVEs', stats.recent_cves),
        ('NVD enriched', stats.nvd_enriched),
        ('Fallback enriched', stats.fallback_enriched),
    ]
    if decision is not None:
        fields[2:2] = _policy_summary_rows(decision)[:2]
        fields.extend(_policy_summary_rows(decision)[2:])
    fields.extend(_grouping_summary_rows(counts))
    if provenance is not None:
        fields.extend(_provenance_rows(provenance))
    return fields


def _populate_overview(
    overview: Worksheet,
    rows: Iterable[tuple[str, str | int]],
) -> None:
    links = {
        'Update actions': _FIX_SHEET,
        'Findings needing review': _REVIEW_SHEET,
        'Findings with no fix available': _NO_FIX_SHEET,
        'Findings': _DETAILS_SHEET,
    }
    _append_text_row(overview, ('Field', 'Value'))
    for label, value in rows:
        _append_text_row(overview, (label, value))
        if label in links:
            _link_to_sheet(_cell(overview, overview.max_row, 1), links[label])
    _format_sheet(overview)
    overview.column_dimensions['A'].width = 49
    overview.column_dimensions['B'].width = 82
    page_setup = overview.sheet_properties.pageSetUpPr
    if page_setup is not None:
        page_setup.fitToPage = True
    overview.page_setup.fitToWidth = 1
    overview.page_setup.fitToHeight = 1


def _save_workbook(workbook: Workbook, destination: Path) -> None:
    temp_file = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=destination.parent, suffix='.xlsx', delete=False
        ) as output:
            temp_file = Path(output.name)
        workbook.save(temp_file)
        temp_file.replace(destination)
    finally:
        if temp_file is not None:
            temp_file.unlink(missing_ok=True)
    logger.info('Excel report generated: %s', destination)


def generate_excel_report(
    config: ScanConfig,
    stats: ScanStats,
    *,
    images: Sequence[str] = (),
    decision: ReleaseDecision | None = None,
    complete: bool = True,
    provenance: ReportProvenance | None = None,
    syft_inventories: Mapping[str, Path] | None = None,
) -> None:
    """Publish a fresh workbook, including for successful scans with zero findings."""
    workbook = Workbook()
    try:
        active = workbook.active
        if active is None:
            raise RuntimeError('Workbook did not create an active worksheet')
        active.title = _FIX_SHEET
        workbook.create_sheet(_REVIEW_SHEET)
        workbook.create_sheet(_NO_FIX_SHEET)
        overview = workbook.create_sheet('Summary')
        workbook.create_sheet(_DETAILS_SHEET)
        if not complete:
            workbook.active = overview
        counts = _populate_finding_sheets(
            workbook, Path(config.scan_results_file), syft_inventories or {}
        )
        rows = _summary_rows(stats, counts, complete, decision, provenance)
        rows.extend(
            (f'{severity} findings', counts.severity[severity])
            for severity in _FINDING_SEVERITIES
        )
        rows.extend(sorted(counts.vendor.items()))
        rows.extend((f'Image {index}', image) for index, image in enumerate(images, 1))
        _populate_overview(overview, rows)

        _save_workbook(workbook, Path(config.excel_results_file))
    finally:
        workbook.close()
