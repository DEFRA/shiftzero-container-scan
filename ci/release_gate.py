"""Read the completed enforcement decision for a CI release gate."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from containerscan_policy import pinned_image_digest

DECISION_EXIT_CODES = {'pass': 0, 'review_required': 0, 'fail': 2}


def read_decision(report_dir: Path, scan_exit: int) -> str:
    with (report_dir / 'release-policy.json').open(encoding='utf-8') as source:
        policy = json.load(source)
    if (
        not isinstance(policy, dict)
        or type(policy.get('schema_version')) is not int
        or policy['schema_version'] != 1
        or policy.get('mode') != 'enforce'
    ):
        raise ValueError('Expected a version 1 enforcement result')

    decision = policy.get('decision')
    if (
        not isinstance(decision, str)
        or decision not in DECISION_EXIT_CODES
        or policy.get('assessment') != decision
    ):
        raise ValueError('Expected a complete pass, review_required, or fail decision')
    if scan_exit != DECISION_EXIT_CODES[decision]:
        raise ValueError(f'Scanner exit {scan_exit} does not match decision {decision}')

    images = policy.get('images')
    if (
        not isinstance(images, dict)
        or not images
        or any(
            not isinstance(image, str) or not pinned_image_digest(image)
            for image in images.values()
        )
    ):
        raise ValueError('The release gate requires digest-pinned candidate images')
    workbook = report_dir / 'scan_results.xlsx'
    if not workbook.is_file() or workbook.stat().st_size == 0:
        raise ValueError('The scan workbook is missing or empty')
    return decision


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report_dir', type=Path)
    parser.add_argument('scan_exit', type=int)
    args = parser.parse_args()
    try:
        decision = read_decision(args.report_dir, args.scan_exit)
    except (OSError, ValueError) as exc:
        parser.exit(1, f'ContainerScan release gate: {exc}\n')
    print(decision)


if __name__ == '__main__':
    main()
