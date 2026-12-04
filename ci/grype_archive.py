"""Run Grype on an archive with the same policy as the reference action."""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

_MAX_IGNORE_FILE_BYTES = 1024 * 1024
SCANNER_TIMEOUT = 300
_RULE_KEYS = {
    'vulnerability',
    'namespace',
    'fix-state',
    'match-type',
    'reason',
    'include-aliases',
    'package',
}
_PACKAGE_KEYS = {'name', 'version', 'type', 'location'}


class IgnoreFileError(ValueError):
    """The Grype ignore file could change more than which advisories are ignored."""


def _validate_rule(rule: object, number: int) -> dict[str, object]:
    if not isinstance(rule, dict) or not rule:
        raise IgnoreFileError(f'Grype ignore rule {number} must be an object')
    unknown = set(rule) - _RULE_KEYS
    if unknown:
        raise IgnoreFileError(
            f'Grype ignore rule {number} contains unsupported keys: '
            + ', '.join(sorted(unknown))
        )
    vulnerability = rule.get('vulnerability')
    if not isinstance(vulnerability, str) or not vulnerability.strip():
        raise IgnoreFileError(
            f'Grype ignore rule {number} needs a vulnerability identifier'
        )
    package = rule.get('package')
    if package is not None:
        _validate_package(package, number)
    for key, item in rule.items():
        if key not in {'package', 'include-aliases'} and (
            not isinstance(item, str) or not item
        ):
            raise IgnoreFileError(
                f'Grype ignore rule {number} has an invalid {key} value'
            )
    aliases = rule.get('include-aliases', False)
    if not isinstance(aliases, bool):
        raise IgnoreFileError(
            f'Grype ignore rule {number} include-aliases must be true or false'
        )
    return rule


def _validate_package(package: object, number: int) -> None:
    if (
        not isinstance(package, dict)
        or not package
        or set(package) - _PACKAGE_KEYS
        or any(not isinstance(item, str) or not item for item in package.values())
    ):
        raise IgnoreFileError(
            f'Grype ignore rule {number} contains an invalid package selector'
        )


def _validate_rules(value: object) -> list[dict[str, object]]:
    if not isinstance(value, list):
        raise IgnoreFileError('The Grype ignore value must be a list')
    return [_validate_rule(rule, number) for number, rule in enumerate(value, 1)]


def load_ignore_rules(path: Path) -> list[dict[str, object]]:
    """Accept strict JSON containing only a top-level ignore list.

    Grype reads the file as a full configuration, so any other key could weaken
    the scan, for example by excluding every path from it.
    """
    if path.stat().st_size > _MAX_IGNORE_FILE_BYTES:
        raise IgnoreFileError('The Grype ignore file exceeds 1 MiB')
    try:
        document = json.loads(path.read_text(encoding='utf-8'))
    except json.JSONDecodeError as error:
        raise IgnoreFileError('The Grype ignore file must be valid JSON') from error
    if not isinstance(document, dict) or set(document) != {'ignore'}:
        raise IgnoreFileError('The only permitted top-level key is ignore')
    return _validate_rules(document['ignore'])


def command(
    binary: Path,
    archive: Path,
    report: Path,
    config: Path,
) -> list[str]:
    arguments = [
        str(binary),
        '--output',
        'sarif',
        '--file',
        str(report),
        '--fail-on',
        'medium',
        '--only-fixed',
        '--config',
        str(config),
    ]
    arguments.append(f'docker-archive:{archive}')
    return arguments


def _scanner_environment() -> dict[str, str]:
    environment = {
        key: value
        for key, value in os.environ.items()
        if not key.upper().startswith('GRYPE_')
    }
    environment['GRYPE_CHECK_FOR_APP_UPDATE'] = 'false'
    return environment


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('archive', type=Path)
    parser.add_argument('report', type=Path)
    parser.add_argument(
        '--ignore-file',
        type=Path,
        help='Strict JSON file containing only approved Grype ignore rules',
    )
    args = parser.parse_args()
    # Grype runs from the report directory so it cannot read a config file from
    # the workspace. Resolve the caller's paths first, or a relative archive
    # path such as image.tar would point at the wrong place.
    for name in ('binary', 'archive', 'report', 'ignore_file'):
        if (value := getattr(args, name)) is not None:
            setattr(args, name, value.resolve())
    try:
        rules = load_ignore_rules(args.ignore_file) if args.ignore_file else []
        args.report.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode='w',
            prefix='.grype-controlled-',
            suffix='.json',
            dir=args.report.parent,
            encoding='utf-8',
            delete=False,
        ) as controlled:
            json.dump({'ignore': rules}, controlled)
            controlled.write('\n')
            config = Path(controlled.name)
        try:
            # The composite action supplies a checksum-verified scanner path. The
            # argument list is passed directly and never interpreted by a shell.
            result = subprocess.run(
                command(  # nosemgrep: dangerous-subprocess-use-tainted-env-args
                    args.binary, args.archive, args.report, config
                ),
                cwd=args.report.parent,
                env=_scanner_environment(),
                check=False,
                timeout=SCANNER_TIMEOUT,
            )
            return result.returncode
        finally:
            config.unlink(missing_ok=True)
    except subprocess.TimeoutExpired:
        print(
            f'Grype scan exceeded the {SCANNER_TIMEOUT}-second safety limit',
            file=sys.stderr,
        )
        return 1
    except (OSError, UnicodeDecodeError, IgnoreFileError) as error:
        print(f'Grype ignore file rejected: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
