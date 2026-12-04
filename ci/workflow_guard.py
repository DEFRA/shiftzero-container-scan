"""Validate security-sensitive workflow inputs before credentials are used."""

from __future__ import annotations

import argparse
import re

_REGISTRY = re.compile(
    r'(?:localhost|[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)(?::[1-9][0-9]{0,4})?',
    re.IGNORECASE,
)


def validate_registry(registry: str, allowed: str) -> str:
    """Return a canonical approved registry hostname or raise ValueError."""
    candidate = registry.strip().lower()
    if not _REGISTRY.fullmatch(candidate):
        raise ValueError('Invalid private registry hostname')
    approved = {item.strip().lower() for item in allowed.split(',') if item.strip()}
    if candidate not in approved:
        raise ValueError('Private registry is not in allowed_registries')
    return candidate


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('registry')
    parser.add_argument('allowed_registries')
    args = parser.parse_args()
    try:
        print(validate_registry(args.registry, args.allowed_registries))
    except ValueError as error:
        parser.error(str(error))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
