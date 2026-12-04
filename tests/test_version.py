import tomllib
import unittest
from pathlib import Path

import containerscan


class VersionTests(unittest.TestCase):
    def test_package_version_matches_the_cli_version(self) -> None:
        project = tomllib.loads(
            (Path(__file__).parents[1] / 'pyproject.toml').read_text(encoding='utf-8')
        )
        self.assertEqual(project['project']['version'], containerscan.VERSION)


if __name__ == '__main__':
    unittest.main()
