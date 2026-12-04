import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ci.verify_scanner_versions import installed_version, verify


class VerifyScannerVersionTests(unittest.TestCase):
    def test_reads_each_supported_version_output(self) -> None:
        for scanner, output, expected in (
            ('syft', 'syft 1.57.2\n', '1.57.2'),
            ('grype', 'grype 0.122.1\n', '0.122.1'),
            ('trivy', 'Version: 0.77.0\n', '0.77.0'),
        ):
            with (
                self.subTest(scanner=scanner),
                patch(
                    'ci.verify_scanner_versions.subprocess.run',
                    return_value=subprocess.CompletedProcess([], 0, output, ''),
                ),
            ):
                self.assertEqual(installed_version(scanner), expected)

    def test_rejects_a_runtime_version_different_from_the_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            manifest = Path(directory) / 'trivy-version.json'
            manifest.write_text(
                json.dumps({'version': '0.77.0', 'sha256': {}}), encoding='utf-8'
            )
            with (
                patch(
                    'ci.verify_scanner_versions.installed_version',
                    return_value='0.76.2',
                ),
                self.assertRaisesRegex(ValueError, 'requires 0.77.0'),
            ):
                verify('trivy', manifest)
