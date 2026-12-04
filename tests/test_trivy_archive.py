import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ci import trivy_archive


class TrivyArchiveTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.binary = self.root / 'trivy'
        self.binary.touch()
        self.archive = self.root / 'image.tar'
        self.archive.touch()
        self.report = self.root / 'report.sarif'
        self.cache = self.root / 'cache'

    def test_command_is_the_single_published_policy(self) -> None:
        command = trivy_archive.command(
            self.binary,
            self.archive,
            self.report,
            self.cache,
            exit_code=42,
            offline=True,
        )
        self.assertEqual(command[command.index('--scanners') + 1], 'vuln')
        self.assertEqual(command[command.index('--pkg-types') + 1], 'os,library')
        self.assertEqual(
            command[command.index('--severity') + 1], 'CRITICAL,HIGH,MEDIUM'
        )
        self.assertIn('--ignore-unfixed', command)
        self.assertIn('--skip-db-update', command)

    def test_command_rejects_unsafe_skip_directories(self) -> None:
        for value in ('relative', '/', '/safe/../escape', '/tmp/*'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                trivy_archive.command(
                    self.binary,
                    self.archive,
                    self.report,
                    self.cache,
                    exit_code=1,
                    skip_directories=[value],
                )

    def test_main_scrubs_trivy_environment(self) -> None:
        arguments = [
            'trivy-archive',
            str(self.binary),
            str(self.archive),
            str(self.report),
            '--cache-dir',
            str(self.cache),
            '--exit-code',
            '1',
        ]
        with (
            patch('sys.argv', arguments),
            patch.dict('os.environ', {'TRIVY_CONFIG': '/unsafe', 'SAFE': 'kept'}),
            patch.object(trivy_archive.subprocess, 'run') as run,
        ):
            run.return_value.returncode = 0
            self.assertEqual(trivy_archive.main(), 0)
        environment = run.call_args.kwargs['env']
        self.assertNotIn('TRIVY_CONFIG', environment)
        self.assertEqual(environment['SAFE'], 'kept')


if __name__ == '__main__':
    unittest.main()
