import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ci.compare_syft import compare, main


class SyftComparisonTests(unittest.TestCase):
    def test_inventory_change_requires_review_and_ignores_ambient_config(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / 'image.tar'
            archive.write_bytes(b'image')
            output = root / 'evidence'
            output.mkdir()
            responses = iter(
                (
                    {'artifacts': [{'name': 'old', 'version': '1', 'type': 'deb'}]},
                    {'artifacts': [{'name': 'new', 'version': '2', 'type': 'deb'}]},
                )
            )

            def run(command, **kwargs):
                report = Path(command[command.index('-o') + 1].split('=', 1)[1])
                report.write_text(json.dumps(next(responses)), encoding='utf-8')
                self.assertNotIn('SYFT_CONFIG', kwargs['env'])
                self.assertEqual(command[command.index('--scope') + 1], 'squashed')
                return subprocess.CompletedProcess(command, 0, '', '')

            with (
                patch.dict('os.environ', {'SYFT_CONFIG': '/unsafe'}, clear=True),
                patch('ci.compare_syft.subprocess.run', side_effect=run),
            ):
                evidence = compare(
                    root / 'syft-old', root / 'syft-new', archive, output
                )

            self.assertEqual(evidence['decision'], 'review_required')
            self.assertEqual(evidence['baseline_packages'], 1)
            self.assertEqual(evidence['candidate_packages'], 1)

    def test_archive_mutation_stops_before_candidate(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / 'image.tar'
            archive.write_bytes(b'image')
            output = root / 'evidence'
            output.mkdir()

            def run(command, **_kwargs):
                report = Path(command[command.index('-o') + 1].split('=', 1)[1])
                report.write_text('{"artifacts": []}', encoding='utf-8')
                archive.write_bytes(b'changed')
                return subprocess.CompletedProcess(command, 0, '', '')

            with (
                patch('ci.compare_syft.subprocess.run', side_effect=run) as execute,
                self.assertRaisesRegex(ValueError, 'archive changed'),
            ):
                compare(root / 'syft-old', root / 'syft-new', archive, output)
            self.assertEqual(execute.call_count, 1)

    def test_cli_writes_incomplete_evidence_and_summary(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            summary = root / 'job-summary.md'
            args = [
                'compare-syft',
                '--baseline',
                str(root / 'old'),
                '--candidate',
                str(root / 'new'),
                '--archive',
                str(root / 'image.tar'),
                '--output-dir',
                str(root / 'evidence'),
            ]
            with (
                patch('sys.argv', args),
                patch.dict(
                    'os.environ', {'GITHUB_STEP_SUMMARY': str(summary)}, clear=True
                ),
                patch('ci.compare_syft.compare', side_effect=ValueError('bad scan')),
            ):
                self.assertEqual(main(), 2)
            evidence = json.loads(
                (root / 'evidence' / 'comparison.json').read_text(encoding='utf-8')
            )
            self.assertEqual(evidence['decision'], 'incomplete')
            self.assertIn('incomplete', summary.read_text(encoding='utf-8'))

    def test_cli_returns_success_for_identical_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args = [
                'compare-syft',
                '--baseline',
                str(root / 'old'),
                '--candidate',
                str(root / 'new'),
                '--archive',
                str(root / 'image.tar'),
                '--output-dir',
                str(root / 'evidence'),
            ]
            with (
                patch('sys.argv', args),
                patch.dict('os.environ', {}, clear=True),
                patch(
                    'ci.compare_syft.compare',
                    return_value={'decision': 'unchanged'},
                ),
            ):
                self.assertEqual(main(), 0)
