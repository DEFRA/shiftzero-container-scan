import contextlib
import io
import unittest
from pathlib import Path
from unittest.mock import patch

from ci.workflow_guard import main, validate_registry


class WorkflowGuardTests(unittest.TestCase):
    root = Path(__file__).parents[1]

    def test_registry_must_match_the_exact_allowlist(self) -> None:
        self.assertEqual(
            validate_registry(
                'REGISTRY.EXAMPLE.COM:5000',
                'ghcr.io, registry.example.com:5000',
            ),
            'registry.example.com:5000',
        )

    def test_registry_rejects_unapproved_or_url_shaped_values(self) -> None:
        for registry in (
            'attacker.example',
            'https://registry.example.com',
            'user@registry.example.com',
            'registry.example.com/path',
            'registry.example.com:99999',
        ):
            with self.subTest(registry=registry), self.assertRaises(ValueError):
                validate_registry(registry, 'registry.example.com')

    def test_reusable_workflows_restrict_scanner_code_and_registry_login(self) -> None:
        for name in ('proactive-scan.yml', 'release-gate.yml'):
            with self.subTest(workflow=name):
                workflow = (self.root / '.github' / 'workflows' / name).read_text(
                    encoding='utf-8'
                )
                self.assertIn(
                    'APPROVED_SCANNER_REPOSITORY: DEFRA/shiftzero-container-scan',
                    workflow,
                )
                self.assertIn('External callers must use the approved shared', workflow)
                self.assertIn('ci/workflow_guard.py', workflow)
                self.assertIn('docker logout -- "$REGISTRY"', workflow)
                self.assertIn(
                    'Pull request scans must use the approved scanner repository'
                    if name == 'proactive-scan.yml'
                    else 'Pull request gates must use the approved scanner repository',
                    workflow,
                )
                self.assertIn(
                    "github.event_name != 'pull_request' || inputs.scanner_repository != ''",
                    workflow,
                )
                self.assertIn(
                    'WORKFLOW_REPOSITORY: ${{ job.workflow_repository }}', workflow
                )
                self.assertIn('WORKFLOW_SHA: ${{ job.workflow_sha }}', workflow)
                self.assertIn(
                    'The scanner checkout must match the repository and commit of this reusable workflow',
                    workflow,
                )
                self.assertIn('repository: ${{ job.workflow_repository }}', workflow)
                self.assertIn('ref: ${{ job.workflow_sha }}', workflow)

    def test_cli_prints_only_an_approved_registry(self) -> None:
        output = io.StringIO()
        with (
            patch(
                'sys.argv',
                ['workflow-guard', 'REGISTRY.EXAMPLE', 'registry.example'],
            ),
            contextlib.redirect_stdout(output),
        ):
            self.assertEqual(main(), 0)
        self.assertEqual(output.getvalue(), 'registry.example\n')

    def test_cli_rejects_an_unapproved_registry(self) -> None:
        with (
            patch('sys.argv', ['workflow-guard', 'attacker.example', 'safe.example']),
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit) as stopped,
        ):
            main()
        self.assertEqual(stopped.exception.code, 2)

    def test_release_review_requires_independence(self) -> None:
        workflow = (self.root / '.github/workflows/release-gate.yml').read_text(
            encoding='utf-8'
        )
        self.assertIn('.prevent_self_review == true', workflow)
        self.assertIn('(.reviewers | length > 0)', workflow)

    def test_sonar_secret_is_never_given_to_fork_or_dependabot_code(self) -> None:
        workflow = (self.root / '.github/workflows/ci.yml').read_text(encoding='utf-8')
        condition = workflow.split('SonarQube Cloud\n        if: >-', 1)[1]
        condition = condition.split('uses:', 1)[0]
        self.assertIn("github.ref == 'refs/heads/main'", condition)
        self.assertIn(
            'github.event.pull_request.head.repo.full_name == github.repository',
            condition,
        )
        self.assertIn("github.actor != 'dependabot[bot]'", condition)
        self.assertNotIn('pull_request_target', workflow)

    def test_azure_scan_job_has_no_pull_request_token(self) -> None:
        template = (self.root / 'ci/azure-container-scan.yml').read_text(
            encoding='utf-8'
        )
        for unsafe in (
            'System.AccessToken',
            'AZURE_DEVOPS_TOKEN',
            'comment_on_pr',
            'SCAN_ALERT_WEBHOOK',
            'alert_on_schedule',
        ):
            with self.subTest(unsafe=unsafe):
                self.assertNotIn(unsafe, template)

    def test_shared_trivy_policy_changes_run_parity_and_update_checks(self) -> None:
        archive = (self.root / '.github/workflows/archive-parity.yml').read_text(
            encoding='utf-8'
        )
        updater = (self.root / '.github/workflows/scanner-update.yml').read_text(
            encoding='utf-8'
        )
        self.assertIn('- ci/trivy_archive.py', archive)
        self.assertIn('ci/trivy_archive.py', updater)

    def test_archive_adoption_requires_a_clean_scan_job(self) -> None:
        guide = (self.root / 'docs/pipeline-setup.md').read_text(encoding='utf-8')
        readme = (self.root / 'README.md').read_text(encoding='utf-8')
        action = (self.root / 'action.yml').read_text(encoding='utf-8')
        for text in (guide, readme):
            self.assertIn('dedicated scan job', text)
            self.assertIn('clean runner', text)
        self.assertNotIn('Docker archive in the same job', guide)
        self.assertIn('dedicated clean job', action)
        self.assertNotIn('in the build job', action)
        for digest_input in (
            'grype-ignore-file-sha256',
            'trivy-ignore-file-sha256',
            'trivy-skip-dirs-sha256',
        ):
            self.assertIn(digest_input, action)
        self.assertIn('needs a trusted lowercase SHA-256 for enforcement', action)


if __name__ == '__main__':
    unittest.main()
