# Contributing to ShiftZero ContainerScan

This project follows the Defra [software development standards](https://defra.github.io/software-development-standards/) and its [pull request process](https://defra.github.io/software-development-standards/processes/pull_requests/).

## Making a change

1. Create a branch from `main`. Never commit directly to `main`.
2. Open a pull request early, so others can see the work and comment.
3. Explain the problem, the change and how you verified it. Link to the originating story or issue.
4. Keep `bash ci/run.sh unit` passing and line coverage at 95% or above. This is higher than the Defra minimum of 90%. Raise the threshold in `ci/run.sh` when coverage improves, and never lower it to make a change pass.
5. Ask another developer to review. At least one approval of the final commit is needed before merging.
6. Merge with **Squash and merge** and write a single clear commit message. Delete the branch afterwards.

## Commit messages

- Limit the subject line to 50 characters.
- Use a capital letter and the imperative mood, for example "Add Syft update check". Do not end it with a full stop.
- Leave a blank line, then explain what changed and why, not how.
- Do not include personal data, secrets, internal hostnames or real image names.

## Local checks

Follow the [setup](README.md#setup). Run `bash ci/run.sh unit` for formatting, linting and unit tests. Run `bash ci/run.sh smoke` when changing scanner adapters, image matching or report generation. Add a focused regression test when changing finding identity, release policy or recovery behaviour.

Write comments only where they explain why the code does something. Do not leave commented-out code.

## Test data

Use synthetic fixtures or public images pinned by digest. Test data must not contain personal data or real customer, registry or image details, as set out in Defra’s [open code and data protection standards](https://defra.github.io/software-development-standards/standards/open_code_data_protection_standards/). Keep generated reports out of commits. Report vulnerabilities through the [private reporting route](SECURITY.md).

## Dependency changes

Declare runtime dependencies in `[project].dependencies` and development dependencies in `[dependency-groups].dev` in `pyproject.toml`. Pin every dependency with `==`, then run `uv lock`. Commit the updated `uv.lock`. Vet any new package against Defra’s [guide to choosing packages](https://defra.github.io/software-development-standards/guides/choosing_packages/) first.

`pyproject.toml` sets `exclude-newer = "1 week"`, so uv will not pick a release published in the last seven days. This gives time for a hijacked or typosquatted package to be found before it reaches the project. If an urgent security fix cannot wait, add an `exclude-newer-package` override for that package only, check the release as described in the Defra [Python standards](https://defra.github.io/software-development-standards/standards/python_coding_standards/), and remove the override once the release is older than a week.

When updating Syft, Grype or Trivy, update the version and the SHA-256 checksums for both Linux architectures in `ci/syft-version.json`, `ci/grype-version.json` or `ci/trivy-version.json`. Grype and Trivy updates normally arrive as pull requests from the scanner updater.

## Releases

Releases use [semantic versioning](https://semver.org). Raise `VERSION` in `containerscan.py` and `version` in `pyproject.toml` in the same pull request. A test keeps them equal. After merging, tag that commit `vMAJOR.MINOR.PATCH` and publish a GitHub release before anyone deploys it. The [maintenance guide](docs/maintenance.md#containerscan-release-flow) describes the full process.

## Repository settings

Keep `main` protected with required status checks, at least one approving review, dismissal of stale reviews and signed commits. Keep the dependency graph, Dependabot alerts, code scanning and secret scanning enabled.

SonarQube Cloud analysis is required by the Defra standards. The step does not block CI until Defra has provisioned the project and the `SONAR_TOKEN` secret is set. After that, remove `continue-on-error` from the step so the Defra quality gate must pass. Delivery teams using the action do not need this secret.
