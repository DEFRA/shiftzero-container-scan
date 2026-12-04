# Maintaining ContainerScan

This guide is for the people who maintain the shared ContainerScan repository. If you are new to the role, start with [maintainer onboarding](maintainer-onboarding.md). Delivery teams using the action should read [pipeline setup](pipeline-setup.md) instead.

Automation does the repeated work: it finds new scanner releases, verifies them and tests them. People still decide what is released. Every change to a scanner pin or to ContainerScan itself needs an independent approval before it reaches delivery teams.

## Roles

| Role | Responsibilities |
| --- | --- |
| Maintainer | Reviews update pull requests and failed runs, publishes releases and answers delivery team questions |
| Second reviewer | Independently approves the final commit of every pull request, including scanner updates. Covers when the maintainer is away |
| Delivery team | Builds the image, owns ignore rules and risk acceptance, and chooses when to adopt a release |
| Updater GitHub App | Opens scanner update pull requests and publishes reviewed scanner releases. It cannot approve or merge |

Record the named maintainer, second reviewer, notification channel, response target and escalation route in the repository or service catalogue before production use. Only commit to a response target that the owning team has agreed and staffed.

## What changes and how often

| Source of change | How it is detected | Frequency | Maintainer action |
| --- | --- | --- | --- |
| New Trivy release | [Trivy update workflow](../.github/workflows/trivy-update.yml) | Daily at 06:17 UTC | Review the update pull request |
| New Grype release | [Grype update workflow](../.github/workflows/grype-update.yml) | Daily at 06:47 UTC | Review the update pull request |
| New Syft release | [Syft update workflow](../.github/workflows/syft-update.yml) | Daily at 06:32 UTC | Review the update pull request and its package inventory comparison |
| Python dependencies and GitHub Actions | [Dependabot](../.github/dependabot.yml) | Weekly | Review the Dependabot pull request. Dependabot only updates workflows, so after an action update, copy the new pins into `examples/containerscan.yml` and the YAML examples in `docs/` |
| New uv release | Not detected automatically. Dependabot updates the `setup-uv` action but not the uv version it installs | Monthly, and before each ContainerScan release | Update the pinned version in every workflow and the Azure template, with its checksums, in one pull request. Run the unit and smoke tests. Never use `latest` |
| Code weaknesses | [CodeQL](../.github/workflows/codeql.yml) | Every pull request and weekly | Fix or dismiss with a reason |
| Vulnerability databases | Refreshed by each scan | Every scan | None. Enforcement rejects databases older than 48 hours |
| Bug reports and security reports | Issues, using the bug and feature templates, and Defra’s [vulnerability disclosure process](../SECURITY.md) | When raised | Triage and respond within the agreed target |

Linux setup installs checksum-pinned scanner archives. On other supported development systems, setup verifies that the locally installed Syft, Grype and Trivy versions exactly match the repository manifests. It stops rather than testing or scanning with a different version.

## Scanner update flow

```mermaid
sequenceDiagram
    accTitle: Scanner update flow
    accDescr: Daily schedules check for new Syft, Grype and Trivy releases. The workflow verifies downloads, compares current and new versions on the same test images, and opens a pull request through the updater app. A second reviewer approves and a maintainer merges. Incomplete comparisons stop without changing a pin.
    autonumber
    participant Schedule as GitHub schedule
    participant Workflow as Scanner update workflow
    participant Upstream as Upstream releases
    participant App as Updater GitHub App
    participant Maintainer
    participant Reviewer as Second reviewer
    participant Repo as ContainerScan releases
    Schedule->>Workflow: Start the daily check
    Workflow->>Upstream: Look for a newer stable release
    alt No newer release
        Workflow-->>Schedule: Stop. The pin is unchanged
    else Newer release found
        Workflow->>Upstream: Download Linux AMD64 and ARM64 archives
        Workflow->>Workflow: Verify attestations and checksums
            Workflow->>Workflow: Compare both versions on test images
        alt Comparison incomplete
            Workflow-->>Maintainer: Failed run. The pin is held
        else Comparison complete
            Workflow->>App: Request a token for this repository only
            App->>Maintainer: Update pull request with linked evidence
            Note over App,Maintainer: A draft pull request if a build decision changed
            Maintainer->>Maintainer: Read evidence and CI
            Reviewer->>Maintainer: Approve the final commit
            Maintainer->>Workflow: Merge to main
            Workflow->>Workflow: Verify the merged pin again
            Workflow->>Workflow: Confirm an independent approval
            Workflow->>Repo: Publish a Grype or Trivy archive scanner release
        end
    end
```

The flow in words:

1. The schedule starts the check. If there is no newer stable release, nothing changes.
2. The workflow downloads the new release for both Linux architectures and checks its GitHub attestation and SHA-256. It also proves that a deliberately wrong checksum is rejected.
3. The current and new versions scan the same Node and Debian test archives. Grype and Trivy share one vulnerability database during comparison. Syft compares complete package inventories and does not use a vulnerability database.
4. If the comparison cannot finish, the run fails and the existing pin stays in place.
5. Otherwise the updater app opens a pull request that links to the evidence.
6. A second reviewer approves the final commit and the maintainer merges it.
7. After the merge, the workflow verifies the pin again and confirms that a reviewer who did not contribute to the pull request approved its final commit. Grype and Trivy publish a versioned archive scanner release when `TRIVY_UPDATER_PUBLISH_RELEASES` or `GRYPE_UPDATER_PUBLISH_RELEASES` is `true`. Syft is included in the next reviewed ContainerScan release.

A scanner release on its own does not change any team’s pipeline. Teams receive it in the next ContainerScan release, through a Dependabot pull request in their own repository.

### Reading the update result

| Comparison result | What happens | What the maintainer does |
| --- | --- | --- |
| `unchanged` | Pull request opened. Findings and build decisions match | Check CI and approve through review |
| `review_required` | Pull request opened. Build decisions match but some findings changed | Read the added and removed findings in the evidence before approving |
| `gate_changed` | Draft pull request opened. The update gate check fails, so it cannot merge | Find out why the decision changed. Close the pull request, or wait for an upstream fix |
| Incomplete | No pull request. The run fails | Open the failed run and fix the cause, such as a download or network problem |

## ContainerScan release flow

```mermaid
flowchart LR
    accTitle: ContainerScan release flow
    accDescr: A change goes through a pull request, CI checks and independent review before merging to main. The maintainer tags a version and publishes a GitHub release after checking it from a separate consumer repository. Dependabot then offers the release to each delivery team as a pull request.
    Change["Branch with the change<br/>and version bump"] --> PR["Pull request"]
    PR --> CI["CI checks"]
    CI --> Review["Independent review"]
    Review --> Merge["Merge to main"]
    Merge --> Tag["Tag vX.Y.Z"]
    Tag --> Consumer["Test from a consumer repository"]
    Consumer --> Publish["Publish the GitHub release"]
    Publish --> Teams["Dependabot offers it<br/>to delivery teams"]
```

CI on each pull request runs:

- Ruff formatting and linting
- the unit tests, which need at least 95% line coverage
- dependency review and CodeQL
- SonarQube Cloud analysis, except on pull requests from forks and Dependabot, once the project is provisioned
- the scanner update gate, when a scanner pin or the archive action changes

The live smoke test runs weekly and on demand, because it pulls public images and takes longer. Run it from the Actions tab, or with `bash ci/run.sh smoke`, before releasing a change to scanner adapters, image matching or reports.

To release:

1. Raise `VERSION` in `containerscan.py` and `version` in `pyproject.toml` in the same pull request. A test checks that they match.
2. After merging, tag the merge commit `vMAJOR.MINOR.PATCH` following [semantic versioning](https://semver.org).
3. Run the action from a separate repository at the new tag and confirm all three decisions: `pass`, `block`, and `incomplete` from a corrupt archive.
4. Publish a GitHub release for the tag, with release notes that say what changed for delivery teams. Dependabot in each consuming repository then proposes the update.

A change that removes an input, changes what an input or decision means, drops a supported platform or needs a new permission is a breaking change. Release it as the next major version, such as `v2.0.0`, with a migration note.

### Release review checklist

Before approving a release, the reviewer confirms that:

- the change is linked to a clear problem, dependency update or security requirement
- tests cover the changed behaviour and the required checks pass
- scanner update evidence used the same images and database for both versions
- inputs, outputs and decisions remain compatible with the current major version
- the documentation matches the code, and action pins in `examples/` and `docs/` match the workflows
- no credentials, private image details, generated reports or local paths are committed
- a rollback release is identified
- a second person approved the final commit

## Incident response and rollback

```mermaid
flowchart TD
    accTitle: Incident response
    accDescr: An alert, failed run or report is triaged into one of four cases. A failed update keeps the existing pin. A faulty release is marked and fixed with a new patch release. A suspected compromise disables the affected workflow and follows the Defra security incident process. A team's scan problem is reproduced and fixed through the normal release flow.
    Alert["Failed run, security alert<br/>or report from a team"] --> Triage{"What has happened?"}
    Triage -->|"Scanner update check failed"| Hold["Pin stays in place.<br/>Investigate the linked run"]
    Triage -->|"Faulty ContainerScan release"| Patch["Mark the release as faulty.<br/>Publish a patch release"]
    Triage -->|"Suspected compromised<br/>scanner or dependency"| Contain["Disable the affected workflow,<br/>keep the evidence and follow<br/>the Defra security incident process"]
    Triage -->|"A team's scan fails or<br/>looks wrong"| Reproduce["Reproduce with a public<br/>or synthetic image and fix<br/>through the release flow"]
    Patch --> Notify["Tell delivery teams through<br/>the agreed channel"]
    Contain --> Notify
```

| Event | Response |
| --- | --- |
| Upstream release cannot be verified | Keep the existing pin. Investigate the upstream release or the network path |
| Comparison is incomplete | Keep the existing pin. Do not open or merge an update |
| A candidate changes a build decision | Review the evidence before any pin change |
| A published ContainerScan release is faulty | Mark it as faulty in the release notes, tell teams not to merge its Dependabot pull request, and publish a corrected patch release. Teams that already merged it can return to the previous SHA |
| Suspected compromised scanner or action dependency | Disable the affected workflow, keep the run evidence, follow the Defra security incident process and tell delivery teams through the agreed channel |

Never delete a release tag or point a tag at a different commit. Teams pin commits, so a moved tag would no longer match their version comment. A rollback is a new reviewed release.

## Setting up the shared repository

The repository owner must:

1. Protect `main`. Require pull requests, the CI checks, one independent approval of the final commit, dismissal of stale approvals and signed commits.
2. Restrict tag and release creation to the maintainer and the updater app.
3. Turn on the dependency graph, Dependabot alerts, code scanning and secret scanning. Security reports come through Defra’s disclosure process, described in [SECURITY.md](../SECURITY.md). Agree with the Defra security team how reports about ContainerScan reach the maintainer.
4. Create a GitHub App with Contents and Pull requests write access and install it on this repository only.
5. Create the `scanner-updater` environment and restrict it to `main`.
6. Set the repository variable `SCANNER_UPDATER_APP_CLIENT_ID` and store `SCANNER_UPDATER_APP_PRIVATE_KEY` as a secret in the `scanner-updater` environment. Never commit app credentials.
7. Set `TRIVY_UPDATER_PUBLISH_RELEASES` and `GRYPE_UPDATER_PUBLISH_RELEASES` to `true` once the release process is approved.
8. Import the project into SonarQube Cloud, turn off automatic analysis and add the `SONAR_TOKEN` secret. Analysis runs on pushes to `main` and on pull requests opened from this repository, so problems are found before merging. Pull requests from forks and from Dependabot never receive the token. Remove `continue-on-error` from the SonarQube step once the quality gate is ready to block builds on `main`.
9. Record the maintainer, second reviewer, notification channel and response target.
10. Publish the `v1.0.0` release only after a separate repository has used the action successfully.

Keep evidence from update comparisons for as long as Defra's audit and incident requirements need it. Pin actions from other publishers to full commit SHAs and update them through Dependabot.
