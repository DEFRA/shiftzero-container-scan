# Proactive container scanning in CI

Report on the exact image built by a pull request. After deployment, keep the deployed digests and their completed scan snapshot in the release records so scheduled scans can find newly published advisories.

## Scan a pull request

Both integrations run in report only mode and publish the Excel workbook, a short Markdown summary, the policy JSON and the completed scan snapshot. Use the summary in the pull request to identify the owning team and open Excel for the supporting evidence.

Pass `baseline` when a previous snapshot is available. The summary counts newly detected findings at all severities. It distinguishes findings on a changed image, new detections on an unchanged digest, and repositories without a baseline. Provide one image per repository when scanning several images.

### GitHub Actions

Add this job to the application’s pull request workflow. The preceding build job must expose the image by digest as `needs.build.outputs.image`. Pull request scans always use the shared scanner pinned to a full commit SHA. They never run scanner code from the pull request.

```yaml
containerscan:
  needs: build
  permissions:
    contents: read
    pull-requests: write
  uses: DEFRA/shiftzero-container-scan/.github/workflows/proactive-scan.yml@FULL_COMMIT_SHA # v1.0.0
  with:
    image: ${{ needs.build.outputs.image }}
    allowed_registries: registry.example.com
    owner: '@example-org/delivery-team'
    scanner_repository: DEFRA/shiftzero-container-scan
    scanner_ref: FULL_COMMIT_SHA
    # Set baseline to the deployed snapshot path when available.
```

The workflow updates one comment on pull requests from the same repository. Pull requests from forks can read the run summary and artifacts when repository permissions allow it. `allowed_registries` restricts outbound registry resolution to exact approved host names. Configure an approved registry credential with pull permission for trusted builds that need private image access. The workflow rejects a `registry` value unless it exactly matches `allowed_registries`, then uses `REGISTRY_USERNAME` and `REGISTRY_PASSWORD` to sign in and signs out after the scan.

Set `scanner_repository` to `DEFRA/shiftzero-container-scan` and `scanner_ref` to the same full commit SHA used by the workflow reference. The workflow checks both values against GitHub's called-workflow repository and SHA, then checks out that exact commit. A caller cannot substitute a different one. If the scanner repository is private, configure access to the reusable workflow and pass a checkout token with read permission as `SCANNER_READ_TOKEN` for trusted callers. Baseline and image list paths are relative to the caller’s checked out repository. Running the scanner from the calling repository's own checkout is allowed only in the ContainerScan repository, and never for pull requests.

### Azure DevOps Services

Use the [scan template](../ci/azure-container-scan.yml) after pushing the image in the pull request validation job. Set `owner` to the accountable delivery team. The summary and workbook are available in the build validation run. The scan job does not receive `System.AccessToken`. If a team later adds pull request comments, use a separate protected job bound to trusted YAML and give it only the permission needed to post the comment. Configure build validation on the target branch.

For a separate scanner checkout, point `scanner_path` at the checked out ContainerScan directory and set `allowed_registries`. Baseline and image list paths are relative to the job’s working directory or can be absolute. Sign in with the approved registry service connection before scanning private images.

## Rescan deployed images

- **GitHub Actions.** In the repo running the [proactive workflow](../.github/workflows/proactive-scan.yml), set `CONTAINERSCAN_DEPLOYED_IMAGES` and `CONTAINERSCAN_DEPLOYED_BASELINE` to paths in the checkout. Set `CONTAINERSCAN_OWNER` and `CONTAINERSCAN_ALLOWED_REGISTRIES`. Add a `schedule` trigger to your own workflow that calls the proactive workflow, as below. A reusable workflow does not bring its own schedule into the calling repository, so without this no rescan runs. Use `CONTAINERSCAN_REGISTRY` and the registry secrets for private images.
- **Azure DevOps Services.** Register the [scheduled pipeline](../ci/azure-deployed-rescan.yml), set its image list path, baseline, owner and `allowed_registries`, and configure the registry service connection if needed. The template includes a weekday schedule on `main`, which you can change. The image list should be updated by or from the deployment record when production changes.

For example, to rescan deployed images every weekday at 05:40 UTC:

```yaml
on:
  schedule:
    - cron: '40 5 * * 1-5'

jobs:
  rescan:
    permissions:
      contents: read
      pull-requests: write
    uses: DEFRA/shiftzero-container-scan/.github/workflows/proactive-scan.yml@FULL_COMMIT_SHA # v1.0.0
    with:
      scanner_repository: DEFRA/shiftzero-container-scan
      scanner_ref: FULL_COMMIT_SHA
    secrets:
      CONTAINERSCAN_ALERT_WEBHOOK: ${{ secrets.CONTAINERSCAN_ALERT_WEBHOOK }}
```

GitHub checks the permissions of every job in the called workflow before it starts, so `pull-requests: write` is needed even though a scheduled run posts no pull request comment. The image list, baseline, owner and approved registries come from the repository variables above. Pass the registry secrets as well for private images.

To route new findings to the owning team in GitHub, set `CONTAINERSCAN_SEND_ALERTS=true` and supply the secret URL of an approved HTTPS webhook in `CONTAINERSCAN_ALERT_WEBHOOK`. The webhook receives the owner, counts of new findings, and the pipeline run URL. It receives no raw findings or workbook. The Azure scan template intentionally receives no webhook or repository token; add any Azure notification in a separate protected job bound to trusted YAML. Use the last reviewed scan of the deployed digests as the monitoring baseline when you want to avoid repeat alerts. Keep the actual deployed release baseline for release decisions.

## Verify a fix

Keep the completed `release-baseline.json` from the scan that observed the advisory. Rebuild and push the image after the fix. Scan the new digest with that snapshot as `baseline` and pass the advisory IDs in `verify_advisories`, separated by spaces. The summary checks the original advisory and scanner aliases in each affected repository. It reports absence on the rebuilt image only when the prior scan found the advisory, the current scan completes with a comparable scope, and each affected repository has a new digest. Keep that scan as the evidence for closing the finding.
