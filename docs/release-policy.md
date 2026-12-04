# Release policy and GitHub Actions

[Back to the README](../README.md)

## Compare a release candidate

Use an image list pinned by digest with one reference per repository. Start in report only mode, keep the baseline from the actual deployed release, and use consistent scanner and vulnerability database versions for both runs.

```bash
source .venv/bin/activate

python containerscan.py --image-list deployed-images.txt \
  --output-dir output/ci/deployed --skip-scanner-version-check \
  --release-policy report --allowed-registry registry.example.com

python containerscan.py --image-list candidate-images.txt \
  --output-dir output/ci/candidate --skip-scanner-version-check --release-policy report \
  --baseline output/ci/deployed/release-baseline.json \
  --baseline-sha256 "$DEPLOYED_BASELINE_SHA256" \
  --allowed-registry registry.example.com
```

Publish the Excel workbook for reviewers and the policy JSON when enabled. Add CSV when another tool needs it. Store the deployed baseline separately from candidate outputs and temporary CI artifacts. Every policy run requires an exact registry allowlist; a candidate comparison should also verify the deployed baseline against the digest held in the protected deployment record.

The policy decision remains `scan_incomplete` until the workbook saves successfully. A completed run then publishes its final policy decision and exports a baseline when eligible.

New snapshots include the scan scope, scanner versions and database timestamps. The candidate policy JSON and workbook Summary show whether the recorded contexts match. Older baselines remain readable and their provenance is shown as unavailable. Differences are reported for review and leave the configured gate rules in effect.

## Release decisions

| Exit code | Meaning |
| --- | --- |
| `0` | The scan and workbook export completed. Read the policy JSON for the assessment when policy is enabled. |
| `1` | The scan, its inputs, or the workbook export failed. Check the run log and any partial output. |
| `2` | Enforcement blocked the release or the CLI rejected its arguments. |
| `130` | The scan was interrupted. |

Enable the gate with `--release-policy enforce --baseline PATH --baseline-sha256 DIGEST --allowed-registry HOST`. The baseline digest must come from the protected deployment record. Never calculate the trusted value from the candidate branch. A finding blocks automatically only when all of the following are true:

- The finding is new relative to a known deployed baseline and the candidate image digest has changed.
- The vendor rates it Critical.
- The applicable fix is verified by evidence from the vendor or confirmed by a reviewer.
- The evidence is consistent.

High findings, known findings and advisories newly detected on an unchanged digest do not automatically block. They remain visible in the report. Missing or conflicting evidence for a Critical finding can yield `review_required`. A Critical finding already present in the deployed baseline, on the same package version, does not require review again, because holding the release would not remove it from production. The GitHub Actions gate holds deployment until a reviewer approves it. Report only mode records the assessment and exits successfully when the scan completes.

Enforcement requires valid Grype and Trivy database build timestamps no more than 48 hours old. A failed refresh, missing timestamp or stale database leaves the policy at `scan_incomplete` and blocks deployment. A resumed run must still use its original databases and meet the same freshness limit.

The policy records retrieval times and SHA-256 fingerprints for Debian and curl feeds. A new Critical finding marked already fixed or not affected requires an authorised review before deployment. Missing, undetermined or conflicting vendor evidence also requires review.

## GitHub Actions release gate

Use the [release gate workflow](../.github/workflows/release-gate.yml) from a protected deployment workflow, or run it manually from the Actions tab after it is on the default branch. Supply the candidate image list pinned by digest, the protected deployed baseline, its trusted SHA-256 and the exact approved registry host names. Use `registry:` references for remote scans and deploy the same digests that were scanned. The optional `verified_fixes` input requires its own trusted SHA-256.

| Policy decision | Gate result |
| --- | --- |
| `pass` | The gate succeeds automatically. |
| `review_required` | The gate waits for approval in the `containerscan-review` environment. |
| `fail` | The gate fails and blocks dependent deployment jobs. |
| `scan_incomplete`, missing, or invalid | The gate fails and preserves available reports. |

Create the `containerscan-review` GitHub environment, assign required reviewers and enable **Prevent self-review**. Reviewers can open the workbook from the environment’s artifact link. The workflow fails closed unless required reviewers and self-review prevention are configured, then verifies that GitHub recorded an explicit approval for the scan before opening the gate. Required reviewers depend on the repository’s visibility and GitHub plan. [GitHub environment settings](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments)

### Approving a release that needs review

A `review_required` decision means a new Critical finding has evidence that is missing, conflicting or newly downgraded. The gate cannot decide safely, so an authorised reviewer must. Approve only when you can explain your reason in one sentence.

1. Open the run’s artifact and the Excel workbook. Start with **Needs Review**, then read the **Review** column in **Detailed Results**. In `release-policy.json`, each Critical finding shows `review_required`, its `vendor_status`, `baseline_status` and whether the evidence conflicts.
2. For each finding, check:
   - **Does it apply?** Is the package actually in this image and used at run time?
   - **Is the fix real?** Does the vendor advisory linked in the report confirm a fixed version for this release of the operating system?
   - **Is a downgrade trustworthy?** If the vendor now marks it “already fixed” or “not affected”, read the advisory itself rather than relying on the summary.
   - **Do the scanners disagree?** Compare the Grype and Trivy fixed versions in **Detailed Results**.
3. Decide:
   - **Approve** in the `containerscan-review` environment when every finding is understood and the risk is acceptable for this release.
   - **Reject** when a finding needs a fix first. The deployment does not run. The team fixes, rebuilds and runs the gate again.
4. Record your reason in the approval comment. GitHub keeps the approver, time and comment with the run, and the policy JSON records the evidence digests the decision used.

If a finding keeps needing review because the vendor evidence is missing, a reviewer can record the confirmed fixed version with `--verified-fixes`. This is evidence, not an exception or an approval. For a new Critical finding it makes the gate block automatically until the package is updated. See [fixes confirmed by a reviewer](#fixes-confirmed-by-a-reviewer).

Each approval applies to one scan only. A new run needs a new approval, even for the same images.

For example, add this job under `jobs` in the deployment workflow and add `needs: release_gate` to the deployment job. Call it once per workflow run with all candidate images and keep the deployment job’s default success condition.

```yaml
release_gate:
  uses: DEFRA/shiftzero-container-scan/.github/workflows/release-gate.yml@FULL_COMMIT_SHA # v1.0.0
  permissions:
    contents: read
    actions: read
  with:
    image_list: releases/candidate-images.txt
    baseline: releases/deployed-baseline.json
    baseline_sha256: ${{ vars.DEPLOYED_BASELINE_SHA256 }}
    allowed_registries: registry.example.com
    scanner_repository: DEFRA/shiftzero-container-scan
    scanner_ref: FULL_COMMIT_SHA
```

To call the gate from another repository, reference the central workflow by commit SHA and pass the same SHA as `scanner_ref`. The gate verifies that `scanner_repository` and `scanner_ref` equal GitHub's called-workflow identity, then checks out that exact revision. Image-list and baseline paths stay relative to your repository. Create the `containerscan-review` environment in your own repository.

```yaml
release_gate:
  uses: DEFRA/shiftzero-container-scan/.github/workflows/release-gate.yml@FULL_COMMIT_SHA # v1.0.0
  permissions:
    contents: read
    actions: read
  with:
    image_list: releases/candidate-images.txt
    baseline: releases/deployed-baseline.json
    baseline_sha256: ${{ vars.DEPLOYED_BASELINE_SHA256 }}
    allowed_registries: registry.example.com
    scanner_repository: DEFRA/shiftzero-container-scan
    scanner_ref: FULL_COMMIT_SHA
```

Store `DEPLOYED_BASELINE_SHA256` with the protected deployment record. A pull request must not be able to change the baseline, its expected digest, reviewer evidence or the reusable workflow revision used by the release job. The policy JSON records the verified evidence digests used for the decision.

For a private registry, include the exact host name in `allowed_registries`, pass the same value as `registry`, and map the `REGISTRY_USERNAME` and `REGISTRY_PASSWORD` secrets in the calling workflow. The gate validates the host before login and signs out after the scan. For a manual run, use the registry input or set the protected `CONTAINERSCAN_REGISTRY` repository variable and configure the two repository secrets. Use a registry credential with pull permission.

The gate publishes an artifact with the available Excel workbook, CSV, policy JSON, failure list, and scan log for 14 days. Keep the authoritative deployed baseline in protected release records. The gate makes the deployment decision available to the caller and performs no deployment itself.

## Fixes confirmed by a reviewer

Use `--verified-fixes PATH --verified-fixes-sha256 DIGEST` to supply protected evidence for an exact installed package version.

A verified fix confirms that a fixed version exists. It does not accept or ignore a finding. A new Critical finding with a verified fix blocks the release, so use this file to make the gate decide, never to let a release through. Include `vendor_severity` when the vendor advisory provides a rating. Use the advisory’s HTTPS URL.

```json
[
  {
    "repository": "registry.example.com/team/app",
    "package_type": "deb",
    "package": "example-package",
    "installed_version": "1.0-1",
    "vulnerability_id": "CVE-2026-12345",
    "fixed_version": "1.0-2",
    "vendor_severity": "Critical",
    "advisory_url": "https://security.example.com/advisories/CVE-2026-12345"
  }
]
```

## Resource and report safety

ContainerScan fails an input or marks the scan incomplete when configured limits are exceeded. The defaults allow 100 images, 100,000 findings per image, 256 MiB per SBOM or scanner report, 1 MiB for the image list, 2,048 characters per image reference and 128 MiB per vendor advisory feed. The archive action separately limits Docker archives to 20 GiB and native SARIF reports to 256 MiB.

CSV fields beginning with spreadsheet formula characters are neutralised. Excel fields are written as literal strings. Reports still contain internal image names, paths, package versions and digests, so restrict artifact readers and choose retention according to the service records management policy.
