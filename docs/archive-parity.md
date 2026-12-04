# Scan the built image on a clean runner

The archive action can run alongside the [Defra Node build workflow](https://github.com/DEFRA/defra-docker-node/blob/c5039f499d266473eae4c44710c2e046e4441f6f/.github/workflows/build-scan-push.yml#L99-L180) during evaluation. The comparison workflow builds one Linux AMD64 production variant of that public Dockerfile in the ContainerScan repository. Both scan paths read the same archive.

## Before and after

| Today in the reference build | With the archive action |
| --- | --- |
| Save the built image as a Docker archive | Save the built image as a Docker archive |
| Run the separate Grype and Trivy actions | Run one ContainerScan step |
| Use separate SARIF uploads and a shell step to render results and enforce the branch gate | Read one combined job summary and upload one artifact containing both original SARIF reports |

Use this step alongside the existing gate only during a non-enforcing shadow run. `enforce: 'false'` records the decision while allowing the existing workflow to make the build decision. Do not change this example to enforce a decision, because pull request build steps run on the same runner and can influence it. To enforce ContainerScan, transfer the archive to the [dedicated clean scan job](#defra-handover) shown below.

```yaml
- name: ContainerScan shadow check
  id: containerscan
  if: matrix.target == 'production'
  uses: DEFRA/shiftzero-container-scan@FULL_COMMIT_SHA # v1.0.0
  with:
    archive: image-${{ matrix.image.nodeVersion }}.tar
    trivy-ignore-file: .trivyignore.yaml
    trivy-skip-dirs: /usr/local/lib/node_modules/npm
    enforce: 'false'
```

In the dedicated clean scan job, enforcement that follows this reference workflow's branch rule uses `enforce: ${{ github.ref != 'refs/heads/main' }}`. The caller can attach the files from `steps.containerscan.outputs.report-dir` to the run using its approved artifact upload action. The job summary groups rows by advisory ID, package and installed version. The original SARIF files preserve scanner-specific results and package locations.

The pilot uses the reference workflow's scanner settings. It includes the pinned Trivy action's default SARIF severity behaviour and runs Grype with the same fix and severity options as the reference action. Native scan failures fail the enforced step. A missing or invalid native report is marked incomplete. The comparison checks both native outcomes and finding counts and contents, and exercises a corrupt archive as an incomplete scan.

The parity workflow also passes a Grype ignore policy through the composite action. When the test image has Grype findings, it creates a temporary policy covering those observed advisory IDs, scans the unchanged archive again with the pinned Grype release and requires the resulting report to contain no findings. This protects the separate Grype and Trivy exception inputs from regression.

Finding counts on this page come from separate runs, each against the vulnerability databases of its day, so they differ between sections. Compare the two paths or the two versions within one run, not counts across runs.

The private comparison on Node 24 reported two Grype findings and three Trivy findings on both paths. Both paths blocked the build. A corrupt archive produced an incomplete scan and failed the enforced action. The three Trivy findings had unknown severity under the reference SARIF behaviour.

The action also accepts an archive that contains several platforms. On 3 December 2026, the Node 24 production image was built for `linux/amd64` and `linux/arm64` with `--load` on the containerd image store, exactly as the reference workflow does, then saved with `docker save`. Both scanners read the archive and the action returned `block` with 27 distinct advisory and package version combinations. As in the reference workflow, Grype and Trivy scan only the variant that matches the runner's architecture, which is `linux/amd64` on `ubuntu-24.04`. The pilot covers one Node variant. It writes the combined report to the GitHub job summary. Publishing an SBOM to a monitoring service is a separate integration.

## Scanner update rehearsal

A separate Linux ARM64 rehearsal compared Trivy 0.76.2 with 0.77.0 on identical archives with network access disabled and the same Trivy database. The database checksum was the same before and after both scans.

| Archive | Trivy 0.76.2 | Trivy 0.77.0 |
| --- | --- | --- |
| Defra Node 24 production build on Alpine | Pass, 0 findings | Pass, 0 findings |
| Debian 12 slim | Block, 11 findings | Block, the same 11 findings |

GitHub release attestations and SHA-256 checks passed for the candidate Linux AMD64 and ARM64 downloads. The checksum check rejected a deliberately incorrect expected value. The rehearsal did not update any scanner pins. It covers one database snapshot and two ARM64 images.

The comparison tool also tested the archive action's actual baseline, Trivy 0.69.3, against 0.77.0 on those two ARM64 archives with the shared database. Both passed the Node/Alpine image with zero findings and blocked the Debian image with the same 11 findings.

## Keep the archive action's scanner versions current

The action installs [Grype](../ci/grype-version.json) and [Trivy](../ci/trivy-version.json) from their lock files on Linux AMD64 and ARM64. The private pilot advanced Grype from the reference workflow's 0.110.0 to 0.122.1 and Trivy from 0.69.3 to 0.77.0. The action checks the downloaded archive's SHA-256 before installing each binary. The standalone Linux installer uses the repository locks for Syft, Grype and Trivy. Daily workflows verify new stable releases and compare their output before proposing a pin change.

The [Trivy](../.github/workflows/trivy-update.yml) and [Grype](../.github/workflows/grype-update.yml) workflows use the same verification workflow. They check for stable releases daily at 06:17 and 06:47 UTC respectively on the default branch. You can also run either on demand. The shared workflow verifies release attestations and checksums for both Linux architectures. It compares each scanner's current and proposed versions on Linux AMD64 using the same image archives and one vulnerability database snapshot. If either version cannot use that database, the comparison is incomplete and holds the update. Its summary records findings added or removed and changes to the build decision.

In the private AMD64 dry run for 0.69.3 → 0.77.0, both versions blocked on the same three Node/Alpine findings and the same eleven Debian findings. The deliberately corrupt candidate archive was rejected before installation.

To enable automatic pull requests, install a GitHub App on this repository with **Contents** and **Pull requests** write access. Both workflows use the same app for proposing updates and publishing reviewed releases. Set the repository variable `SCANNER_UPDATER_APP_CLIENT_ID` and store `SCANNER_UPDATER_APP_PRIVATE_KEY` in the `scanner-updater` Actions environment. Restrict that environment to the default branch. The comparison jobs run without these credentials. A manual run defaults to evidence only.

For rollout, require each scanner's **update gate** check and peer approval before merging its lock changes. Set `TRIVY_UPDATER_PUBLISH_RELEASES=true` or `GRYPE_UPDATER_PUBLISH_RELEASES=true` to enable publishing for those archive scanners after review, merge and verification. Syft inventory updates are verified in pull requests and ship with the next ContainerScan release. Pin consuming workflows to the released commit SHA. Keep earlier release pins available for rollback.

A changed build decision produces a draft pull request and blocks the pin change. Findings that change while the build decision stays the same are included for review. An incomplete comparison or failed download verification leaves the existing pin in place.

## Private pilot results

On the tested Node production build, ContainerScan condensed the reference workflow's five scan and reporting steps to two, including the report upload, and kept the same build decision.

| Scanner update | Build decisions in the update comparison | Published release |
| --- | --- | --- |
| Trivy 0.69.3 → 0.77.0 | Both versions blocked Node with 3 findings and Debian with 11, with no findings added or removed. | Trivy 0.77.0 |
| Grype 0.110.0 → 0.122.1 | Both versions blocked Node with 8 findings and Debian with 11, with no findings added or removed. | Grype 0.122.1 |

The GitHub App opened both update pull requests during manual workflow runs. Each release received recorded approval after technical review. An automatic dispatch also ran both checks and found no new pins.

## Defra handover

ContainerScan takes the production image archive from the build job, scans it on a dedicated clean runner with Grype and Trivy, and gives developers one GitHub job summary. On the tested Node production build, the scan replaces five scanner and reporting steps. The reference and ContainerScan found the same issues and both blocked that build. A corrupt archive also failed the enforced check as an incomplete scan. The test used one Linux AMD64 production image built from Defra's public Dockerfile in our private CI. [Defra reference workflow](https://github.com/DEFRA/defra-docker-node/blob/c5039f499d266473eae4c44710c2e046e4441f6f/.github/workflows/build-scan-push.yml#L99-L180)

Transfer the archive with the organisation's approved artifact actions, then run these steps in a dedicated scan job. Replace `FULL_COMMIT_SHA` with the full commit SHA of the release you adopt.

```yaml
- name: Download the production archive from this workflow run
  uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
  with:
    name: production-image-${{ matrix.image.nodeVersion }}

- name: Scan production archive
  id: containerscan
  if: matrix.target == 'production'
  uses: DEFRA/shiftzero-container-scan@FULL_COMMIT_SHA # v1.0.0
  with:
    archive: image-${{ matrix.image.nodeVersion }}.tar
    enforce: ${{ github.ref != 'refs/heads/main' }}

- name: Upload both scanner reports
  if: ${{ !cancelled() && steps.containerscan.outputs.report-dir != '' }}
  uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
  with:
    name: containerscan-node-${{ matrix.image.nodeVersion }}
    path: ${{ steps.containerscan.outputs.report-dir }}
    if-no-files-found: warn
    retention-days: 14
```

The clean scan job receives the archive as untrusted data and no registry, repository or deployment secrets. The default enforced example deliberately has no exception policy. If approved exceptions are needed, obtain them from a protected revision and bind each one to the trusted SHA-256 configured in the workflow, as described in [pipeline setup](pipeline-setup.md#ignore-rules). Never take enforcement policy from the candidate archive or build job. The reference branch rule enforces the gate outside `main`. The report upload runs after a blocked or incomplete scan when the action produced a report directory. The tested private release pins Grype 0.122.1 and Trivy 0.77.0.

For ongoing support, the **shared ContainerScan maintainer** owns scanner version checks, update pull requests, release validation, and failures. CI keeps the current pin when verification fails, and the maintainer investigates the linked run. **Delivery teams** own their build policy and choose when to adopt a tested release. The [maintenance guide](maintenance.md) names the roles, notification channel and response target.
