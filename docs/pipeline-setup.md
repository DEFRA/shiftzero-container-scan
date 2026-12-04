# Pipeline setup

This guide explains how a delivery team adopts ContainerScan in GitHub Actions or Azure DevOps.

## Quick start

For a GitHub repository that builds a container image:

1. Copy the [starter workflow](../examples/containerscan.yml) to `.github/workflows/containerscan.yml` in your repository.
2. Make the 3 changes marked `CHANGE`: your build command, the ContainerScan release commit, and, later, turning on enforcement.
3. Add the `github-actions` entry to `.github/dependabot.yml`, as shown in [pin the action to a release](#pin-the-action-to-a-release), so you are offered each new release.
4. Open a pull request. The scan result appears in the job summary.

The starter workflow begins in report only mode, so it cannot break your build. Compare its results with your current scanner for a week or two, then remove `enforce: 'false'`.

The rest of this guide explains each part and the options available.

## Recommended operating model

Defra maintains one shared ContainerScan action. Delivery teams use that action from their own build workflows and keep control of their image, registry access, ignore rules and release decision.

This avoids copying the scanner code into every repository. A team that forks or copies ContainerScan becomes responsible for its own scanner updates, compatibility testing, security fixes and releases.

### What ContainerScan is responsible for

- Running the approved Grype and Trivy versions against the same Docker archive.
- Combining duplicate findings without discarding the native scanner reports.
- Returning an explicit `pass`, `block` or `incomplete` decision.
- Verifying and comparing proposed scanner updates before they reach delivery teams.
- Providing evidence that can be retained with the build.

### What ContainerScan does not do

- Build, sign, push or deploy the container image.
- Decide whether a vulnerability exception is acceptable for a delivery team.
- Guarantee that either upstream scanner finds every vulnerability.
- Replace threat modelling, source code analysis, dependency review or runtime monitoring.
- Update your pinned version without a reviewed pull request in your repository.

## What a delivery team needs

- A Linux AMD64 or ARM64 agent provided by the CI platform or managed by the team.
- Python 3.11 or later available on the runner.
- A container image saved as a Docker archive by the build job and transferred as data to a dedicated scan job.
- Network access to download the scanners and their vulnerability databases. Scanner downloads are verified against approved checksums.
- Enough free disk space for the image archive and both vulnerability databases.
- An approved artifact transfer between the build and scan jobs. The archive action does not need registry credentials.

### Network access

Runners on a restricted network need HTTPS access to these hosts:

| Host | Used for | Used by |
| --- | --- | --- |
| `github.com`, `api.github.com`, `release-assets.githubusercontent.com` | Downloading the pinned Grype, Trivy, Syft and uv releases | All |
| `grype.anchore.io` | The Grype vulnerability database | All |
| `mirror.gcr.io`, with `ghcr.io` as a fallback | The Trivy vulnerability databases | All |
| `pypi.org`, `files.pythonhosted.org` | Python dependencies | Proactive scan, release gate and Azure templates |
| `services.nvd.nist.gov` | Extra advisory detail from the National Vulnerability Database | Release gate and command line, unless `--disable-nvd` is set |
| `api.osv.dev` | Extra advisory detail from Open Source Vulnerabilities | Command line, only with `--enable-osv` |
| `security-tracker.debian.org`, `curl.se` | Vendor evidence for Debian packages and curl | Proactive scan, release gate and Azure templates, unless `--skip-vendor-review` is set |
| Your container registry | Pulling the image to scan | Proactive scan, release gate and Azure templates |

The archive action only needs the first three rows. [Data protection](data-protection.md) lists what is sent to each host. The database hosts are the scanners’ own defaults. If your runner uses a proxy, set the standard `HTTPS_PROXY` variable for the job.

The team does not need to install Grype, Trivy or Syft, configure the scanner updater GitHub App, or provide the ContainerScan repository's Sonar token.

## GitHub Actions integration

Build and save the image in one job, then download and scan the archive in a dedicated job on a clean runner. This stops pull request build scripts from changing the tools, settings or processes the scan relies on.

```yaml
jobs:
  build:
    runs-on: ubuntu-24.04
    steps:
      # Build the image before these steps.
      - name: Save image for scanning
        run: docker save --output image.tar "my-service:${{ github.sha }}"
      - name: Transfer the archive to the scan job
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: container-image-${{ github.sha }}
          path: image.tar
          retention-days: 1

  scan:
    needs: build
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - name: Download the archive from this workflow run
        uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
        with:
          name: container-image-${{ github.sha }}
      - name: Scan container
        id: containerscan
        uses: DEFRA/shiftzero-container-scan@FULL_COMMIT_SHA # v1.0.0
        with:
          archive: image.tar
```

Replace `FULL_COMMIT_SHA` with the commit of the release you adopt. See [pin the action to a release](#pin-the-action-to-a-release).

Treat the archive as untrusted input. Do not pass registry, repository or deployment secrets to the scan job. Scan in the build job only if you trust every earlier step and the runner. Never do this for pull requests.

The default is enforced mode. A blocked or incomplete scan fails the step. The action writes the combined findings to the GitHub job summary and exposes these outputs:

| Output | Meaning |
| --- | --- |
| `decision` | `pass`, `block` or `incomplete` |
| `report-dir` | Directory containing the combined summary and native scanner reports |

| Input | Default | Purpose |
| --- | --- | --- |
| `archive` | Required | Docker archive from `docker save` |
| `enforce` | `'true'` | Fail the step on `block` or `incomplete` |
| `grype-ignore-file` | None | Strict JSON containing only approved Grype `ignore` rules |
| `grype-ignore-file-sha256` | None | Trusted lowercase SHA-256 required with a Grype ignore file in enforced mode |
| `trivy-ignore-file` | None | Existing approved Trivy ignore file |
| `trivy-ignore-file-sha256` | None | Trusted lowercase SHA-256 required with a Trivy ignore file in enforced mode |
| `trivy-skip-dirs` | None | Comma-separated directories Trivy should skip, such as a bundled npm |
| `trivy-skip-dirs-sha256` | None | Trusted lowercase SHA-256 of the exact skip-dirs string required in enforced mode |
| `max-archive-bytes` | 20 GiB | Largest archive the action accepts |

### Decision contract

| Decision | Meaning | Expected pipeline behaviour |
| --- | --- | --- |
| `pass` | Both scanners completed and neither found a fixable Medium or higher finding. | Continue. |
| `block` | Grype or Trivy found a fixable finding rated Medium, High or Critical. Findings without a fix do not block. | Stop the release and remediate or follow the approved exception process. |
| `incomplete` | A scanner, input, download or report failed validation. This is not a clean result. | Fail closed in enforced mode and investigate the run. |

ContainerScan never converts a scanner failure into a successful vulnerability result. The action's `enforce` input controls only whether `block` and `incomplete` fail the step. It does not change the recorded decision.

## Retain the reports

Add the artifact action approved by the organisation after the scan if the reports must be retained:

```yaml
- name: Upload container scan reports
  if: ${{ !cancelled() && steps.containerscan.outputs.report-dir != '' }}
  uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
  with:
    name: container-scan-reports
    path: ${{ steps.containerscan.outputs.report-dir }}
    if-no-files-found: warn
    retention-days: 14
```

The example pins the same approved immutable `actions/upload-artifact` revision used by this repository. Keep it current through reviewed Dependabot pull requests. Treat the reports as security evidence because they can contain image names, package paths and digests.

## Report only evaluation

Use report only mode during an agreed evaluation period with an existing pipeline:

```yaml
- name: Evaluate ContainerScan
  id: containerscan
  uses: DEFRA/shiftzero-container-scan@FULL_COMMIT_SHA # v1.0.0
  with:
    archive: image.tar
    enforce: 'false'
```

In report only mode the action still reports `block` or `incomplete`, but it does not fail the step. Agree the evaluation period and the date when enforcement will be enabled.

### Reusable workflows

Use the [proactive scan workflow](../.github/workflows/proactive-scan.yml) from a pull request build when the image has been pushed to a registry. Supply the exact registry host names that the scan may contact.

Use the [release gate workflow](../.github/workflows/release-gate.yml) from a deployment workflow. Supply the candidate image list pinned by digest, the approved registry hosts, the baseline from the deployed release and its trusted SHA-256 value. When calling from another repository, also supply `scanner_repository` and `scanner_ref`.

The [release policy guide](release-policy.md#github-actions-release-gate) explains how to make deployment depend on the gate and how findings that require review are approved.

## Azure DevOps integration

Use the [Azure DevOps template](../ci/azure-container-scan.yml) after the build has pushed the image. The Linux agent must have Python 3.11 available and must already be signed in to a private registry.

Set `builtImageByDigest` to the complete image reference, for example `registry:registry.example.com/team/app@sha256:<digest>`. With ContainerScan checked out as the job's working repository, add:

```yaml
- template: ci/azure-container-scan.yml
  parameters:
    image: $(builtImageByDigest)
    allowed_registries: registry.example.com
    owner: Delivery team
```

The template runs in report only mode. Findings are written to the run summary and `scan_results.xlsx` is published under **Artifacts**. Azure Repos teams can also enable a pull request comment.

## Ignore rules

Ignore files and skipped directories are optional. Do not add them to a new integration unless the repository already has approved exceptions. The default enforced example has none.

An enforced scan accepts an exception policy only when its content matches a trusted SHA-256 supplied by the workflow. Run the scan once in report only mode with your ignore files. The job summary lists the SHA-256 of each one, ready to copy. In enforced mode, an error message also shows the actual SHA-256 when a digest is missing or does not match.

Read ignore files from the protected base branch or another protected store. Never take them from the pull request build job or the image being scanned. Write each expected digest into the protected workflow, or keep it in a repository variable that contributors cannot change.

To work out a digest yourself, run `sha256sum .grype-ignore.json` and use the first value. For skipped directories, run `printf %s '/opt/vendor' | sha256sum` with the exact string you pass to `trivy-skip-dirs`.

Trivy and Grype use different native formats. If an approved advisory must not block either scanner, record the exception in both files and pass both explicitly:

```yaml
with:
  archive: image.tar
  grype-ignore-file: .grype-ignore.json
  grype-ignore-file-sha256: 713e05a455ed619b97acd14b3fad7fa19e34eb28204af4edc6cd960bff98b7c9
  trivy-ignore-file: .trivyignore.yaml
  trivy-ignore-file-sha256: b698b0a649709018b9d4787b38fc408de72f396e9b26d9c019217514a9bd4de8
```

For example, the same exception in each format is:

`.grype-ignore.json`:

```json
{"ignore":[{"vulnerability":"CVE-2026-12345"}]}
```

`.trivyignore.yaml`:

```yaml
vulnerabilities:
  - id: CVE-2026-12345
```

The Grype file must be strict JSON and may contain only the top-level `ignore` key. Grype reads configuration files as full scanner policy, so any other setting, such as `exclude`, could weaken the scan. The action parses the JSON, validates every supported ignore field, writes a controlled temporary configuration and records an invalid input as `incomplete`.

The action does not translate between the formats. Trivy rules can be restricted by path and Grype rules can be restricted by package attributes, so automatic translation could silently broaden an exception. A finding remains blocking if either scanner reports it and that scanner has no matching approved rule.

A finding that does not apply to your image, sometimes called a false positive, is handled the same way: record it as an approved exception. Do not turn off enforcement to get past it.

Every exception should have a recorded reason, owner, approval and review or expiry date. Keep the files in the consuming repository so changes are visible in pull requests. For an enforced pull request scan, load the version from the protected base branch. Changing an exception means changing its digest too, and both need review. ContainerScan does not create or approve exceptions for delivery teams.

## Pin the action to a release

Defra’s [continuous integration standard](https://defra.github.io/software-development-standards/standards/continuous_integration/) requires every action to be pinned to a full commit SHA, not a tag. Pin ContainerScan to the commit of the release tag you adopt and keep the version as a comment:

```yaml
uses: DEFRA/shiftzero-container-scan@FULL_COMMIT_SHA # v1.0.0
```

Find the SHA on the release page or with `git ls-remote https://github.com/DEFRA/shiftzero-container-scan refs/tags/v1.0.0`.

To receive new releases, enable Dependabot for GitHub Actions in your repository. It raises a pull request that updates the SHA and the version comment together, so your team reviews each ContainerScan release like any other dependency:

```yaml
version: 2
updates:
  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: weekly
```

## Compatibility and versioning contract

| Area | Supported contract |
| --- | --- |
| Runner operating system | Linux |
| Runner architecture | AMD64 and ARM64 |
| Python | Python 3.11 or later for the composite action and local CLI development |
| Image input | Docker archive produced by `docker save`. This may contain one platform or several platforms. When several are present, the action scans the variant that matches the runner architecture. |
| ContainerScan releases | Semantic versioning |
| How teams reference it | A full commit SHA with the release version as a comment |
| Breaking changes | Only in a new major version, with a migration note |

A minor or patch release never removes an input, changes what an input or decision means, drops a supported platform or needs a new permission. Those changes need a new major version, so Dependabot shows them clearly as a major update.

## Ownership

| Shared ContainerScan maintainers | Delivery team |
| --- | --- |
| Maintain the action code and reports | Build and identify the image to scan |
| Maintain scanner pins | Provide registry access where required |
| Verify proposed scanner downloads | Own ignore rules and risk acceptance |
| Compare current and proposed scanner behaviour | Decide where enforcement belongs in the pipeline |
| Review update evidence and publish releases | Review and merge the Dependabot pull request for a new release |
| Investigate failures in central scheduled workflows | Fix vulnerabilities in the application image |

## How updates reach you

Grype and Trivy are checked for new releases every day. A new version is verified, compared with the current one on the same test images, and approved by someone other than its author before it is released. Your pipeline only changes when you merge the Dependabot pull request that moves your pin to the new release. The [maintenance guide](maintenance.md) explains the full process.

## Rollout checklist

- Build and save the same production image that will be deployed.
- Run ContainerScan in report only mode alongside the existing scanners.
- Compare the findings and pipeline decision.
- Confirm the report artifact and job summary are visible to the owning team.
- Exercise a deliberately invalid archive and confirm the result is `incomplete`.
- Agree the exception process and report retention period.
- Enable enforcement.
- Record the chosen ContainerScan reference and owning team.

The rollout is complete only when a separate consumer repository has demonstrated all three decisions: a successful scan, a policy block and an incomplete scan that fails closed. Record the workflow run links and the exact ContainerScan revision used as the adoption evidence.

For the tested Defra build comparison, see the [archive scan guide](archive-parity.md). For proactive reporting on pull requests and rescans of deployed images, see [proactive CI](proactive-ci.md).
