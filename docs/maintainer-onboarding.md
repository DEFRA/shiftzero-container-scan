# Maintainer onboarding

This guide is for someone taking over ContainerScan. Work through it in your first week. By the end you should be able to review a scanner update, fix a bug and publish a release.

[Maintaining ContainerScan](maintenance.md) is the reference for day-to-day work. This page is the route into it.

## The 4 parts

ContainerScan looks large, but it is 4 parts that change for different reasons. Most changes touch only one.

| Part | What it does | Main files | Size |
| --- | --- | --- | --- |
| Archive action | Scans one image archive in a team’s pipeline and gives `pass`, `block` or `incomplete`. Most teams use only this | [`action.yml`](../action.yml), `ci/grype_archive.py`, `ci/trivy_archive.py`, `ci/archive_report.py`, `ci/archive_provenance.py`, `ci/scanner_release.py` | About 1,150 lines |
| Scan engine | Produces the Excel fix list, the release gate decision and scheduled rescans. Used by the proactive scan, release gate, Azure templates and command line | `containerscan*.py` | About 5,950 lines |
| Workflow glue | Connects the scan engine to GitHub and Azure DevOps | `.github/workflows/proactive-scan.yml`, `.github/workflows/release-gate.yml`, `ci/azure-*.yml`, `ci/proactive-scan.sh`, `ci/proactive_report.py`, `ci/release_gate.py`, `ci/workflow_guard.py` | About 430 lines of code plus the workflows |
| Scanner updater | Checks daily for new Syft, Grype and Trivy releases, tests them and opens a pull request | `.github/workflows/scanner-update.yml`, `ci/compare_scanners.py`, `ci/compare_syft.py`, `ci/verify_scanner_versions.py`, `ci/scanner-update-pr.sh` | About 970 lines |

The archive action does not use the scan engine. You can understand and maintain it on its own.

## Day 1: read in this order

1. The [README](../README.md), for what ContainerScan is for and who uses it.
2. [Architecture](architecture.md), especially the diagrams and the invariants at the end.
3. [`action.yml`](../action.yml) from top to bottom. It is the most used part, and each step is short.
4. [Maintaining ContainerScan](maintenance.md), for the update and release flows.
5. [Design decisions](decisions.md), so you know why things are the way they are before changing them.
6. [Threat model](threat-model.md). Each control in it maps to code you will meet.

## Day 2: run everything locally

Set up once. On Linux, setup installs the pinned scanners. On macOS, first install Syft, Grype and Trivy at the exact versions in `ci/syft-version.json`, `ci/grype-version.json` and `ci/trivy-version.json`, because setup stops if they differ.


```bash
bash setup.sh
source .venv/bin/activate
```

Run all checks, as CI does:

```bash
bash ci/run.sh unit
```

Run one test file while you work:

```bash
python -m unittest tests.test_grype_archive
```

Run the archive action’s steps by hand on a public image:

```bash
docker pull debian:12-slim
docker save --output image.tar debian:12-slim
mkdir -p reports
python3 ci/grype_archive.py "$(command -v grype)" image.tar reports/grype.sarif
python3 ci/trivy_archive.py "$(command -v trivy)" image.tar reports/trivy.sarif \
  --cache-dir "$PWD/trivy-cache" --exit-code 1
GITHUB_STEP_SUMMARY=summary.md GITHUB_OUTPUT=out.txt \
  python3 ci/archive_report.py reports failure failure false
```

Grype exits with `2` and Trivy with `1` when they find a blocking issue. `summary.md` is what a team sees in the job summary. Pass `success` instead of `failure` for a scanner that found nothing to block.

Run the scan engine on the same kind of image:

```bash
echo 'registry:docker.io/library/debian:12-slim' > images.txt
python containerscan.py --allowed-registry docker.io
```

Open `output/both/scan_results.xlsx` to see what developers receive.

## Where to change what

| To change | Edit | Also check |
| --- | --- | --- |
| What blocks an archive scan | `ci/grype_archive.py` and `ci/trivy_archive.py`. Keep both scanners on the same rule | `ci/archive_report.py`, [pipeline setup](pipeline-setup.md#decision-contract) |
| The job summary teams see | `ci/archive_report.py` | `tests/test_archive_report.py` |
| A scanner version | Let the updater propose it. Edit `ci/<scanner>-version.json` by hand only in an emergency | [Scanner update flow](maintenance.md#scanner-update-flow) |
| What the release gate blocks | `containerscan_policy.py` | [Release policy](release-policy.md), [design decision 6](decisions.md#6-hold-a-release-only-for-new-critical-findings-with-a-confirmed-fix) |
| How the two scanners’ findings are matched | `containerscan_compare.py` and `containerscan_findings.py` | Run the smoke test as well, because these changes affect every report |
| The Excel workbook | `containerscan_excel.py` and `containerscan_actions.py` | [Reporting](reporting.md) |
| Debian or curl vendor evidence | `containerscan_vendor.py` | [Release policy](release-policy.md) |
| A command line option | `containerscan_cli.py` and `containerscan_config.py` | [CLI reference](cli-reference.md) |
| A Python dependency | `pyproject.toml`, then `uv lock` | [Dependency changes](../CONTRIBUTING.md#dependency-changes) |
| A workflow | The file in `.github/workflows/` | Run `actionlint`. CI runs it too |

## Handle with extra care

A mistake in these places could let a vulnerable image through without anyone noticing. Ask for a second review from someone who knows the area.

- `ci/grype_archive.py` and `ci/trivy_archive.py`: anything that changes the scanners’ settings, environment or working directory
- `ci/archive_report.py`: anything that could turn an error into `pass`
- `ci/archive_provenance.py`: the database age check
- `containerscan_policy.py`: the release decision
- The checks at the start of `.github/workflows/proactive-scan.yml` and `.github/workflows/release-gate.yml` that decide which scanner code runs

Unit tests mock the scanners, so they cannot catch every mistake in how a scanner is called. After changing any of these, run the scanner by hand as shown above. The [archive parity workflow](../.github/workflows/archive-parity.yml) also runs the real action on a pull request that changes the archive action.

## First week checklist

- [ ] Run `bash ci/run.sh unit` and the hand-run archive scan above.
- [ ] Read the most recent scanner update pull request and its evidence.
- [ ] Trigger the Syft, Grype and Trivy update workflows from the Actions tab and read the results.
- [ ] Practise a release in a fork: raise the version, tag it and use it from another repository.
- [ ] Check that you are named as maintainer and can be reached through the agreed channel.
- [ ] Agree who your second reviewer is and when they cover for you.
