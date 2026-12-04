# ShiftZero ContainerScan

ShiftZero brings together tools designed to support Defra’s cyber assurance work across software delivery. **ContainerScan** helps delivery teams find and fix vulnerable packages in container images before deployment.

It scans each image with Grype and Trivy, combines their findings into one report without duplicates, and gives the pipeline one decision. A shared maintainer keeps both scanners up to date, so delivery teams do not have to.

[Ways to use it](#ways-to-use-containerscan) · [How it works](#how-it-works-day-to-day) · [Use in GitHub Actions](#use-in-github-actions) · [Setup](#setup) · [Running tests](#running-tests) · [Documentation](#documentation) · [FAQ](#faq) · [Contributing](#contributing-to-this-project)

## Features

- Scan the same container image with Grype and Trivy. Merge findings for the same package installation and advisory while keeping both scanners’ evidence.
- Turn fixes into a developer action list. Group advisories addressed by the same update, separate findings with no fix yet, and surface only the findings that need a human decision.
- Add one scan step in a dedicated clean GitHub Actions job after the build. Grype and Trivy are kept current through verified and reviewed update pull requests.
- Run locally or after a continuous integration (CI) build. Publish Excel for developers, use CSV for imports, and enable a release policy when the pipeline needs a decision.

## Ways to use ContainerScan

| Way | Where | Use it for | Stops the pipeline | Guide |
| --- | --- | --- | --- | --- |
| Archive action | Dedicated GitHub Actions scan job | Scanning the archive on a clean runner after the build job | On any fixable Medium or higher finding, unless `enforce: 'false'` | [Pipeline setup](docs/pipeline-setup.md) |
| Proactive scan | GitHub Actions pull requests and schedules | An Excel fix list on pull requests, and scheduled rescans of deployed images | No, it only reports | [Proactive CI](docs/proactive-ci.md) |
| Release gate | GitHub Actions deployment workflow | Deciding whether a release can go to production | On a new Critical finding with a confirmed fix. Unclear evidence waits for a reviewer | [Release policy](docs/release-policy.md) |
| Azure DevOps templates | Azure Pipelines | Pull request reports and scheduled rescans of deployed images | No, they only report | [Proactive CI](docs/proactive-ci.md#azure-devops-services) |
| Command line | A laptop or any other CI system | Local checks, investigations and custom pipelines | Only with `--release-policy enforce` | [CLI reference](docs/cli-reference.md) |

Start with the archive action in report only mode alongside your current scanner. Turn on enforcement, then add the release gate once the team trusts the results.

## How it works day to day

| When | What happens | Who acts |
| --- | --- | --- |
| Every pull request | The build saves the image. The [archive action](action.yml) scans it with Grype and Trivy, removes duplicate findings and writes one table and one decision to the job summary: `pass`, `block` or `incomplete` | The developer fixes the listed packages |
| Pull request, image in a registry | The [proactive scan](docs/proactive-ci.md) runs Syft, Grype and Trivy, adds Debian and curl advisory evidence and posts a summary with an Excel fix list | The developer works through **Developer Fix List** |
| Every deployment | The [release gate](docs/release-policy.md) compares the candidate with what is in production. It blocks a new Critical finding that has a confirmed fix and asks a reviewer when the evidence is unclear | The team approves or fixes |
| On a schedule the team sets, such as every weekday | Deployed images are scanned again against that day's vulnerability data and the owning team is alerted to anything new | The team triages the alert |
| Every day, in the background | New Syft, Grype and Trivy releases are verified, compared with the current versions on the same test images and proposed in a pull request | The maintainer and a second reviewer approve |

Delivery teams receive a new ContainerScan release as a Dependabot pull request that updates their pinned commit. The [architecture](docs/architecture.md) shows each flow as a diagram, and the [maintenance guide](docs/maintenance.md) shows how updates are reviewed and released.

## Use in GitHub Actions

The quickest way to start is to copy the [starter workflow](examples/containerscan.yml) and make the 3 changes marked in it. The [quick start](docs/pipeline-setup.md#quick-start) explains each step.

ContainerScan is a composite GitHub Action. Run it in a dedicated scan job on a clean runner. Pass `image.tar` from the build job as an artifact. Do not scan in the build job itself, because pull request build scripts run there and could change the result.

```yaml
- name: Scan container
  id: containerscan
  uses: DEFRA/shiftzero-container-scan@FULL_COMMIT_SHA # v1.0.0
  with:
    archive: image.tar
```

Replace `FULL_COMMIT_SHA` with the full commit SHA of the release tag you adopt. Defra’s [continuous integration standard](https://defra.github.io/software-development-standards/standards/continuous_integration/) requires actions to be pinned to a commit SHA rather than a tag. Keep the version comment, so that Dependabot can propose the next release as a pull request.

A blocked or incomplete scan fails the step. Set `enforce: 'false'` only while evaluating the action alongside an existing scanner. The runner must be Linux AMD64 or ARM64 with Python 3.11 or later and network access to download the scanner releases and vulnerability databases. Scanner downloads are checked against approved SHA-256 checksums.

The action exposes `decision` and `report-dir`. See [pipeline setup](docs/pipeline-setup.md) for every input, report upload, ignore rules and the rollout checklist.

## Prerequisites

To run ContainerScan locally or work on the code, you need:

- Linux AMD64 or ARM64, or macOS with the manifest versions of Syft, Grype and Trivy already installed
- Bash, `curl` and `tar`
- Python 3.11 or later with `venv`
- uv 0.11.1 or later
- Docker, to scan local images and run the smoke test
- network access to download dependencies, reach the registry and refresh vulnerability databases

## Setup

### Development

From the repository root, run:

```bash
bash setup.sh
```

The script uses uv to create `.venv` and install the dependencies pinned in `uv.lock`. On Linux it installs Syft, Grype and Trivy after checking their SHA-256 checksums. On macOS it checks that the three scanners are on `PATH` and exactly match the repository manifests. CI and release decisions use the pinned Linux versions.

### Test

The test command uses uv to install the development dependency group in a fresh virtual environment. No further setup is needed.

## Running in development

Create `images.txt` in the repository root with one image reference on each line. To try a public image without Docker, use:

```text
registry:docker.io/library/debian:12-slim
```

Then run:

```bash
source .venv/bin/activate
python containerscan.py --allowed-registry docker.io
```

Remote scans only reach registries named with `--allowed-registry`. Open `output/both/scan_results.xlsx` to see the report. In CI, scan the digest produced by the build. The [CLI reference](docs/cli-reference.md) covers every option, advisory services and recovery.

## Running tests

```bash
bash ci/run.sh unit
bash ci/run.sh smoke
```

The unit tests use `uv sync --locked`, then run the Ruff formatter and linter and the unit test suite in a fresh Python 3.11 environment. They need at least 95% line coverage and write `output/workspace-cache/coverage.xml` for SonarQube Cloud.

The smoke test scans public images pinned by digest and a locally built Python image with the approved scanner versions. It needs Docker with the containerd image store. CI runs it weekly and on demand. See the [CI workflow](.github/workflows/ci.yml).

## Reports

A complete scan opens `scan_results.xlsx` on **Developer Fix List**. Findings that need investigation are in **Needs Review**, and findings without a fix yet are in **No Fix Available**. An incomplete scan opens on **Summary**, so the failure is clear.

ContainerScan also writes CSV data, package inventories and, when enabled, policy evidence. See [reporting](docs/reporting.md) for every sheet, decision and output, and how to handle reports safely.

## Documentation

- [Documentation index](docs/README.md)
- [Architecture](docs/architecture.md)
- [Pipeline setup](docs/pipeline-setup.md)
- [Reporting](docs/reporting.md)
- [Release policy](docs/release-policy.md)
- [Proactive CI](docs/proactive-ci.md)
- [CLI reference](docs/cli-reference.md)
- [Maintenance](docs/maintenance.md)
- [Maintainer onboarding](docs/maintainer-onboarding.md)
- [Threat model](docs/threat-model.md)
- [Design decisions](docs/decisions.md)
- [Data protection](docs/data-protection.md)
- [Glossary](docs/glossary.md)

## FAQ

### Why use ContainerScan instead of Grype and Trivy directly?

Teams can run Grype and Trivy themselves, and some Defra pipelines already do. Each team then has to install both scanners, keep their versions current, merge two sets of findings, remove duplicates and maintain its own reporting and failure logic.

ContainerScan does that shared work once. A team gives it the Docker archive from its build and gets one combined summary and one decision. The original scanner reports remain available for investigation. Teams still own their container, ignore rules and release decision.

On Defra’s Node production build, one ContainerScan step plus a report upload replaced five scanning and reporting steps, found the same issues and reached the same build decision. See the [archive comparison](docs/archive-parity.md).

### How are scanner updates maintained?

ContainerScan checks for new stable Grype and Trivy releases every day. It verifies the downloads, compares the current and new versions on the same test images and keeps the existing version if the comparison is incomplete or a build decision changes. An acceptable update is proposed in a pull request and needs an independent approval.

Syft, Grype and Trivy are checked daily. A newer release is verified and compared with the current version before the updater opens a pull request. The [maintenance guide](docs/maintenance.md#scanner-update-flow) explains the full process.

### Why Syft, Grype and Trivy?

Syft lists the packages in the image and Grype scans that list. Trivy builds and scans its own list. ContainerScan checks that both refer to the same image, then merges findings where the package installation and advisory match. The scanners can differ in coverage, severity and fixed versions, so the report keeps each scanner’s evidence.

The [threat model](docs/threat-model.md) records trust boundaries, controls and remaining assumptions.

## Support and maintenance

The shared maintainers own the ContainerScan code, scanner versions, compatibility testing and releases. Delivery teams own their image, registry access, exceptions and pipeline policy. The [maintenance guide](docs/maintenance.md) covers roles, scanner updates, releases and incident response.

For questions, bugs and feature requests, raise an issue in this repository using the bug report or feature request template. Report suspected vulnerabilities privately, as described in [SECURITY.md](SECURITY.md). Do not open a public issue containing sensitive details.

## Branching policy

`main` is protected and always releasable. Make every change on a branch and merge it through a pull request that passes the required checks and is approved by another developer.

## Contributing to this project

Read the [contribution guidelines](CONTRIBUTING.md) before submitting a pull request.

## Licence

THIS INFORMATION IS LICENSED UNDER THE CONDITIONS OF THE OPEN GOVERNMENT LICENCE found at:

<http://www.nationalarchives.gov.uk/doc/open-government-licence/version/3>

The following attribution statement MUST be cited in your products and applications when using this information.

> Contains public sector information licensed under the Open Government Licence v3.

See the repository [LICENSE](LICENSE) file for the complete licence text.

ContainerScan downloads Syft, Grype, Trivy and uv when it runs. They are not included in this repository and are each published under the Apache License 2.0.

### About the licence

The Open Government Licence (OGL) was developed by the Controller of Her Majesty's Stationery Office (HMSO) to enable information providers in the public sector to license the use and re-use of their information under a common open licence.

It is designed to encourage use and re-use of information freely and flexibly, with only a few conditions.

## Roadmap

- **Dependency licence checks.** Evaluate [Anchore Grant](https://github.com/anchore/grant) for a separate policy check using the saved Syft SBOM.
