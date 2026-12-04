# ShiftZero ContainerScan architecture

ContainerScan scans a container image with Grype and Trivy, combines what both scanners find, and turns the result into a decision and a list of fixes. Delivery teams reach it through one of four entry points. All of them use pinned, checksum-verified scanner releases.

## System context

```mermaid
flowchart LR
    accTitle: System context
    accDescr: Delivery teams send an image archive from the build job to the archive action, an image digest from pull requests to the proactive scan, and candidate digests from deployment to the release gate. Developers can run the scan engine locally. ContainerScan downloads verified scanner releases and vulnerability databases, reads images only from allowlisted registries and checks Debian and curl advisories. It returns a job summary, a pull request comment and report, or a release decision.
    subgraph Team["Delivery team repository"]
        Build["Build job<br/>docker build and docker save"]
        PR["Pull request workflow"]
        Deploy["Deployment workflow"]
        Dev["Developer laptop"]
    end
    subgraph CS["ShiftZero ContainerScan"]
        Action["Archive action<br/>action.yml"]
        Proactive["Proactive scan workflow<br/>and Azure DevOps templates"]
        Gate["Release gate workflow"]
        Engine["Scan engine<br/>containerscan.py"]
    end
    subgraph Ext["External services"]
        Releases["Grype, Trivy and Syft<br/>releases on GitHub"]
        DB["Grype and Trivy<br/>vulnerability databases"]
        Registry["Approved container registry"]
        Feeds["Debian Security Tracker<br/>and curl advisories"]
    end
    Build -->|"image.tar"| Action
    PR -->|"image digest"| Proactive
    Deploy -->|"candidate digests and baseline"| Gate
    Dev -->|"images.txt"| Engine
    Proactive --> Engine
    Gate --> Engine
    Action -->|"SHA-256 verified download"| Releases
    Engine -.->|"installed by setup.sh"| Releases
    Action --> DB
    Engine --> DB
    Engine -->|"allowlisted hosts only"| Registry
    Engine --> Feeds
    Action -->|"job summary, SARIF, decision"| Build
    Proactive -->|"Pull request comment, Excel, alert"| PR
    Gate -->|"pass, review or fail"| Deploy
```

NVD and OSV enrichment are optional and off in the CI workflows. No finding data leaves the runner except the advisory identifiers sent to those optional services and the counts sent to an optional alert webhook.

## Entry points

| Entry point | Used from | Input | Scanners | What stops the pipeline | Output |
| --- | --- | --- | --- | --- | --- |
| [Archive action](../action.yml) | A dedicated clean scan job after the build job | Docker archive transferred as untrusted data | Grype and Trivy read the archive directly | Any fixable Medium, High or Critical finding, matching the Defra reference workflow | Job summary, both native SARIF reports, `decision` output |
| [Proactive scan](../.github/workflows/proactive-scan.yml) and [Azure template](../ci/azure-container-scan.yml) | Pull requests and scheduled rescans | Image by digest in a registry | Syft, Grype and Trivy through the scan engine | Nothing. It reports only | Excel workbook, Markdown summary, plus GitHub pull request comments and optional alerts |
| [Release gate](../.github/workflows/release-gate.yml) | The deployment workflow | Candidate digests, deployed baseline and its SHA-256 | Syft, Grype and Trivy through the scan engine | A new, vendor-confirmed, fixable Critical finding on a changed image | Policy JSON, Excel workbook, approval request when review is needed |
| [CLI](cli-reference.md) | A developer or a custom pipeline | `images.txt` | Syft, Grype and Trivy | Only when `--release-policy enforce` is set | Excel, CSV, SBOMs and policy JSON |

The archive action and the release gate apply different rules on purpose. The archive action keeps the build-time rule teams already use. The release gate compares against what is running in production, so it only stops a release for a new Critical finding that has a confirmed fix.

## Archive action flow

```mermaid
flowchart TD
    accTitle: Archive action flow
    accDescr: The action checks the archive exists and is within the size limit, installs pinned Grype and scans, installs pinned Trivy and scans, then reads both reports. A missing or invalid report gives incomplete, a fixable Medium or higher finding gives block, otherwise pass. In enforce mode anything other than pass fails the step.
    Archive["Docker archive from docker save"] --> Check{"Archive exists and<br/>is within the size limit?"}
    Check -->|No| StepFail["Step fails"]
    Check -->|Yes| GrypeInstall["Install pinned Grype<br/>after the SHA-256 check"]
    GrypeInstall --> GrypeScan["Grype scans the archive<br/>and writes SARIF"]
    GrypeScan --> TrivyInstall["Install pinned Trivy<br/>after the SHA-256 check"]
    TrivyInstall --> TrivyScan["Trivy scans the archive<br/>and writes SARIF"]
    TrivyScan --> Read["Read both SARIF reports"]
    Read --> Decide{"Combined result"}
    Decide -->|"A report is missing, invalid<br/>or a scanner errored"| Incomplete["incomplete"]
    Decide -->|"A scanner found a fixable<br/>Medium or higher finding"| Block["block"]
    Decide -->|"Both scanners clean"| Pass["pass"]
    Incomplete --> Summary["Job summary and decision output"]
    Block --> Summary
    Pass --> Summary
    Summary --> Enforce{"enforce is true and<br/>decision is not pass?"}
    Enforce -->|Yes| Fails["Step fails"]
    Enforce -->|No| Succeeds["Step succeeds"]
```

A Grype failure does not stop the Trivy scan, so the summary always shows what each scanner managed to do. An `incomplete` result is never treated as clean. When the archive holds several platforms, both scanners read the one that matches the runner.

## Release gate decision

The gate first requires a complete scan of every image with vulnerability databases no more than 48 hours old. It then checks each finding that the scanners or the vendor rate Critical.

```mermaid
flowchart TD
    accTitle: Release gate decision
    accDescr: An incomplete scan or stale database fails the gate. Each Critical finding already in the deployed baseline is only reported. A new Critical on a changed image with a vendor-verified fix and consistent evidence fails the release. Missing or conflicting evidence, or a new vendor downgrade, needs review. Otherwise the release passes.
    Start{"Every image scanned with<br/>fresh databases?"} -->|No| Incomplete["scan_incomplete<br/>gate fails"]
    Start -->|Yes| Each["Check each Critical finding"]
    Each --> Existing{"Already in the deployed<br/>baseline, same package version?"}
    Existing -->|Yes| Known["Reported only"]
    Existing -->|No| Blocks{"New on a changed image,<br/>vendor Critical, verified fix<br/>and no conflicting evidence?"}
    Blocks -->|Yes| Fail["fail<br/>gate blocks deployment"]
    Blocks -->|No| Unsure{"Evidence missing or conflicting,<br/>or the vendor newly marks it<br/>fixed or not affected?"}
    Unsure -->|Yes| Review["review_required<br/>waits for an approver"]
    Unsure -->|No| Pass["pass"]
```

One blocking finding makes the whole release `fail`. Without one, any finding that needs review, or an unavailable Debian feed, makes it `review_required`. Approval happens in the `containerscan-review` GitHub environment. In report mode the same assessment is recorded and nothing is blocked. See the [release policy](release-policy.md) for baselines and evidence.

## Scan engine flow

The proactive workflow, the release gate and the CLI all run this flow. The default combined scan inventories the final filesystem and verifies image identity before merging findings.

```mermaid
flowchart TD
    accTitle: Scan engine flow
    accDescr: The engine checks recovery options, prepares or restores scanner databases, then for each image creates a Syft SBOM, scans it with Grype, creates and scans a Trivy SBOM, verifies both scanners saw the same image, merges findings and adds advisory context. The parent adds vendor evidence and saves a checkpoint. When every image succeeds and the databases are unchanged it assesses policy, saves the workbook and publishes the decision. Otherwise it saves a partial workbook and keeps the checkpoint.
    Input["Image references and scan options"] --> Checkpoint["Check output directory and recovery options"]
    Checkpoint --> Resume{"Resuming?"}
    Resume -->|No| Prepare["Prepare scanner databases and initialise checkpoint"]
    Resume -->|Yes| Restore["Validate cached databases and restore checkpoint"]
    Prepare --> Syft
    Restore --> Syft
    subgraph Image["Scan each pending image"]
        Syft["Syft creates an SBOM for Grype"] --> Grype["Grype scans the Syft SBOM"]
        Grype --> TrivyInventory["Trivy creates a CycloneDX SBOM using Syft's selected manifest for registry images"]
        TrivyInventory --> Identity["Verify both scanners resolved the same image"]
        Identity --> Trivy["Trivy scans its SBOM and normalises its findings"]
        Trivy --> Findings["Normalise package identity and merge findings by package instance and advisory"]
        Findings --> Enrichment["Add optional advisory enrichment"]
    end
    Enrichment --> Commit["Parent adds vendor evidence, appends CSV, and checkpoints the completed image"]
    Image -.->|If an image still fails after retry| Pending["Record failed image and keep it pending"]
    Pending --> Complete
    Commit --> Complete{"Did all image scans succeed?"}
    Complete -->|Yes| Stable{"Scanner databases unchanged?"}
    Stable -->|Yes| Assess["Assess release policy when enabled"]
    Stable -->|No| Abort["Stop and require a fresh scan"]
    Assess --> Workbook["Save the Excel workbook atomically"]
    Workbook --> Publish["Publish the final policy decision and eligible baseline"]
    Complete -->|No| Partial["Save a partial workbook and retain the checkpoint"]
```

## Module boundaries

| Responsibility | Module |
| --- | --- |
| Coordinate the scan lifecycle, validate image identity, and manage retries and checkpoints | [`containerscan.py`](../containerscan.py) |
| Define CLI options, validate runtime configuration, and expose domain exceptions | [`containerscan_cli.py`](../containerscan_cli.py), [`containerscan_config.py`](../containerscan_config.py), [`containerscan_errors.py`](../containerscan_errors.py) |
| Generate scanner SBOMs and limit the processing of temporary files | [`containerscan_sbom.py`](../containerscan_sbom.py) |
| Build Syft and Grype commands and read Grype matches, fix versions, CVSS, and EPSS | [`containerscan_grype.py`](../containerscan_grype.py) |
| Build Trivy commands and translate native Trivy output into the shared match format | [`containerscan_trivy.py`](../containerscan_trivy.py) |
| Normalise, enrich, consolidate and merge findings while retaining each scanner’s evidence | [`containerscan_types.py`](../containerscan_types.py), [`containerscan_findings.py`](../containerscan_findings.py), [`containerscan_compare.py`](../containerscan_compare.py) |
| Add advisory context and vendor evidence for the relevant Debian release | [`containerscan_enrichment.py`](../containerscan_enrichment.py), [`containerscan_vendor.py`](../containerscan_vendor.py) |
| Select developer actions and safely write CSV and Excel evidence | [`containerscan_actions.py`](../containerscan_actions.py), [`containerscan_report.py`](../containerscan_report.py), [`containerscan_excel.py`](../containerscan_excel.py) |
| Evaluate and atomically publish the release decision and baseline | [`containerscan_policy.py`](../containerscan_policy.py) |
| Check tool versions and read database timestamps | [`containerscan_tools.py`](../containerscan_tools.py) |

## Invariants

- **Image identity.** For combined registry scans, Trivy receives the platform manifest selected by Syft. A mismatch fails the image scan and leaves it pending for retry.
- **Finding identity.** The merge reconciles advisory aliases and application package coordinates, then pairs unambiguous package instances. The combined report retains each scanner’s severity and fixed versions.
- **Recovery.** The parent process writes reports and checkpoints. Resume requires the same images pinned by digest, platform settings, scanner and database versions, scan options, and combined matching rules. A retry picks up the pending images. Use a new output directory to keep an unfinished run or explicitly replace it with `--restart`.
- **Publication.** Policy assessment runs after all images succeed. The policy file stays `scan_incomplete` until Excel saves successfully. Enforcement uses the completed policy result to set the exit code.
- **Trusted evidence.** Enforcement verifies the deployed baseline and reviewer evidence against trusted SHA-256 values and records those values in the decision.
- **Network scope.** `registry:` references and every policy run require an exact hostname allowlist. Pass `--allowed-registry` on local runs too, because Syft and Trivy can fall back to a registry pull for an image that is not in the local store.
- **Scanner policy isolation.** Syft, Grype and Trivy receive explicit controlled configuration and run from isolated temporary directories. Scanner-specific environment variables are removed before execution, so repository configuration cannot weaken a scan.
- **Credential destination.** GitHub workflows validate a private registry against the exact scan allowlist before login and restrict external scanner checkouts to `DEFRA/shiftzero-container-scan` at a full commit SHA.
- **Bounded processing.** Limits for images, findings, SBOMs, scanner reports, archives and vendor feeds stop oversized evidence before it can become a release result.
- **Literal reporting.** CSV formula prefixes are neutralised and Excel text is stored as literal cell data.

When one scanner is selected, the workflow runs that adapter and uses the shared reporting stage. Release policy requires combined mode.
