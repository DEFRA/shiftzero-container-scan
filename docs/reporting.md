# Reporting

ContainerScan produces one developer view while retaining the detailed evidence from Grype and Trivy. A completed combined scan writes an Excel workbook, CSV data, package inventories and policy evidence when policy is enabled.

Treat every report as security evidence. Reports can contain image names, digests, package versions and file paths.

## Excel workbook

Open `scan_results.xlsx`. A complete scan opens on **Developer Fix List**. An incomplete scan opens on **Summary** so the failure is visible before any findings are reviewed.

| Sheet | How to use it |
| --- | --- |
| **Developer Fix List** | Apply the version in **Fixed Version**, rebuild the image and scan it again. **Fix Evidence** records whether the vendor confirmed the fix or both scanners reported the same version. |
| **Needs Review** | Investigate scanner disagreements, incomplete vendor evidence and findings that cannot be turned into one safe action. |
| **No Fix Available** | Track findings for which no vendor or scanner currently reports a fix. Apply a mitigation or approved exception if the risk cannot be accepted. |
| **Summary** | Confirm scan completion, image coverage, action counts, review counts and the policy decision. |
| **Detailed Results** | Review every finding, scanner evidence, vendor status and advisory link. |

## How a finding becomes a developer action

For Debian packages, the Debian Security Tracker must confirm that the fix applies to the image release. For other package types, such as Alpine and npm, Grype and Trivy must both report the same single fixed version.

Findings share one action row only when the Syft inventory identifies the same package installation and the required fix version is the same. When package identity is uncertain, ContainerScan keeps the findings separate.

The **Highest EPSS (%)** value is the highest available score among the advisories grouped into the action. A blank value means no score was available.

Example rows with some columns omitted:

| Package | Installed Version | Fixed Version | Next Action | Advisories Addressed | Highest Severity | Fix Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| `example-package` | `1.0-1` | `1.0-2` | Apply the vendor-confirmed fix, then rebuild and rescan | CVE-A, CVE-B | High | Vendor advisory |
| `example-lib` | `2.3.0` | `2.3.1` | Apply the fix both scanners report, then rebuild and rescan | CVE-C | Medium | Grype and Trivy agree |

Findings that vendor evidence marks as already fixed or not affected remain in **Detailed Results** and are counted in **Summary**.

## Scanner disagreement

Use **Grype Fixed Versions**, **Trivy Fixed Versions** and **Review** in **Detailed Results**. In combined mode, **Fixed Versions** contains only versions shared by the scanner reports that provide a version.

If the scanners report incompatible versions or contradictory fix states, ContainerScan leaves **Fixed Versions** blank, marks **Fix Available** as **Conflicting** and places the finding in **Needs Review**. A fix confirmed by an applicable vendor advisory can still appear in **Developer Fix List**.

## Other outputs

| Output | Purpose |
| --- | --- |
| `scan_results.csv` | Individual finding records for import, workbook generation and policy evaluation |
| `release-policy.json` | Machine readable policy assessment and decision |
| `release-baseline.json` | Eligible snapshot of the deployed release for later candidate comparison |
| `sboms/` | Saved package inventories used during the scan |
| `failed_scans.txt` | Images that did not complete during the current attempt |

The action used for Docker archives also retains the native Grype and Trivy SARIF reports in its report directory. This allows a reviewer to inspect scanner specific locations and evidence after reading the combined job summary.

## Pipeline decisions

| Decision | Meaning |
| --- | --- |
| `pass` | The scan completed and the configured policy did not reject the image. |
| `block` | The scan completed and the configured policy rejected the image. |
| `incomplete` | A scanner, input, download or report did not complete validation. This is not a clean result. |

Enforced mode fails the step for `block` and `incomplete`. Report only mode records the same decision without failing the step.

## When your build is blocked

1. Open the job summary. It lists each advisory, package and installed version, with what each scanner reported and the fixed version. It shows up to 50 rows. The `grype.sarif` and `trivy.sarif` files in the report directory hold every finding.
2. Update the package to the fixed version. Most fixes come from a newer base image, so check for one first. Otherwise update the package in your Dockerfile or your application’s dependencies.
3. Rebuild the image and push the change. The scan runs again on the new build.
4. If there is no fix yet, or you believe the finding does not apply to your image, do not disable the scan. Agree an exception with your security contact and add it to both ignore files, as described in [ignore rules](pipeline-setup.md#ignore-rules).

To check a fix before pushing, build the image locally and scan it with the [command line](cli-reference.md#image-list), using the image name and tag.

If the decision is `incomplete`, no vulnerability result was produced. Read the step log for the failed scanner or download, and run the job again. If it keeps failing, raise an issue in the ContainerScan repository with a link to the run.

## Safe output handling

ContainerScan neutralises untrusted CSV fields that resemble spreadsheet formulas. Excel cells are written as literal strings. This reduces the risk of formula execution when a report is opened.

Store reports only in approved build artifacts or evidence stores. Apply the retention period agreed by the owning team. Do not commit reports from private images to the repository or attach them to public issues.

For policy details, see [release policy](release-policy.md). For artifact upload examples, see [pipeline setup](pipeline-setup.md).
