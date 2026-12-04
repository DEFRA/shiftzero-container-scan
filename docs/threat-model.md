# ContainerScan threat model

## Scope

This model covers the standalone scanner, GitHub composite action, reusable GitHub workflows, Azure DevOps templates, generated reports and automation that updates scanners. It treats image metadata, scanner output, pull request content, registry endpoints and external advisory feeds as untrusted.

## Protected assets

- The release decision and approval record
- The identity of the image approved for deployment
- Deployed baselines and evidence confirmed by a reviewer
- Registry, GitHub App, NVD and webhook credentials
- CI runner availability and network access
- Scanner reports and internal package metadata

## Trust boundaries and controls

| Boundary | Threat | Enforced control |
| --- | --- | --- |
| Candidate image to scanner | Image substitution | Enforcement requires images pinned by digest and combined scans verify image identity |
| Registry reference to network | Connection to an unapproved registry | Remote scans and every policy run require an exact hostname allowlist. A local CLI run without a policy and without `registry:` references can still let Syft or Trivy fall back to a registry pull, so name approved registries with `--allowed-registry` there too |
| Registry credentials to network | Credentials are sent to a caller-selected host | GitHub workflows validate the private registry against the same exact allowlist before login, require both credentials and sign out after scanning |
| Caller repository to shared workflow | A caller substitutes different scanner code | External callers must select `DEFRA/shiftzero-container-scan` at a full immutable commit SHA |
| Workspace configuration to scanners | Candidate-controlled `.syft.yaml`, `.grype.yaml`, `trivy.yaml` or environment settings weaken the scan | Scanner subprocesses run from isolated temporary directories with explicit controlled configurations and scanner-specific environment overrides removed |
| Team ignore file to Grype | A configuration change hidden in an ignore file weakens the scan | The Grype ignore file is strict JSON with only the top-level `ignore` key and validated rule fields. The action writes the configuration Grype receives |
| Image list to scanner command | An image line read as a scanner option | References starting with `-` are rejected, and Syft and Trivy receive the image after `--` |
| Baseline and reviewer evidence to policy | Evidence controlled by the candidate changes | Enforcement verifies trusted SHA-256 values and records them in policy output |
| Scanner and feed data to reports | Spreadsheet formula execution | CSV formula prefixes are neutralised and Excel text cells are literal strings |
| Scanner output to runner | Disk, memory or report exhaustion | Limits for images, findings, SBOMs, reports, archives and vendor feeds fail the scan closed. Vendor feeds are read in chunks and stop at the limit. |
| Vendor feed to release policy | Incorrect severity or applicability downgrade | Feed retrieval time and digest are recorded; a new Critical resolution requires human review |
| Update workflow to repository | Unreviewed scanner replacement | Candidate binaries use checksums and release provenance; comparison, pull request approval and scoped GitHub App credentials protect publication |
| CI artifacts to readers | Internal metadata disclosure | Scan report artifacts are kept for 14 days. Scanner update evidence, which only covers public test images, is kept for 90 days because release notes link to it. Repository permissions control readers |

## STRIDE summary

| Category | Primary scenario | Control |
| --- | --- | --- |
| Spoofing | A different image is scanned | Digest pinning and identity checks between scanners |
| Tampering | Baseline, fix evidence or scanner pin changes | Evidence hashes, immutable action pins, checksums and reviewed updates |
| Repudiation | A release approval cannot be reconstructed | Policy JSON records evidence digests, provenance and the decision; CI records environment approval |
| Information disclosure | Reports expose internal image or package details | Short artifact retention and access through the CI project |
| Denial of service | Oversized input exhausts a runner | Explicit limits for processing and file size, with outcomes that fail closed |
| Elevation of privilege | Automation writes beyond its role | Workflow permissions default to read access and GitHub App tokens are limited to the repository |

## Release policy boundary

The enforcing policy blocks a new fixable Critical finding confirmed by the vendor on a changed image. High findings, known findings and detections added by a newer database on an unchanged image remain reportable evidence. Missing or conflicting evidence on a new or changed finding routes the release to an authorised reviewer. A Critical finding unchanged from the deployed baseline does not hold the release again. A new Critical finding marked already fixed or not affected also requires that review.

## Operational requirements

- Take expected hashes for the baseline and reviewer evidence from protected deployment records.
- Keep the release workflow and its full action commit pin outside candidate control.
- Use registry credentials with pull permission and isolate scan runners from management networks.
- Configure approved registry hostnames for every remote scan.
- Restrict report artifact readers and set retention according to the service records management policy.
- Monitor failed database refreshes, incomplete scans, updater failures and decisions that require review.
- Revisit this model when a new scanner, vendor feed, report destination or deployment authority is added.

## Residual trust

ContainerScan trusts the approved CI platform, configured registry, scanner publishers, vulnerability databases and authorised reviewers. SHA-256 values establish file identity only when the expected digest comes from a protected source. The solution records fingerprints for vendor feeds to support audit and change detection; it does not provide publisher signatures for Debian or curl feed responses.
