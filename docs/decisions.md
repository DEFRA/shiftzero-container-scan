# Design decisions

This page records the main design decisions, why they were made and what else was considered. Add a new entry when a decision changes. Do not rewrite an old one: mark it as replaced and link to the new entry.

## 1. Scan every image with two scanners

**Status:** accepted

**Decision:** scan each image with both Grype and Trivy and merge their findings.

**Why:** the scanners use different advisory sources and package detection, so each finds issues the other misses. They also disagree on severity and fixed versions. One scanner alone would hide that disagreement from the team.

**Alternatives considered:**

- Trivy only. Simpler, but misses what Grype finds and gives no second opinion.
- Grype only. The same problem the other way round.
- A commercial scanner. Adds licence cost and a single supplier, and teams already run the open source scanners.

**Consequences:** scans take longer and two scanners must be kept up to date. The [scanner updater](maintenance.md#scanner-update-flow) does that work once for every team.

## 2. Use Syft to build the package list for Grype

**Status:** accepted

**Decision:** Syft builds the software bill of materials (SBOM) and Grype scans it. Trivy builds its own.

**Why:** Syft and Grype are made by the same publisher and Grype uses Syft for package detection. Keeping the SBOM as a file means it can be kept as evidence and reused, for example for licence checks.

**Alternatives considered:** scanning the image directly with Grype. This works, and the archive action does it, but no SBOM file is kept.

**Consequences:** Syft is a third tool to maintain. Its daily update workflow verifies release archives and compares package inventories before proposing a pin change.

## 3. Write the scan engine in Python

**Status:** to be confirmed with the Defra technical architect

**Decision:** write the scan engine and reports in Python 3.11.

**Why:** the engine depends on 3 Python libraries with no close equivalent in Defra’s preferred languages:

- `python-debian`, which compares Debian package versions exactly as `apt` does. A wrong comparison would mark a vulnerable package as fixed.
- `openpyxl`, which writes the Excel workbook developers use.
- `nvdlib`, for optional advisory detail from the National Vulnerability Database.

**Alternatives considered:** Node.js, Defra’s preferred language for services. It would need Debian version comparison rewritten and tested from scratch.

**Consequences:** Defra’s standards favour Python for AI and data science work. Using it here needs an agreed exception. The project follows the Defra [Python standards](https://defra.github.io/software-development-standards/standards/python_coding_standards/) in full.

## 4. Manage Python dependencies with uv

**Status:** accepted

**Decision:** declare dependencies in `pyproject.toml`, pin them exactly and install them from `uv.lock`.

**Why:** the Defra Python standards require uv. The lock file records a hash for every package, and `exclude-newer` holds back releases less than a week old, which protects against hijacked packages.

**Alternatives considered:** pip with hash-locked requirements files, which the project used before. It is secure but does not meet the Defra standard.

## 5. Pin actions and scanners to exact versions

**Status:** accepted

**Decision:** teams use the action by full commit SHA. Every action used inside ContainerScan is pinned by SHA, and every scanner download is checked against an approved SHA-256 checksum.

**Why:** a tag can be moved to different code, so a compromised tag would change every team’s pipeline silently. A SHA cannot be moved. The Defra [continuous integration standard](https://defra.github.io/software-development-standards/standards/continuous_integration/) requires this.

**Alternatives considered:** a moving major version tag such as `v1`. Easier for teams, but it trusts whoever can move the tag.

**Consequences:** updates do not arrive by themselves. Dependabot proposes each release as a pull request, and the team reviews and merges it.

## 6. Hold a release only for new Critical findings with a confirmed fix

**Status:** accepted

**Decision:** the release gate blocks only a new Critical finding on a changed image when the vendor confirms a fix. Unclear evidence goes to a reviewer. Findings already in production are reported, not blocked.

**Why:** blocking on every finding stops releases that make nothing worse, including releases that fix other issues. Blocking only on new, fixable Critical findings stops a release getting worse without stopping urgent fixes.

**Alternatives considered:** blocking on any Critical or High finding. Simple, but most findings have no fix yet, so teams would be blocked with no action to take.

**Consequences:** existing findings need a separate route to be fixed. A scheduled rescan of deployed images, set up by each team, alerts the owning team to them.
