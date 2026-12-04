# Glossary

These are the terms used across the ContainerScan documentation and reports.

| Term | Meaning |
| --- | --- |
| Advisory | A published notice that a package version has a known vulnerability, usually identified by a CVE or GHSA number |
| Baseline | A saved record of the findings in the release currently in production. The release gate compares a new release with it |
| Block | The decision that stops a pipeline because a fixable finding meets the blocking rule |
| CI | Continuous integration. The automated build and checks that run on every change |
| CVE | Common Vulnerabilities and Exposures. The public identifier for a vulnerability, such as `CVE-2026-12345` |
| CVSS | Common Vulnerability Scoring System. A score from 0 to 10 for how severe a vulnerability is |
| CycloneDX | A standard file format for an SBOM. Trivy uses it |
| Digest | A SHA-256 value that identifies one exact image build, such as `app@sha256:…`. Unlike a tag, it cannot be moved to a different image |
| Docker archive | An image saved to a single `.tar` file with `docker save` |
| Enforce mode | The pipeline fails on a `block` or `incomplete` decision |
| EPSS | Exploit Prediction Scoring System. The estimated chance that a vulnerability will be exploited in the next 30 days |
| Finding | One advisory affecting one installed package in an image |
| GHSA | GitHub Security Advisory. GitHub’s identifier for an advisory, often linked to a CVE |
| Grype | An open source vulnerability scanner from Anchore |
| Incomplete | The decision when a scanner, download or report failed. It is never treated as a clean result |
| NVD | National Vulnerability Database, run by the US National Institute of Standards and Technology. Optional extra advisory detail |
| OSV | Open Source Vulnerabilities, a public advisory database run by Google. Optional extra advisory detail |
| Report only mode | The decision is recorded but the pipeline does not fail |
| Release gate | The check that decides whether a release can be deployed to production |
| Review required | The release gate decision that waits for an authorised person to approve, because the evidence is unclear |
| SARIF | Static Analysis Results Interchange Format. The standard report format both scanners write in the archive action |
| SBOM | Software bill of materials. A list of every package installed in an image |
| Syft | An open source tool from Anchore that creates the SBOM Grype scans |
| Trivy | An open source vulnerability scanner from Aqua Security |
| Vendor evidence | Information from the package’s publisher, such as the Debian Security Tracker, confirming a fix or that a package is not affected |
