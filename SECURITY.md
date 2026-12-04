# Security

ContainerScan follows Defra’s organisation-wide [security policy](https://github.com/DEFRA/.github/blob/main/SECURITY.md).

## Reporting a vulnerability

Do not report a security vulnerability in a public issue, discussion or pull request.

Report it through Defra’s coordinated disclosure process: [report a vulnerability on a Defra system](https://www.gov.uk/guidance/report-a-vulnerability-on-a-defra-system). Say that it affects the `DEFRA/shiftzero-container-scan` repository.

Include as much of this as you can:

- the ContainerScan version or commit
- which way you use it: archive action, proactive scan, release gate, Azure DevOps template or command line
- what an attacker could do, for example make a vulnerable image pass a scan
- steps to reproduce it, using a public image pinned by digest or a synthetic test file

Defra follows the National Cyber Security Centre’s [vulnerability disclosure guidance](https://www.ncsc.gov.uk/information/vulnerability-disclosure-toolkit).

## What counts as a vulnerability in ContainerScan

Report anything that could:

- let a vulnerable image pass a scan, or turn a failed scan into `pass`
- let a pull request change which scanner code or settings are used
- expose a token, registry credential or private report
- let an unapproved scanner version or download be used

A vulnerability found **by** ContainerScan in your own image is not a vulnerability in ContainerScan. Fix it in your image, as described in [when your build is blocked](docs/reporting.md#when-your-build-is-blocked).

## Keeping reports private

Keep credentials, private registry details and reports from private images out of issues, pull requests and disclosure reports. Use a public or synthetic image to show the problem instead.
