# Data protection

This page is for data protection, information assurance and security teams. It describes what data ContainerScan handles, where it goes and how long it is kept.

## Personal data

ContainerScan is designed to work with software package data, not personal data. It reads container images and public vulnerability data, and writes reports about software packages.

Some of the data it handles can still identify people:

- the owner name a team sets for alerts, which may be a person or a team handle
- image names, labels and package metadata, which hold whatever the team put in them
- the alert webhook address, if it routes to a personal channel
- GitHub’s record of who approved a release in the review environment, kept by GitHub with the run

Teams should use team names rather than personal names as owners, and keep personal data out of image names and labels.

## What leaves the runner

| Destination | What is sent | When |
| --- | --- | --- |
| GitHub, PyPI and the scanner database hosts | Download requests only. No image or report data | Every scan |
| Your container registry | A request for the image being scanned | Scans of images in a registry |
| `services.nvd.nist.gov` | The identifier of each advisory found, such as `CVE-2026-12345`, and the team’s API key if one is set | Command line and release gate, unless `--disable-nvd` is set |
| `api.osv.dev` | The identifier of each advisory found | Only with `--enable-osv` |
| `security-tracker.debian.org`, `curl.se` | Download requests for the public advisory feeds | Unless `--skip-vendor-review` is set |
| The team’s alert webhook | The number of new findings by severity, the owning team’s name and a link to the run | Scheduled rescans with an alert webhook set |

Advisory identifiers are public. No image contents, package lists, image names or reports are sent to any outside service.

## Where reports are kept

Reports are written to the runner and uploaded as build artifacts by the team’s pipeline.

| Report | Kept for |
| --- | --- |
| Build and pull request scan reports in the examples | 14 days |
| Scanner update evidence in this repository | 90 days, the longest GitHub allows |
| Release baselines and approval evidence | As long as the team’s own audit requirements need |

Reports from private images describe the software in a team’s service and can help an attacker. Keep them in approved artifact or evidence stores only. Do not commit them or attach them to public issues. See [safe output handling](reporting.md#safe-output-handling).

## Data protection impact assessment

Whether a data protection impact assessment is needed is decided through Defra’s data protection process, not by this guide. Give your data protection contact this page as a description of what ContainerScan handles.
