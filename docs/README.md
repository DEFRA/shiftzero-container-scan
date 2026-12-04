# ContainerScan documentation

The root [README](../README.md) is the quickest way to understand and try ContainerScan. Use this page to find the detailed guide for your role.

## Delivery teams

1. Start with [pipeline setup](pipeline-setup.md).
2. Use [reporting](reporting.md) to understand the workbook, CSV and pipeline decision.
3. Read [release policy](release-policy.md) before enabling a deployment gate.
4. Use [proactive CI](proactive-ci.md) when adding pull request reporting or scheduled rescans.

## ContainerScan maintainers

1. Read the [architecture](architecture.md) before changing scanner adapters, finding identity or report generation.
2. Follow the [maintenance guide](maintenance.md) for roles, scanner updates, releases and incidents.
3. Review the [threat model](threat-model.md) when a trust boundary, data source or destination changes.
4. Use the [CLI reference](cli-reference.md) for local validation and recovery behaviour.
5. Use [archive parity](archive-parity.md) when comparing ContainerScan with an existing Grype and Trivy workflow.

## Document catalogue

| Document | Purpose | Main audience | Review when |
| --- | --- | --- | --- |
| [Architecture](architecture.md) | System context, entry points, scan and decision flows, package identity and report generation | Maintainers and security reviewers | A scanner, data source or processing stage changes |
| [Archive parity](archive-parity.md) | Evidence from comparison with the Defra reference workflow | Maintainers and adoption reviewers | Scanner settings or comparison fixtures change |
| [CLI reference](cli-reference.md) | Local setup, input rules, configuration and recovery | Developers and maintainers | A command option or local requirement changes |
| [Maintenance](maintenance.md) | Roles, scanner updates, releases, incident response and repository setup | Maintainers | The update, release or support process changes |
| [Maintainer onboarding](maintainer-onboarding.md) | A first-week route through the code, local runs and where to change what | New maintainers | Files move or the local commands change |
| [Pipeline setup](pipeline-setup.md) | GitHub Actions, Azure DevOps, ownership and rollout | Delivery teams | An input, output, supported platform or release process changes |
| [Proactive CI](proactive-ci.md) | Pull request feedback, scheduled rescans and fix verification | Delivery teams | Proactive workflow behaviour changes |
| [Release policy](release-policy.md) | Baselines, policy decisions, approvals and release gates | Release owners and security reviewers | A policy rule or approval path changes |
| [Reporting](reporting.md) | Workbook sheets, CSV fields, artifacts and developer actions | Developers and security reviewers | Report structure or decision evidence changes |
| [Design decisions](decisions.md) | Why the main design choices were made and what else was considered | Architects and maintainers | A design decision changes |
| [Data protection](data-protection.md) | What data ContainerScan handles, what leaves the runner and how long reports are kept | Data protection and security teams | A new outside service or report is added |
| [Glossary](glossary.md) | Terms and abbreviations used in the documentation and reports | Everyone | A new term is introduced |
| [Threat model](threat-model.md) | Assets, trust boundaries, threats, controls and residual risk | Security reviewers and maintainers | Architecture, credentials or external services change |

## Documentation rules

- Keep the root README short and useful for a first visit.
- Put detailed operating instructions in the relevant guide and link to them instead of copying them.
- Describe current behaviour. Mark planned work clearly and do not present it as available.
- Keep examples ready to copy. Pin third party GitHub Actions to an approved commit SHA.
- Update documentation in the same pull request as the code or workflow change.
- Do not include credentials, private registry names, private image details, generated reports or local machine paths.
- Use exact product, input, output and decision names from the code.

Documentation changes follow the same review and branch controls as code changes.
