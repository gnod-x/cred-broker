# Security Policy

## Supported versions

Security fixes are provided for the latest published minor release. The
`main` branch may contain unreleased changes and is not a supported production
version. Older release tags are retained for reproducibility, but they do not
receive routine security backports unless a release note says otherwise.

| Version | Support |
| --- | --- |
| Latest published `v0.4.x` | Security fixes and release advisories |
| Older tags | Best effort only; upgrade is recommended |
| `main` and local worktrees | Development only |

The project is a single-instance credential broker for personal and small-team
self-hosting. It does not currently provide multi-tenant isolation, RBAC,
high availability, or protection from a host administrator with root,
passwordless sudo, or Docker access. Deployments that require those properties
must add an independent trust boundary around the broker.

## Reporting a vulnerability

Please do not open a public issue for an undisclosed vulnerability. Use the
repository's GitHub **Private vulnerability reporting** or **Security
Advisory** form when it is enabled. Include:

- affected release, commit, or image digest;
- a minimal reproduction or proof of concept;
- the expected and observed security impact;
- any required configuration, provider, or deployment details.

If private reporting is unavailable, contact the repository maintainer through
the private contact address listed in the GitHub repository profile and include
`[security]` in the subject. Do not include real credentials, master keys,
OAuth refresh tokens, mailbox contents, or private repository data. Synthetic
fixtures are preferred.

## Response targets

These are targets rather than a guarantee:

- acknowledgement within 3 business days;
- initial severity and affected-version assessment within 7 business days;
- a mitigation or fix plan for confirmed high-impact issues within 14 business
  days;
- a public advisory after a fix is available and affected users have had a
  reasonable upgrade window.

The maintainer may request coordinated disclosure, extend a date when upstream
providers or dependencies are involved, and publish a workaround before a
complete fix. Credit is given when the reporter wants it and disclosure does
not expose users to additional risk.

## Scope and severity

In scope are the broker source, its official container and systemd installer,
release workflows, credential storage, authentication, authorization, and
provider adapters shipped in this repository. Reports should distinguish a
bug in the broker from a provider policy, a misconfigured deployment, or a
compromised host.

Issues that require an already privileged host administrator, access to the
master key and database, a real upstream account, or prompt injection alone
are deployment or threat-model limitations unless they demonstrate an
additional broker boundary failure.

## Release and dependency fixes

Security updates are released from a tagged commit after the normal isolated
test and container acceptance gates. Advisories identify affected versions,
fixed versions, image digests, migration or rollback constraints, and any
provider-specific action required from operators. Dependency updates are
reviewed and tested before publication; a version number in a configuration
file is not release evidence by itself.
