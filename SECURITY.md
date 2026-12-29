# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x   | Yes       |

## Reporting a vulnerability

Please report suspected vulnerabilities privately via
[GitHub Security Advisories](https://github.com/fabiljayson/adsb-spoofwatch/security/advisories/new)
or by opening a private discussion. Do not file public issues for security
problems. You can expect an acknowledgement within a few days.

## Scope and known limitations

SpoofWatch **reads** recordings and **writes** synthetic frames to files; it
never transmits radio. Its threat model and documented limitations — including
the slow-ghost evasion gap — are described in
[docs/security.md](docs/security.md).

The project has no runtime secrets. Configuration is limited to
`spoofwatch.toml` and the environment variables listed in
[docs/Deployment.md](docs/Deployment.md).
