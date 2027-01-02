# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.3.x` | Yes |
| `< 0.3.0` | No |

## Reporting a Vulnerability

Report vulnerabilities privately via [GitHub Security Advisories](https://github.com/GabrielBarberini/weierstrass/security/advisories/new).

Do not open public issues or pull requests for undisclosed vulnerabilities.

Include:
- Affected `weierstrass` version or commit SHA
- Minimal reproduction steps or proof of concept
- Expected security impact and affected boundary
- Optional suggested mitigation or patch

## Response Targets

- Initial acknowledgement within 3 business days
- Triage status and remediation timeline within 7 business days
- Coordinated public disclosure once a patched PyPI release is published

## Scope

This policy covers `src/weierstrass/`, the `wst` CLI, trusted-base verification and gate enforcement, dependency admission, static and symbolic verification contracts, and the CI and release workflows in this repository.
