# Security Policy

## Supported Versions

Security patches are applied to the latest `main` branch and the most recent minor release tag.

| Version | Supported |
| ------- | --------- |
| Latest release / `main` | Yes |
| Older tags | No (please upgrade to the latest release) |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Instead, report vulnerabilities privately via **GitHub Security Advisories** at [github.com/roe-ai/bisect-oss/security/advisories/new](https://github.com/roe-ai/bisect-oss/security/advisories/new) (`Security` → `Advisories` → `Report a vulnerability`). This applies both to the open-source code and to the free hosted app at [https://bisect.roe-ai.com](https://bisect.roe-ai.com):

- Include a clear description of the vulnerability, affected component(s), and impact.
- Provide minimal reproduction steps or a proof-of-concept.
- Share any suggested mitigation or patch if you have one.

### Response Expectations

- **Acknowledgement:** Within 2 business days.
- **Triage & Assessment:** Within 5 business days.
- **Remediation & Coordinated Disclosure:** We will work with you to verify a fix, release patched container images and tags, and credit your report (unless you prefer to remain anonymous).

## Security Hardening in Self-Hosted Deployments

- Keep `.env` restricted to `chmod 600` and never commit API keys, encryption keys, or GitHub App private keys to source control.
- Rotate `BISECT_ENCRYPTION_KEYS` by prepending a new 32-byte URL-safe base64 key (comma-separated) so new writes use the primary key while existing ciphertexts remain decryptable during rotation.
- Always run Bisect behind HTTPS (`deploy/Caddyfile.byovm` provisions automatic TLS via Let's Encrypt) with `BISECT_REQUIRE_AUTH=true` and `BISECT_COOKIE_SECURE=true`.
- Keep `/internal/*` blocked from external ingress; only container-to-container traffic inside the private Docker network should reach internal validation or dispatch endpoints.
- Treat PR diffs, commit messages, repository rules, and Knowledge Base documents as untrusted input.
