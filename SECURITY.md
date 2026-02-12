# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in SkillGuard, please report it responsibly.

**Do not open a public GitHub issue for security vulnerabilities.**

Instead, please email **security@skillguard.dev** with:

- A description of the vulnerability
- Steps to reproduce the issue
- The potential impact
- Any suggested fixes (optional but appreciated)

You should receive an acknowledgment within 48 hours. We will work with you to understand the issue and coordinate a fix before any public disclosure.

## Scope

The following are in scope for security reports:

- **Analyzer bypasses** — A malicious SKILL.md that evades detection by one or more analyzers
- **False negatives** — Known attack patterns that SkillGuard fails to flag
- **ReDoS or performance attacks** — Crafted input that causes excessive CPU or memory usage in the scanner
- **Web dashboard vulnerabilities** — XSS, injection, authentication bypass, or data exposure in the dashboard API or UI
- **Supply chain risks** — Issues with dependencies that could affect SkillGuard users
- **CLI injection** — Crafted input that causes the CLI to execute unintended commands

The following are out of scope:

- Findings about the test fixtures (they are intentionally malicious for testing purposes)
- Feature requests or non-security bugs (use GitHub Issues for these)
- Vulnerabilities in third-party services (Turso, Vercel, GitHub) unless SkillGuard misuses their APIs

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | Yes       |

## Disclosure Policy

We follow coordinated disclosure:

1. Reporter submits the vulnerability privately
2. We acknowledge receipt within 48 hours
3. We investigate and develop a fix
4. We release the fix and credit the reporter (unless they prefer anonymity)
5. We publish a security advisory on GitHub

We aim to resolve critical vulnerabilities within 7 days and high-severity issues within 30 days.
