# Security Policy

## Supported versions

The latest release on the default branch (main) receives security fixes. Older tags are not maintained.

## Reporting a vulnerability

Please do not open a public issue for security problems.

1. Use GitHub's private vulnerability reporting: https://github.com/joe-shenouda/Windows-Security-Checks/security/advisories/new
2. Include the affected version or commit, reproduction steps and the impact you expect.
3. You should receive an initial response within a few days. Please allow time for a fix before any public disclosure.

If private reporting is unavailable, open a minimal issue asking for a private channel without including exploit details.

## Scope notes

The script performs read-only checks by default. -Fix only applies explicitly listed remediations and supports -WhatIf. Please report any remediation that changes a setting unexpectedly with -WhatIf output.
