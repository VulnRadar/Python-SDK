# Security

## Reporting a vulnerability

Email **security@vulnradar.dev**. Please do not open a public issue for a security
problem. Include the version, what happens and how to reproduce it, and leave real
API keys, passwords and personal data out of the report. Reports go to VulnRadar, which
is operated by WSLATL LLC.

Problems in the VulnRadar service itself are covered by the
[platform's security policy](https://github.com/VulnRadar/vulnradar.dev/blob/main/SECURITY.md).

## Supported versions

Fixes go into the newest release. Releases before 3.0.0 call API versions that no
longer exist and are not fixed.

## If your API key may have leaked

Revoke it under Settings, API Keys, and create a new one. Version 0.1.0 of this
package printed API responses to the console, so check old logs if you used it.
