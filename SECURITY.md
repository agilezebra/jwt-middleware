# Security Policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately via
[GitHub private vulnerability reporting](https://github.com/agilezebra/jwt-middleware/security/advisories/new)
rather than opening a public issue. You will receive an
acknowledgement within 48 hours and a substantive response
within 7 days.

Please include the plugin version, your Traefik version, a
minimal middleware configuration that reproduces the issue,
and, where relevant, an example token (plus any public key or a disposable secret if needed to reproduce).

## Supported versions

Only the latest release receives security fixes.

## Scope

In scope: anything that allows a request to pass validation
when it should not (signature bypass, algorithm confusion,
claim-matching logic errors, header spoofing via headerMap),
or that leaks key material.

Out of scope: vulnerabilities in Traefik itself, in Yaegi, or
in issuer/IdP configuration; denial of service against issuer
JWKS endpoints; findings requiring a compromised issuer.

Credit is given in the published advisory and release notes
unless you prefer otherwise.
