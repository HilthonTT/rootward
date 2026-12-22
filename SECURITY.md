# Security policy

## Supported versions

Security fixes go into the latest release.

## Reporting a vulnerability

Please report vulnerabilities **privately** through
[GitHub security advisories](https://github.com/HilthonTT/rootward/security/advisories/new),
not as public issues.

Include what you can of:

- the affected version and configuration,
- a description of the issue and its impact (cache poisoning, validation bypass, crash, amplification, ...),
- steps or packets to reproduce it.

You can expect an acknowledgement within a few days. Once a fix is available we publish an advisory crediting you, unless you'd rather stay anonymous.

## Scope

Particularly interesting are issues that let an off-path or on-path attacker get forged data accepted, bypass DNSSEC validation, crash the server or exhaust its resources, or use it to amplify traffic.
