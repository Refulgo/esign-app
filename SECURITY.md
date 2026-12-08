# Security policy

Refulgo eSign opens untrusted PDF files and decides whether their signatures can be trusted. A bug in its PDF parsing, signature validation, cryptography, signing or update checks can therefore affect its users. This policy explains how to report such a bug and what happens next.

## Reporting a vulnerability

**Please report security problems privately. Do not open a public issue, discussion or pull request.**

Use GitHub's private vulnerability reporting: on the repository, open **Security › Report a vulnerability** (<https://github.com/Refulgo/esign-app/security/advisories/new>). Only the maintainers see the report, and we can discuss it, prepare a fix and publish an advisory with you there.

Please include:

- the app's version (Settings › Updates shows it) and your macOS version;
- what an attacker could do, and the steps or a sample file that show it (use throwaway certificates and keys, never real personal documents);
- whether you have told anyone else about it.

## What counts as a vulnerability

For example, but not only:

- a document shown as validly signed although it was changed after signing, or signed with another certificate than the one shown;
- a crafted PDF that crashes or hangs the app, runs code, or reads files the user did not open;
- revocation, timestamp or EU trusted list checks that can be fooled;
- signing that produces something other than what the user saw or chose, or that leaks a password, PIN or key;
- an update installed without the expected checksum and Developer ID signature.

Validation results that differ from other apps without a security impact are ordinary bugs: please open a regular issue for those.

## Supported versions

Only the **latest release** receives security fixes. Fixes are not backported to earlier versions. The app checks for new releases once a day (Settings › Updates), so please keep it up to date.

| Version | Security fixes |
|---|---|
| Latest release | Yes |
| Any earlier release | No: update to the latest |
| Unreleased builds from source | No |

## How reports are handled

Refulgo eSign is maintained by volunteers, and **security fixes are provided on a best-effort basis**. There is no guaranteed response or fix time, and no service level of any kind. Within that limit, we will:

1. acknowledge the report and confirm whether we consider it a vulnerability;
2. keep you informed while we work on a fix;
3. release the fix in a new version, and publish a GitHub security advisory describing the problem, the affected versions and the fixed version;
4. credit you in the advisory and the release notes, unless you prefer not to be named.

We follow coordinated disclosure: please give us a reasonable time to release a fix before you disclose the problem publicly, and we will tell you when we plan to publish. If a fix is not possible, the advisory says so and describes how to protect yourself.

## No warranty

Refulgo eSign is provided "as is", without warranty of any kind, as the [Apache License 2.0](LICENSE) says. Its verification results are a local technical check, not an eIDAS qualified validation service; see [PRIVACY.md](PRIVACY.md) for what the app sends over the network.
