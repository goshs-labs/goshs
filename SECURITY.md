# Security Policy

## Read this before you report anything

goshs is an **offensive security tool**. It is a deliberately permissive,
short-lived rogue server that a pentester or CTF player starts on demand, on a
network they control, for the duration of an engagement. It serves files to
anyone, accepts uploads from anyone, captures credentials, catches reverse
shells and executes commands **by design**. It is not a hardened production
service and it is not meant to face an untrusted network unattended.

Because of that, the scope of this policy is **intentionally narrow and fixed**.
It is defined by *outcome*, not by severity scores, so there is nothing to
negotiate: a report is either one of the outcomes listed under
[In scope](#in-scope) or it is out of scope.

## In scope

A report is in scope **only if all of the following are true**:

1. It reproduces on the **latest release** (`goshs -v`), built unmodified.
2. The attacker is a **remote network client with no credentials** and no
   access to the host, the operator, or the operator's terminal.
3. It requires **no action, mistake or unusual choice by the operator** (see
   [Operator responsibility](#operator-responsibility)).
4. It results in **one of exactly these outcomes**:
   - **Remote code execution** on the host running goshs, *other than* through
     a feature that exists to run code (`-c` command mode, the catcher, payload
     delivery, served files executed by a client, …).
   - **Reading or writing files outside the served webroot** (escaping the
     directory goshs was told to serve).
   - **Bypassing global authentication** (`-b` user:password or `-ca` client
     certificates) on a protocol that enforces it, i.e. getting the access an
     authenticated user has without knowing the credentials.

That is the complete list. If your finding does not produce one of these three
outcomes, it is out of scope, regardless of the CVSS score you assign it.

## Out of scope

The following are **not** security vulnerabilities in goshs and will be closed
without a CVE, without credit and without further discussion. This list is
illustrative, not exhaustive; the [In scope](#in-scope) section is what counts.

- **Denial of service** of any kind: crashes, panics, resource or memory
  exhaustion, slow requests, CPU-heavy inputs, connection floods, filling the
  disk with uploads. goshs is a temporary tool; the operator restarts it.
- **Anything that only works because goshs runs without global auth (`-b`).**
  Without `-b`, goshs is an open server by design. Everything it exposes
  (files, uploads, the web UI, the websocket feed, the collaborator, chat,
  captured events) is meant to be reachable by anyone who can reach the port.
- **Per-folder `.goshs` ACLs, block lists and hiding.** These are convenience
  and hygiene features for organising what is shown, not a security boundary.
  Bypasses of `.goshs` auth/block rules, including on secondary routes or
  protocols, are ordinary bugs (see below).
- **Mode flags and hygiene features**: `--read-only`, `--upload-only`,
  `--no-delete`, `--invisible`, `--silent`, the IP whitelist (`-ipw`), the
  brute-force lockout, share links/tokens, mDNS, the tunnel. Same as above:
  ordinary bugs, not vulnerabilities.
- **Operator error and misconfiguration**: weak, empty or reused passwords,
  serving a directory that contains secrets, keys or configuration, running
  goshs as root, exposing it to the internet, choosing flags that contradict
  each other, ignoring a documented warning.
- **Behaviour that is documented**, including documented limitations and
  warnings in the [documentation](https://docs.goshs.de).
- **The intended capabilities of the tool**: credential and hash capture,
  rogue SMB/LDAP/DNS/SMTP behaviour, the reverse-shell catcher, command
  execution, payload generation, serving attacker-controlled content
  (including HTML/JS/SVG) to clients.
- Issues in the web UI that require a **victim user to take an action** (click
  a link, open a file, paste something), self-XSS, clickjacking, missing
  headers, CSRF on an unauthenticated server.
- Issues that need **local access** to the host, another user on the host, a
  malicious proxy you control, or a modified build.
- Findings from scanners, linters or dependency checkers without a working
  exploit against goshs itself (e.g. "dependency X has CVE Y").
- TLS configuration, self-signed certificates, plaintext protocols (FTP, TFTP,
  SMTP, HTTP without `-s`).

## Ordinary bugs go to public issues

If you found an out-of-scope problem that you think is still worth fixing (for
example a `.goshs` rule that does not apply on some protocol, or a crash),
please open a normal **public issue** or a pull request:

- **https://github.com/goshs-labs/goshs/issues**

These are welcome and will be fixed like any other bug. They do **not** get a
security advisory or a CVE.

## Operator responsibility

The operator decides what to serve, which protocols to enable, whether to set
authentication, and who can reach the ports. goshs does what it is told. A
finding whose precondition is "the operator configured goshs in a way that
exposes X" is a finding about the operator's configuration, not about goshs.

## Reporting an in-scope vulnerability

Report privately through GitHub's private vulnerability reporting:

- **https://github.com/goshs-labs/goshs/security/advisories/new**

A report must contain:

- the goshs version (`goshs -v`) and OS/architecture,
- the **exact command line** goshs was started with,
- a **minimal, working proof of concept** (requests or a script) that you ran
  yourself against the latest release, and its output,
- which of the three in-scope outcomes it achieves.

Reports that are missing any of these are closed.

## AI-generated reports

You may use any tools you like, but you are responsible for what you submit.
Reports that are machine-generated without a working, self-verified proof of
concept, that describe code paths "by static inference", that pad a minor bug
with an inflated CVSS score, or that are clearly mass-submitted in pursuit of
CVE identifiers are closed without a response. Repeated submissions of this
kind lead to the reporter being blocked from the repository.

## How decisions are made

- The maintainer decides whether a report is in scope. **That decision is
  final.** Closed reports are not reopened, re-argued or re-scored.
- The CVSS vector supplied by a reporter is not used. Severity is assigned by
  the maintainer, if at all.
- CVEs are requested **only** for in-scope vulnerabilities. Out-of-scope
  reports do not get a CVE, even if the underlying bug is later fixed.
- There is no bug bounty.

goshs is maintained by one person in their spare time. Please respect that.

## Supported versions

goshs is a rolling release. Only the **most recent release** is supported.

## Disclosure for in-scope reports

Valid in-scope reports are acknowledged, fixed in the next release and
published as a
[GitHub Security Advisory](https://github.com/goshs-labs/goshs/security/advisories)
crediting the reporter (unless anonymity is requested). Please do not disclose
details publicly before the fix has shipped.
