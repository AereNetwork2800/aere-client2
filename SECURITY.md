# Security policy

## Reporting a vulnerability

Report privately to **security@aere.network**. Do not open a public issue for a security problem.

- We aim to acknowledge within **72 hours**.
- We will tell you whether we consider the report in scope, and why, within **7 days**.
- We will not pursue legal action against good-faith research conducted under this policy.
- Public credit on [AUDITS.md](https://aere.network/AUDITS.md) unless you ask to stay anonymous.

The canonical, always-current policy is <https://aere.network/security>, and the machine-readable
pointer is <https://aere.network/.well-known/security.txt>.

## This repository

The AERE Network additions to the second execution client of chain 2800 (a fork of Nethermind, run by validator 10). A defect that would let a block, a consensus message or a transaction be judged differently than by the first client, or let a remote peer crash or stall the node, is in scope.

## What we will tell you honestly

- **There has been no third-party security audit of this project.** See
  [AUDITS.md](https://aere.network/AUDITS.md). Everything verified so far is us checking ourselves,
  which is weaker, and we do not describe it as an audit.
- **All validators of chain 2800 are operated by the Foundation.** A report pointing at the
  consequences of that fact is in scope and welcome.
