# iam-analyst-toolkit

The recurring logic from the rest of my portfolio, refactored into one importable,
Pester-tested PowerShell module — because an analyst who ships reusable tooling is worth
more than one who writes the same script twice.

![Status](https://img.shields.io/badge/status-complete-brightgreen)
![PowerShell](https://img.shields.io/badge/PowerShell-7%2B-blue)
![Pester](https://img.shields.io/badge/Pester-19%2F19%20passing-brightgreen)

**Proof:** Pester run + demo in [`evidence/local-runs/`](evidence/local-runs/). Everything
runs credential-free.

## The business problem

Across the other repos I kept writing the same primitives: find stale accounts, check for
SoD violations, flag standing privilege, build access-review packets, spot group sprawl,
emit a consistent audit event, run a leaver. Copy-pasting that logic into each script is
how you get seven slightly-different, individually-buggy implementations. Packaging it as
a module with tests is the difference between "I wrote some scripts" and "I build tooling
my team can rely on" — which is the difference that justifies the top of the pay band.

## What's in the module

Import `IAMToolkit` and you get seven pipeline-friendly, comment-based-helped functions:

| Function | What it does |
|---|---|
| `Get-IAMStaleAccount` | flag enabled accounts unused past N days (incl. never-signed-in) |
| `Test-IAMSoDViolation` | find users holding both sides of a toxic entitlement pair |
| `Get-IAMPrivilegedAssignment` | filter to standing (permanent-active) privileged assignments, break-glass-aware |
| `New-IAMAccessReviewPacket` | build reviewer line items with focus-flagging |
| `Get-IAMGroupSprawlReport` | empty / single-member / near-duplicate group detection (Jaccard overlap) |
| `ConvertTo-IAMAuditEvent` | normalize an action into the canonical JSONL audit shape |
| `Invoke-IAMLeaverOffboarding` | run the leaver sequence against a session (or mock), dry-run aware |

Every function is data-in / objects-out and pipeline-composable, so you build workflows
by chaining them (`Import-Csv dir.csv \| Get-IAMStaleAccount \| Export-Csv stale.csv`)
instead of editing a script. The pure-logic functions take no credentials; the
directory-touching one (`Invoke-IAMLeaverOffboarding`) takes a `-Session` object so it
runs against Graph/Okta in production and against a mock in tests.

## Quality signals

- **`IAMToolkit.psd1`** — a real module manifest: versioned, `FunctionsToExport` pinned
  (no wildcard exports), tagged, PS 7 required.
- **Comment-based help** on every exported function (`Get-Help Get-IAMStaleAccount -Full`).
- **19 Pester tests, all passing** ([`tests/IAMToolkit.Tests.ps1`](tests/IAMToolkit.Tests.ps1))
  covering the pure logic and the leaver flow's dry-run vs apply behavior against a mock
  session — the kind of test you can actually run in CI with no tenant.

## Try it

```
Import-Module ./IAMToolkit/IAMToolkit.psd1
Get-Help Get-IAMStaleAccount -Full          # comment-based help
pwsh ./examples/demo.ps1                      # runs every function on sample data
Invoke-Pester ./tests -Output Detailed        # 19/19 green
```

## Evidence

- [`evidence/local-runs/pester-and-demo.png`](evidence/local-runs/pester-and-demo.png)
  — 19/19 Pester tests passing and the demo exercising every function

## What I learned / what I'd do differently in production

Refactoring seven scripts into one module surfaced how much duplicated-but-subtly-different
logic I'd written — three slightly different "is this account stale" checks, for instance.
Consolidating forced me to pick the *correct* behavior once and test it, which is the real
value of a module: it's not code reuse for its own sake, it's having a single, tested
definition of each rule.

In production this would ship through a proper pipeline: `PSScriptAnalyzer` linting on
every commit, the Pester suite as a required gate, published to an internal PowerShell
repository (or the Gallery) so `Install-Module IAMToolkit` just works, semantic versioning
with a changelog, and the directory-touching functions built on MSAL/Graph SDK with real
token caching rather than the minimal `-Session` abstraction here. I'd also add
`-WhatIf`/`-Confirm` support via `SupportsShouldProcess` on the mutating functions so they
plug into PowerShell's native safety conventions instead of a custom `-DryRun` switch.

## Related concepts

`PowerShell module design` · `Pester testing` · `reusable tooling` · `comment-based help`
· `pipeline composition` · `IAM automation`
