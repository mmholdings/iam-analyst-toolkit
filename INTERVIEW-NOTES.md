# Interview Defense Notes — iam-analyst-toolkit

## The 30-second pitch
I noticed I was rewriting the same primitives across my IAM projects — stale-account
checks, SoD detection, standing-privilege filtering, leaver offboarding. So I refactored
them into one PowerShell module with a manifest, comment-based help, and 19 Pester tests.
It's the "I build reusable, tested tooling, not one-off scripts" signal.

## Q1. Why a module instead of scripts?
One tested definition of each rule instead of seven slightly-different copies. When I
consolidated, I found I'd written three different "is this account stale" checks with
subtly different edge-case handling. A module forces you to pick the correct behavior
once and test it. It's also composable — every function is data-in/objects-out and
pipeline-friendly, so analysts build workflows by chaining rather than editing scripts.

## Q2. How did you make the directory functions testable without a tenant?
Dependency injection. The pure-logic functions (stale, SoD, privilege, sprawl) take plain
objects and need no credentials, so they test directly. The one that mutates a directory,
`Invoke-IAMLeaverOffboarding`, takes a `-Session` object exposing scriptblock members
(DisableUser, RevokeSessions, etc.). In production that session wraps Graph/Okta; in tests
it's a mock that records calls into a list. So I can assert "dry-run made zero calls" and
"apply called disable, revoke, group-remove, license-reclaim in order" — no tenant needed.

## Q3. What's in a good module manifest?
`.psd1` with a pinned `ModuleVersion`, an explicit `FunctionsToExport` list (never `*` —
wildcard exports leak internal helpers and slow module load), `PowerShellVersion`
requirement, GUID, author, and tags. Mine exports exactly the seven public functions and
nothing else.

## Q4. How do you test PowerShell?
Pester. `Describe`/`Context`/`It` blocks, `Should` assertions. One gotcha I hit and fixed:
in Pester 5, variables have to be set in `BeforeAll`, not the `Describe` body, or they're
`$null` inside `It` blocks — the scoping changed from Pester 4. My suite covers happy
paths, negatives (does NOT flag the clean case), edge cases (never-signed-in, break-glass
exemption), and the parameter validation (the audit-event result enum rejects bad input).

## Q5. Walk me through one function's design.
`Get-IAMStaleAccount`: takes account objects from the pipeline, skips disabled ones
(they're not a live risk), returns never-signed-in as maximally stale, and otherwise
computes days since last sign-in against a `-AsOf` date that defaults to today but is
injectable so tests can pin a date. Data-in, annotated-objects-out, so you can pipe it
straight to `Where-Object` or `Export-Csv`. That injectable `-AsOf` is the small design
choice that makes it deterministically testable.

## Q6. What would you add for production?
`SupportsShouldProcess` so the mutating functions use PowerShell's native `-WhatIf`/
`-Confirm` instead of my custom `-DryRun`. PSScriptAnalyzer linting and the Pester suite as
CI gates. Publish to an internal PS repository so `Install-Module IAMToolkit` works.
Semantic versioning + changelog. And build the real session on MSAL/Graph SDK with token
caching rather than the minimal abstraction here.

## Rapid-fire
- 7 exported functions, 19 Pester tests, all green.
- Pure-logic functions are credential-free; the mutating one uses an injected -Session.
- Manifest exports a pinned list, never a wildcard.
- Pester 5: shared setup goes in BeforeAll, not the Describe body.
- Composable = data-in / objects-out / pipeline-friendly.
