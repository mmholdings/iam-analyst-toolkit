<#
IAMToolkit.psm1 — reusable IAM analyst functions.

This module packages the recurring logic from the rest of my portfolio into one
importable, tested tool instead of scattered one-off scripts. The pure-logic functions
(the ones that take data in and return findings out) have Pester tests in ../tests and
run with zero credentials; the directory-touching functions take a -Session object so
they work against Graph/Okta in production and against a mock in tests.

Design stance: every function is data-in / objects-out and pipeline-friendly, so an
analyst can compose them (`Get-StaleAccount ... | Where ... | Export-Csv`) rather than
editing a script each time. Comment-based help on every public function.
#>

Set-StrictMode -Version Latest

function Get-IAMStaleAccount {
    <#
    .SYNOPSIS
    Finds enabled accounts with no sign-in in a threshold number of days.
    .DESCRIPTION
    Pure logic: takes directory account objects (as from a Graph export) and returns the
    stale ones. No live calls, so it's unit-testable and runs anywhere.
    .PARAMETER Account
    Account objects with UserPrincipalName, AccountEnabled, LastSignInDateTime.
    .PARAMETER StaleDays
    Days since last sign-in to consider stale (default 90).
    .PARAMETER AsOf
    Reference date (default: today). Lets tests pin a date.
    .EXAMPLE
    Import-Csv directory.csv | Get-IAMStaleAccount -StaleDays 90
    .OUTPUTS
    Account objects annotated with DaysSinceSignIn and StaleReason.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)][psobject]$Account,
        [int]$StaleDays = 90,
        [datetime]$AsOf = (Get-Date)
    )
    process {
        $enabled = "$($Account.AccountEnabled)".ToLower() -eq 'true'
        if (-not $enabled) { return }
        $last = $Account.LastSignInDateTime
        if ([string]::IsNullOrWhiteSpace($last)) {
            [pscustomobject]@{ UserPrincipalName = $Account.UserPrincipalName
                DaysSinceSignIn = [int]::MaxValue; StaleReason = 'never signed in' }
            return
        }
        $days = [int]($AsOf - [datetime]$last).TotalDays
        if ($days -gt $StaleDays) {
            [pscustomobject]@{ UserPrincipalName = $Account.UserPrincipalName
                DaysSinceSignIn = $days; StaleReason = "no sign-in in $days days" }
        }
    }
}

function Test-IAMSoDViolation {
    <#
    .SYNOPSIS
    Finds users holding both sides of a toxic Segregation-of-Duties pair.
    .DESCRIPTION
    Pure logic. Given per-user entitlement sets and a list of toxic pairs, returns every
    violation. This is the reusable core of my rbac-role-engineering SoD analysis.
    .PARAMETER UserEntitlement
    Objects with UserPrincipalName and Entitlements (array of entitlement ids/names).
    .PARAMETER ToxicPair
    Array of pairs, each a hashtable @{ Name=..; A=..; B=.. } where A and B are
    entitlement identifiers that must not coexist.
    .EXAMPLE
    $pairs = @(@{Name='AP fraud'; A='AP_CREATE'; B='AP_APPROVE'})
    $users | Test-IAMSoDViolation -ToxicPair $pairs
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][psobject[]]$UserEntitlement,
        [Parameter(Mandatory)][hashtable[]]$ToxicPair
    )
    foreach ($u in $UserEntitlement) {
        $held = @($u.Entitlements)
        foreach ($p in $ToxicPair) {
            if (($held -contains $p.A) -and ($held -contains $p.B)) {
                [pscustomobject]@{
                    UserPrincipalName = $u.UserPrincipalName
                    Rule = $p.Name; Holds = @($p.A, $p.B)
                }
            }
        }
    }
}

function Get-IAMPrivilegedAssignment {
    <#
    .SYNOPSIS
    Filters privileged role assignments to the standing (permanent-active) ones.
    .DESCRIPTION
    Pure logic core of the privileged-access-jit audit: given assignment objects, returns
    those that are active + permanent (i.e. standing privilege), excluding break-glass.
    .PARAMETER Assignment
    Objects with UserPrincipalName, Role, AssignmentState (eligible|active),
    AssignmentType (permanent|time-bound).
    .PARAMETER BreakGlassUpn
    UPNs exempt from the standing-privilege finding.
    .EXAMPLE
    $assignments | Get-IAMPrivilegedAssignment -BreakGlassUpn 'bg1@x','bg2@x'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)][psobject]$Assignment,
        [string[]]$BreakGlassUpn = @()
    )
    process {
        if ($Assignment.AssignmentState -eq 'active' -and
            $Assignment.AssignmentType -eq 'permanent' -and
            $Assignment.UserPrincipalName -notin $BreakGlassUpn) {
            [pscustomobject]@{
                UserPrincipalName = $Assignment.UserPrincipalName
                Role = $Assignment.Role
                Finding = 'standing privilege (permanent active)'
            }
        }
    }
}

function New-IAMAccessReviewPacket {
    <#
    .SYNOPSIS
    Builds per-reviewer access-review line items from assignment data.
    .DESCRIPTION
    Groups entitlement assignments by reviewer (manager) and flags focus items
    (high/critical risk, dormant, or legacy grants). Reusable core of the
    access-certification-workflow generator.
    .PARAMETER Assignment
    Objects with UserPrincipalName, ReviewerUpn, EntitlementName, RiskLevel,
    LastUsedDays, AssignmentType.
    .EXAMPLE
    $assignments | New-IAMAccessReviewPacket | Group-Object ReviewerUpn
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory, ValueFromPipeline)][psobject]$Assignment)
    process {
        $risk = "$($Assignment.RiskLevel)".ToLower()
        $dormant = ($null -eq $Assignment.LastUsedDays) -or ([int]$Assignment.LastUsedDays -gt 90)
        $legacy = $Assignment.AssignmentType -eq 'direct-legacy'
        $focus = ($risk -in 'high', 'critical') -or $dormant -or $legacy
        [pscustomobject]@{
            ReviewerUpn = $Assignment.ReviewerUpn
            UserPrincipalName = $Assignment.UserPrincipalName
            EntitlementName = $Assignment.EntitlementName
            RiskLevel = $Assignment.RiskLevel
            FocusReview = [bool]$focus
            Decision = ''
        }
    }
}

function Get-IAMGroupSprawlReport {
    <#
    .SYNOPSIS
    Surfaces group-hygiene problems: empty groups, near-duplicate groups, and one-member groups.
    .DESCRIPTION
    Pure logic. Given group objects with Name and Members, reports groups that are empty
    (candidates for removal), single-member (candidates for direct assignment), or whose
    membership overlaps another group above a threshold (consolidation candidates).
    .PARAMETER Group
    Objects with Name and Members (array of member identifiers).
    .PARAMETER OverlapThreshold
    Jaccard overlap above which two groups are flagged as near-duplicates (default 0.9).
    .EXAMPLE
    $groups | Get-IAMGroupSprawlReport
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][psobject[]]$Group,
        [double]$OverlapThreshold = 0.9
    )
    foreach ($g in $Group) {
        $m = @($g.Members)
        if ($m.Count -eq 0) {
            [pscustomobject]@{ Group = $g.Name; Issue = 'empty'; Detail = 'no members - removal candidate' }
        }
        elseif ($m.Count -eq 1) {
            [pscustomobject]@{ Group = $g.Name; Issue = 'single-member'; Detail = 'consider direct assignment' }
        }
    }
    # near-duplicate detection (Jaccard on member sets)
    for ($i = 0; $i -lt $Group.Count; $i++) {
        for ($j = $i + 1; $j -lt $Group.Count; $j++) {
            $a = [System.Collections.Generic.HashSet[string]]@($Group[$i].Members)
            $b = [System.Collections.Generic.HashSet[string]]@($Group[$j].Members)
            if ($a.Count -eq 0 -or $b.Count -eq 0) { continue }
            $inter = [System.Collections.Generic.HashSet[string]]$a
            $inter.IntersectWith($b)
            $union = [System.Collections.Generic.HashSet[string]]$a
            $union.UnionWith($b)
            $jaccard = $inter.Count / $union.Count
            if ($jaccard -ge $OverlapThreshold) {
                [pscustomobject]@{ Group = "$($Group[$i].Name) ~ $($Group[$j].Name)"
                    Issue = 'near-duplicate'
                    Detail = "$([math]::Round($jaccard*100))% member overlap - consolidation candidate" }
            }
        }
    }
}

function ConvertTo-IAMAuditEvent {
    <#
    .SYNOPSIS
    Normalizes an action into a structured JSONL-ready audit event.
    .DESCRIPTION
    The shared audit-event shape used across the portfolio: timestamped, with system,
    action, target, result, and detail. Returns an ordered hashtable; pipe to
    ConvertTo-Json -Compress for a JSONL line.
    .EXAMPLE
    ConvertTo-IAMAuditEvent -System entra -Action user.disable -Target x@y -Result ok |
        ConvertTo-Json -Compress
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('engine','entra','okta')][string]$System,
        [Parameter(Mandatory)][string]$Action,
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][ValidateSet('planned','ok','skipped','error')][string]$Result,
        [hashtable]$Detail = @{}
    )
    [ordered]@{
        ts = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssK')
        system = $System; action = $Action; target = $Target
        result = $Result; detail = $Detail
    }
}

function Invoke-IAMLeaverOffboarding {
    <#
    .SYNOPSIS
    Runs the leaver offboarding sequence against a directory session (or mock), returning
    the ordered audit events.
    .DESCRIPTION
    Wraps the leaver playbook - disable, revoke sessions, strip managed groups, reclaim
    licenses - as a reusable function. Takes a -Session with scriptblock members so it
    works against Graph/Okta in production and a mock in tests. Honors -DryRun.
    .PARAMETER Upn
    The leaver's UPN.
    .PARAMETER Session
    Object exposing DisableUser, RevokeSessions, RemoveGroup, ReclaimLicenses, and
    GetManagedGroups scriptblocks.
    .PARAMETER DryRun
    Plan only; do not call the session's mutating members.
    .EXAMPLE
    Invoke-IAMLeaverOffboarding -Upn x@y -Session $mock -DryRun
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Upn,
        [Parameter(Mandatory)][psobject]$Session,
        [switch]$DryRun
    )
    $events = [System.Collections.Generic.List[object]]::new()
    $do = {
        param($system, $action, $block)
        if ($DryRun) { $events.Add((ConvertTo-IAMAuditEvent -System $system -Action $action -Target $Upn -Result planned)) }
        else {
            try { & $block | Out-Null
                $events.Add((ConvertTo-IAMAuditEvent -System $system -Action $action -Target $Upn -Result ok)) }
            catch { $events.Add((ConvertTo-IAMAuditEvent -System $system -Action $action -Target $Upn -Result error -Detail @{ error = $_.Exception.Message })) }
        }
    }
    & $do 'entra' 'user.disable' { $Session.DisableUser.Invoke($Upn) }
    & $do 'entra' 'sessions.revoke' { $Session.RevokeSessions.Invoke($Upn) }
    foreach ($g in @($Session.GetManagedGroups.Invoke($Upn))) {
        & $do 'entra' 'group.member.remove' { $Session.RemoveGroup.Invoke($Upn, $g) }
    }
    & $do 'entra' 'licenses.reclaim' { $Session.ReclaimLicenses.Invoke($Upn) }
    return $events
}

Export-ModuleMember -Function Get-IAMStaleAccount, Test-IAMSoDViolation,
    Get-IAMPrivilegedAssignment, New-IAMAccessReviewPacket, Get-IAMGroupSprawlReport,
    ConvertTo-IAMAuditEvent, Invoke-IAMLeaverOffboarding
