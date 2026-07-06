<#
Runnable demo of IAMToolkit against synthetic data — no credentials, no tenant.
Shows each function composing in a pipeline the way an analyst would actually use it.
Run: pwsh ./examples/demo.ps1
#>
Set-StrictMode -Version Latest
Import-Module "$PSScriptRoot/../IAMToolkit/IAMToolkit.psd1" -Force

Write-Host "=== IAMToolkit demo ===`n"

# 1. Stale accounts from a directory export
Write-Host "-- Get-IAMStaleAccount (directory with 3 accounts) --"
$dir = @(
    [pscustomobject]@{ UserPrincipalName = 'active@bayline.example'; AccountEnabled = 'true'; LastSignInDateTime = '2026-06-25' },
    [pscustomobject]@{ UserPrincipalName = 'stale@bayline.example';  AccountEnabled = 'true'; LastSignInDateTime = '2026-01-10' },
    [pscustomobject]@{ UserPrincipalName = 'orphan@bayline.example'; AccountEnabled = 'true'; LastSignInDateTime = '' }
)
$dir | Get-IAMStaleAccount -StaleDays 90 -AsOf ([datetime]'2026-07-01') |
    Format-Table -AutoSize

# 2. SoD violations
Write-Host "-- Test-IAMSoDViolation --"
$pairs = @(@{ Name = 'AP vendor fraud'; A = 'NETSUITE_AP_CLERK'; B = 'NETSUITE_AP_APPROVER' })
$users = @(
    [pscustomobject]@{ UserPrincipalName = 'clean@bayline.example'; Entitlements = @('NETSUITE_AP_CLERK') },
    [pscustomobject]@{ UserPrincipalName = 'toxic@bayline.example'; Entitlements = @('NETSUITE_AP_CLERK', 'NETSUITE_AP_APPROVER') }
)
Test-IAMSoDViolation -UserEntitlement $users -ToxicPair $pairs | Format-Table -AutoSize

# 3. Standing privilege
Write-Host "-- Get-IAMPrivilegedAssignment --"
@(
    [pscustomobject]@{ UserPrincipalName = 'jit@bayline.example';   Role = 'User Admin';     AssignmentState = 'eligible'; AssignmentType = 'time-bound' },
    [pscustomobject]@{ UserPrincipalName = 'standing@bayline.example'; Role = 'Global Admin'; AssignmentState = 'active';   AssignmentType = 'permanent' }
) | Get-IAMPrivilegedAssignment -BreakGlassUpn 'bg1@bayline.example' | Format-Table -AutoSize

# 4. Group sprawl
Write-Host "-- Get-IAMGroupSprawlReport --"
$groups = @(
    [pscustomobject]@{ Name = 'SG-Empty'; Members = @() },
    [pscustomobject]@{ Name = 'SG-Sales';  Members = @('a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j') },
    [pscustomobject]@{ Name = 'SG-Sales-Old'; Members = @('a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'k') }
)
Get-IAMGroupSprawlReport -Group $groups | Format-Table -AutoSize

# 5. Leaver offboarding (dry-run) against a mock session
Write-Host "-- Invoke-IAMLeaverOffboarding (dry-run, mock session) --"
$mock = [pscustomobject]@{
    DisableUser = { param($u) }; RevokeSessions = { param($u) }
    RemoveGroup = { param($u, $g) }; ReclaimLicenses = { param($u) }
    GetManagedGroups = { param($u) @('SG-AllStaff', 'SG-Finance') }
}
Invoke-IAMLeaverOffboarding -Upn 'leaver@bayline.example' -Session $mock -DryRun |
    ForEach-Object { "[{0}] {1} {2}" -f $_.result, $_.system, $_.action }

Write-Host "`n=== demo complete ==="
