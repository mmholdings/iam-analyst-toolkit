<#
Pester tests for IAMToolkit. Covers the pure-logic functions (no credentials) plus the
leaver offboarding against a mock session. Run: Invoke-Pester ./tests
#>
BeforeAll {
    Import-Module "$PSScriptRoot/../IAMToolkit/IAMToolkit.psd1" -Force
}

Describe 'Get-IAMStaleAccount' {
    BeforeAll { $asOf = [datetime]'2026-07-01' }

    It 'flags an enabled account past the stale threshold' {
        $acct = [pscustomobject]@{ UserPrincipalName = 'a@x'; AccountEnabled = 'true'
            LastSignInDateTime = '2026-01-01' }
        $r = $acct | Get-IAMStaleAccount -StaleDays 90 -AsOf $asOf
        $r.UserPrincipalName | Should -Be 'a@x'
        $r.DaysSinceSignIn | Should -BeGreaterThan 90
    }
    It 'does NOT flag a recently active account' {
        $acct = [pscustomobject]@{ UserPrincipalName = 'b@x'; AccountEnabled = 'true'
            LastSignInDateTime = '2026-06-20' }
        ($acct | Get-IAMStaleAccount -StaleDays 90 -AsOf $asOf) | Should -BeNullOrEmpty
    }
    It 'ignores disabled accounts' {
        $acct = [pscustomobject]@{ UserPrincipalName = 'c@x'; AccountEnabled = 'false'
            LastSignInDateTime = '2020-01-01' }
        ($acct | Get-IAMStaleAccount -AsOf $asOf) | Should -BeNullOrEmpty
    }
    It 'flags never-signed-in enabled accounts as maximally stale' {
        $acct = [pscustomobject]@{ UserPrincipalName = 'd@x'; AccountEnabled = 'true'
            LastSignInDateTime = '' }
        $r = $acct | Get-IAMStaleAccount -AsOf $asOf
        $r.StaleReason | Should -Be 'never signed in'
    }
}

Describe 'Test-IAMSoDViolation' {
    BeforeAll {
        $pairs = @(
            @{ Name = 'AP fraud'; A = 'AP_CREATE'; B = 'AP_APPROVE' },
            @{ Name = 'Deploy bypass'; A = 'DEPLOY'; B = 'CHANGE_APPROVE' }
        )
    }
    It 'finds a user holding both sides of a toxic pair' {
        $users = @([pscustomobject]@{ UserPrincipalName = 'u1@x'; Entitlements = @('AP_CREATE', 'AP_APPROVE', 'READ') })
        $v = Test-IAMSoDViolation -UserEntitlement $users -ToxicPair $pairs
        $v.Count | Should -Be 1
        $v[0].Rule | Should -Be 'AP fraud'
    }
    It 'does not flag a user holding only one side' {
        $users = @([pscustomobject]@{ UserPrincipalName = 'u2@x'; Entitlements = @('AP_CREATE', 'READ') })
        Test-IAMSoDViolation -UserEntitlement $users -ToxicPair $pairs | Should -BeNullOrEmpty
    }
    It 'detects multiple distinct violations for one user' {
        $users = @([pscustomobject]@{ UserPrincipalName = 'u3@x'
                Entitlements = @('AP_CREATE', 'AP_APPROVE', 'DEPLOY', 'CHANGE_APPROVE') })
        (Test-IAMSoDViolation -UserEntitlement $users -ToxicPair $pairs).Count | Should -Be 2
    }
}

Describe 'Get-IAMPrivilegedAssignment' {
    It 'flags permanent-active standing privilege' {
        $a = [pscustomobject]@{ UserPrincipalName = 'admin@x'; Role = 'Global Admin'
            AssignmentState = 'active'; AssignmentType = 'permanent' }
        ($a | Get-IAMPrivilegedAssignment).Finding | Should -Match 'standing privilege'
    }
    It 'does not flag eligible (JIT) assignments' {
        $a = [pscustomobject]@{ UserPrincipalName = 'admin@x'; Role = 'Global Admin'
            AssignmentState = 'eligible'; AssignmentType = 'time-bound' }
        ($a | Get-IAMPrivilegedAssignment) | Should -BeNullOrEmpty
    }
    It 'exempts break-glass accounts' {
        $a = [pscustomobject]@{ UserPrincipalName = 'bg1@x'; Role = 'Global Admin'
            AssignmentState = 'active'; AssignmentType = 'permanent' }
        ($a | Get-IAMPrivilegedAssignment -BreakGlassUpn 'bg1@x') | Should -BeNullOrEmpty
    }
}

Describe 'New-IAMAccessReviewPacket' {
    It 'marks a high-risk grant as a focus item' {
        $a = [pscustomobject]@{ ReviewerUpn = 'm@x'; UserPrincipalName = 'u@x'
            EntitlementName = 'ADMIN'; RiskLevel = 'critical'; LastUsedDays = 3; AssignmentType = 'role-based' }
        ($a | New-IAMAccessReviewPacket).FocusReview | Should -BeTrue
    }
    It 'marks a dormant low-risk grant as a focus item' {
        $a = [pscustomobject]@{ ReviewerUpn = 'm@x'; UserPrincipalName = 'u@x'
            EntitlementName = 'APP'; RiskLevel = 'low'; LastUsedDays = 200; AssignmentType = 'requested' }
        ($a | New-IAMAccessReviewPacket).FocusReview | Should -BeTrue
    }
    It 'leaves a fresh low-risk grant off the focus list' {
        $a = [pscustomobject]@{ ReviewerUpn = 'm@x'; UserPrincipalName = 'u@x'
            EntitlementName = 'APP'; RiskLevel = 'low'; LastUsedDays = 2; AssignmentType = 'role-based' }
        ($a | New-IAMAccessReviewPacket).FocusReview | Should -BeFalse
    }
}

Describe 'Get-IAMGroupSprawlReport' {
    It 'flags empty and single-member groups' {
        $groups = @(
            [pscustomobject]@{ Name = 'SG-Empty'; Members = @() },
            [pscustomobject]@{ Name = 'SG-Solo'; Members = @('a@x') }
        )
        $r = Get-IAMGroupSprawlReport -Group $groups
        ($r | Where-Object Issue -eq 'empty').Group | Should -Be 'SG-Empty'
        ($r | Where-Object Issue -eq 'single-member').Group | Should -Be 'SG-Solo'
    }
    It 'flags near-duplicate groups by member overlap' {
        $groups = @(
            [pscustomobject]@{ Name = 'SG-A'; Members = @('a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j') },
            [pscustomobject]@{ Name = 'SG-B'; Members = @('a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'k') }
        )
        (Get-IAMGroupSprawlReport -Group $groups | Where-Object Issue -eq 'near-duplicate') | Should -Not -BeNullOrEmpty
    }
}

Describe 'ConvertTo-IAMAuditEvent' {
    It 'produces the canonical audit shape' {
        $e = ConvertTo-IAMAuditEvent -System entra -Action user.disable -Target 'x@y' -Result ok
        $e.system | Should -Be 'entra'
        $e.action | Should -Be 'user.disable'
        $e.result | Should -Be 'ok'
        $e.ts | Should -Match '\d{4}-\d{2}-\d{2}T'
    }
    It 'validates the result enum' {
        { ConvertTo-IAMAuditEvent -System entra -Action a -Target t -Result bogus } | Should -Throw
    }
}

Describe 'Invoke-IAMLeaverOffboarding' {
    BeforeAll {
        $script:calls = [System.Collections.Generic.List[string]]::new()
        $script:mock = [pscustomobject]@{
            DisableUser     = { param($u) $script:calls.Add("disable:$u") }
            RevokeSessions  = { param($u) $script:calls.Add("revoke:$u") }
            RemoveGroup     = { param($u, $g) $script:calls.Add("remove:${u}:${g}") }
            ReclaimLicenses = { param($u) $script:calls.Add("licenses:$u") }
            GetManagedGroups = { param($u) @('SG-A', 'SG-B') }
        }
    }
    It 'plans all steps in dry-run without calling the session' {
        $script:calls.Clear()
        $ev = Invoke-IAMLeaverOffboarding -Upn 'leaver@x' -Session $script:mock -DryRun
        ($ev | Where-Object result -ne 'planned') | Should -BeNullOrEmpty
        $script:calls.Count | Should -Be 0
    }
    It 'executes disable, revoke, group removal, and license reclaim on apply' {
        $script:calls.Clear()
        $ev = Invoke-IAMLeaverOffboarding -Upn 'leaver@x' -Session $script:mock
        $script:calls | Should -Contain 'disable:leaver@x'
        $script:calls | Should -Contain 'revoke:leaver@x'
        $script:calls | Should -Contain 'remove:leaver@x:SG-A'
        $script:calls | Should -Contain 'licenses:leaver@x'
        ($ev | Where-Object result -eq 'ok').Count | Should -BeGreaterThan 3
    }
}
