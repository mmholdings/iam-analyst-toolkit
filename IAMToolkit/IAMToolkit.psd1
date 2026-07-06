@{
    RootModule        = 'IAMToolkit.psm1'
    ModuleVersion     = '1.0.0'
    GUID              = 'a7f3c1e2-4b6d-4e8a-9c1f-2d5e7a9b3c4d'
    Author            = 'Matthew Mordecai'
    Description       = 'Reusable IAM analyst functions: stale-account detection, SoD checks, standing-privilege audit, access-review packet generation, group-sprawl reporting, structured audit events, and leaver offboarding. Pure-logic functions are Pester-tested and credential-free.'
    PowerShellVersion = '7.0'
    FunctionsToExport = @(
        'Get-IAMStaleAccount',
        'Test-IAMSoDViolation',
        'Get-IAMPrivilegedAssignment',
        'New-IAMAccessReviewPacket',
        'Get-IAMGroupSprawlReport',
        'ConvertTo-IAMAuditEvent',
        'Invoke-IAMLeaverOffboarding'
    )
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
    PrivateData       = @{
        PSData = @{
            Tags       = @('IAM', 'Identity', 'Entra', 'Okta', 'Governance', 'SoD', 'PIM')
            ProjectUri = 'https://github.com/<my-username>/iam-analyst-toolkit'
        }
    }
}
