<#
.SYNOPSIS
    Audit Azure resources for required tags, and optionally backfill missing tags
    from the parent resource group.

.DESCRIPTION
    Walks one or more subscriptions with Get-AzResource and checks every resource
    against a tag policy. Findings per resource and tag:

      Missing       tag key absent
      Empty         key present, value blank
      CaseMismatch  key present with different casing ("environment" vs
                    "Environment"). Azure matches keys case-insensitively, but cost
                    exports and most BI tools do not, so these split cost reports.
      Placeholder   value is tbd/todo/n/a/none/unknown/changeme/test and similar
      InvalidValue  value fails the regex given in -AllowedValue

    Each finding says whether it is Fixable: the resource group carries the same tag
    with a value that passes the policy. -InheritFromResourceGroup applies exactly
    those fixes with a Merge update (existing tags are never removed or overwritten),
    honours -WhatIf, and stops after -MaxChanges resources.

    Findings go to the pipeline as objects; a summary goes to the host. Read-only
    unless -InheritFromResourceGroup is given. Needs Az.Accounts and Az.Resources and
    a signed-in context (Connect-AzAccount); Reader is enough for the audit, Tag
    Contributor for the backfill.

.PARAMETER SubscriptionId
    Subscriptions to audit. Default: the current context's subscription.

.PARAMETER AllSubscriptions
    Audit every enabled subscription the context can see.

.PARAMETER RequiredTag
    Tag keys every resource must carry. Default Environment, Owner, CostCenter.

.PARAMETER AllowedValue
    Hashtable of tag key -> regex the value must match (case-insensitive, anchored
    by you). Example: @{ Environment = '^(prod|staging|dev)$'; CostCenter = '^\d{4,6}$' }

.PARAMETER ResourceGroupName
    Only audit these resource groups; wildcards allowed.

.PARAMETER ExcludeResourceType
    Resource types to skip; wildcards allowed. Defaults cover resources Azure creates
    on its own and that nobody tags (Network Watchers, App Insights smart detector
    alerts, VM extensions).

.PARAMETER IncludeResourceGroups
    Audit the resource groups themselves as well.

.PARAMETER InheritFromResourceGroup
    Backfill Fixable findings from the resource group's tags. Use -WhatIf first.

.PARAMETER MaxChanges
    Circuit breaker for -InheritFromResourceGroup: resources updated per run.
    Default 50.

.PARAMETER OutputPath
    Also write findings to a .csv or .json file.

.EXAMPLE
    .\Get-AzTagCompliance.ps1 | Format-Table Subscription, ResourceGroup, Name, Tag, Issue, Fixable

.EXAMPLE
    .\Get-AzTagCompliance.ps1 -AllSubscriptions -RequiredTag Environment, Owner `
        -AllowedValue @{ Environment = '^(prod|staging|dev)$' } -OutputPath .\tags.csv

.EXAMPLE
    .\Get-AzTagCompliance.ps1 -ResourceGroupName 'rg-payments-*' -InheritFromResourceGroup -WhatIf

.NOTES
    Exit codes:
      0  every audited resource is compliant (or was fixed this run)
      1  findings remain
      2  not signed in, Az modules missing, subscription not found, a
         -ResourceGroupName filter that matched nothing, or bad usage
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string[]]$SubscriptionId,
    [switch]$AllSubscriptions,
    [ValidateNotNullOrEmpty()][string[]]$RequiredTag = @('Environment', 'Owner', 'CostCenter'),
    [hashtable]$AllowedValue = @{},
    [string[]]$ResourceGroupName,
    [string[]]$ExcludeResourceType = @(
        'Microsoft.Network/networkWatchers',
        'microsoft.alertsmanagement/smartDetectorAlertRules',
        'Microsoft.Compute/virtualMachines/extensions'
    ),
    [switch]$IncludeResourceGroups,
    [switch]$InheritFromResourceGroup,
    [ValidateRange(1, 10000)][int]$MaxChanges = 50,
    [ValidatePattern('\.(csv|json)$')][string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$placeholderPattern = '^(tbd|tba|todo|n/?a|none|null|unknown|changeme|change-me|test|xxx+|-+|\?+)$'

if ($SubscriptionId -and $AllSubscriptions) {
    Write-Error 'Use -SubscriptionId or -AllSubscriptions, not both.' -ErrorAction Continue
    exit 2
}

foreach ($key in @($AllowedValue.Keys)) {
    try { [void][regex]::new([string]$AllowedValue[$key]) }
    catch {
        Write-Error "AllowedValue for '$key' is not a valid regex: $($_.Exception.Message)" -ErrorAction Continue
        exit 2
    }
}

foreach ($cmd in 'Get-AzContext', 'Get-AzSubscription', 'Set-AzContext', 'Get-AzResource', 'Get-AzResourceGroup') {
    if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) {
        Write-Error "$cmd not found. Install-Module Az.Accounts, Az.Resources -Scope CurrentUser" -ErrorAction Continue
        exit 2
    }
}
if ($InheritFromResourceGroup -and -not (Get-Command Update-AzTag -ErrorAction SilentlyContinue)) {
    Write-Error 'Update-AzTag not found; it ships with Az.Resources.' -ErrorAction Continue
    exit 2
}

$context = Get-AzContext
if (-not $context -or -not $context.Subscription) {
    Write-Error 'No Azure context. Run Connect-AzAccount first.' -ErrorAction Continue
    exit 2
}
$originalSubscription = $context.Subscription.Id

if ($AllSubscriptions) {
    $subscriptions = @(Get-AzSubscription | Where-Object { $_.State -eq 'Enabled' })
} elseif ($SubscriptionId) {
    $subscriptions = @()
    foreach ($id in $SubscriptionId) {
        try { $subscriptions += Get-AzSubscription -SubscriptionId $id }
        catch {
            Write-Error "Subscription '$id' not found or not accessible." -ErrorAction Continue
            exit 2
        }
    }
} else {
    $subscriptions = @($context.Subscription)
}

# Tags come back as Hashtable or Dictionary depending on the Az version, and
# either may be case-sensitive, so do key matching by hand.
function Find-TagKey {
    param($Tags, [string]$Key)
    if (-not $Tags) { return $null }
    $keys = @($Tags.Keys)
    $exact = $keys | Where-Object { $_ -ceq $Key } | Select-Object -First 1
    if ($exact) { return $exact }
    return ($keys | Where-Object { $_ -ieq $Key } | Select-Object -First 1)
}

function Test-TagValue {
    # Returns $null when the value is acceptable, otherwise the issue name.
    param([string]$Key, $Value)
    $v = "$Value".Trim()
    if (-not $v) { return 'Empty' }
    if ($v -imatch $placeholderPattern) { return 'Placeholder' }
    $ruleKey = @($AllowedValue.Keys) | Where-Object { $_ -ieq $Key } | Select-Object -First 1
    if ($ruleKey -and $v -inotmatch [string]$AllowedValue[$ruleKey]) { return 'InvalidValue' }
    return $null
}

function Get-TagFinding {
    param($Tags, $GroupTags)
    foreach ($req in $RequiredTag) {
        $actual = Find-TagKey -Tags $Tags -Key $req
        $issue = $null
        $value = $null
        if (-not $actual) {
            $issue = 'Missing'
        } else {
            $value = $Tags[$actual]
            if ($actual -cne $req) { $issue = 'CaseMismatch' }
            else { $issue = Test-TagValue -Key $req -Value $value }
        }
        if (-not $issue) { continue }

        # Only Missing is backfilled: overwriting a value someone set on purpose,
        # even a bad one, is a conversation rather than a script's call.
        $inherit = $null
        if ($issue -eq 'Missing' -and $GroupTags) {
            $groupKey = Find-TagKey -Tags $GroupTags -Key $req
            if ($groupKey -and $groupKey -ceq $req -and -not (Test-TagValue -Key $req -Value $GroupTags[$groupKey])) {
                $inherit = [string]$GroupTags[$groupKey]
            }
        }
        [pscustomobject]@{
            Tag          = $req
            Issue        = $issue
            Value        = $value
            InheritValue = $inherit
        }
    }
}

$findings = New-Object System.Collections.Generic.List[object]
$audited = 0
$changed = 0
$fixFailed = 0
$breakerHit = $false

try {
    foreach ($sub in $subscriptions) {
        Write-Verbose "Subscription $($sub.Name) ($($sub.Id))"
        $null = Set-AzContext -SubscriptionId $sub.Id -WhatIf:$false

        $groups = @{}
        foreach ($rg in @(Get-AzResourceGroup)) { $groups[$rg.ResourceGroupName.ToLowerInvariant()] = $rg }

        $targets = New-Object System.Collections.Generic.List[object]
        if ($IncludeResourceGroups) {
            foreach ($rg in $groups.Values) {
                $targets.Add([pscustomobject]@{
                    Id = $rg.ResourceId; Name = $rg.ResourceGroupName; Type = 'Microsoft.Resources/resourceGroups'
                    ResourceGroupName = $rg.ResourceGroupName; Tags = $rg.Tags; IsGroup = $true
                })
            }
        }
        foreach ($r in @(Get-AzResource)) {
            $targets.Add([pscustomobject]@{
                Id = $r.ResourceId; Name = $r.Name; Type = $r.ResourceType
                ResourceGroupName = $r.ResourceGroupName; Tags = $r.Tags; IsGroup = $false
            })
        }

        foreach ($t in $targets) {
            if ($ResourceGroupName -and -not ($ResourceGroupName | Where-Object { $t.ResourceGroupName -like $_ })) { continue }
            if ($ExcludeResourceType | Where-Object { $t.Type -like $_ }) { continue }
            $audited++

            $groupTags = $null
            if (-not $t.IsGroup -and $t.ResourceGroupName) {
                $rg = $groups[$t.ResourceGroupName.ToLowerInvariant()]
                if ($rg) { $groupTags = $rg.Tags }
            }

            $issues = @(Get-TagFinding -Tags $t.Tags -GroupTags $groupTags)
            if (-not $issues) { continue }

            $fixes = @{}
            foreach ($i in $issues) { if ($i.InheritValue) { $fixes[$i.Tag] = $i.InheritValue } }

            $fixed = $false
            if ($InheritFromResourceGroup -and $fixes.Count -gt 0) {
                if ($changed -ge $MaxChanges) {
                    $breakerHit = $true
                } else {
                    $desc = ($fixes.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ', '
                    if ($PSCmdlet.ShouldProcess($t.Id, "Merge tags $desc")) {
                        try {
                            $null = Update-AzTag -ResourceId $t.Id -Tag $fixes -Operation Merge
                            $changed++
                            $fixed = $true
                        } catch {
                            $fixFailed++
                            Write-Warning "Tag update failed for $($t.Id): $($_.Exception.Message)"
                        }
                    }
                }
            }

            foreach ($i in $issues) {
                $findings.Add([pscustomobject]@{
                    Subscription  = $sub.Name
                    ResourceGroup = $t.ResourceGroupName
                    Name          = $t.Name
                    Type          = $t.Type
                    Tag           = $i.Tag
                    Issue         = $i.Issue
                    Value         = $i.Value
                    Fixable       = [bool]$i.InheritValue
                    Fixed         = ($fixed -and [bool]$i.InheritValue)
                    ResourceId    = $t.Id
                })
            }
        }
    }
} finally {
    if ($subscriptions.Count -gt 1 -or ($subscriptions.Count -eq 1 -and $originalSubscription -ne $subscriptions[0].Id)) {
        $null = Set-AzContext -SubscriptionId $originalSubscription -WhatIf:$false -ErrorAction SilentlyContinue
    }
}

$findings

if ($OutputPath) {
    if ($OutputPath -like '*.json') {
        # ToArray(): Windows PowerShell 5.1 can't serialise a generic List directly.
        ConvertTo-Json -InputObject $findings.ToArray() -Depth 3 | Set-Content -Path $OutputPath -Encoding UTF8 -WhatIf:$false
    } else {
        $findings | Export-Csv -Path $OutputPath -NoTypeInformation -Encoding UTF8 -WhatIf:$false
    }
}

$open = @($findings | Where-Object { -not $_.Fixed })
$nonCompliant = @($open | Select-Object -ExpandProperty ResourceId -Unique).Count
$fixable = @($open | Where-Object Fixable).Count

Write-Host ("Audited {0} resources in {1} subscription(s): {2} non-compliant, {3} open findings ({4} fixable from resource group)." -f `
    $audited, $subscriptions.Count, $nonCompliant, $open.Count, $fixable)
if ($open) {
    $byIssue = $open | Group-Object Issue | Sort-Object Count -Descending | ForEach-Object { "$($_.Name)=$($_.Count)" }
    Write-Host ("By issue: {0}" -f ($byIssue -join ', '))
}
if ($InheritFromResourceGroup) {
    Write-Host ("Backfilled {0} resource(s); {1} update(s) failed." -f $changed, $fixFailed)
    if ($breakerHit) { Write-Warning "Stopped after -MaxChanges $MaxChanges; run again to continue." }
}

if ($audited -eq 0 -and $ResourceGroupName) {
    Write-Warning "No resources matched -ResourceGroupName $($ResourceGroupName -join ', '); check for a typo."
    exit 2
}
if ($open.Count -gt 0 -or $fixFailed -gt 0) { exit 1 }
exit 0
