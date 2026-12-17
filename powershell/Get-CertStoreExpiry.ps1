<#
.SYNOPSIS
    Report expiring certificates in the Windows certificate store, and whether
    HTTP.sys or RDP still has an old one bound after renewal.

.DESCRIPTION
    Endpoint scanners only see certificates served on a port you remember to
    scan. This looks at the machine store directly, so it also catches client
    auth, SQL Server, ADFS and service certificates.

    Two things make the report quieter than a plain NotAfter check:

    - Superseded: a certificate is marked Superseded (not alerted) when the
      same store holds a currently valid certificate for the same DNS names
      (or subject) with a later expiry. Old certificates left behind after a
      renewal are the usual source of noise.
    - Bindings: HTTP.sys SSL bindings (netsh http show sslcert, which is what
      IIS, WinRM HTTPS and self-hosted services use) and the RDP listener
      certificate are matched by thumbprint. A superseded certificate that is
      still bound keeps its full severity, because that is the renewal-done-
      but-binding-not-swapped outage.

    Remote computers are queried over WinRM with Invoke-Command; the local
    machine is read directly. Binding detection parses netsh output and
    expects an English display language; elsewhere certificates are still
    reported, just without bindings.

.PARAMETER ComputerName
    Computers to check. Defaults to the local machine.

.PARAMETER StoreName
    LocalMachine stores to read. Default: My, WebHosting.

.PARAMETER WarningDays
    Days left at or below which a certificate is Warning. Default 30.

.PARAMETER CriticalDays
    Days left at or below which a certificate is Critical. Default 7.

.PARAMETER IncludeNoPrivateKey
    Also report certificates without a private key. Off by default: a machine
    cannot present a certificate it has no key for.

.PARAMETER ExcludeThumbprint
    Thumbprints to skip (known leftovers you have decided to live with).

.PARAMETER ExcludeSubject
    Wildcard patterns matched against the subject, e.g. '*CN=WMSvc-*'.

.PARAMETER Credential
    Credential for remote computers.

.EXAMPLE
    .\Get-CertStoreExpiry.ps1

.EXAMPLE
    .\Get-CertStoreExpiry.ps1 -ComputerName web01, web02 -WarningDays 21 |
        Where-Object Status -notin 'OK', 'Superseded' |
        Export-Csv cert-expiry.csv -NoTypeInformation

.EXAMPLE
    # Scheduled task health gate on an IIS box, ignoring the Web Management cert
    .\Get-CertStoreExpiry.ps1 -ExcludeSubject '*CN=WMSvc-*'

.NOTES
    Exit codes: 2 if any certificate is Critical, any bound certificate has
    expired, or a computer is unreachable; 1 if any is Warning or an unbound
    certificate has expired; otherwise 0. Superseded certificates never affect
    the exit code. Read-only: nothing is changed on the target.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName = $env:COMPUTERNAME,
    [ValidateNotNullOrEmpty()][string[]]$StoreName = @('My', 'WebHosting'),
    [ValidateRange(1, 3650)][int]$WarningDays = 30,
    [ValidateRange(0, 3650)][int]$CriticalDays = 7,
    [switch]$IncludeNoPrivateKey,
    [string[]]$ExcludeThumbprint = @(),
    [string[]]$ExcludeSubject = @(),
    [pscredential]$Credential
)

if ($CriticalDays -ge $WarningDays) {
    Write-Error "CriticalDays ($CriticalDays) must be lower than WarningDays ($WarningDays)."
    exit 2
}

# Runs on the target. Returns plain objects only, so nothing depends on
# X509Certificate2 methods surviving WinRM deserialisation.
$collector = {
    param([string[]]$Stores)

    $bindings = @{}
    $addBinding = {
        param($hash, $where)
        $hash = $hash.ToUpperInvariant()
        if (-not $bindings.ContainsKey($hash)) { $bindings[$hash] = [System.Collections.Generic.List[string]]::new() }
        $bindings[$hash].Add($where)
    }

    try {
        $endpoint = $null
        foreach ($line in (& netsh.exe http show sslcert 2>$null)) {
            if ($line -match '^\s*(IP:port|Hostname:port|Central Certificate Store)\s*:\s*(\S+)') {
                $endpoint = $Matches[2]
            }
            elseif ($endpoint -and $line -match '^\s*Certificate Hash\s*:\s*([0-9a-fA-F]{40})') {
                & $addBinding $Matches[1] "https $endpoint"
                $endpoint = $null
            }
        }
    }
    catch { }

    try {
        $rdp = Get-CimInstance -Namespace root\cimv2\TerminalServices -ClassName Win32_TSGeneralSetting -ErrorAction Stop
        foreach ($r in $rdp) {
            if ($r.SSLCertificateSHA1Hash) { & $addBinding $r.SSLCertificateSHA1Hash "rdp $($r.TerminalName)" }
        }
    }
    catch { }

    foreach ($store in $Stores) {
        $path = "Cert:\LocalMachine\$store"
        if (-not (Test-Path $path)) { continue }
        foreach ($c in Get-ChildItem -Path $path) {
            # Certificates with no CN or SAN yield a DnsNameList entry with a null name
            $dns = @($c.DnsNameList | Where-Object { $_.Unicode } |
                ForEach-Object { $_.Unicode.ToLowerInvariant() } | Sort-Object -Unique)
            $tp = $c.Thumbprint.ToUpperInvariant()
            [pscustomobject]@{
                Store         = $store
                Subject       = $c.Subject
                FriendlyName  = $c.FriendlyName
                DnsNames      = $dns
                Issuer        = $c.Issuer
                Thumbprint    = $tp
                NotBefore     = $c.NotBefore.ToUniversalTime()
                NotAfter      = $c.NotAfter.ToUniversalTime()
                HasPrivateKey = $c.HasPrivateKey
                SelfSigned    = ($c.Subject -eq $c.Issuer)
                Bindings      = if ($bindings.ContainsKey($tp)) { @($bindings[$tp]) } else { @() }
            }
        }
    }
}

$now = (Get-Date).ToUniversalTime()
$excludedTp = @($ExcludeThumbprint | ForEach-Object { ($_ -replace '\s', '').ToUpperInvariant() })
$localNames = @($env:COMPUTERNAME, 'localhost', '.', '127.0.0.1')

$results = foreach ($computer in $ComputerName) {
    try {
        if ($computer -in $localNames) {
            $raw = & $collector $StoreName
        }
        else {
            $icm = @{ ComputerName = $computer; ScriptBlock = $collector; ArgumentList = (, $StoreName); ErrorAction = 'Stop' }
            if ($Credential) { $icm.Credential = $Credential }
            $raw = Invoke-Command @icm
        }
    }
    catch {
        Write-Warning "${computer}: $($_.Exception.Message)"
        [pscustomobject]@{
            Computer = $computer; Store = '-'; Subject = '-'; DnsNames = ''; Thumbprint = '-'
            NotAfter = $null; DaysLeft = $null; Status = 'Unreachable'; Bindings = ''; Note = $_.Exception.Message
            Issuer = $null; FriendlyName = $null
        }
        continue
    }

    $certs = @(foreach ($c in $raw) {
        if (-not ($IncludeNoPrivateKey -or $c.HasPrivateKey)) { continue }
        if ($c.Thumbprint -in $excludedTp) { continue }
        if (@($ExcludeSubject | Where-Object { $c.Subject -like $_ }).Count) { continue }
        # SAN order differs between issuers and renewals, so compare a sorted set
        $names = @($c.DnsNames | Sort-Object -Unique)
        $id = if ($names.Count) { $names -join ',' } else { $c.Subject }
        $c | Add-Member -NotePropertyName Identity -NotePropertyValue $id -PassThru
    })

    foreach ($cert in $certs) {
        $daysLeft = [math]::Floor(($cert.NotAfter - $now).TotalDays)
        $bound = $cert.Bindings.Count -gt 0

        # Replacement: same store, same identity, already valid, expires later.
        $replacement = $certs | Where-Object {
            $_.Thumbprint -ne $cert.Thumbprint -and $_.Store -eq $cert.Store -and
            $_.NotBefore -le $now -and $_.NotAfter -gt $cert.NotAfter -and $_.NotAfter -gt $now -and
            $_.Identity -eq $cert.Identity
        } | Sort-Object NotAfter -Descending | Select-Object -First 1

        $status = if ($daysLeft -lt 0) { 'Expired' }
                  elseif ($daysLeft -le $CriticalDays) { 'Critical' }
                  elseif ($daysLeft -le $WarningDays) { 'Warning' }
                  else { 'OK' }

        $note = ''
        if ($replacement -and $status -ne 'OK') {
            if ($bound) {
                $note = "Renewed as $($replacement.Thumbprint) but still bound here; swap the binding"
            }
            else {
                $status = 'Superseded'
                $note = "Replaced by $($replacement.Thumbprint); safe to remove once confirmed unused"
            }
        }
        elseif ($status -eq 'Expired' -and -not $bound) {
            $note = 'Expired and not bound to HTTP.sys or RDP; check other consumers before removing'
        }
        elseif ($cert.SelfSigned -and $status -ne 'OK') {
            $note = 'Self-signed'
        }

        [pscustomobject]@{
            Computer     = $computer
            Store        = $cert.Store
            Subject      = $cert.Subject
            DnsNames     = $cert.DnsNames -join ', '
            Thumbprint   = $cert.Thumbprint
            NotAfter     = $cert.NotAfter.ToLocalTime()
            DaysLeft     = $daysLeft
            Status       = $status
            Bindings     = $cert.Bindings -join ', '
            Note         = $note
            Issuer       = $cert.Issuer
            FriendlyName = $cert.FriendlyName
        }
    }
}

$results = @($results)
# IIS Express and similar tools bind one cert to dozens of ports; keep the table readable
$boundTo = @{ n = 'Bindings'; e = {
    $b = @($_.Bindings -split ', ' | Where-Object { $_ })
    if ($b.Count -gt 3) { ($b[0..2] -join ', ') + " (+$($b.Count - 3) more)" } else { $b -join ', ' }
} }
$results | Sort-Object Computer, DaysLeft |
    Format-Table Computer, Store, Status, DaysLeft, NotAfter, Subject, $boundTo, Note -AutoSize -Wrap | Out-Host
$results

$isBound = { param($r) [bool]$r.Bindings }
$crit = @($results | Where-Object {
    $_.Status -in 'Critical', 'Unreachable' -or ($_.Status -eq 'Expired' -and (& $isBound $_))
})
$warn = @($results | Where-Object { $_.Status -eq 'Warning' -or ($_.Status -eq 'Expired' -and -not (& $isBound $_)) })

if ($crit.Count) { exit 2 }
if ($warn.Count) { exit 1 }
exit 0
