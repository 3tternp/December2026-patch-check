<#
.SYNOPSIS
    Read-only check for the Microsoft December 2026 Patch Tuesday updates
    (Vairav advisory "Critical Security Advisory | Microsoft December 2026 Patch Tuesday").

.DESCRIPTION
    Detects the Windows version and build, then checks whether the
    December 8, 2026 cumulative OS update and the December 2026 .NET Framework
    update (CVE-2026-142748, "NemesIIS") are installed. It uses three sources:

      1. The OS build revision (UBR) from the registry, compared with the
         December 2026 build number from Microsoft's release notes.
      2. Get-HotFix (Win32_QuickFixEngineering).
      3. The Windows Update Agent history (Microsoft.Update.Session), if available.

    Status per host:
      Patched      December OS update and .NET update are present.
      Missing      One or more December updates are not installed (KBs listed).
      Unsupported  The Windows version is out of support and received no
                   December 2026 update. It stays exposed whatever is installed.
      Unknown      The version is not in the baseline or the check could not run.

    The script is READ-ONLY. It does not download, install, change or remove
    anything, and it does not change any setting. The optional -OnlineScan
    switch only asks Windows Update which updates are still applicable.

    No extra modules are needed. Works in Windows PowerShell 5.1 and PowerShell 7.

.PARAMETER ComputerName
    Optional. Check remote hosts through PowerShell remoting (WinRM must be
    enabled and you need admin rights there). Default: this computer only.

.PARAMETER Credential
    Optional credential for remote hosts.

.PARAMETER CsvPath
    Optional. Export the results to this CSV file.

.PARAMETER HtmlPath
    Optional. Export the results to this HTML report.

.PARAMETER OnlineScan
    Optional. Also ask the Windows Update service for applicable updates that
    are not installed yet. Read-only, but can take a few minutes. Local only.

.EXAMPLE
    .\Check-Dec2026PatchStatus.ps1

.EXAMPLE
    .\Check-Dec2026PatchStatus.ps1 -CsvPath .\patch.csv -HtmlPath .\patch.html

.EXAMPLE
    .\Check-Dec2026PatchStatus.ps1 -ComputerName SRV01,SRV02 -CsvPath .\servers.csv

.NOTES
    Baseline verified on 9 December 2026 against Microsoft Support release notes
    and the .NET Framework December 2026 cumulative update notes.
    Author: Vairav Technology Security Pvt. Ltd. Test before wide use.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [System.Management.Automation.PSCredential]$Credential,
    [string]$CsvPath,
    [string]$HtmlPath,
    [switch]$OnlineScan
)

# ----------------------------------------------------------------------------
# The whole check runs inside this script block so it can run locally or
# through Invoke-Command on a remote host. Everything in it only reads.
# ----------------------------------------------------------------------------
$CheckBlock = {
    param([bool]$DoOnlineScan, [string]$SelectedKey = '')

    $ErrorActionPreference = 'SilentlyContinue'

    # ---- December 8, 2026 baseline (Microsoft release notes) ---------------
    # Key: "<CurrentBuild>-<Client|Server>".  MinUBR = December build revision.
    $OsBaseline = @{
        '26300-Client' = @{ Name = 'Windows 11 26H2';                         KB = 'KB5135566'; MinUBR = 10248 }
        '26200-Client' = @{ Name = 'Windows 11 25H2';                         KB = 'KB5135566'; MinUBR = 10248 }
        '26100-Client' = @{ Name = 'Windows 11 24H2 / LTSC 2024';             KB = 'KB5135566'; MinUBR = 10248 }
        '28000-Client' = @{ Name = 'Windows 11 26H1';                         KB = 'KB5135564'; MinUBR = 3779 }
        '26100-Server' = @{ Name = 'Windows Server 2025';                     KB = 'KB5134635'; MinUBR = 34029 }
        '20348-Server' = @{ Name = 'Windows Server 2022';                     KB = 'KB5133464'; MinUBR = 6016 }
        '17763-Server' = @{ Name = 'Windows Server 2019';                     KB = 'KB5134640'; MinUBR = 9623 }
        '17763-Client' = @{ Name = 'Windows 10 1809 / LTSC 2019';             KB = 'KB5134640'; MinUBR = 9623 }
        '14393-Server' = @{ Name = 'Windows Server 2016';                     KB = 'KB5134786'; MinUBR = 9782 }
        '14393-Client' = @{ Name = 'Windows 10 1607 / LTSB 2016';             KB = 'KB5134786'; MinUBR = 9782 }
        '19045-Client' = @{ Name = 'Windows 10 22H2 (ESU only)';              KB = 'KB5134642'; MinUBR = 7940 }
        '19044-Client' = @{ Name = 'Windows 10 21H2 / LTSC 2021';             KB = 'KB5134642'; MinUBR = 7940 }
    }

    # Versions with no December 2026 update (out of support).
    $Unsupported = @{
        '22631' = 'Windows 11 23H2: servicing ended 10 Nov 2026 (last update KB5136483, build 22631.7714)'
        '22621' = 'Windows 11 22H2: out of support'
        '22000' = 'Windows 11 21H2: out of support'
        '25398' = 'Windows Server 23H2: out of support'
        '9600'  = 'Windows Server 2012 R2 / 8.1: ESU ended Oct 2026, no December 2026 update'
        '9200'  = 'Windows Server 2012: ESU ended Oct 2026, no December 2026 update'
        '7601'  = 'Windows 7 / Server 2008 R2: out of support'
    }

    # .NET Framework December 2026 KBs (CVE-2026-142748). Key: build -> 4.x line -> KB.
    # '481' = 4.8.1, '48' = 4.8, '472' = 4.7.2 or older 4.x
    $DotNetBaseline = @{
        '26300' = @{ '481' = 'KB5137299' }
        '28000' = @{ '481' = 'KB5137297' }
        '26200' = @{ '481' = 'KB5137282' }
        '26100' = @{ '481' = 'KB5137282' }   # Windows 11 24H2 and Server 2025
        '20348' = @{ '48'  = 'KB5137287'; '481' = 'KB5137284' }
        '19045' = @{ '48'  = 'KB5137288'; '481' = 'KB5137285' }
        '19044' = @{ '48'  = 'KB5137288'; '481' = 'KB5137285' }
        '17763' = @{ '472' = 'KB5137290'; '48'  = 'KB5137289' }
        '14393' = @{ '472' = 'KB5134786'; '48'  = 'KB5137295' }   # 4.6.2-4.7.2 ship inside the OS update
    }

    # ---- OS detection -------------------------------------------------------
    $cv       = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build    = [string]$cv.CurrentBuildNumber
    if (-not $build) { $build = [string]$cv.CurrentBuild }
    $ubr      = [int]$cv.UBR
    $os       = Get-CimInstance -ClassName Win32_OperatingSystem
    if (-not $os) { $os = Get-WmiObject -Class Win32_OperatingSystem }
    $caption  = if ($os) { [string]$os.Caption } else { [string]$cv.ProductName }
    # ProductType 1 = workstation, 2 = domain controller, 3 = server
    $role     = if ($os -and [int]$os.ProductType -eq 1) { 'Client' }
                elseif ($os) { 'Server' }
                elseif ($cv.InstallationType -eq 'Client') { 'Client' } else { 'Server' }
    $display  = [string]$cv.DisplayVersion
    if (-not $display) { $display = [string]$cv.ReleaseId }
    $fullBuild = if ($ubr) { "$build.$ubr" } else { $build }

    # ---- Installed updates ----------------------------------------------
    $hotfixIds = @()
    try { $hotfixIds = @(Get-HotFix -ErrorAction Stop | ForEach-Object { $_.HotFixID.ToUpper() }) } catch { }

    $wuaKbs = @()
    $wuaNote = ''
    try {
        $session  = New-Object -ComObject 'Microsoft.Update.Session'
        $searcher = $session.CreateUpdateSearcher()
        $count    = $searcher.GetTotalHistoryCount()
        if ($count -gt 0) {
            $history = $searcher.QueryHistory(0, [Math]::Min($count, 500))
            foreach ($h in $history) {
                # ResultCode 2 = Succeeded, 3 = Succeeded with errors
                if ($h.ResultCode -in 2, 3 -and $h.Title -match '(KB\d{6,7})') { $wuaKbs += $Matches[1].ToUpper() }
            }
        }
    } catch { $wuaNote = 'Windows Update API not available' }

    $installed = @($hotfixIds + $wuaKbs | Sort-Object -Unique)

    # ---- Pending reboot -----------------------------------------------------
    $rebootPending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                     (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')

    # ---- .NET Framework 4.x line ---------------------------------------
    $ndpRelease = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Release
    $dotNetLine = if     ($ndpRelease -ge 533320) { '481' }
                  elseif ($ndpRelease -ge 528040) { '48' }
                  elseif ($ndpRelease -gt 0)      { '472' }
                  else                            { '' }
    $dotNetText = switch ($dotNetLine) { '481' { '4.8.1' } '48' { '4.8' } '472' { '4.7.2 or older' } default { 'Not detected' } }

    # ---- Exposure context (advisory items) ------------------------------
    $iis      = [bool](Get-Service -Name 'W3SVC')
    $iisComp  = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp\Components'
    $aspnet   = $iis -and $iisComp -and (($iisComp.ASPNET45 -eq 1) -or ($iisComp.ASPNET -eq 1) -or ($iisComp.NetFxExtensibility45 -eq 1))
    $exchange = [bool](Get-Service -Name 'MSExchangeServiceHost')

    # ---- OS status ---------------------------------------------------------
    # The GUI can pass the OS the user picked. 'Auto' or empty = use detected.
    $detectedKey = "$build-$role"
    $key         = $detectedKey
    $keyBuild    = $build
    $osMismatch  = $false
    if ($SelectedKey -and $SelectedKey -ne 'Auto') {
        if ($SelectedKey -like 'U-*') { $keyBuild = $SelectedKey.Substring(2); $key = $SelectedKey }
        else { $key = $SelectedKey; $keyBuild = $SelectedKey.Split('-')[0] }
        $osMismatch = ($keyBuild -ne $build) -or (($key -notlike 'U-*') -and ($key -ne $detectedKey))
    }
    $osExpected = ''
    $osStatus   = 'Unknown'
    $osDetail   = ''
    $productName = $caption

    if ($OsBaseline.ContainsKey($key)) {
        $b = $OsBaseline[$key]
        $osExpected = "$($b.KB) (build $keyBuild.$($b.MinUBR))"
        $kbFound = $installed -contains $b.KB
        if ($osMismatch) {
            # Build numbers cannot be compared across versions: judge on the KB only.
            if ($kbFound) { $osStatus = 'Patched'; $osDetail = "$($b.KB) found (selected OS does not match this machine)" }
            else          { $osStatus = 'Missing'; $osDetail = "$($b.KB) not found (selected OS does not match this machine)" }
        } elseif ($ubr -ge $b.MinUBR) {
            $osStatus = 'Patched'
            $osDetail = "Build $fullBuild is at or above $build.$($b.MinUBR)"
        } elseif ($kbFound -and $rebootPending) {
            $osStatus = 'Missing'
            $osDetail = "$($b.KB) is installed but a restart is pending (build still $fullBuild)"
        } elseif ($kbFound) {
            $osStatus = 'Patched'
            $osDetail = "$($b.KB) reported installed; build $fullBuild (check UBR after restart)"
        } else {
            $osStatus = 'Missing'
            $osDetail = "Install $($b.KB); build $fullBuild is below $build.$($b.MinUBR)"
            if ($build -eq '19045') { $osDetail += '. Windows 10 22H2 gets this only with ESU enrolment' }
        }
    } elseif ($Unsupported.ContainsKey($keyBuild)) {
        $osStatus = 'Unsupported'
        $osDetail = $Unsupported[$keyBuild] + '. Upgrade or isolate this host'
    } else {
        $osDetail = "Build $fullBuild ($role) is not in the December 2026 baseline"
    }

    # ---- .NET status (CVE-2026-142748) --------------------------------------
    $netExpected = ''
    $netStatus   = 'Unknown'
    if ($osStatus -eq 'Unsupported') {
        $netStatus = 'Unsupported'
    } elseif ($DotNetBaseline.ContainsKey($keyBuild) -and $dotNetLine) {
        $map = $DotNetBaseline[$keyBuild]
        $netKb = $map[$dotNetLine]
        if ($netKb) {
            $netExpected = $netKb
            if ($installed -contains $netKb) { $netStatus = 'Patched' }
            elseif ($netKb -eq ($OsBaseline[$key].KB) -and $osStatus -eq 'Patched') { $netStatus = 'Patched' }
            else { $netStatus = 'Missing' }
        }
    }

    # ---- Optional online scan (read-only search) ------------------------
    $pending = ''
    if ($DoOnlineScan) {
        try {
            $s = (New-Object -ComObject 'Microsoft.Update.Session').CreateUpdateSearcher()
            $r = $s.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
            $pending = (@($r.Updates | ForEach-Object { $_.Title }) -join ' | ')
            if (-not $pending) { $pending = 'None' }
        } catch { $pending = 'Online scan failed' }
    }

    # ---- Overall ------------------------------------------------------------
    $missingKbs = @()
    if ($osStatus  -eq 'Missing' -and $OsBaseline.ContainsKey($key)) { $missingKbs += $OsBaseline[$key].KB }
    if ($netStatus -eq 'Missing' -and $netExpected -and $missingKbs -notcontains $netExpected) { $missingKbs += $netExpected }

    $overall = if     ($osStatus -eq 'Unsupported')                           { 'Unsupported' }
               elseif ($missingKbs.Count -gt 0)                               { 'Missing' }
               elseif ($osStatus -eq 'Patched' -and $netStatus -in 'Patched') { 'Patched' }
               elseif ($osStatus -eq 'Patched' -and -not $dotNetLine)         { 'Patched' }
               else                                                           { 'Unknown' }

    $notes = @()
    if ($osMismatch)   { $notes += "Selected OS does not match this machine (detected $caption, build $fullBuild). Pick 'Auto-detect' for an exact result" }
    if ($aspnet)       { $notes += 'IIS with ASP.NET present: CVE-2026-142748 (NemesIIS) applies, patch .NET first' }
    elseif ($iis)      { $notes += 'IIS present' }
    if ($exchange)     { $notes += 'Exchange Server present: CVE-2026-145693, verify M2 mitigation (see advisory 3.2)' }
    if ($rebootPending){ $notes += 'Restart pending' }
    if ($wuaNote)      { $notes += $wuaNote }

    [PSCustomObject]@{
        ComputerName     = $env:COMPUTERNAME
        Status           = $overall
        MissingKBs       = ($missingKbs -join ', ')
        OS               = $productName
        Version          = $display
        Role             = $role
        SelectedOS       = $(if ($SelectedKey -and $SelectedKey -ne 'Auto') { $key } else { 'Auto-detect' })
        Build            = $fullBuild
        OSUpdateExpected = $osExpected
        OSUpdateStatus   = $osStatus
        OSDetail         = $osDetail
        DotNetVersion    = $dotNetText
        DotNetExpected   = $netExpected
        DotNetStatus     = $netStatus
        RebootPending    = $rebootPending
        IIS_ASPNET       = $aspnet
        ExchangeServer   = $exchange
        PendingUpdates   = $pending
        Notes            = ($notes -join '; ')
        CheckedAt        = (Get-Date).ToString('yyyy-MM-dd HH:mm')
    }
}

# ----------------------------------------------------------------------------
# Run
# ----------------------------------------------------------------------------
$results = @()
if ($ComputerName) {
    foreach ($c in $ComputerName) {
        Write-Host "Checking $c ..." -ForegroundColor Cyan
        try {
            $p = @{ ComputerName = $c; ScriptBlock = $CheckBlock; ArgumentList = @($false); ErrorAction = 'Stop' }
            if ($Credential) { $p.Credential = $Credential }
            $r = Invoke-Command @p
            $results += ($r | Select-Object * -ExcludeProperty PSComputerName, RunspaceId, PSShowComputerName)
        } catch {
            $results += [PSCustomObject]@{
                ComputerName = $c; Status = 'Unknown'; MissingKBs = ''; OS = ''; Version = ''; Role = ''; SelectedOS = 'Auto-detect'
                Build = ''; OSUpdateExpected = ''; OSUpdateStatus = 'Unknown'; OSDetail = "Could not connect: $($_.Exception.Message)"
                DotNetVersion = ''; DotNetExpected = ''; DotNetStatus = 'Unknown'; RebootPending = ''
                IIS_ASPNET = ''; ExchangeServer = ''; PendingUpdates = ''; Notes = 'Remote check failed'
                CheckedAt = (Get-Date).ToString('yyyy-MM-dd HH:mm')
            }
        }
    }
} else {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) { Write-Host 'Note: running without admin rights. The check still works; admin gives fuller update history.' -ForegroundColor DarkYellow }
    if ($OnlineScan) { Write-Host 'Asking Windows Update for applicable updates (read-only). This can take a few minutes...' -ForegroundColor Cyan }
    $results += & $CheckBlock ([bool]$OnlineScan)
}

# ---- Console output ---------------------------------------------------------
Write-Host ''
Write-Host 'Microsoft December 2026 Patch Tuesday - patch status' -ForegroundColor White
Write-Host '-----------------------------------------------------'
foreach ($r in $results) {
    $color = switch ($r.Status) { 'Patched' { 'Green' } 'Missing' { 'Red' } 'Unsupported' { 'Magenta' } default { 'Yellow' } }
    $line  = "{0,-20} {1,-12}" -f $r.ComputerName, $r.Status.ToUpper()
    if ($r.MissingKBs) { $line += " Missing: $($r.MissingKBs)" }
    Write-Host $line -ForegroundColor $color
    Write-Host ("    {0} {1}  build {2}" -f $r.OS, $r.Version, $r.Build)
    Write-Host ("    OS update : {0} - {1}" -f $r.OSUpdateStatus, $r.OSDetail)
    if ($r.DotNetExpected -or $r.DotNetStatus -ne 'Unknown') {
        Write-Host ("    .NET      : {0} - .NET {1}, expected {2}" -f $r.DotNetStatus, $r.DotNetVersion, $r.DotNetExpected)
    }
    if ($r.Notes)          { Write-Host ("    Notes     : {0}" -f $r.Notes) -ForegroundColor DarkYellow }
    if ($r.PendingUpdates) { Write-Host ("    Pending   : {0}" -f $r.PendingUpdates) }
    Write-Host ''
}

# ---- Exports ----------------------------------------------------------------
if ($CsvPath) {
    $results | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding UTF8
    Write-Host "CSV saved to $CsvPath" -ForegroundColor Cyan
}
if ($HtmlPath) {
    $css = @'
<style>
body{font-family:Segoe UI,Arial,sans-serif;font-size:13px;color:#222;margin:24px}
h1{font-size:20px;color:#8B1E2D;margin-bottom:4px} p.sub{color:#666;margin-top:0}
table{border-collapse:collapse;width:100%} th{background:#8B1E2D;color:#fff;text-align:left;padding:6px}
td{border:1px solid #ccc;padding:6px;vertical-align:top}
td.Patched{background:#d8f0d8;font-weight:bold} td.Missing{background:#f8d0d0;font-weight:bold}
td.Unsupported{background:#ead0f0;font-weight:bold} td.Unknown{background:#fff2c0;font-weight:bold}
</style>
'@
    $cols = 'ComputerName','Status','MissingKBs','OS','Version','Build','OSUpdateExpected','OSDetail','DotNetVersion','DotNetExpected','DotNetStatus','RebootPending','Notes','CheckedAt'
    $html = $results | Select-Object $cols | ConvertTo-Html -Fragment
    $html = $html -replace '<td>(Patched|Missing|Unsupported|Unknown)</td>', '<td class="$1">$1</td>'
    $body = "<h1>Microsoft December 2026 Patch Tuesday - Patch Status</h1><p class='sub'>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm') - read-only check</p>" + ($html -join "`n")
    ConvertTo-Html -Head $css -Body $body -Title 'December 2026 Patch Status' | Out-File -FilePath $HtmlPath -Encoding UTF8
    Write-Host "HTML saved to $HtmlPath" -ForegroundColor Cyan
}

# Exit code: 0 all patched, 1 something missing/unsupported, 2 unknown only
if ($results.Status -contains 'Missing' -or $results.Status -contains 'Unsupported') { exit 1 }
elseif ($results.Status -contains 'Unknown') { exit 2 }
else { exit 0 }
