<#
.SYNOPSIS
    Microsoft December 2026 Patch Tuesday - Patch Status Checker (GUI).

.DESCRIPTION
    Windows Forms front end for the Vairav December 2026 Patch Tuesday check.
    The user picks their Windows version (or leaves Auto-detect), clicks Run,
    and sees Patched / Missing / Unsupported / Unknown with the KBs to install.
    Results can be saved as CSV or HTML.

    READ-ONLY: installs, downloads, changes and removes nothing.
    No extra modules. Windows PowerShell 5.1 (built in) or PowerShell 7.

    Easiest start: double-click Run-PatchChecker.bat in the same folder.

.NOTES
    Check logic and KB baseline are identical to Check-Dec2026PatchStatus.ps1
    (verified 9 Dec 2026 against Microsoft release notes).
    Vairav Technology Security Pvt. Ltd. Test before wide use.
#>

# WinForms needs a single-threaded apartment. Relaunch in STA if needed.
if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
    $exe = (Get-Process -Id $PID).Path
    Start-Process -FilePath $exe -ArgumentList @('-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    return
}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

# ============================================================================
# Shared check logic (same as Check-Dec2026PatchStatus.ps1)
# ============================================================================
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

# ============================================================================
# OS choices shown in the drop-down: display text -> baseline key
# ============================================================================
$OsChoices = [ordered]@{
    'Auto-detect (recommended)'                        = 'Auto'
    'Windows 11 26H2'                                  = '26300-Client'
    'Windows 11 25H2'                                  = '26200-Client'
    'Windows 11 24H2 / Enterprise LTSC 2024'           = '26100-Client'
    'Windows 11 26H1'                                  = '28000-Client'
    'Windows 10 22H2 (ESU)'                            = '19045-Client'
    'Windows 10 21H2 / Enterprise LTSC 2021'           = '19044-Client'
    'Windows 10 1809 / Enterprise LTSC 2019'           = '17763-Client'
    'Windows 10 1607 / Enterprise LTSB 2016'           = '14393-Client'
    'Windows Server 2025'                              = '26100-Server'
    'Windows Server 2022'                              = '20348-Server'
    'Windows Server 2019'                              = '17763-Server'
    'Windows Server 2016'                              = '14393-Server'
    'Windows 11 23H2 (out of support)'                 = 'U-22631'
    'Windows Server 23H2 (out of support)'             = 'U-25398'
    'Windows Server 2012 R2 (out of support)'          = 'U-9600'
    'Windows Server 2012 (out of support)'             = 'U-9200'
}

# Symbols built from code points so the file stays plain ASCII.
$IconOk      = [string][char]0x2714   # heavy check mark
$IconBad     = [string][char]0x2716   # heavy X
$IconWarn    = [string][char]0x26A0   # warning sign
$IconInfo    = [string][char]0x2139   # information

$Maroon = [System.Drawing.Color]::FromArgb(139, 30, 45)
$StatusStyle = @{
    'Patched'     = @{ Back = [System.Drawing.Color]::FromArgb(46, 125, 50);  Icon = $IconOk;   Text = 'PATCHED - December 2026 updates are installed' }
    'Missing'     = @{ Back = [System.Drawing.Color]::FromArgb(198, 40, 40);  Icon = $IconBad;  Text = 'MISSING - install the updates listed below' }
    'Unsupported' = @{ Back = [System.Drawing.Color]::FromArgb(106, 27, 154); Icon = $IconWarn; Text = 'UNSUPPORTED - this Windows version gets no more security updates' }
    'Unknown'     = @{ Back = [System.Drawing.Color]::FromArgb(245, 124, 0);  Icon = $IconInfo; Text = 'UNKNOWN - could not confirm, check manually' }
}

# ---- Quick detection for the header line -------------------------------------
function Get-DetectedOsText {
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
    $cap = if ($os) { $os.Caption } else { $cv.ProductName }
    $ver = if ($cv.DisplayVersion) { $cv.DisplayVersion } else { $cv.ReleaseId }
    $bld = if ($cv.UBR) { "$($cv.CurrentBuildNumber).$($cv.UBR)" } else { $cv.CurrentBuildNumber }
    "$cap $ver  (build $bld)"
}

# ============================================================================
# Form
# ============================================================================
$form = New-Object System.Windows.Forms.Form
$form.Text = 'December 2026 Patch Tuesday - Patch Status Checker'
$form.Size = New-Object System.Drawing.Size(860, 680)
$form.MinimumSize = New-Object System.Drawing.Size(760, 600)
$form.StartPosition = 'CenterScreen'
$form.Font = New-Object System.Drawing.Font('Segoe UI', 9.5)
$form.BackColor = [System.Drawing.Color]::White
try { $form.Icon = [System.Drawing.SystemIcons]::Shield } catch { }

# Header
$header = New-Object System.Windows.Forms.Panel
$header.Dock = 'Top'; $header.Height = 72; $header.BackColor = $Maroon
$form.Controls.Add($header)

$lblTitle = New-Object System.Windows.Forms.Label
$lblTitle.Text = "Microsoft December 2026 Patch Tuesday"
$lblTitle.ForeColor = [System.Drawing.Color]::White
$lblTitle.Font = New-Object System.Drawing.Font('Segoe UI Semibold', 15)
$lblTitle.AutoSize = $true; $lblTitle.Location = New-Object System.Drawing.Point(18, 10)
$header.Controls.Add($lblTitle)

$lblSub = New-Object System.Windows.Forms.Label
$lblSub.Text = 'Patch Status Checker  |  Vairav Technology  |  read-only, installs nothing'
$lblSub.ForeColor = [System.Drawing.Color]::FromArgb(245, 220, 225)
$lblSub.AutoSize = $true; $lblSub.Location = New-Object System.Drawing.Point(20, 44)
$header.Controls.Add($lblSub)

# Step 1: OS selection
$grpOs = New-Object System.Windows.Forms.GroupBox
$grpOs.Text = ' 1. Select your Windows version '
$grpOs.Location = New-Object System.Drawing.Point(16, 84)
$grpOs.Size = New-Object System.Drawing.Size(812, 92)
$grpOs.Anchor = 'Top,Left,Right'
$form.Controls.Add($grpOs)

$cmbOs = New-Object System.Windows.Forms.ComboBox
$cmbOs.DropDownStyle = 'DropDownList'
$cmbOs.Location = New-Object System.Drawing.Point(14, 26)
$cmbOs.Size = New-Object System.Drawing.Size(360, 26)
foreach ($k in $OsChoices.Keys) { [void]$cmbOs.Items.Add($k) }
$cmbOs.SelectedIndex = 0
$grpOs.Controls.Add($cmbOs)

$chkOnline = New-Object System.Windows.Forms.CheckBox
$chkOnline.Text = 'Also ask Windows Update for pending updates (slower)'
$chkOnline.AutoSize = $true
$chkOnline.Location = New-Object System.Drawing.Point(392, 28)
$grpOs.Controls.Add($chkOnline)

$lblDetected = New-Object System.Windows.Forms.Label
$lblDetected.AutoSize = $true
$lblDetected.ForeColor = [System.Drawing.Color]::DimGray
$lblDetected.Location = New-Object System.Drawing.Point(14, 60)
$lblDetected.Text = "$IconInfo  This computer: " + (Get-DetectedOsText)
$grpOs.Controls.Add($lblDetected)

# Step 2: buttons
$btnRun = New-Object System.Windows.Forms.Button
$btnRun.Text = "  2. Run check"
$btnRun.Font = New-Object System.Drawing.Font('Segoe UI Semibold', 11)
$btnRun.BackColor = $Maroon; $btnRun.ForeColor = [System.Drawing.Color]::White
$btnRun.FlatStyle = 'Flat'; $btnRun.FlatAppearance.BorderSize = 0
$btnRun.Location = New-Object System.Drawing.Point(16, 188)
$btnRun.Size = New-Object System.Drawing.Size(180, 40)
$form.Controls.Add($btnRun)

$btnCsv = New-Object System.Windows.Forms.Button
$btnCsv.Text = 'Save CSV'; $btnCsv.Enabled = $false
$btnCsv.Location = New-Object System.Drawing.Point(210, 193)
$btnCsv.Size = New-Object System.Drawing.Size(100, 30)
$form.Controls.Add($btnCsv)

$btnHtml = New-Object System.Windows.Forms.Button
$btnHtml.Text = 'Save HTML report'; $btnHtml.Enabled = $false
$btnHtml.Location = New-Object System.Drawing.Point(318, 193)
$btnHtml.Size = New-Object System.Drawing.Size(140, 30)
$form.Controls.Add($btnHtml)

$btnCopy = New-Object System.Windows.Forms.Button
$btnCopy.Text = 'Copy result'; $btnCopy.Enabled = $false
$btnCopy.Location = New-Object System.Drawing.Point(466, 193)
$btnCopy.Size = New-Object System.Drawing.Size(110, 30)
$form.Controls.Add($btnCopy)

$progress = New-Object System.Windows.Forms.ProgressBar
$progress.Style = 'Marquee'; $progress.MarqueeAnimationSpeed = 30; $progress.Visible = $false
$progress.Location = New-Object System.Drawing.Point(590, 198)
$progress.Size = New-Object System.Drawing.Size(238, 20)
$progress.Anchor = 'Top,Left,Right'
$form.Controls.Add($progress)

# Step 3: status banner
$banner = New-Object System.Windows.Forms.Label
$banner.Location = New-Object System.Drawing.Point(16, 242)
$banner.Size = New-Object System.Drawing.Size(812, 54)
$banner.Anchor = 'Top,Left,Right'
$banner.TextAlign = 'MiddleLeft'
$banner.Padding = New-Object System.Windows.Forms.Padding(14, 0, 0, 0)
$banner.Font = New-Object System.Drawing.Font('Segoe UI Semibold', 13)
$banner.BackColor = [System.Drawing.Color]::FromArgb(236, 236, 236)
$banner.ForeColor = [System.Drawing.Color]::FromArgb(60, 60, 60)
$banner.Text = "$IconInfo  Choose your Windows version and click Run check"
$form.Controls.Add($banner)

# Results list
$list = New-Object System.Windows.Forms.ListView
$list.View = 'Details'; $list.FullRowSelect = $true; $list.GridLines = $true
$list.Location = New-Object System.Drawing.Point(16, 306)
$list.Size = New-Object System.Drawing.Size(812, 290)
$list.Anchor = 'Top,Bottom,Left,Right'
[void]$list.Columns.Add('Check', 200)
[void]$list.Columns.Add('Result', 590)
$form.Controls.Add($list)

$statusBar = New-Object System.Windows.Forms.StatusStrip
$statusText = New-Object System.Windows.Forms.ToolStripStatusLabel
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$statusText.Text = if ($isAdmin) { 'Running as administrator.' } else { 'Running without admin rights: the check still works, admin gives fuller update history.' }
[void]$statusBar.Items.Add($statusText)
$form.Controls.Add($statusBar)

# ============================================================================
# Behaviour
# ============================================================================
$script:Result = $null
$script:Job    = $null
$script:Handle = $null

function Add-Row([string]$name, [string]$value, [System.Drawing.Color]$color) {
    $item = New-Object System.Windows.Forms.ListViewItem($name)
    [void]$item.SubItems.Add($value)
    if ($color -and -not $color.IsEmpty) { $item.ForeColor = $color }
    [void]$list.Items.Add($item)
}

function Get-StatusColor([string]$s) {
    switch ($s) {
        'Patched'     { [System.Drawing.Color]::FromArgb(46, 125, 50) }
        'Missing'     { [System.Drawing.Color]::FromArgb(198, 40, 40) }
        'Unsupported' { [System.Drawing.Color]::FromArgb(106, 27, 154) }
        default       { [System.Drawing.Color]::FromArgb(200, 100, 0) }
    }
}

function Get-StatusIcon([string]$s) {
    switch ($s) { 'Patched' { $IconOk } 'Missing' { $IconBad } 'Unsupported' { $IconWarn } default { $IconInfo } }
}

function Show-Result($r) {
    $list.Items.Clear()
    $st = $StatusStyle[[string]$r.Status]
    if (-not $st) { $st = $StatusStyle['Unknown'] }
    $banner.BackColor = $st.Back
    $banner.ForeColor = [System.Drawing.Color]::White
    $text = "$($st.Icon)  $($st.Text)"
    if ($r.MissingKBs) { $text = "$($st.Icon)  MISSING: $($r.MissingKBs)" }
    $banner.Text = $text

    $grey = [System.Drawing.Color]::Empty
    Add-Row 'Computer'           $r.ComputerName $grey
    Add-Row 'Windows'            ("{0} {1}" -f $r.OS, $r.Version) $grey
    Add-Row 'Build'              $r.Build $grey
    Add-Row 'Version checked'    $r.SelectedOS $grey
    Add-Row ("{0}  Windows update" -f (Get-StatusIcon $r.OSUpdateStatus)) ("{0}: {1}" -f $r.OSUpdateStatus, $r.OSDetail) (Get-StatusColor $r.OSUpdateStatus)
    if ($r.OSUpdateExpected) { Add-Row '      Expected update' $r.OSUpdateExpected $grey }
    Add-Row ("{0}  .NET Framework" -f (Get-StatusIcon $r.DotNetStatus)) ("{0}: .NET {1}{2}" -f $r.DotNetStatus, $r.DotNetVersion, $(if ($r.DotNetExpected) { ", expected $($r.DotNetExpected) (CVE-2026-142748)" } else { '' })) (Get-StatusColor $r.DotNetStatus)
    if ($r.MissingKBs)  { Add-Row "$IconBad  Install these" $r.MissingKBs (Get-StatusColor 'Missing') }
    Add-Row 'Restart pending'    $(if ($r.RebootPending) { "Yes - restart to finish installing updates" } else { 'No' }) $(if ($r.RebootPending) { Get-StatusColor 'Unknown' } else { $grey })
    Add-Row 'IIS with ASP.NET'   $(if ($r.IIS_ASPNET) { 'Yes - NemesIIS (CVE-2026-142748) applies, patch .NET first' } else { 'No' }) $(if ($r.IIS_ASPNET) { Get-StatusColor 'Unknown' } else { $grey })
    Add-Row 'Exchange Server'    $(if ($r.ExchangeServer) { 'Yes - CVE-2026-145693, verify M2 mitigation (advisory 3.2)' } else { 'No' }) $(if ($r.ExchangeServer) { Get-StatusColor 'Unknown' } else { $grey })
    if ($r.PendingUpdates) { Add-Row 'Windows Update pending' $r.PendingUpdates $grey }
    if ($r.Notes) { foreach ($n in ($r.Notes -split '; ')) { Add-Row "$IconWarn  Note" $n (Get-StatusColor 'Unknown') } }
    Add-Row 'Checked at'         $r.CheckedAt $grey
}

function Set-Busy([bool]$busy) {
    $btnRun.Enabled = -not $busy
    $cmbOs.Enabled  = -not $busy
    $chkOnline.Enabled = -not $busy
    $progress.Visible = $busy
    $form.Cursor = if ($busy) { [System.Windows.Forms.Cursors]::AppStarting } else { [System.Windows.Forms.Cursors]::Default }
}

# Poll the background check so the window stays responsive.
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 300
$timer.Add_Tick({
    if ($script:Handle -and $script:Handle.IsCompleted) {
        $timer.Stop()
        try {
            $out = $script:Job.EndInvoke($script:Handle)
            $script:Result = @($out)[0]
            if ($script:Result) {
                Show-Result $script:Result
                $btnCsv.Enabled = $true; $btnHtml.Enabled = $true; $btnCopy.Enabled = $true
                $statusText.Text = "Check finished: $($script:Result.Status)"
            } else {
                $banner.Text = "$IconInfo  The check returned no result"
                $statusText.Text = 'No result returned.'
            }
        } catch {
            $banner.Text = "$IconWarn  The check failed: $($_.Exception.Message)"
        } finally {
            $script:Job.Dispose(); $script:Job = $null; $script:Handle = $null
            Set-Busy $false
        }
    }
})

$btnRun.Add_Click({
    $list.Items.Clear()
    $btnCsv.Enabled = $false; $btnHtml.Enabled = $false; $btnCopy.Enabled = $false
    $banner.BackColor = [System.Drawing.Color]::FromArgb(236, 236, 236)
    $banner.ForeColor = [System.Drawing.Color]::FromArgb(60, 60, 60)
    $banner.Text = "$IconInfo  Checking installed updates, please wait..."
    $statusText.Text = if ($chkOnline.Checked) { 'Asking Windows Update (read-only). This can take a few minutes...' } else { 'Checking...' }
    Set-Busy $true

    $selKey = $OsChoices[[string]$cmbOs.SelectedItem]
    $script:Job = [PowerShell]::Create()
    [void]$script:Job.AddScript($CheckBlock.ToString()).AddArgument([bool]$chkOnline.Checked).AddArgument([string]$selKey)
    $script:Handle = $script:Job.BeginInvoke()
    $timer.Start()
})

$btnCsv.Add_Click({
    if (-not $script:Result) { return }
    $dlg = New-Object System.Windows.Forms.SaveFileDialog
    $dlg.Filter = 'CSV file (*.csv)|*.csv'
    $dlg.FileName = "PatchStatus_$($script:Result.ComputerName)_$(Get-Date -Format yyyyMMdd).csv"
    if ($dlg.ShowDialog() -eq 'OK') {
        $script:Result | Export-Csv -Path $dlg.FileName -NoTypeInformation -Encoding UTF8
        $statusText.Text = "Saved $($dlg.FileName)"
    }
})

$btnHtml.Add_Click({
    if (-not $script:Result) { return }
    $dlg = New-Object System.Windows.Forms.SaveFileDialog
    $dlg.Filter = 'HTML report (*.html)|*.html'
    $dlg.FileName = "PatchStatus_$($script:Result.ComputerName)_$(Get-Date -Format yyyyMMdd).html"
    if ($dlg.ShowDialog() -eq 'OK') {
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
        $rows = $script:Result.PSObject.Properties | ForEach-Object { [PSCustomObject]@{ Item = $_.Name; Value = [string]$_.Value } }
        $frag = $rows | ConvertTo-Html -Fragment
        $frag = $frag -replace '<td>(Patched|Missing|Unsupported|Unknown)</td>', '<td class="$1">$1</td>'
        $body = "<h1>Microsoft December 2026 Patch Tuesday - Patch Status</h1><p class='sub'>$($script:Result.ComputerName) - generated $(Get-Date -Format 'yyyy-MM-dd HH:mm') - read-only check</p>" + ($frag -join "`n")
        ConvertTo-Html -Head $css -Body $body -Title 'December 2026 Patch Status' | Out-File -FilePath $dlg.FileName -Encoding UTF8
        $statusText.Text = "Saved $($dlg.FileName)"
    }
})

$btnCopy.Add_Click({
    if (-not $script:Result) { return }
    $txt = ($script:Result.PSObject.Properties | ForEach-Object { "{0}: {1}" -f $_.Name, $_.Value }) -join "`r`n"
    [System.Windows.Forms.Clipboard]::SetText($txt)
    $statusText.Text = 'Result copied to the clipboard. Paste it into an email or ticket.'
})

$form.Add_FormClosing({ if ($script:Job) { try { $script:Job.Stop(); $script:Job.Dispose() } catch { } } })

[void]$form.ShowDialog()
$form.Dispose()
