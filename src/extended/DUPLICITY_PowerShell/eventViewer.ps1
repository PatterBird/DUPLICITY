function Get-EventFields($event) {
    $xml = [xml]$event.ToXml()
    $fields = @{}
    foreach ($tag in $xml.Event.EventData.Data) { $fields[$tag.Name] = $tag.'#text' }
    $fields
}

# Write-Host "`t[?] Searching for..."
# Get-WinEvent -LogName Application, System | Where-Object { $_.Message -like '*hacker*' }

############### SYSTEM ###############
Write-Host "`n`t[?] Parsing System Log"
$sysEvents = Get-WinEvent -FilterHashtable @{
        LogName = "System"
        Id = 104, 7034, 7045
    } -ErrorAction SilentlyContinue

Write-Host "`n`t`t[!] Searching for Cleared Logs"
foreach($event in $sysEvents | Where-Object Id -eq 104){
    $cleared = ([xml]$evt.ToXml()).Event.UserData.LogFileCleared
    Write-Host "`t`t   [-] An Event Log was cleared at $($evt.TimeCreated)" -ForegroundColor Red
    Write-Host "`t`t`tThe $($cleared.Channel) log was affected"
}

Write-Host "`n`t`t[!] Searching for Terminated  Services"
foreach($event in $sysEvents | Where-Object Id -in 7034){
    Write-Host "`t`t   [-] Service $($event.Properties[0].Value) was terminated at $($event.TimeCreated)" -ForegroundColor Red
}

Write-Host "`n`t`t[!] Searching for Installed Services"
foreach($event in $sysEvents | Where-Object Id -eq 7045){
    $svc = Get-EventFields $event
    Write-Host "`t`t   [-] Service $($svc['ServiceName']) installed at $($event.TimeCreated)  " -ForegroundColor Yellow
    Write-Host "`t`t`tPath: $($svc['ImagePath'])"
    Write-Host "`t`t`tAccount: $($svc['AccountName'])"
    Write-Host "`t`t`tStart: $($svc['StartType'])"
}

############### SECURITY ###############
Write-Host "`n`t[?] Parsing Security Log"
$secEvents = Get-WinEvent -FilterHashtable @{
        LogName = "Security"
        Id = 1102, 4625, 4663, 4660, 4726, 5025, 5029, 5030, 5035, 5037
    } -ErrorAction SilentlyContinue

Write-Host "`n`t`t[!] Searching for Cleared Security Log"
foreach($event in $secEvents | Where-Object Id -eq 1102){
    Write-Host "`t`t   [-] The Security log was cleared at $($event.TimeCreated)" -ForegroundColor Red
}

Write-Host "`n`t`t[!] Searching for Down Firewall Periods" #
foreach($event in $secEvents | Where-Object Id -in 5025, 5029, 5030, 5035, 5037){
    Write-Host "`t`t   [-] The Firewall was stopped or errored at $($event.TimeCreated)" -ForegroundColor Red
}

Write-Host "`n`t`t[!] Searching for Deleted Users"
foreach($event in $secEvents | Where-Object Id -eq 4726){
    $delUser = Get-EventFields $event
    Write-Host "`t`t   [-] The user $($delUser['TargetUserName']) was removed at $($event.TimeCreated)" -ForegroundColor Yellow
}

# Under development in the event that sysinternals not Installed
<#
Write-Host "`n`t`t[!] Checking Recent File System Activity (Past 2 hours)"
$modifyBits = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000
$apps = "C:\Windows\explorer.exe", "MsMpEng.exe", "C:\Windows\System32\RuntimeBroker.exe", " C:\Windows\System32\svchost.exe", "C:\Windows\System32\CompatTelRunner.exe", " C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
foreach($event in $secEvents | Where-Object {$_.Id -in 4663, 4660 -and $_.TimeCreated -ge (Get-Date).AddHours(-2)}){
    $foundFile = Get-EventFields $event
    if ($event.Id -eq 4660 -and -not ($foundFile.ProcessName -in $apps)){
        Write-Host "`t`t   [-] The file / folder '$($foundFile.ObjectName)' was deleted at $($event.TimeCreated)" -ForegroundColor Red
    } elseif ($event.Id -eq 4663 -and -not ($foundFile.AccessMask -in $modifyBits -or $foundFile.ProcessName -in $apps)){
        Write-Host "`t`t   [-] '$($foundFile.ObjectName)' was created / modifed by $($foundFile.ProcessName) at $($event.TimeCreated)" -ForegroundColor Yellow
    }
}
#>

# May be very noisy so this is moved to failedAuths.ps1
<#
Write-Host "`n`t`t[!] Searching for target failed Authentications (All Time)"
foreach($event in $secEvents | Where-Object Id -eq 4625){
    $failedAuth = Get-EventFields $event
    if ($failedAuth['LogonType'] -notin '2', '3', '8'){continue}

    $user = "$($failedAuth['TargetDomainName'])\$($failedAuth['TargetUserName'])"
    if($failedAuth['SubStatus'] -eq "0xc0000064") {
        Write-Host "`t`t   [-] Attempted logon of non-existent user $user at $($event.TimeCreated)" -ForegroundColor Yellow
        if ($failedAuth['IpAddress'] -and $failedAuth['IpAddress'] -ne '-') {
            Write-Host "`t`t`t  Source IP: $($failedAuth['IpAddress'])"
        }
    } elseif ($failedAuth['SubStatus'] -eq "0xc000006a") {
        Write-Host "`t`t   [-] Failed password attempt for user $user at $($event.TimeCreated)" -ForegroundColor Yellow
        if ($failedAuth['IpAddress'] -and $failedAuth['IpAddress'] -ne '-') {
            Write-Host "`t`t`t  Source IP: $($failedAuth['IpAddress'])"
        }
    }
}
#>

############### APPLICATION ###############
Write-Host "`n`t[?] Parsing Application Log"
<#
$appEvents = Get-WinEvent -FilterHashtable @{
        LogName = "Application"
        Id = XXX
    } -ErrorAction SilentlyContinue
#>

############### MS DEFENDER ###############
Write-Host "`n`t[?] Parsing MS Defender Log"
$defendEvents = Get-WinEvent -FilterHashtable @{
        LogName = "Microsoft-Windows-Windows Defender/Operational"
        Id = 1117, 1118, 1119, 1120, 5001, 5010, 5012
    } -ErrorAction SilentlyContinue

Write-Host "`t`t[!] Defender Sucessful Remedations" -ForegroundColor Green
foreach($event in $defendEvents | Where-Object Id -eq 1117){
    $success = Get-EventFields $event
    Write-Host "`t`t   [-] $($event.TimeCreated)  $($success['Threat Name'])  [$($success['Severity Name'])]"
    Write-Host "`t`t`tPath: $($success['Path'])"
    Write-Host "`t`t`tAction: $($success['Action Name'])"
}

Write-Host "`n`t`t[!] Defender FAILED Remedations"
foreach($event in $defendEvents | Where-Object Id -in 1118, 1119, 1120){
    $failed = Get-EventFields $event
    $isResolved = $defendEvents | Where-Object {
        $_.Id -eq 1117 -and (Get-EventFields $_)['Detection ID'] -eq $failed['Detection ID']
    }
    if (-not $isResolved) { 
        Write-Host "`t`t[!] No successful later remediation found for this event!" -ForegroundColor Red 
    } else{
         Write-Host "`t`t[!] This event may have been partially remediated later on" -ForegroundColor Yellow
    }

    Write-Host "`t`t`t[-] $($event.TimeCreated)  $($failed['Threat Name'])  [$($failed['Severity Name'])]"
    Write-Host "`t`t`tError: $($failed['Error Code']) - $($failed['Error Description'])"
    Write-Host "`t`t`tProcess: $($failed['Process Name'])"
    Write-Host "`t`t`tOrigin: $($failed['Origin Name']) / $($failed['Source Name'])"
    Write-Host "`t`t`tDetection: $($failed['Detection ID'])"
}

Write-Host "`n`t`t[!] Locating When Defender Features Were Disabled"
$infoID = @{
    5001 = 'Real-time protection disabled'
    5010 = 'Malware/PUP scanning disabled'
    5012 = 'Virus scanning disabled'
}
foreach($event in $defendEvents | Where-Object Id -in 5001, 5010, 5012){
    Write-Host "`t`t`t$($event.TimeCreated) $($infoID[$event.Id])" -ForegroundColor Yellow
}

# Etc...
# Write-Host "`n`t[?] Parsing XXXX Log"