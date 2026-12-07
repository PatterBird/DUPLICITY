# Grab services listening on network (TCP, UDP, IPv4 | IPv6)
$processes = ???
Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess, @{Name="ProcessName";Expression={(Get-Process -Id $_.OwningProcess).ProcessName}} | Sort-Object LocalPort | Format-Table -AutoSize
Get-NetUDPEndpoint | Select-Object LocalAddress, LocalPort, OwningProcess, @{Name="ProcessName";Expression={(Get-Process -Id $_.OwningProcess).ProcessName}} | Sort-Object LocalPort | Format-Table -AutoSize


# Verify the auth of thoes services
forech ($proc in $processes){
	$check = Get-Process $proc | Select-Object -ExpandProperty Path | Get-AuthenticodeSignature
	if ($check != "verified process"){
		Write-Host $proc
	}
}

# Flag certain ports

# Get PPID etc. for target processes


