# Remove old ACL setup - Keeps issues from spawning when re running
$acl.PurgeAuditRules($everyone)

# Sets up auditing for certain files.
auditpol /set /subcategory:"File System" /success:enable /failure:enable

$paths = "$env:SystemDrive\Users\Public", "$env:SystemDrive\Users\Administrator", "$env:SystemDrive\inetpub\"
foreach ($path in $paths){
	if ([string]::IsNullOrWhiteSpace($path) -or -not (Test-Path -Path $path)) {
        Write-Warning "Skipping '$path' (path does not exist)."
        continue
    }
	try{
		$acl = Get-Acl -Path $path -Audit -ErrorAction Stop
		$auditRule = New-Object System.Security.AccessControl.FileSystemAuditRule("Everyone", "WriteData, AppendData, Delete, DeleteSubdirectoriesAndFiles", "ContainerInherit, ObjectInherit", "None", "Success")
		$acl.AddAuditRule($auditRule)
		Set-Acl -Path $path -AclObject $acl -ErrorAction Stop
	}
	catch{
		Write-Warning "Failed to configure auditing for $path"
	}
}

