# Run this script in an elevated PowerShell session.
# It enables Windows file-system auditing and adds an audit rule to SecureFiles.
# This is required for Event ID 4663 (real file read/write auditing).

$ErrorActionPreference = "Stop"

# This script must be run from an elevated (Administrator) PowerShell.
$principal = New-Object System.Security.Principal.WindowsPrincipal([System.Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Administrator privileges are required. Right-click PowerShell and choose 'Run as administrator', then run this script again."
}

$SecureFiles = Join-Path $PSScriptRoot "SecureFiles"
New-Item -ItemType Directory -Force -Path $SecureFiles | Out-Null

Write-Host "Enabling Windows File System auditing..."
auditpol /set /subcategory:"File System" /success:enable /failure:enable | Out-Null

$acl = Get-Acl $SecureFiles
$identity = New-Object System.Security.Principal.SecurityIdentifier("S-1-1-0") # Everyone
$rights = [System.Security.AccessControl.FileSystemRights]::ReadData `
        -bor [System.Security.AccessControl.FileSystemRights]::WriteData `
        -bor [System.Security.AccessControl.FileSystemRights]::AppendData `
        -bor [System.Security.AccessControl.FileSystemRights]::Delete
$inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit `
         -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
$prop = [System.Security.AccessControl.PropagationFlags]::None
$auditFlags = [System.Security.AccessControl.AuditFlags]::Success -bor [System.Security.AccessControl.AuditFlags]::Failure
$rule = New-Object System.Security.AccessControl.FileSystemAuditRule(
    $identity, $rights, $inherit, $prop, $auditFlags
)
$acl.AddAuditRule($rule)
Set-Acl -Path $SecureFiles -AclObject $acl

Write-Host "Audit policy configured for $SecureFiles"
Write-Host "Restart the client agent after this script completes."
