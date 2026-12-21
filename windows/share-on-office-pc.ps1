# On the office PC (192.168.10.21), elevated PowerShell
net user share_work * /add
New-SmbShare -Name "share_work" -Path "E:\share_work" -ChangeAccess "$env:COMPUTERNAME\share_work"
icacls "E:\share_work" /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "$env:COMPUTERNAME\share_work:(OI)(CI)M"
New-NetFirewallRule -DisplayName "SMB from restricted laptop" -Direction Inbound -Protocol TCP -LocalPort 445 -RemoteAddress 10.8.0.11 -Action Allow

# Checks
net localgroup administrators          # share_work must not be listed
Get-SmbShareAccess -Name share_work      # only the share_work account
