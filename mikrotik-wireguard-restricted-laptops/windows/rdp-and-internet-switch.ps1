# On an office PC that laptops connect to (Windows Pro or higher), elevated PowerShell
Set-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 0
New-NetFirewallRule -DisplayName "RDP from restricted laptops" -Direction Inbound -Protocol TCP -LocalPort 3389 -RemoteAddress 10.8.0.11-10.8.0.50 -Action Allow -Profile Any
New-NetFirewallRule -DisplayName "RDP udp from restricted laptops" -Direction Inbound -Protocol UDP -LocalPort 3389 -RemoteAddress 10.8.0.11-10.8.0.50 -Action Allow -Profile Any
net user rdp_user * /add
Add-LocalGroupMember -Group "Remote Desktop Users" -Member "rdp_user"
net localgroup administrators          # rdp_user must not be listed

# Normal internet for a laptop, administrator only (then reverse it)
Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction Allow
Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction Block
