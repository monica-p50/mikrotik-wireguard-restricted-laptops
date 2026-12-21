# Run in an elevated PowerShell. Set $ip to this laptop's tunnel address.
$ip = "10.8.0.11"

# Safety net: revert the lockdown after 15 minutes (deleted once the tests pass)
$t = (Get-Date).AddMinutes(15).ToString("HH:mm")
schtasks /create /tn "UndoLockdown" /tr "powershell -NoProfile -Command Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction Allow" /sc once /st $t /ru SYSTEM /f

Get-NetFirewallRule -DisplayName "VPNONLY*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName "VPNONLY tunnel traffic" -Direction Outbound -Action Allow -LocalAddress $ip -Profile Any
New-NetFirewallRule -DisplayName "VPNONLY wg handshake" -Direction Outbound -Action Allow -Protocol UDP -RemotePort 51820 -Profile Any
New-NetFirewallRule -DisplayName "VPNONLY dhcp" -Direction Outbound -Action Allow -Protocol UDP -LocalPort 68 -RemotePort 67 -Profile Any
Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultOutboundAction Block

# After the tunnel-on and tunnel-off tests pass:
schtasks /delete /tn "UndoLockdown" /f
