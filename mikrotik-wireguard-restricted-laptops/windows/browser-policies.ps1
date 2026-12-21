# Run in an elevated PowerShell, then restart Chrome and Edge completely
$d = "instagram.com","facebook.com","fb.com","messenger.com","youtube.com","youtu.be","youtube-nocookie.com","claude.ai","claude.com","anthropic.com"
foreach ($b in "Google\Chrome","Microsoft\Edge") {
  $k = "HKLM:\SOFTWARE\Policies\$b"
  New-Item -Path "$k\URLBlocklist" -Force | Out-Null
  $i = 1; foreach ($x in $d) { New-ItemProperty -Path "$k\URLBlocklist" -Name $i -Value $x -PropertyType String -Force | Out-Null; $i++ }
  New-ItemProperty -Path $k -Name DnsOverHttpsMode -Value "off" -PropertyType String -Force | Out-Null
  New-ItemProperty -Path $k -Name BuiltInDnsClientEnabled -Value 0 -PropertyType DWord -Force | Out-Null
}
New-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Google\Chrome" -Name IncognitoModeAvailability -Value 1 -PropertyType DWord -Force | Out-Null
New-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name InPrivateModeAvailability -Value 1 -PropertyType DWord -Force | Out-Null
