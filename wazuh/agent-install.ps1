# Wazuh agent on a laptop (planned; needs administrator access to the laptop)
# The VPS accepts agents only from the router's tunnel address, so the manager address is 10.9.0.1
$v = "<same version as the server>"
Invoke-WebRequest "https://packages.wazuh.com/4.x/windows/wazuh-agent-$v-1.msi" -OutFile "$env:TEMP\wazuh-agent.msi"
msiexec.exe /i "$env:TEMP\wazuh-agent.msi" /q WAZUH_MANAGER="10.9.0.1" WAZUH_AGENT_NAME="$env:COMPUTERNAME"
NET START WazuhSvc

# Added to C:\Program Files (x86)\ossec-agent\ossec.conf, then Restart-Service WazuhSvc
<localfile><location>Microsoft-Windows-DNS-Client/Operational</location><log_format>eventchannel</log_format></localfile>
<localfile><location>Microsoft-Windows-PowerShell/Operational</location><log_format>eventchannel</log_format></localfile>
<localfile><location>Microsoft-Windows-Sysmon/Operational</location><log_format>eventchannel</log_format></localfile>
<syscheck><directories check_all="yes" whodata="yes">C:\Users\*\Desktop,C:\Users\*\Documents,C:\Users\*\Downloads</directories></syscheck>
