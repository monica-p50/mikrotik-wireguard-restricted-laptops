# Store every event so router lines can be searched
sed -i 's|<logall>no</logall>|<logall>yes</logall>|' /var/ossec/etc/ossec.conf
/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
