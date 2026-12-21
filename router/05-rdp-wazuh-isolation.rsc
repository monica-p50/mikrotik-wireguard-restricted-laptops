# Office PCs the laptops may reach by Remote Desktop
/ip firewall address-list
add list=rdp-office-pcs address=192.168.10.21 comment="Office PC .21"
add list=rdp-office-pcs address=192.168.10.22 comment="Office PC .22"
add list=rdp-office-pcs address=192.168.10.23 comment="Office PC .23"
add list=rdp-office-pcs address=192.168.10.24 comment="Office PC .24"

/ip firewall filter
add chain=rvpn action=accept protocol=tcp src-address-list=restricted-vpn dst-address-list=rdp-office-pcs dst-port=3389 comment="RVPN: RDP laptops to office PCs" place-before=[find where comment="RVPN: no LAN, modem LAN, VPS or other peers"]
add chain=rvpn action=accept protocol=udp src-address-list=restricted-vpn dst-address-list=rdp-office-pcs dst-port=3389 comment="RVPN: RDP udp laptops to office PCs" place-before=[find where comment="RVPN: no LAN, modem LAN, VPS or other peers"]

# Wazuh agents on the laptops reach the VPS through its tunnel address
add chain=rvpn action=accept protocol=tcp src-address-list=restricted-vpn dst-address=10.9.0.1 dst-port=1514,1515 comment="RVPN: Wazuh agents to VPS" place-before=[find where comment="RVPN: no LAN, modem LAN, VPS or other peers"]

# Other office devices may not start connections to the laptops
add chain=forward action=drop connection-state=new src-address=192.168.10.0/24 dst-address-list=restricted-vpn out-interface=wg-home comment="RVPN: other LAN devices cannot start connections to laptops" place-before=[find where comment="WinBox from VPN admins"]
