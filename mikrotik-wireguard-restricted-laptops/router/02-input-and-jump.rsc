{
:local a [/ip firewall filter find where comment="WinBox from VPN admins"]
/ip firewall filter add chain=input action=accept in-interface=wg-home src-address-list=restricted-vpn dst-address=10.8.0.1 protocol=udp dst-port=53 comment="RVPN: DNS udp" place-before=$a
/ip firewall filter add chain=input action=accept in-interface=wg-home src-address-list=restricted-vpn dst-address=10.8.0.1 protocol=tcp dst-port=53 comment="RVPN: DNS tcp" place-before=$a
/ip firewall filter add chain=input action=accept in-interface=wg-home src-address-list=restricted-vpn dst-address=10.8.0.1 protocol=icmp comment="RVPN: ping router" place-before=$a
/ip firewall filter add chain=input action=drop in-interface=wg-home src-address-list=restricted-vpn comment="RVPN: no other router access" place-before=$a
/ip firewall filter add chain=forward action=jump jump-target=rvpn in-interface=wg-home src-address-list=restricted-vpn comment="RVPN: jump" place-before=$a
}
