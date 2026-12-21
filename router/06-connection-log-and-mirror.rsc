# Connection log of the restricted laptops (the router already forwards firewall logs to Wazuh
# through the logging action vpssyslog: 10.9.0.1, UDP 514)
/system logging set [find where action=memory and topics=info] topics=info,!firewall
/ip firewall filter add chain=rvpn action=log log-prefix="RVPN " connection-state=new place-before=0

# Optional mirror of DNS and web handshakes to the VPS (not confirmed working)
/ip firewall mangle
add chain=prerouting action=sniff-tzsp sniff-target=10.9.0.1 sniff-target-port=37008 in-interface=wg-home src-address-list=restricted-vpn protocol=udp dst-port=53 comment="RVPN: mirror DNS"
add chain=prerouting action=sniff-tzsp sniff-target=10.9.0.1 sniff-target-port=37008 in-interface=wg-home src-address-list=restricted-vpn protocol=tcp dst-port=80,443 connection-bytes=0-4000 comment="RVPN: mirror web handshakes"
