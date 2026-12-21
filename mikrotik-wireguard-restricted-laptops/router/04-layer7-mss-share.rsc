# Layer 7 backup block (matches the first bytes of each connection)
/ip firewall layer7-protocol
add name=rvpn-blocked regexp="instagram\\.com|cdninstagram\\.com|facebook\\.com|facebook\\.net|fbcdn\\.net|fbsbx\\.com|messenger\\.com|youtube\\.com|youtu\\.be|youtube-nocookie\\.com|googlevideo\\.com|ytimg\\.com|youtubei\\.googleapis\\.com|claude\\.ai|claude\\.com|anthropic\\.com|claudeusercontent\\.com"

/ip firewall filter
add chain=rvpn action=reject reject-with=tcp-reset protocol=tcp dst-port=443 layer7-protocol=rvpn-blocked comment="RVPN: L7 block sites" place-before=[find where comment="RVPN: internet via WAN1"]

# MSS clamp for tunnel traffic
/ip firewall mangle
add chain=forward action=change-mss new-mss=clamp-to-pmtu passthrough=yes protocol=tcp tcp-flags=syn in-interface=wg-home src-address-list=restricted-vpn comment="RVPN: MSS clamp"
add chain=forward action=change-mss new-mss=clamp-to-pmtu passthrough=yes protocol=tcp tcp-flags=syn out-interface=wg-home dst-address-list=restricted-vpn comment="RVPN: MSS clamp"

# One share rule per laptop, placed above the private-range drop
/ip firewall filter
add chain=rvpn action=accept protocol=tcp src-address=10.8.0.11 dst-address=192.168.10.21 dst-port=445 comment="RVPN: SMB to office PC" place-before=[find where comment="RVPN: no LAN, modem LAN, VPS or other peers"]
add chain=rvpn action=accept protocol=tcp src-address=10.8.0.12 dst-address=192.168.10.21 dst-port=445 comment="RVPN: SMB laptop2 to office PC" place-before=[find where comment="RVPN: no LAN, modem LAN, VPS or other peers"]
