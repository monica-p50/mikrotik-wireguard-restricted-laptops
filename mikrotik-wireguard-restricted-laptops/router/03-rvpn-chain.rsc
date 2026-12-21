# Website-name rules (backup layer): 18 domains, exact and wildcard, plus DoH hostnames
{
:foreach d in={"instagram.com";"cdninstagram.com";"facebook.com";"facebook.net";"fbcdn.net";"fbsbx.com";"fb.com";"messenger.com";"youtube.com";"youtu.be";"youtube-nocookie.com";"googlevideo.com";"ytimg.com";"youtubei.googleapis.com";"claude.ai";"claude.com";"anthropic.com";"claudeusercontent.com"} do={
 /ip firewall filter add chain=rvpn action=reject reject-with=tcp-reset protocol=tcp dst-port=443 tls-host=$d comment=("RVPN block ".$d)
 /ip firewall filter add chain=rvpn action=reject reject-with=tcp-reset protocol=tcp dst-port=443 tls-host=("*.".$d) comment=("RVPN block *.".$d)
}
:foreach d in={"dns.google";"cloudflare-dns.com";"mozilla.cloudflare-dns.com";"chrome.cloudflare-dns.com";"dns.quad9.net";"doh.opendns.com";"dns.nextdns.io";"dns.adguard-dns.com"} do={
 /ip firewall filter add chain=rvpn action=reject reject-with=tcp-reset protocol=tcp dst-port=443 tls-host=$d comment=("RVPN block DoH ".$d)
}
}

# Base rules of the restricted chain
/ip firewall filter
add chain=rvpn action=drop connection-state=invalid comment="RVPN: invalid"
add chain=rvpn action=drop dst-address-list=private-ranges comment="RVPN: no LAN, modem LAN, VPS or other peers"
add chain=rvpn action=drop protocol=udp dst-port=53,853 comment="RVPN: no external DNS"
add chain=rvpn action=drop protocol=tcp dst-port=53,853 comment="RVPN: no external DNS/DoT"
add chain=rvpn action=drop protocol=udp dst-port=443 comment="RVPN: block QUIC so browsers fall back to TLS"
add chain=rvpn action=reject reject-with=tcp-reset protocol=tcp dst-port=443 dst-address-list=doh-servers comment="RVPN: block DoH IPs"
add chain=rvpn action=accept out-interface=ether1 comment="RVPN: internet via WAN1"
add chain=rvpn action=accept out-interface=ether2 comment="RVPN: internet via WAN2"
add chain=rvpn action=drop comment="RVPN: everything else"
