/ip firewall address-list
add list=restricted-vpn address=10.8.0.11 comment="Restricted Windows laptop"
add list=restricted-vpn address=10.8.0.12 comment="Restricted Windows laptop 2"
add list=private-ranges address=10.0.0.0/8
add list=private-ranges address=172.16.0.0/12
add list=private-ranges address=192.168.0.0/16
add list=private-ranges address=100.64.0.0/10
# doh-servers (Cloudflare, Google, Quad9, AdGuard) already existed on the router

/interface wireguard peers
add interface=wg-home name="Restricted-Laptop" public-key="<laptop 1 public key>" allowed-address=10.8.0.11/32 comment="Windows 11 restricted VPN"
add interface=wg-home name="Restricted-Laptop2" public-key="<laptop 2 public key>" allowed-address=10.8.0.12/32 comment="Windows 11 restricted VPN 2"
