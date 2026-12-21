# Restricted VPN-only laptops (MikroTik + WireGuard + Wazuh)

Access control and monitoring for company laptops: the laptop reaches the internet **only through a WireGuard tunnel** to the office router, with selected sites blocked, the office network isolated, and every connection logged to Wazuh and shown in a dashboard page.

> All addresses, names and accounts in this repository are **examples** (LAN `192.168.10.0/24`, VPN `10.8.0.0/24`, monitoring tunnel `10.9.0.0/24`). Replace the `<placeholders>` and test in a lab first. The commands change firewall behaviour: use RouterOS Safe Mode and release it before closing the terminal.

## What it does
- Windows Firewall **default-deny** plus the tunnel: no VPN means no internet on any network.
- Chrome and Edge URL policy blocks selected sites; router TLS-name and Layer 7 rules are a backup.
- A dedicated firewall chain (`rvpn`) isolates the laptops from the LAN, with narrow exceptions: one SMB share, Remote Desktop to listed PCs, Wazuh agent ports.
- Every new connection is logged to Wazuh (decoder `rvpn`, rule `100490`) and shown on a **TVM Devices** page of a Node.js SOC dashboard ("TVM" is just the device-group name used here).

## Diagrams

### Architecture
```mermaid
flowchart LR
  L["Restricted laptop (Windows 11)"] -->|"WireGuard tunnel, UDP 51820"| R["MikroTik hEX router"]
  R -->|"rvpn firewall chain, WAN1 or WAN2"| I(("Internet"))
  R -->|"SMB 445"| P1["Office PC: shared folder"]
  R -->|"RDP 3389"| P2["Office PCs"]
  R -.->|"blocked"| N["Office LAN, modem network, other VPN peers"]
  R -->|"syslog: RVPN connection log"| W["Wazuh server"]
  L -.->|"Wazuh agent (planned)"| W
  W --> D["SOC LAB dashboard: TVM Devices page"]
```

### What the router does with a laptop's traffic
```mermaid
flowchart TD
  A["Packet arrives on wg-home"] --> B{"Source in restricted-vpn list?"}
  B -->|"No"| Z["Existing rules, unchanged"]
  B -->|"Yes"| C["Log new connection (RVPN)"]
  C --> D{"Blocked site name?"}
  D -->|"Yes"| X1["Reject"]
  D -->|"No"| E{"Allowed exception: SMB, RDP or Wazuh ports?"}
  E -->|"Yes"| OK1["Accept"]
  E -->|"No"| F{"Private address?"}
  F -->|"Yes"| X2["Drop"]
  F -->|"No"| G{"DNS bypass, QUIC or DoH?"}
  G -->|"Yes"| X3["Drop or reject"]
  G -->|"No"| H["Accept out through WAN1 or WAN2"]
```

### Why there is no internet without the VPN
```mermaid
flowchart LR
  A["App on the laptop"] --> B{"Tunnel up?"}
  B -->|"Yes"| C["Traffic uses the tunnel address: Windows Firewall allows it"]
  C --> D["Router rules and logging apply"]
  B -->|"No"| E["No allow rule matches: Windows Firewall blocks it"]
```

## Layout
| Folder | Contents |
|---|---|
| `router/` | RouterOS commands, in order (address lists, firewall chain, logging) |
| `windows/` | Tunnel template, browser policies, lockdown, share, auditing, Remote Desktop |
| `wazuh/` | Decoder, rule, agent install |
| `soclab/` | TVM Devices module, test, install script, change list |
| `docs/` | Checks, rollback, Sysmon, failover and repair notes |

## Use
1. Read `router/` in order and replace the placeholders. Use Safe Mode and release it (`Ctrl+X`) before closing the terminal.
2. On each laptop create its own WireGuard tunnel (never reuse keys), then run `windows/browser-policies.ps1` and `windows/vpn-only-lockdown.ps1` with that laptop's tunnel address.
3. Test with the tunnel on and off before removing the safety task.

## Lessons learned
- Router-level site blocking does not see the larger TLS handshake of current browsers, so browser policy is the primary block.
- Chrome's own DNS and Secure DNS must be forced to the system resolver, or pages fail when external DNS is dropped.
- Windows Home cannot host Remote Desktop, so the laptops act as clients to Pro PCs.
- A RouterOS Safe Mode session that ends before it is released undoes your changes.

## Limits
Logs show addresses, site names and timing, not page contents or keystrokes. Tell users in writing what is recorded and check local monitoring rules.

## Licence
MIT, see `LICENSE`.
