# Homelab Assets

**Sources:** Proxmox cluster (`pvesh get /cluster/resources --type vm`), Check Point management host objects (sms-01), and traffic fingerprinting from `management-logs` (last-24h source/destination analysis, MAC/ARP not available).
**Snapshot date:** 2026-09-18 (Proxmox pull) / 2026-09-19 (Check Point cross-reference + fingerprinting)

Every asset — Proxmox guest or physical/bare-metal — is listed together per VLAN. `Host` is the actual hypervisor (`proxmox-01`, `proxmox-02`, `THEISLAND`) for virtualized assets, or the literal `physical` for bare-metal. `VMID` is blank for anything not a Proxmox guest. VLAN 20 additionally has an `IP Type` column (`DHCP (reserved)`) — every other VLAN is static-only, so the column doesn't apply there.

**Keep each VLAN table's rows in ascending order by the last octet of the IP address** — when adding a new asset, insert its row in numeric position rather than appending at the end.

## VLAN 10 — Management (10.0.10.0/24)

Management services.

| Name           | Host       | IP         |  VMID | Description                                                   |
| -------------- | ---------- | ---------- | ----: | ------------------------------------------------------------- |
| gw-3600-VLAN10 | physical   | 10.0.10.1  |       | gw-3600                                                       |
| ap-01          | physical   | 10.0.10.3  |       | Access point                                                  |
| ap-02          | physical   | 10.0.10.4  |       | Access point                                                  |
| sw-usw         | physical   | 10.0.10.5  |       | Ubiquiti 24-port switch                                       |
| sw-edge        | physical   | 10.0.10.6  |       | Ubiquiti EdgeMAX 24-port switch                               |
| sw-tp-link     | physical   | 10.0.10.7  |       | TP-Link TL-SG108E switch, named CP object                     |
| proxmox-01     | physical   | 10.0.10.11 |       | Proxmox hypervisor host                                       |
| proxmox-02     | physical   | 10.0.10.12 |       | Proxmox hypervisor host                                       |
| proxmox-03     | THEISLAND  | 10.0.10.13 |       | Nested/backup Proxmox instance on THEISLAND                   |
| esxi-03        | THEISLAND  | 10.0.10.13 |       | Nested/backup ESXi instance on THEISLAND (VMware Workstation) |
| sms-01         | proxmox-01 | 10.0.10.15 | 10015 | Check Point Management Server R82.20 — **no longer manages gw-3600** (Smart-1 Cloud does, since 2026-10-02); kept for future test VM gateways |
| sms-02         | proxmox-01 | 10.0.10.16 | 10016 | Check Point Management Server R82                             |
| backup         | proxmox-01 | 10.0.10.17 | 10017 | Proxmox Backup Server                                         |
| manager        | proxmox-01 | 10.0.10.18 | 10018 | Proxmox Datacenter Manager                                    |
| unifi          | proxmox-01 | 10.0.10.20 | 10020 | UniFi Network Management                                      |

## VLAN 15 — IoT (10.0.15.0/24)

Internet of Things devices.

| Name           | Host     | IP          | VMID | Description  |
| -------------- | -------- | ----------- | ---: | ------------ |
| gw-3600-VLAN15 | physical | 10.0.15.1   |      | gw-3600      |
| Roborock S7    | physical | 10.0.15.230 |      | Robot vacuum |

## VLAN 20 — PCs (10.0.20.0/24)

Home network VLAN.

| Name                    | Host     | IP          | VMID | IP Type         | Description         |
| ----------------------- | -------- | ----------- | ---: | --------------- | ------------------- |
| gw-3600-VLAN20          | physical | 10.0.20.1   |      | Static          | gw-3600             |
| Home Assistant          | physical | 10.0.20.50  |      | Static          | Raspberry Pi 3      |
| THEISLAND               | physical | 10.0.20.100 |      | DHCP (reserved) | The Island PC       |
| Kresimione14Pro         | physical | 10.0.20.111 |      | DHCP (reserved) | iPhone 14 Pro       |
| Kresimirs-iPad          | physical | 10.0.20.112 |      | DHCP (reserved) | iPad Air            |
| Mi-Note-10-Lite         | physical | 10.0.20.113 |      | DHCP (reserved) | Xiaomi phone        |
| Macbook-Pro             | physical | 10.0.20.116 |      | DHCP (reserved) | MacBook Pro 2015    |
| KresimisAppleTV         | physical | 10.0.20.117 |      | DHCP (reserved) | Apple TV 4K         |
| LGwebOSTV               | physical | 10.0.20.118 |      | DHCP (reserved) | LG CX 65            |
| npi91e8fc               | physical | 10.0.20.210 |      |                 | HP Printer          |
| Sensibo Air             | physical | 10.0.20.213 |      |                 | Smart AC controller |
| kresimirv-mba           | physical | 10.0.20.215 |      |                 | MacBook Air         |
| Kresimirs-iPhone-Pro-17 | physical | 10.0.20.217 |      |                 | iPhone 17 Pro       |
| audiocast               | physical | 10.0.20.234 |      |                 | LG Soundbar         |

## VLAN 30 — Guest (10.0.30.0/24)

Guest Wi-Fi VLAN — UniFi SSID `The Flame Guest` (see `CLAUDE.md`'s Wi-Fi table). No assets tracked here yet.

## VLAN 50 — Endpoints (10.0.50.0/24)

Used for testing.

| Name           | Host       | IP         |  VMID | Description                                              |
| -------------- | ---------- | ---------- | ----: | -------------------------------------------------------- |
| gw-3600-VLAN50 | physical   | 10.0.50.1  |       | gw-3600                                                  |
| endpoint       | proxmox-01 | 10.0.50.10 | 50010 | Generic Windows 11 VM for various tasks, testing ground  |
| endpoint-01    | proxmox-01 | 10.0.50.11 | 50011 | Unused for now                                           |
| endpoint-02    | proxmox-01 | 10.0.50.12 | 50012 | Unused for now                                           |
| endpoint-04    | proxmox-01 | 10.0.50.14 | 50014 | Unused for now                                           |
| endpoint-05    | proxmox-01 | 10.0.50.15 | 50015 | Unused for now                                           |

## VLAN 90 — Isolated (10.0.90.0/24)

Especially sensitive VLAN, extra isolated on the gw-3600 firewall. UniFi nicknames it "Nuclear" (SSID `The Flame Isolated`, network `VLAN90-Nuclear (90)`).

| Name           | Host       | IP            |  VMID | Description             |
| -------------- | ---------- | ------------- | ----: | ----------------------- |
| gw-3600-VLAN90 | physical   | 10.0.90.1     |       | gw-3600                 |
| endpoint-03    | proxmox-01 | 10.0.90.13 | 90013 | Windows 10              |
| openclaw       | proxmox-01 | 10.0.90.91 | 90091 | OpenClaw                |
| THEISLAND      | physical   | 10.0.90.100   |       | THEISLAND's VLAN 90 leg |

## VLAN 100 — Servers (10.0.100.0/23)

Servers and homelab services.

| Name            | Host       | IP           |   VMID | Description                                                                                                      |
| --------------- | ---------- | ------------ | -----: | ---------------------------------------------------------------------------------------------------------------- |
| gw-3600-VLAN100 | physical   | 10.0.100.1   |        | gw-3600                                                                                                          |
| alpha           | proxmox-01 | 10.0.100.10  | 100010 | Domain Controller, DNS Server, DHCP Server                                                                       |
| beta            | proxmox-02 | 10.0.100.11  | 100011 | Domain Controller, DNS Server, DHCP Server                                                                       |
| ca              | proxmox-01 | 10.0.100.21  | 100021 | LXC, Ubuntu 24.04. Homelab PKI (step-ca + PostgreSQL 16), see `ca.md`. Renamed from `ca-01` 2026-11-19. RAM 1024 MB since 2026-12-05 (was 512) |
| infisical       | proxmox-01 | 10.0.100.22  | 100022 | LXC, Ubuntu 24.04. Infisical secrets manager (Docker Compose, rootfs on `local-lvm`, off the NAS), see `infisical.md` |
| mail            | proxmox-01 | 10.0.100.25  | 100025 | LXC, Ubuntu 24.04 (2 vCPU / 2 GB / 32 GB thin on `NFS_Volume1`). Mail server for `vinscak.net`: Postfix, Dovecot, Rspamd, Roundcube, Fail2ban (2026-12-04), see `mail.md` |
| docker-01       | proxmox-02 | 10.0.100.41  | 100041 | Internal Docker Swarm member                                                                                     |
| docker-02       | proxmox-02 | 10.0.100.42  | 100042 | Internal Docker Swarm member                                                                                     |
| docker-03       | proxmox-02 | 10.0.100.43  | 100043 | Internal Docker Swarm member                                                                                     |
| pihole          | proxmox-01 | 10.0.100.53  | 100053 | PiHole DNS Server                                                                                                |
| sase-01         | proxmox-01 | 10.0.100.71  | 100071 | Check Point SASE WireGuard connector                                                                             |
| sase-02         | proxmox-02 | 10.0.100.72  | 100072 | Check Point SASE WireGuard connector                                                                             |
| surf-01         | proxmox-01 | 10.0.100.73  | 100073 | Enterprise Browser connectors (Squid, Guacamole, Boundary)                                                       |
| surf-02         | proxmox-01 | 10.0.100.74  | 100074 | Full clone of surf-01 (2026-10-02) — test bed for Squid behind a Traefik TLS load balancer, see `surf.md`        |
| sase-03         | proxmox-01 | 10.0.100.75  | 100075 | Unused for now                                                                                                   |
| winsrv-01       | proxmox-02 | 10.0.100.81  | 100081 | Windows Server, unused for now                                                                                   |
| winsrv-02       | proxmox-01 | 10.0.100.82  | 100082 | Windows Server, unused for now                                                                                   |
| ollama          | proxmox-01 | 10.0.100.91  | 100091 | LXC, Debian 13. Ollama (native, port 11434) + Open WebUI (native, port 8080), both systemd services — not Docker |
| claude          | proxmox-01 | 10.0.100.92  | 100092 | VM, Ubuntu 24.04 (cloned from template 9901, 2 vCPU / 4 GB / 64 GB thin qcow2). Rebuilt 2026-09-25 from an unprivileged LXC, which could not mount NFS. Mounts `/mnt/docker`, `/mnt/Downloads`, `/mnt/Media` from 10.0.100.200 |
| mcp-01          | proxmox-01 | 10.0.100.95  | 100095 | MCP servers                                                                                                      |
| NAS             | physical   | 10.0.100.200 |        | Network-attached storage (Synology)                                                                              |
| dns-01          | proxmox-01 | 10.0.101.10  | 101010 | LXC, Ubuntu 24.04. Technitium DNS/DHCP server (node 1 of 2)                                                      |
| dns-02          | proxmox-01 | 10.0.101.11  | 101011 | LXC, Ubuntu 24.04. Technitium DNS/DHCP server (node 2 of 2)                                                      |

## VLAN 110 — External (10.0.110.0/24, assumed)

For virtualized firewalls and similar devices that need an external/WAN-side network — the guest's NIC on this VLAN gets its IP here as an "external" interface, not a normal internal address. Bridge `vmbr5` on every Proxmox node maps to this VLAN (see `new-vm.md`). The lab routers router-01/router-02/router-03 are documented in full in `routers.md`.

| Name               | Host       | IP         |   VMID | Description                                                                       |
| ------------------ | ---------- | ---------- | -----: | ---------------------------------------------------------------------------------- |
| gw-3600 (eth3.110) | physical   | 10.0.110.1 |        | gw-3600's VLAN 110 leg — default gateway/external access for the lab routers.     |
| router-01          | proxmox-01 | 10.0.110.2 | 110002 | VyOS lab router, ISP1 leg. iBGP AS 100 with router-02. Full detail: `routers.md`  |
| router-02          | proxmox-01 | 10.0.110.3 | 110003 | VyOS lab router, ISP2 leg. iBGP AS 100 with router-01. Full detail: `routers.md`  |
| router-03          | proxmox-01 | 10.0.110.9 | 110009 | VyOS lab router, MPLS leg (self-contained, OOB SSH only). Full detail: `routers.md` |

## VLAN 190 — iSCSI (10.0.190.0/24)

Dedicated storage network for iSCSI traffic. No `gw-3600` leg — not routed like the other internal VLANs. Bridge `vmbr6` on every Proxmox node maps to this VLAN (see `new-vm.md`).

| Name       | Host       | IP           | VMID | Description                      |
| ---------- | ---------- | ------------ | ---: | -------------------------------- |
| proxmox-01 | proxmox-01 | 10.0.190.10  |      | proxmox-01's iSCSI-network leg   |
| proxmox-02 | proxmox-02 | 10.0.190.12  |      | proxmox-02's iSCSI-network leg   |
| proxmox-03 | proxmox-03 | 10.0.190.13  |      | proxmox-03's iSCSI-network leg   |
| NAS        | nas        | 10.0.190.200 |      | Synology NAS's iSCSI-network leg |


## VLAN 200 — DMZ (10.0.200.0/24)

Externally exposed servers.

| Name            | Host       | IP             |   VMID | Description                       |
| --------------- | ---------- | -------------- | -----: | ----------------------------------|
| gw-3600-VLAN200 | physical   | 10.0.200.1     |        | gw-3600 — also has a DMZ mgmt IP, 192.168.1.100, not shown as a separate row |
| docker-dmz-01   | proxmox-02 | 10.0.200.41 | 200041 | External DMZ Docker Swarm member  |
| docker-dmz-02   | proxmox-02 | 10.0.200.42 | 200042 | External DMZ Docker Swarm member  |
| docker-dmz-03   | proxmox-02 | 10.0.200.43 | 200043 | External DMZ Docker Swarm member  |
| THEISLAND       | physical   | 10.0.200.100   |        | THEISLAND's VLAN 200 leg — Hyper-V vSwitch with VLAN tagging (see VLAN 20 for the main entry) |

## Cross-VLAN infrastructure

gw-3600 has a `*.1` leg on every internal VLAN — 10, 15, 20, 30, 50, 90, 100, 110, 200 — each listed in its own VLAN table above. Its own internet connectivity comes from the two WAN uplinks below.

**Overall internal range:** every VLAN above lives inside **`10.0.0.0/16`**, with the VLAN number as the third octet (VLAN 100 being the one exception, sized `/23` instead of `/24`). The AWS account documented in `aws.md` mirrors this scheme one level up — each AWS region gets its own `10.x.0.0/16` VPC, subnetted the same VLAN-number-as-third-octet way, so a "VLAN 100" subnet exists in both the homelab (`10.0.100.0/23`) and in AWS (`10.13.100.0/24` in `us-east-1`, `10.11.100.0/24` in `eu-central-1`) without any address overlap.

## WAN uplinks — 192.168.1.0/24, 192.168.2.0/24

Two Check Point Spark appliances, each on its own small LAN-side /24, providing dual-WAN failover for gw-3600's internet connectivity — **gw-1595 primary**, **gw-1575 secondary** (lower priority). Both have a static LAN-side `.1` address; their WAN-side (internet-facing) address is dynamic, assigned by the ISP. Neither has any presence on the internal `10.0.0.0/16` VLANs — they're purely WAN-side.

**gw-1595's WAN side is PPPoE** (HT Fiber Optic) and gets a new public IP from the ISP roughly once a day. gw-1595 itself runs a **noip.com** dynamic-DNS update client that keeps `vinscak.ddns.net` pointed at whatever that current IP is — this is what most `*.vinscak.net` / `*.redshirtsecurity.hr` public CNAMEs ultimately resolve through (see `dns.md`). The Azure-hosted zones never need editing when the WAN IP rotates; only the noip.com-side update (handled automatically by gw-1595) changes.

**gw-1575 runs its own, separate noip.com client**, updating a second DDNS hostname (`vinscak-02.ddns.net`) with *its* current WAN IP — used by at least `vpn2.vinscak.net` (see `dns.md`). Two independent noip.com hostnames, one per WAN uplink, not a shared/failover pair.

| Name          | Host     | IP (LAN-side) | VMID | Description                                                                                                   |
| ------------- | -------- | ------------- | ---: | ------------------------------------------------------------------------------------------------------------- |
| gw-1595       | physical | 192.168.1.1   |      | Check Point Spark 1595 — **primary** WAN uplink, HT Fiber Optic. WAN-side IP dynamic (ISP-assigned)           |
| gw-1575       | physical | 192.168.2.1   |      | Check Point Spark 1575 — **secondary/failover** WAN uplink, HT 5G network. WAN-side IP dynamic (ISP-assigned) |
| gw-1575-24GHz | physical | 192.168.242.1 |      | gw-1575's own 2.4GHz Wi-Fi radio, MAC `04:f0:21:c2:cb:31`                                                     |
| gw-1575-5GHz  | physical | 192.168.243.1 |      | gw-1575's own 5GHz Wi-Fi radio, MAC `04:f0:21:c2:cb:34`                                                       |
| gw-1595-24GHz | physical | 192.168.252.1 |      | gw-1595's own 2.4GHz Wi-Fi radio, MAC `04:f0:21:bc:41:3c`                                                     |
| gw-1595-5GHz  | physical | 192.168.253.1 |      | gw-1595's own 5GHz Wi-Fi radio, MAC `04:f0:21:bc:41:38`                                                       |

## Templates (no VLAN / IP)

|   VMID | Name                | Host       | Description                                    |
| -----: | ------------------- | ---------- | ----------------------------------------------- |
|   9901 | Ubuntu-24.04        | proxmox-01 | Ubuntu 24.04 Template                           |
|  50252 | Windows-10-B1511    | proxmox-02 | Windows 10 B1511 (vulnerable machine) Template  |
|  50253 | Windows-10-22H2     | proxmox-02 | Windows 10 22H2 Template                        |
|  50254 | Windows-11-25H2     | proxmox-02 | Windows 11 25H2 Template                        |
| 100253 | Windows-Server-2022 | proxmox-01 | Windows Server 2022 Template                    |
| 100254 | Windows-Server-2025 | proxmox-02 | Windows Server 2025 Template                    |

---

## Groupings (by tag)

- **1-servers-infra:** alpha, beta, backup, manager, unifi, pihole, dns-01, dns-02, ca, infisical, mail
- **1-servers-sase:** sase-01, sase-02, sase-03, surf-01
- **1-servers-test:** winsrv-01, winsrv-02
- **2-ai:** ollama, mcp-01, openclaw, claude
- **3-dockers-internal:** docker-01, docker-02, docker-03
- **3-dockers-dmz:** docker-dmz-01, docker-dmz-02, docker-dmz-03
- **4-checkpoint-mgmt:** sms-01, sms-02
- **5-endpoints-windows:** endpoint, endpoint-01..05
- **7-templates-linux:** Ubuntu-24.04
- **7-templates-windows:** Windows-Server-2022, Windows-Server-2025, Windows-10-B1511, Windows-10-22H2, Windows-11-25H2

## Totals (Proxmox guests only)

- 40 guests total (QEMU + LXC, incl. templates)
- proxmox-01: 26 guests · proxmox-02: 13 guests
- By VLAN: 10 → 5 · 50 → 5 · 90 → 2 · 100 → 18 · 200 → 3 · templates → 6

## Follow-ups

- ARP lookup on gw-3600 via `quantum-gaia` MCP has failed repeatedly with "authentication cancelled" — worth retrying once the underlying cause (stuck permission dialog vs. real issue) is resolved; would still be useful for MAC/vendor confirmation even though the asset table itself is now fully identified.
