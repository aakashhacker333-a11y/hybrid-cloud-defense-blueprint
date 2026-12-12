# Layered Defense Blueprint for Hybrid Cloud Networks

## 1. Executive Architecture & Trust Boundaries

This blueprint defines a defense-in-depth security architecture protecting a simulated enterprise environment spanning **on-premises infrastructure** (Untrusted Perimeter, DMZ, Internal Subnets, SOC/Management VLAN) and an **AWS Cloud VPC** connected over an encrypted **Site-to-Site IPsec VPN / Direct Connect** hybrid transit link.

### 1.1 Network Topology Diagram

- **Editable Draw.io Source:** [`diagrams/hybrid-cloud-topology.drawio`](../diagrams/hybrid-cloud-topology.drawio)
- **Rendered Architecture Diagram:** [`diagrams/hybrid-cloud-topology.png`](../diagrams/hybrid-cloud-topology.png)

```mermaid
flowchart LR
    Internet["Untrusted Internet<br/>0.0.0.0/0"] -->|"HTTPS :443 / SMTP :25"| B1["Boundary B1<br/>Perimeter NGFW + WAF + Inline NIPS"]
    B1 --> DMZ["On-Premises DMZ<br/>172.16.10.0/24<br/>WAF Proxy | SEG + Sandbox | VPN GW"]
    DMZ -->|"mTLS :8443"| B2["Boundary B2<br/>Internal Segmentation FW + Passive NIDS"]
    B2 -->|"App Only (DMZ->DB DENIED)"| App["Internal App Tier<br/>10.10.30.0/24<br/>Wazuh HIDS + EDR"]
    App -->|"PostgreSQL TLS :5432"| DB["Restricted DB Tier<br/>10.10.40.0/24<br/>FIM + HIDS"]
    Corp["Corporate LAN<br/>10.10.20.0/24<br/>NGAV/EDR + SWG"] -->|":22/:3389 MFA PAM"| SOC["SOC / Mgmt VLAN<br/>10.10.99.0/24<br/>SIEM / SOAR / Bastion"]
    SOC -->|"Telemetry & Admin"| App
    DMZ -->|"IPsec UDP 500/4500"| B3["Boundary B3<br/>Transit Gateway + AWS Network Firewall"]
    App -->|"Hybrid Sync :443/:8443"| B3
    B3 -->|"Inspected Transit"| CloudApp["Cloud Private App<br/>10.50.20.0/23<br/>ECS/EC2 + HIDS/EDR"]
    Internet -->|"HTTPS :443"| CloudPub["Cloud Public Edge<br/>10.50.1.0/24<br/>AWS WAFv2 + ALB + NACL"]
    CloudPub -->|"mTLS :8443"| CloudApp
    CloudApp -->|"RDS :5432 / PrivateLink :443"| CloudData["Cloud Isolated Data<br/>10.50.40.0/24<br/>RDS + S3/KMS/SSM Endpoints"]
```

### 1.2 Network Segmentation Zones

| Zone / Subnet | CIDR | Trust Level | Key Assets & Controls |
|---|---|---|---|
| **On-Premises DMZ** | `172.16.10.0/24` | Semi-Trusted | Reverse Proxy/WAF VIPs, Secure Email Gateway (SEG), Zero-Day Sandbox, IPsec VPN GW |
| **Corporate LAN** | `10.10.20.0/24` | Internal User | Employee workstations with NGAV/EDR, MFA, USB lockdown, egress forced via SWG |
| **Internal App Tier** | `10.10.30.0/24` | Internal Workload | Core business APIs (`:8443` mTLS), Wazuh HIDS + EDR |
| **Restricted DB Tier** | `10.10.40.0/24` | Restricted Data | PostgreSQL cluster (`:5432` TLS), File Integrity Monitoring (FIM), no direct internet egress |
| **SOC & Mgmt VLAN** | `10.10.99.0/24` | Management / SOC | SIEM/SOAR collector, MFA-enforced PAM Bastion, Vulnerability Scanner |
| **Cloud Public Edge** | `10.50.1.0/24` | Cloud Edge | AWS WAFv2 + Application Load Balancer (`:443`), stateless NACL guardrail |
| **Cloud Private App** | `10.50.20.0/23` | Cloud Workload | ECS/EC2 workloads (`:8443` mTLS), IMDSv2 enforced, EDR + HIDS |
| **Cloud Isolated Data** | `10.50.40.0/24` | Restricted Data | RDS/Aurora (`:5432` IAM Auth), AWS PrivateLink VPC Endpoints (S3, DynamoDB, KMS, SSM) |

---

## 2. Firewall Rules & Boundary Filtering Strategy

Machine-readable rules are maintained and validated in [`configs/firewall_rules.yaml`](../configs/firewall_rules.yaml). Every boundary combines **stateful packet inspection** (tracking TCP/UDP connection state and rejecting spoofed/unsolicited return packets) with **Layer-7 application filtering** (TLS/HTTP/WAF/protocol inspection) and terminates with an explicit **Default DENY ALL** rule with full logging.

| Rule ID | Boundary | Action | Source -> Destination | Proto / Ports | Stateful | Application-Layer (L7) Filter |
|---|---|---|---|---|---|---|
| `FW-B1-01` | B1: Internet -> DMZ | `ALLOW` | `0.0.0.0/0` -> `172.16.10.0/24` | TCP `443` | Yes | TLS 1.3 inspection + OWASP CRS v4 WAF + HTTP/2 validation |
| `FW-B1-02` | B1: Internet -> DMZ SEG | `ALLOW` | `0.0.0.0/0` -> `172.16.10.25/32` | TCP `25` | Yes | SMTP STARTTLS + SPF/DKIM/DMARC + Zero-Day Sandbox |
| `FW-B1-03` | B1: AWS Peer <-> VPN GW | `ALLOW` | `198.51.100.10/32` <-> `172.16.10.5/32` | UDP `500, 4500` | Yes | IKEv2 / IPsec ESP site-to-site VPN tunnel |
| `FW-B1-99` | B1: Internet -> DMZ | `DENY` | `0.0.0.0/0` -> `172.16.10.0/24` | ANY | Yes | Default drop + threat-intel logging (blocks SSH/RDP/DB) |
| `FW-B2-01` | B2: DMZ -> Internal App | `ALLOW` | `172.16.10.0/24` -> `10.10.30.0/24` | TCP `8443` | Yes | mTLS certificate + API schema + JWT verification |
| `FW-B2-02` | B2: DMZ -> Internal DB | **`DENY`** | `172.16.10.0/24` -> `10.10.40.0/24` | ANY | Yes | **Zero-trust barrier: DMZ cannot reach DB directly** |
| `FW-B2-03` | B2: Internal App -> DB | `ALLOW` | `10.10.30.0/24` -> `10.10.40.0/24` | TCP `5432` | Yes | PostgreSQL TLS inspection |
| `FW-B2-04` | B2: Corp LAN -> Bastion | `ALLOW` | `10.10.20.0/24` -> `10.10.99.10/32` | TCP `22, 3389` | Yes | MFA-enforced PAM Bastion with session recording |
| `FW-B2-05` | B2: Corp LAN -> Internet | `ALLOW` | `10.10.20.0/24` -> `0.0.0.0/0` | TCP `443` | Yes | Forced Secure Web Gateway (SWG) URL + TLS DLP + Sandbox |
| `FW-B2-99` | B2: Internal East-West | `DENY` | `10.10.0.0/16` -> `10.10.0.0/16` | ANY | Yes | Micro-segmentation default deny |
| `FW-B3-01` | B3: App <-> Cloud App | `ALLOW` | `10.10.30.0/24` <-> `10.50.20.0/23` | TCP `443, 8443` | Yes | AWS Network Firewall Suricata L7 HTTP/TLS SNI allowlist |
| `FW-B3-02` | B3: SOC <-> Cloud App | `ALLOW` | `10.10.99.0/24` -> `10.50.20.0/23` | TCP `443, 514` | Yes | TLS syslog / Wazuh & GuardDuty telemetry sync |
| `FW-B3-03` | B3: DMZ -> Cloud VPC | **`DENY`** | `172.16.10.0/24` -> `10.50.0.0/16` | ANY | Yes | Prevent DMZ compromise from pivoting into Cloud VPC |
| `FW-B3-99` | B3: Hybrid Transit | `DENY` | `10.10.0.0/16` -> `10.50.0.0/16` | ANY | Yes | Default deny across hybrid VPN (blocks SMB/445, RDP) |
| `FW-B4-01` | B4: Internet -> Cloud ALB | `ALLOW` | `0.0.0.0/0` -> `10.50.1.0/24` | TCP `443` | Yes | AWS WAFv2 Managed Rules (SQLi, XSS, Bot, Rate Limit) |
| `FW-B4-02` | B4: Cloud ALB -> App | `ALLOW` | `10.50.1.0/24` -> `10.50.20.0/23` | TCP `8443` | Yes | ALB target group mTLS + JWT validation |
| `FW-B4-03` | B4: Cloud App -> Data | `ALLOW` | `10.50.20.0/23` -> `10.50.40.0/24` | TCP `5432` | Yes | RDS IAM DB Authentication + TLS 1.3 |
| `FW-B4-04` | B4: Cloud App -> Endpoints | `ALLOW` | `10.50.20.0/23` -> `10.50.40.0/24` | TCP `443` | Yes | PrivateLink VPC Endpoints (S3, DynamoDB, KMS, SSM) |
| `FW-B4-99` | B4: Internet -> Private VPC | `DENY` | `0.0.0.0/0` -> `10.50.20.0/22` | ANY | No (NACL) | Stateless NACL + Stateful SG default deny |

---

## 3. Intrusion Detection & Prevention (IDS/IPS) Strategy

### 3.1 Sensor Choice: Hybrid NIDS/NIPS + HIDS/EDR
Neither network-based nor host-based monitoring is sufficient alone in a hybrid cloud:
- **Network-Based (NIDS/NIPS)** captures wire-level exploits, port scans, lateral SMB/RDP probes, and anomalous egress across choke points without relying on host integrity—**but** struggles with encrypted payloads (TLS 1.3) and host-local privilege escalation.
- **Host-Based (HIDS/EDR)** sees post-decryption process execution, memory injection, File Integrity Monitoring (FIM), and kernel syscalls inside VMs/containers—**but** cannot inspect network-wide east-west traffic from unmanaged appliances or block volumetric attacks before packets reach hosts.

Therefore, this blueprint deploys **both** in complementary layers, with Suricata detection/prevention rules defined in [`configs/suricata_ids_rules.rules`](../configs/suricata_ids_rules.rules).

### 3.2 Sensor Placement & Justification

| Sensor Type | Deployment Location | Mode | Justification |
|---|---|---|---|
| **NIPS (Suricata Inline)** | Boundary B1 (Perimeter NGFW) | **IPS (Drop)** | Immediately drops known exploits, IMDSv1 SSRF (`SID 900003`), and encoded PowerShell download cradles (`SID 900006`) before packets enter the DMZ. |
| **NIDS / NIPS (Suricata)** | Boundary B2 (DMZ <-> Internal Core SPAN + Inline) | **IPS / IDS** | Detects/blocks compromised DMZ hosts attempting lateral SMB/RDP/RPC pivots (`SID 900001`) or SSH brute force (`SID 900002`) toward Internal App/DB tiers. |
| **Cloud NIPS (AWS Network Firewall)** | Boundary B3 Inspection VPC (Transit Gateway) | **IPS (Drop)** | Inspects all hybrid VPN/Direct Connect flows and VPC egress (`SID 900004` DNS tunneling, `SID 900005` unauthorized DB egress) at cloud scale. |
| **HIDS / EDR (Wazuh + EDR Agent)** | DMZ hosts, Internal App/DB, Corp LAN, Cloud EC2/ECS | **Detect + Isolate** | Provides post-TLS visibility into process trees, FIM alerts on `/etc/passwd` or DB configs, container runtime anomalies, and automated host quarantine. |
| **Cloud Telemetry + SIEM/SOAR** | SOC VLAN (`10.10.99.0/24`) | **Correlate** | Aggregates Suricata alerts, Wazuh logs, AWS CloudTrail, GuardDuty, and VPC Flow Logs for unified cross-boundary incident response. |

---

## 4. Malware Defense Strategy

### 4.1 Email Filtering (Perimeter Gate)
- **Authentication Enforcement:** Secure Email Gateway (SEG) in DMZ enforces **SPF**, **DKIM**, and **DMARC (`p=reject`)** to block external spoofing and BEC.
- **Content Filtering:** Strips high-risk active file types (`.exe`, `.scr`, `.vbs`, `.iso`, macro-enabled `.docm`/`.xlsm`) and performs **Content Disarm & Reconstruction (CDR)** on PDFs/Office documents to remove embedded scripts.
- **Link Defense:** Rewrites inbound URLs for time-of-click reputation checks to catch delayed phishing weaponization.

### 4.2 Endpoint Protection (NGAV + Behavioral EDR)
- **Prevention & Hardening:** Next-Gen AV with behavioral ransomware rollback, application allowlisting (`AppLocker` / SELinux), USB/removable storage lockdown, and **AMSI + PowerShell Script-Block Logging**.
- **Automated Containment:** EDR agents automatically isolate compromised endpoints from the LAN/VPC (`host containment`) while maintaining an encrypted management channel to the SOC VLAN.

### 4.3 Zero-Day Sandboxing & Threat-Intel Feedback
- **Pre-Delivery Detonation:** Unknown email attachments, Secure Web Gateway downloads, and user-uploaded files entering DMZ web portals are routed to an **ephemeral, air-gapped Sandbox VM** (Windows/Linux instrumentation) before release.
- **Closed-Loop IOC Sharing:** Newly observed hashes, C2 domains, and JA3/TLS fingerprints from sandbox detonation are automatically pushed via **STIX/TAXII** to Perimeter NGFW blocklists, DNS RPZ sinkholes, AWS Network Firewall, and EDR policies.

---

## 5. Hybrid Cloud Risk Assessment

The machine-readable register is stored in [`blueprint/RISK_ASSESSMENT.csv`](RISK_ASSESSMENT.csv).

| ID | Threat Scenario | MITRE ATT&CK | Likelihood | Impact | Inherent Risk | Blueprint Mitigation Controls | Residual Risk |
|---|---|---|---|---|---|---|---|
| `T-01` | **DMZ Compromise & Lateral Pivot to Internal DB** | `TA0001 / TA0008` (`T1190`, `T1021`) | High | Critical | **Critical** | B1 WAF + TLS 1.3; B2 explicit deny `FW-B2-02` (DMZ->DB); Inline Suricata `SID 900001`; Wazuh FIM on DMZ | **Low** |
| `T-02` | **Phishing Email with Zero-Day Ransomware** | `TA0001 / TA0040` (`T1566`, `T1486`) | High | Critical | **Critical** | SEG enforcing SPF/DKIM/DMARC `p=reject`; Sandbox + CDR detonation; EDR behavioral ransomware block & host isolation | **Low** |
| `T-03` | **Misconfigured Hybrid Tunnel / Permissive Cloud SG** | `TA0001 / TA0008` (`T1133`) | Medium | Critical | **High** | B3/B4 default-deny NACLs & SGs; `policy_validator.py` CI gate; AWS Config + EventBridge Lambda auto-revoking `0.0.0.0/0` | **Low** |
| `T-04` | **Stolen IAM Credentials / SSRF Metadata Abuse** | `TA0006 / TA0009` (`T1552.005`) | Medium | High | **High** | IMDSv2 (`hop-limit=1`); Suricata `SID 900003` blocking `169.254.169.254` SSRF; PrivateLink VPC endpoints; GuardDuty alerts | **Low** |
| `T-05` | **Encrypted C2 Beaconing & DNS Tunneling** | `TA0011 / TA0010` (`T1071`, `T1048`) | Medium | High | **High** | Forced SWG TLS inspection & AWS Network Firewall SNI filter; Suricata `SID 900004/900005`; DNS RPZ sinkholing | **Low** |
| `T-06` | **Malicious Container Image in Cloud Private App** | `TA0002 / TA0003` (`T1525`) | Medium | High | **High** | CI/CD image signing & CVE gate; Runtime container EDR; Isolated Data Subnet & outbound egress blocked (`FW-B4-99`) | **Low** |
| `T-07` | **Insider / Compromised Admin DB Exfiltration** | `TA0009 / TA0010` (`T1078`, `T1567`) | Low | Critical | **High** | MFA + PAM session recording on Bastion (`FW-B2-04`); RDS IAM auth; DLP egress inspection; SIEM bulk-read alerting | **Medium** |
