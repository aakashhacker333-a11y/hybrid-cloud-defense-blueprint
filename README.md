# Layered Defense Blueprint for Hybrid Cloud Networks

A complete, validated security architecture blueprint protecting a simulated hybrid enterprise environment across **On-Premises Perimeter (DMZ)**, **Internal Subnets**, **IPsec/Transit Inspection**, and an **AWS Cloud VPC**.

## Repository Structure

```text
hybrid-cloud-defense-blueprint/
├── blueprint/
│   ├── LAYERED_DEFENSE_BLUEPRINT.md        # Full architecture, firewall rules, IDS/IPS, malware defense & risk table
│   └── RISK_ASSESSMENT.csv                 # Structured 7-threat hybrid cloud risk register
├── configs/
│   ├── firewall_rules.yaml                 # Stateful + Layer-7 firewall rules across 4 boundaries
│   └── suricata_ids_rules.rules            # Suricata NIDS/NIPS signatures for hybrid boundaries
├── diagrams/
│   ├── hybrid-cloud-topology.drawio        # Editable draw.io topology diagram
│   └── hybrid-cloud-topology.png           # Rendered high-resolution architecture diagram
├── src/
│   └── defense_blueprint/
│       ├── diagram_generator.py            # Generates both .drawio XML and .png topology diagram
│       └── policy_validator.py             # Validates zero-trust rules, Suricata syntax & packet flows
├── tests/
│   └── test_blueprint.py                   # Automated pytest verification suite
├── pyproject.toml
└── requirements.txt
```

## Key Deliverables

1. **Network Topology (`diagrams/` & `blueprint/LAYERED_DEFENSE_BLUEPRINT.md`)**:
   - Models Untrusted Internet, On-Premises DMZ (`172.16.10.0/24`), Corporate LAN (`10.10.20.0/24`), Internal App Tier (`10.10.30.0/24`), Restricted DB Tier (`10.10.40.0/24`), SOC/Mgmt VLAN (`10.10.99.0/24`), Hybrid IPsec/Transit Inspection (`AWS Network Firewall`), and AWS Cloud VPC (`10.50.0.0/16`).
2. **Stateful & L7 Firewall Rules (`configs/firewall_rules.yaml`)**:
   - Explicit boundary policies (`B1`–`B4`) enforcing default-deny, WAF/TLS/mTLS inspection, and strict DMZ-to-DB/Cloud isolation.
3. **Hybrid IDS/IPS Deployment (`configs/suricata_ids_rules.rules`)**:
   - Combines inline/SPAN Suricata **NIDS/NIPS** at network choke points with **HIDS/EDR** (Wazuh + EDR agents) on workloads for post-TLS visibility and centralized SIEM correlation.
4. **Malware Defense Strategy**:
   - Covers Secure Email Gateway (SPF/DKIM/DMARC `p=reject`, attachment stripping, CDR), Endpoint NGAV/EDR (anti-ransomware, allowlisting, AMSI, automated isolation), and Zero-Day Sandboxing with STIX/TAXII IOC sharing.
5. **Risk Assessment (`blueprint/RISK_ASSESSMENT.csv`)**:
   - Evaluates 7 hybrid-cloud threats mapped to MITRE ATT&CK, Likelihood, Impact, Inherent/Residual Risk, and blueprint controls.

## Quickstart & Verification

```powershell
cd hybrid-cloud-defense-blueprint
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m defense_blueprint.diagram_generator
.\.venv\Scripts\python.exe -m defense_blueprint.policy_validator
.\.venv\Scripts\python.exe -m pytest -v tests
```
