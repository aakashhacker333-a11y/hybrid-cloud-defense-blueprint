"""Automated validation tests for diagrams, firewall rules, Suricata signatures, and risk register."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from defense_blueprint.diagram_generator import generate_drawio_diagram, generate_png_diagram
from defense_blueprint.policy_validator import (
    audit_firewall_policy,
    evaluate_packet,
    load_firewall_policy,
    load_risk_register,
    run_validation,
    validate_suricata_rules,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_diagram_generation_outputs_valid_drawio_and_png(tmp_path):
    drawio_file = generate_drawio_diagram(tmp_path / "topology.drawio")
    png_file = generate_png_diagram(tmp_path / "topology.png")

    assert drawio_file.exists() and drawio_file.stat().st_size > 1000
    assert png_file.exists() and png_file.stat().st_size > 10000

    tree = ET.parse(drawio_file)
    root = tree.getroot()
    assert root.tag == "mxfile"
    labels = [c.attrib.get("value", "") for c in root.iter("mxCell")]
    assert any("DMZ" in lbl for lbl in labels)
    assert any("Cloud VPC" in lbl for lbl in labels)


def test_firewall_policy_zero_trust_invariants():
    policy = load_firewall_policy(PROJECT_ROOT / "configs" / "firewall_rules.yaml")
    violations = audit_firewall_policy(policy)
    assert violations == [], f"Policy violations found: {violations}"


def test_packet_flow_simulation_across_boundaries():
    policy = load_firewall_policy(PROJECT_ROOT / "configs" / "firewall_rules.yaml")

    # 1. Internet -> DMZ HTTPS allowed
    res_https = evaluate_packet(policy, "B1_Internet_to_DMZ", "198.51.100.50", "172.16.10.20", "TCP", 443)
    assert res_https["action"] == "ALLOW"
    assert res_https["matched_rule"] == "FW-B1-01"

    # 2. Internet -> DMZ SSH blocked by default deny
    res_ssh = evaluate_packet(policy, "B1_Internet_to_DMZ", "198.51.100.50", "172.16.10.20", "TCP", 22)
    assert res_ssh["action"] == "DENY"

    # 3. Compromised DMZ host -> Internal DB blocked explicitly
    res_pivot = evaluate_packet(policy, "B2_DMZ_to_Internal", "172.16.10.20", "10.10.40.15", "TCP", 5432)
    assert res_pivot["action"] == "DENY"
    assert res_pivot["matched_rule"] == "FW-B2-02"

    # 4. Internal App -> Internal DB PostgreSQL allowed
    res_db = evaluate_packet(policy, "B2_DMZ_to_Internal", "10.10.30.12", "10.10.40.15", "TCP", 5432)
    assert res_db["action"] == "ALLOW"
    assert res_db["matched_rule"] == "FW-B2-03"

    # 5. DMZ host attempting hybrid tunnel -> Cloud VPC blocked
    res_cloud_pivot = evaluate_packet(policy, "B3_OnPrem_to_Cloud_Hybrid", "172.16.10.20", "10.50.20.10", "TCP", 443)
    assert res_cloud_pivot["action"] == "DENY"
    assert res_cloud_pivot["matched_rule"] == "FW-B3-03"


def test_suricata_rules_and_risk_register():
    suricata = validate_suricata_rules(PROJECT_ROOT / "configs" / "suricata_ids_rules.rules")
    assert len(suricata) >= 6

    risks = load_risk_register(PROJECT_ROOT / "blueprint" / "RISK_ASSESSMENT.csv")
    assert len(risks) >= 5
    for row in risks:
        assert row["likelihood"] in {"Low", "Medium", "High"}
        assert row["impact"] in {"Low", "Medium", "High", "Critical"}
        assert len(row["blueprint_mitigation_controls"].strip()) > 10


def test_full_validation_runner():
    summary = run_validation(PROJECT_ROOT)
    assert summary["passed"] is True
    assert summary["boundaries_checked"] == 4
