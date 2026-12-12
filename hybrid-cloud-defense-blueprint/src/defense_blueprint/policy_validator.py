"""Firewall policy validator, Suricata rule checker, risk register audit, and packet simulator."""

from __future__ import annotations

import csv
import ipaddress
import re
from pathlib import Path
from typing import Any, Dict, List

import yaml

HIGH_RISK_PORTS = {22, 23, 3389, 445, 135, 3306, 5432, 1433, 27017, 6379}


def load_firewall_policy(path: Path) -> Dict[str, Any]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def audit_firewall_policy(policy: Dict[str, Any]) -> List[str]:
    """Verify zero-trust invariants across all boundaries; returns list of violations."""
    violations: List[str] = []
    boundaries = policy.get("boundaries", [])
    if len(boundaries) < 4:
        violations.append(f"Expected >= 4 network boundaries, found {len(boundaries)}.")

    has_stateful = False
    has_l7 = False

    for boundary in boundaries:
        bid = boundary.get("id", "unknown")
        rules = boundary.get("rules", [])
        if not rules:
            violations.append(f"Boundary {bid} has no rules.")
            continue

        last_rule = rules[-1]
        if last_rule.get("action") != "DENY" or last_rule.get("protocol") != "ANY":
            violations.append(f"Boundary {bid} does not end with an explicit default DENY ANY rule.")

        for rule in rules:
            rid = rule.get("rule_id", "unknown")
            if not rule.get("logging"):
                violations.append(f"Rule {rid} in {bid} must have logging enabled.")
            if rule.get("stateful") is True:
                has_stateful = True
            if rule.get("app_layer_filter"):
                has_l7 = True

            if rule.get("action") == "ALLOW" and rule.get("source_cidr") == "0.0.0.0/0":
                ports = set()
                for p in rule.get("ports", []):
                    if isinstance(p, int):
                        ports.add(p)
                exposed = ports & HIGH_RISK_PORTS
                if exposed:
                    violations.append(
                        f"Rule {rid} in {bid} exposes high-risk ports {sorted(exposed)} to 0.0.0.0/0."
                    )

    if not has_stateful:
        violations.append("Policy lacks stateful inspection rules.")
    if not has_l7:
        violations.append("Policy lacks application-layer (L7) filtering rules.")
    return violations


def evaluate_packet(
    policy: Dict[str, Any],
    boundary_id: str,
    src_ip: str,
    dst_ip: str,
    protocol: str,
    port: int,
) -> Dict[str, Any]:
    """Simulate first-match firewall evaluation at a given boundary."""
    src_obj = ipaddress.ip_address(src_ip)
    dst_obj = ipaddress.ip_address(dst_ip)
    proto_norm = protocol.upper()

    boundary = next((b for b in policy["boundaries"] if b["id"] == boundary_id), None)
    if boundary is None:
        raise ValueError(f"Unknown boundary_id: {boundary_id}")

    for rule in boundary["rules"]:
        src_net = ipaddress.ip_network(rule["source_cidr"], strict=False)
        dst_net = ipaddress.ip_network(rule["dest_cidr"], strict=False)
        if src_obj not in src_net or dst_obj not in dst_net:
            continue

        rule_proto = str(rule["protocol"]).upper()
        if rule_proto != "ANY" and rule_proto != proto_norm:
            continue

        rule_ports = rule.get("ports", [])
        if "ANY" not in rule_ports and port not in rule_ports:
            continue

        return {
            "boundary_id": boundary_id,
            "matched_rule": rule["rule_id"],
            "action": rule["action"],
            "stateful": rule["stateful"],
            "app_layer_filter": rule["app_layer_filter"],
        }

    return {
        "boundary_id": boundary_id,
        "matched_rule": "IMPLICIT_DENY",
        "action": "DENY",
        "stateful": True,
        "app_layer_filter": "Implicit deny",
    }


def validate_suricata_rules(path: Path) -> List[Dict[str, str]]:
    """Parse and validate Suricata IDS/IPS rule lines."""
    rules: List[Dict[str, str]] = []
    pattern = re.compile(r"^(alert|drop|pass|reject)\s+(\w+)\s+.+\(.*sid:(\d+);.*\)$")
    for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = pattern.match(stripped)
        if not match:
            raise ValueError(f"Invalid Suricata syntax at line {idx}: {stripped}")
        rules.append({"action": match.group(1), "protocol": match.group(2), "sid": match.group(3)})
    return rules


def load_risk_register(path: Path) -> List[Dict[str, str]]:
    """Load CSV risk assessment register."""
    with path.open("r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def run_validation(project_root: Path | None = None) -> Dict[str, Any]:
    """Run full policy, Suricata, and risk register audit."""
    root = project_root or Path(__file__).resolve().parents[2]
    policy = load_firewall_policy(root / "configs" / "firewall_rules.yaml")
    violations = audit_firewall_policy(policy)
    suricata_rules = validate_suricata_rules(root / "configs" / "suricata_ids_rules.rules")
    risks = load_risk_register(root / "blueprint" / "RISK_ASSESSMENT.csv")

    return {
        "boundaries_checked": len(policy.get("boundaries", [])),
        "firewall_violations": violations,
        "suricata_rules_count": len(suricata_rules),
        "risk_register_count": len(risks),
        "passed": len(violations) == 0 and len(suricata_rules) >= 5 and len(risks) >= 5,
    }


if __name__ == "__main__":
    import json

    print(json.dumps(run_validation(), indent=2))
