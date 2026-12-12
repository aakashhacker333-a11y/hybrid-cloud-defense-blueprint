"""Generate both an editable draw.io (.drawio) topology file and a rendered PNG diagram."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path
from typing import List, Tuple

import matplotlib

matplotlib.use("Agg")
import matplotlib.patches as patches
import matplotlib.pyplot as plt


def generate_drawio_diagram(output_path: Path) -> Path:
    """Create a valid draw.io XML topology file for the hybrid cloud defense architecture."""
    output_path.parent.mkdir(parents=True, exist_ok=True)

    mxfile = ET.Element("mxfile", host="app.diagrams.net", type="device")
    diagram = ET.SubElement(mxfile, "diagram", id="hybrid-defense-01", name="Hybrid Cloud Layered Defense")
    model = ET.SubElement(
        diagram,
        "mxGraphModel",
        dx="1400",
        dy="900",
        grid="1",
        gridSize="10",
        guides="1",
        tooltips="1",
        connect="1",
        arrows="1",
        fold="1",
        page="1",
        pageScale="1",
        pageWidth="1600",
        pageHeight="950",
    )
    root = ET.SubElement(model, "root")
    ET.SubElement(root, "mxCell", id="0")
    ET.SubElement(root, "mxCell", id="1", parent="0")

    def add_box(
        cell_id: str,
        label: str,
        x: int,
        y: int,
        w: int,
        h: int,
        fill: str,
        stroke: str,
        font_color: str = "#0f172a",
        bold: bool = True,
        dashed: bool = False,
        parent: str = "1",
    ) -> None:
        style = (
            f"rounded=1;whiteSpace=wrap;html=1;fillColor={fill};strokeColor={stroke};"
            f"fontColor={font_color};strokeWidth=2;verticalAlign=top;"
            f"{'fontStyle=1;' if bold else ''}{'dashed=1;' if dashed else ''}"
        )
        cell = ET.SubElement(root, "mxCell", id=cell_id, value=label, style=style, vertex="1", parent=parent)
        ET.SubElement(cell, "mxGeometry", x=str(x), y=str(y), width=str(w), height=str(h), **{"as": "geometry"})

    def add_edge(cell_id: str, src: str, dst: str, label: str, color: str = "#334155") -> None:
        style = f"edgeStyle=orthogonalEdgeStyle;rounded=1;html=1;strokeColor={color};strokeWidth=2;fontColor={color};"
        cell = ET.SubElement(root, "mxCell", id=cell_id, value=label, style=style, edge="1", parent="1", source=src, target=dst)
        ET.SubElement(cell, "mxGeometry", relative="1", **{"as": "geometry"})

    # Zone containers & components
    add_box("internet", "Untrusted Internet\n(0.0.0.0/0)\nThreat Actors / External Users", 30, 340, 170, 140, "#fee2e2", "#dc2626", "#7f1d1d")
    add_box("fw_b1", "Boundary B1\nPerimeter NGFW + WAF\n+ Inline NIPS (Suricata)", 240, 320, 160, 180, "#ffedd5", "#ea580c", "#7c2d12")

    add_box("dmz", "On-Premises DMZ (172.16.10.0/24)\n- Reverse Proxy / WAF VIPs (443)\n- SEG Email Filter + Zero-Day Sandbox\n- IPsec VPN Gateway (172.16.10.5)\n- HIDS/EDR Agents", 450, 250, 230, 310, "#fef9c3", "#ca8a04", "#713f12", dashed=True)
    add_box("fw_b2", "Boundary B2\nInternal Segmentation FW\n+ Passive NIDS SPAN", 720, 320, 160, 180, "#ffedd5", "#ea580c", "#7c2d12")

    add_box("onprem_internal", "On-Premises Internal Subnets (10.10.0.0/16)", 920, 40, 310, 560, "#eff6ff", "#2563eb", "#1e3a8a", dashed=True)
    add_box("corp_lan", "Corporate LAN (10.10.20.0/24)\nNGAV/EDR + SWG TLS Proxy", 945, 90, 260, 100, "#dbeafe", "#1d4ed8")
    add_box("app_tier", "Internal App Tier (10.10.30.0/24)\nmTLS (8443) + Wazuh HIDS", 945, 215, 260, 105, "#dbeafe", "#1d4ed8")
    add_box("db_tier", "Restricted DB Tier (10.10.40.0/24)\nPostgreSQL TLS (5432) + FIM", 945, 345, 260, 100, "#e0e7ff", "#4338ca")
    add_box("soc_vlan", "SOC & Mgmt VLAN (10.10.99.0/24)\nSIEM / SOAR + MFA PAM Bastion", 945, 470, 260, 105, "#ede9fe", "#6d28d9")

    add_box("fw_b3", "Boundary B3\nEncrypted IPsec / Direct Connect\n+ AWS Transit Gateway\n+ AWS Network Firewall (Suricata)", 450, 650, 430, 150, "#ffedd5", "#ea580c", "#7c2d12")

    add_box("cloud_vpc", "AWS Cloud VPC (10.50.0.0/16)", 920, 620, 630, 290, "#ecfdf5", "#059669", "#064e3b", dashed=True)
    add_box("vpc_pub", "Public Edge (10.50.1.0/24)\nAWS WAF + ALB (443) + NACL", 945, 670, 185, 210, "#d1fae5", "#047857")
    add_box("vpc_app", "Private App (10.50.20.0/23)\nECS/EC2 + HIDS/EDR (8443)", 1145, 670, 185, 210, "#d1fae5", "#047857")
    add_box("vpc_data", "Isolated Data (10.50.40.0/24)\nRDS (5432) + PrivateLink Endpoints", 1345, 670, 185, 210, "#ccfbf1", "#0f766e")

    # Edges
    add_edge("e1", "internet", "fw_b1", "443 / 25", "#dc2626")
    add_edge("e2", "fw_b1", "dmz", "Filtered L7", "#ea580c")
    add_edge("e3", "dmz", "fw_b2", "8443 mTLS", "#ca8a04")
    add_edge("e4", "fw_b2", "app_tier", "App Only (No DMZ->DB)", "#2563eb")
    add_edge("e5", "app_tier", "db_tier", "5432 TLS", "#4338ca")
    add_edge("e6", "dmz", "fw_b3", "IPsec Tunnel", "#ea580c")
    add_edge("e7", "app_tier", "fw_b3", "443/8443 Hybrid", "#2563eb")
    add_edge("e8", "fw_b3", "vpc_app", "Inspected Transit", "#059669")
    add_edge("e9", "internet", "vpc_pub", "443 HTTPS -> AWS WAF", "#dc2626")
    add_edge("e10", "vpc_pub", "vpc_app", "8443 mTLS", "#047857")
    add_edge("e11", "vpc_app", "vpc_data", "5432 / PrivateLink", "#0f766e")

    tree = ET.ElementTree(mxfile)
    ET.indent(tree, space="  ")
    tree.write(output_path, encoding="utf-8", xml_declaration=True)
    return output_path


def generate_png_diagram(output_path: Path) -> Path:
    """Render a clean high-resolution hybrid cloud defense architecture diagram as PNG."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig, ax = plt.subplots(figsize=(16, 9.5))
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 62)
    ax.axis("off")

    ax.text(
        50,
        59.8,
        "Layered Defense Blueprint: Hybrid Cloud Network Architecture",
        ha="center",
        va="center",
        fontsize=16,
        fontweight="bold",
        color="#0f172a",
    )
    ax.text(
        50,
        57.3,
        "Defense-in-Depth across Perimeter DMZ, Internal Subnets, Hybrid IPsec/Transit Inspection, and AWS Cloud VPC",
        ha="center",
        va="center",
        fontsize=10.5,
        color="#475569",
    )

    def draw_box(
        x: float,
        y: float,
        w: float,
        h: float,
        title: str,
        body: str,
        fc: str,
        ec: str,
        ls: str = "-",
        title_color: str = "#0f172a",
    ) -> None:
        patch = patches.FancyBboxPatch(
            (x, y),
            w,
            h,
            boxstyle="round,pad=0.35,rounding_size=0.8",
            facecolor=fc,
            edgecolor=ec,
            linewidth=2.0,
            linestyle=ls,
        )
        ax.add_patch(patch)
        ax.text(x + w / 2, y + h - 1.5, title, ha="center", va="top", fontsize=9.5, fontweight="bold", color=title_color)
        if body:
            ax.text(x + w / 2, y + h - 3.9, body, ha="center", va="top", fontsize=7.9, color="#1e293b", linespacing=1.35)

    def draw_arrow(
        x1: float,
        y1: float,
        x2: float,
        y2: float,
        label: str = "",
        color: str = "#334155",
        rad: float = 0.0,
        label_pos: tuple[float, float] | None = None,
    ) -> None:
        conn = f"arc3,rad={rad}" if rad != 0.0 else "arc3,rad=0.0"
        ax.annotate(
            "",
            xy=(x2, y2),
            xytext=(x1, y1),
            arrowprops=dict(arrowstyle="-|>", color=color, lw=1.9, mutation_scale=13, connectionstyle=conn),
        )
        if label:
            mx, my = label_pos if label_pos else ((x1 + x2) / 2, (y1 + y2) / 2 + 0.7)
            ax.text(
                mx,
                my,
                label,
                ha="center",
                va="center",
                fontsize=7.5,
                fontweight="bold",
                color=color,
                bbox=dict(boxstyle="round,pad=0.2", facecolor="white", edgecolor=color, linewidth=0.6, alpha=0.95),
            )

    def draw_polyline(
        points: list[tuple[float, float]],
        label: str = "",
        color: str = "#334155",
        label_pos: tuple[float, float] | None = None,
    ) -> None:
        xs, ys = zip(*points)
        ax.plot(xs[:-1], ys[:-1], color=color, lw=1.9)
        ax.annotate(
            "",
            xy=points[-1],
            xytext=points[-2],
            arrowprops=dict(arrowstyle="-|>", color=color, lw=1.9, mutation_scale=13),
        )
        if label and label_pos:
            ax.text(
                label_pos[0],
                label_pos[1],
                label,
                ha="center",
                va="center",
                fontsize=7.5,
                fontweight="bold",
                color=color,
                bbox=dict(boxstyle="round,pad=0.2", facecolor="white", edgecolor=color, linewidth=0.6, alpha=0.95),
            )

    # Internet & B1
    draw_box(1.5, 31, 11, 13, "Untrusted\nInternet", "0.0.0.0/0\nUsers & Threat\nActors", "#fee2e2", "#dc2626", title_color="#7f1d1d")
    draw_box(15.5, 30, 12, 15, "Boundary B1\nPerimeter NGFW", "Stateful + L7 WAF\nTLS 1.3 Inspection\nInline Suricata NIPS\nDefault DENY", "#ffedd5", "#ea580c", title_color="#7c2d12")

    # DMZ
    draw_box(
        30.5,
        24.5,
        17.5,
        27.5,
        "On-Premises DMZ\n(172.16.10.0/24)",
        "Reverse Proxy / WAF VIPs (:443)\n\nSecure Email Gateway (:25)\n(SPF/DKIM/DMARC p=reject)\n\nZero-Day Attachment Sandbox\n\nIPsec VPN Gateway (.10.5)\nHIDS/EDR Agents",
        "#fef9c3",
        "#ca8a04",
        ls="--",
        title_color="#713f12",
    )

    # Boundary B2
    draw_box(51, 30, 12, 15, "Boundary B2\nInternal Seg. FW", "Stateful + mTLS\nPassive NIDS SPAN\nDMZ -> DB DENIED\nDefault DENY", "#ffedd5", "#ea580c", title_color="#7c2d12")

    # On-Prem Internal Container
    draw_box(66, 23, 32, 32.5, "On-Premises Internal Network (10.10.0.0/16)", "", "#eff6ff", "#2563eb", ls="--", title_color="#1e3a8a")
    draw_box(67.8, 45.2, 13.5, 6.8, "Corp LAN (.20.0/24)", "NGAV/EDR + SWG\nUSB Lock + MFA", "#dbeafe", "#1d4ed8")
    draw_box(82.7, 45.2, 13.5, 6.8, "SOC / Mgmt (.99.0/24)", "SIEM / SOAR + PAM\nBastion (:22/:3389)", "#ede9fe", "#6d28d9")
    draw_box(67.8, 35.0, 28.4, 8.0, "Internal App Tier (10.10.30.0/24)", "Authenticated API Services (:8443 mTLS) | Wazuh HIDS + EDR", "#dbeafe", "#1d4ed8")
    draw_box(67.8, 24.8, 28.4, 8.0, "Restricted Database Tier (10.10.40.0/24)", "PostgreSQL TLS (:5432) | File Integrity Monitoring (FIM) | No Direct Egress", "#e0e7ff", "#4338ca")

    # Boundary B3: Hybrid Tunnel
    draw_box(
        29.5,
        5.5,
        24.5,
        14.0,
        "Boundary B3: Hybrid Transit & Inspection",
        "IPsec VPN / Direct Connect (UDP 500/4500)\nAWS Transit Gateway + Inspection VPC\nAWS Network Firewall (Suricata L7 + SNI Filter)\nDMZ -> Cloud Blocked (FW-B3-03)",
        "#ffedd5",
        "#ea580c",
        title_color="#7c2d12",
    )

    # Cloud VPC Container
    draw_box(58, 3.0, 40, 17.5, "AWS Cloud VPC (10.50.0.0/16) — Boundary B4", "", "#ecfdf5", "#059669", ls="--", title_color="#064e3b")
    draw_box(59.3, 4.5, 11.8, 12.0, "Public Edge\n(.1.0/24)", "AWS WAFv2\nALB (:443)\nStateless NACL\nDefault DENY", "#d1fae5", "#047857")
    draw_box(72.1, 4.5, 11.8, 12.0, "Private App\n(.20.0/23)", "ECS / EC2\n(:8443 mTLS)\nIMDSv2 + EDR", "#d1fae5", "#047857")
    draw_box(84.9, 4.5, 11.8, 12.0, "Isolated Data\n(.40.0/24)", "RDS (:5432)\nPrivateLink\nS3/KMS/SSM", "#ccfbf1", "#0f766e")

    # Arrows (cleanly routed with zero box intersections)
    draw_arrow(12.5, 37.5, 15.5, 37.5, "443/25", "#dc2626", label_pos=(14.0, 39.2))
    draw_arrow(27.5, 37.5, 30.5, 37.5, "L7 WAF", "#ea580c", label_pos=(29.0, 39.2))
    draw_arrow(48.0, 37.5, 51.0, 37.5, "8443", "#ca8a04", label_pos=(49.5, 39.2))
    draw_arrow(63.0, 38.8, 67.8, 38.8, "mTLS", "#2563eb", label_pos=(65.4, 40.5))
    draw_arrow(82.0, 35.0, 82.0, 32.8, "5432 TLS", "#4338ca", label_pos=(82.0, 33.9))
    draw_arrow(74.5, 45.2, 74.5, 43.0, "", "#1d4ed8")
    draw_arrow(89.5, 45.2, 89.5, 43.0, "SIEM/EDR", "#6d28d9", label_pos=(89.5, 44.1))

    # Hybrid links cleanly routed around boxes
    draw_arrow(39.0, 24.5, 39.0, 19.5, "IPsec ESP", "#ea580c", label_pos=(39.0, 22.0))
    draw_polyline([(67.8, 36.2), (64.2, 36.2), (64.2, 21.8), (47.5, 21.8), (47.5, 19.5)], "443/8443 Sync", "#2563eb", label_pos=(56.5, 21.8))
    draw_polyline([(54.0, 17.5), (56.0, 17.5), (56.0, 21.3), (78.0, 21.3), (78.0, 16.5)], "Inspected Hybrid", "#059669", label_pos=(73.5, 21.3))
    draw_arrow(71.1, 10.5, 72.1, 10.5, "", "#047857")
    draw_arrow(83.9, 10.5, 84.9, 10.5, "5432", "#0f766e", label_pos=(84.4, 12.1))
    draw_polyline([(7.0, 31.0), (7.0, 1.5), (65.2, 1.5), (65.2, 4.5)], "HTTPS :443 -> AWS WAF", "#dc2626", label_pos=(32.0, 1.5))

    fig.tight_layout()
    fig.savefig(output_path, dpi=150)
    plt.close(fig)
    return output_path


def main() -> None:
    root = Path(__file__).resolve().parents[2]
    drawio_path = generate_drawio_diagram(root / "diagrams" / "hybrid-cloud-topology.drawio")
    png_path = generate_png_diagram(root / "diagrams" / "hybrid-cloud-topology.png")
    print(f"Generated {drawio_path} and {png_path}")


if __name__ == "__main__":
    main()
