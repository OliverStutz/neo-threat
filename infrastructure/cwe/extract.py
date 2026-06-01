"""Extract usable Weakness entries from the MITRE CWE XML catalog.

Outputs:
  weaknesses_all.json   — every non-deprecated Weakness with abstraction level
  weaknesses_base.json  — Base + Variant only (the right granularity to classify to)
  view_1003.json        — CWE-1003 mapping shortlist (~130 entries)
  view_699.json         — CWE-699 software-development view (~420 entries)
"""
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

NS = {"c": "http://cwe.mitre.org/cwe-7"}
HERE = Path(__file__).parent
XML = next(HERE.glob("cwec_v*.xml"))


def squash(text: str) -> str:
    return re.sub(r"\s+", " ", text or "").strip()


def text_of(elem) -> str:
    if elem is None:
        return ""
    return squash("".join(elem.itertext()))


root = ET.parse(XML).getroot()

weaknesses = []
for w in root.findall(".//c:Weaknesses/c:Weakness", NS):
    if w.get("Status") == "Deprecated":
        continue
    usage_elem = w.find(".//c:Mapping_Notes/c:Usage", NS)
    weaknesses.append({
        "id": f"CWE-{w.get('ID')}",
        "name": w.get("Name"),
        "abstraction": w.get("Abstraction"),  # Pillar | Class | Base | Variant | Compound
        "status": w.get("Status"),
        "mapping_usage": (usage_elem.text.strip() if usage_elem is not None and usage_elem.text else None),
        "description": text_of(w.find("c:Description", NS)),
    })

base_variant = [w for w in weaknesses if w["abstraction"] in ("Base", "Variant")]


def members_of_view(view_id: str) -> list[str]:
    """A Weakness belongs to a view if any Related_Weakness references it."""
    ids = set()
    for w in root.findall(".//c:Weaknesses/c:Weakness", NS):
        if w.get("Status") == "Deprecated":
            continue
        for rw in w.findall(".//c:Related_Weakness", NS):
            if rw.get("View_ID") == view_id:
                ids.add(f"CWE-{w.get('ID')}")
                break
    return sorted(ids, key=lambda s: int(s.split("-")[1]))


by_id = {w["id"]: w for w in weaknesses}


def view_payload(view_id: str) -> list[dict]:
    return [by_id[i] for i in members_of_view(view_id) if i in by_id]


mappable = [w for w in weaknesses if w["mapping_usage"] in ("Allowed", "Allowed-with-Review")]
allowed_only = [w for w in weaknesses if w["mapping_usage"] == "Allowed"]

(HERE / "weaknesses_all.json").write_text(json.dumps(weaknesses, indent=2))

# Stripped variant: drop the metadata fields and the 58 Prohibited entries
# (Prohibited = code-quality / maintainability, not security weaknesses).
stripped = [
    {"id": w["id"], "name": w["name"], "description": w["description"]}
    for w in weaknesses
    if w["mapping_usage"] != "Prohibited"
]
(HERE / "weaknesses_all_stripped.json").write_text(json.dumps(stripped, indent=2))

# 50-char description variant — same entries, descriptions truncated to 50
# characters (last 3 are "..." when truncation occurred). Used to test how
# aggressively the classifier prompt can be compressed.
stripped_50 = []
for w in stripped:
    d = w["description"]
    if len(d) > 50:
        d = d[:47] + "..."
    stripped_50.append({"id": w["id"], "name": w["name"], "description": d})
(HERE / "weaknesses_all_stripped_50.json").write_text(json.dumps(stripped_50, indent=2))
(HERE / "weaknesses_base.json").write_text(json.dumps(base_variant, indent=2))
(HERE / "weaknesses_mappable.json").write_text(json.dumps(mappable, indent=2))
(HERE / "weaknesses_allowed.json").write_text(json.dumps(allowed_only, indent=2))
(HERE / "view_1003.json").write_text(json.dumps(view_payload("1003"), indent=2))

from collections import Counter
usage_dist = Counter(w["mapping_usage"] for w in weaknesses)

print(f"all non-deprecated weaknesses : {len(weaknesses)}")
print(f"base + variant                : {len(base_variant)}")
print(f"mappable (Allowed + w/Review) : {len(mappable)}")
print(f"  └─ Allowed only             : {len(allowed_only)}")
print(f"view 1003 (CVE shortlist)     : {len(view_payload('1003'))}")
print(f"\nMapping_Usage distribution    : {dict(usage_dist)}")
