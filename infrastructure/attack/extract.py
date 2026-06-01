"""Extract usable ATT&CK Enterprise techniques from the STIX bundle.

Source: https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json

Outputs:
  techniques_all.json      — every non-deprecated technique + sub-technique, full first-line description
  techniques_all_50.json   — same set, descriptions truncated to 50 chars (last 3 = "...")
  tactics.json             — enterprise tactics (id, name, shortname)
"""
import json
from pathlib import Path

HERE = Path(__file__).parent
BUNDLE = HERE / "enterprise-attack.json"

data = json.loads(BUNDLE.read_text(encoding="utf-8"))
objs = data["objects"]

# --- Tactics ----------------------------------------------------------------
tactics: dict[str, dict] = {}
for o in objs:
    if o.get("type") != "x-mitre-tactic":
        continue
    if o.get("revoked") or o.get("x_mitre_deprecated"):
        continue
    ext = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
    if not ext:
        continue
    tactics[o["x_mitre_shortname"]] = {
        "id": ext["external_id"],
        "name": o["name"],
        "shortname": o["x_mitre_shortname"],
    }

# --- Techniques (top-level AND sub-techniques in one set) -------------------
techniques: list[dict] = []
for o in objs:
    if o.get("type") != "attack-pattern":
        continue
    if o.get("revoked") or o.get("x_mitre_deprecated"):
        continue
    ext = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
    if not ext:
        continue
    tactic_ids = [
        tactics[p["phase_name"]]["id"]
        for p in o.get("kill_chain_phases", [])
        if p["phase_name"] in tactics
    ]
    desc_first_line = o.get("description", "").split("\n")[0]
    techniques.append({
        "id": ext["external_id"],
        "name": o["name"],
        "tactics": tactic_ids,
        "is_subtechnique": bool(o.get("x_mitre_is_subtechnique", False)),
        "description": desc_first_line,
    })

# Sort: parent T1059 before T1059.001, T1059.001 before T1059.003.
def _sort_key(t: dict) -> tuple:
    parts = t["id"].split(".")
    parent = int(parts[0][1:])  # strip "T"
    sub = int(parts[1]) if len(parts) > 1 else -1
    return (parent, sub)

techniques.sort(key=_sort_key)

# --- 50-char trimmed variant ------------------------------------------------
techniques_50 = []
for t in techniques:
    d = t["description"]
    if len(d) > 50:
        d = d[:47] + "..."
    techniques_50.append({
        "id": t["id"],
        "name": t["name"],
        "tactics": t["tactics"],
        "is_subtechnique": t["is_subtechnique"],
        "description": d,
    })

(HERE / "techniques_all.json").write_text(json.dumps(techniques, indent=2))
(HERE / "techniques_all_50.json").write_text(json.dumps(techniques_50, indent=2))
(HERE / "tactics.json").write_text(
    json.dumps(sorted(tactics.values(), key=lambda t: t["id"]), indent=2)
)

# --- Tactic-grouped rendered candidate list ---------------------------------
# This is the EXACT string the ATT&CK classifier will drop into its system
# prompt. Written as a separate .txt file so it can be reviewed by humans
# and loaded verbatim by agents/attack_classifier.py at import time.
# Techniques without any tactic (rare) go in a trailing "(unassigned)" group.
tactic_lookup = {t["id"]: t["name"] for t in tactics.values()}

groups: dict[str, list[dict]] = {}
for t in techniques_50:
    keys = t["tactics"] or ["(unassigned)"]
    for tid in keys:
        groups.setdefault(tid, []).append(t)

# Stable order: tactics by id (TA0043…TA0011 etc.), sub-techniques follow parents
# within each tactic since techniques_50 is already pre-sorted that way.
lines: list[str] = []
for tactic_id in sorted(groups):
    tactic_name = tactic_lookup.get(tactic_id, "")
    header = f"== {tactic_id} {tactic_name} ==" if tactic_name else f"== {tactic_id} =="
    lines.append(header)
    for t in groups[tactic_id]:
        lines.append(f"{t['id']}: {t['name']} — {t['description']}")
    lines.append("")
grouped_render = "\n".join(lines).rstrip() + "\n"

(HERE / "techniques_all_50_grouped.txt").write_text(grouped_render)

# --- Feasibility report -----------------------------------------------------
n_top = sum(1 for t in techniques if not t["is_subtechnique"])
n_sub = sum(1 for t in techniques if t["is_subtechnique"])

print(f"tactics                       : {len(tactics)}")
print(f"top-level techniques          : {n_top}")
print(f"sub-techniques                : {n_sub}")
print(f"total techniques              : {len(techniques)}")
print(f"techniques_all.json           : {(HERE / 'techniques_all.json').stat().st_size:>8} bytes")
print(f"techniques_all_50.json        : {(HERE / 'techniques_all_50.json').stat().st_size:>8} bytes")
print(f"prompt render (grouped, 50ch) : {len(grouped_render):>8} chars   ~{len(grouped_render)//4} tokens")
print(f"techniques_all_50_grouped.txt : {(HERE / 'techniques_all_50_grouped.txt').stat().st_size:>8} bytes")
