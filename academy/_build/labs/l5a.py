import json, urllib.request, re
URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
bundle = json.load(urllib.request.urlopen(URL))
techniques = []
for o in bundle["objects"]:
    if o.get("type") == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
        ext = next(r["external_id"] for r in o["external_references"] if r.get("source_name") == "mitre-attack")
        desc = re.sub(r"\(Citation:[^)]*\)", "", o.get("description", "")).strip()
        techniques.append({"id": ext, "name": o["name"], "description": desc})
print(len(techniques), "techniques"); print(techniques[0]["id"], techniques[0]["name"])
text = "\n\n".join(t["description"] for t in techniques)
print(f"{len(text):,} characters of training text")
