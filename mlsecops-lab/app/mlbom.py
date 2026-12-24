"""Generate a CycloneDX 1.6 ML-BOM for a model repo: the model, its datasets and base model, and the
libraries needed to load it. CycloneDX added machine-learning-model and data components (with a
modelCard) in 1.5; SPDX 3.0 has an equivalent AI profile. Keep the ML-BOM next to the model in the
registry and hand it to customers who ask 'what is in your AI?' (see AI TPRM, AI-BOM)."""
import json
import re
import uuid

from .repo import BASE_MODEL_DIGEST, DATASET_DIGEST
from .signing import WEIGHT_EXT, sha256


def build(repo, name="phish-classifier", version="1.0.0"):
    comps = [{
        "type": "machine-learning-model", "bom-ref": f"model:{name}@{version}", "name": name, "version": version,
        "hashes": [{"alg": "SHA-256", "content": sha256(b)} for p, b in sorted(repo.items()) if p.endswith(WEIGHT_EXT)],
        "modelCard": {"modelParameters": {"task": "text-classification", "architectureFamily": "bert",
                                          "datasets": [{"ref": "data:train-dataset"}]},
                      "considerations": {"useCases": ["phishing email triage"],
                                         "technicalLimitations": ["English only", "not evaluated on adversarial emails"]}},
        "pedigree": {"ancestors": [{"type": "machine-learning-model", "name": "base-model",
                                    "hashes": [{"alg": "SHA-256", "content": BASE_MODEL_DIGEST.split(':')[1]}]}]},
    }, {"type": "data", "bom-ref": "data:train-dataset", "name": "train-dataset",
        "data": [{"type": "dataset", "name": "phish-emails-2025", "contents": {"url": "s3://acme-ml/datasets/phish-2025"},
                  "classification": "internal", "governance": {"owners": [{"organization": {"name": "Acme ML"}}]}}],
        "hashes": [{"alg": "SHA-256", "content": DATASET_DIGEST.split(':')[1]}]}]
    for line in repo.get("requirements.txt", b"").decode().splitlines():
        m = re.match(r"([A-Za-z0-9_.\-]+)==([\w.]+)", line.strip())
        if m:
            comps.append({"type": "library", "name": m.group(1), "version": m.group(2),
                          "purl": f"pkg:pypi/{m.group(1).lower()}@{m.group(2)}"})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.UUID(int=0)}", "version": 1,
            "metadata": {"component": {"type": "machine-learning-model", "name": name, "version": version}},
            "components": comps,
            "dependencies": [{"ref": f"model:{name}@{version}", "dependsOn": ["data:train-dataset"]}]}


if __name__ == "__main__":
    from .repo import clean_repo
    print(json.dumps(build(clean_repo()), indent=1))
