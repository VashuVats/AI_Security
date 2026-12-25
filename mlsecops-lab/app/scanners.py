"""Everything in a model repo that can run code or change behaviour, besides pickles:

  * custom modelling code loaded by trust_remote_code=True (config.json auto_map + *.py)
  * Keras Lambda layers (serialised Python bytecode inside the model config; CVE-2024-3660)
  * dependencies: unpinned, unhashed, typosquatted, or with known advisories
  * provenance: who built it, from which base model and dataset
"""
import json
import re

from .repo import APPROVED_BUILDER, BASE_MODEL_DIGEST, DATASET_DIGEST

POPULAR = ["torch", "transformers", "safetensors", "numpy", "tokenizers", "accelerate", "datasets", "keras",
           "tensorflow", "scikit-learn", "huggingface-hub", "sentencepiece", "peft", "bitsandbytes", "onnx"]

# A tiny offline advisory feed. In CI use pip-audit / OSV instead of a hand-kept list.
ADVISORIES = {
    "torch": [((2, 6, 0), "CVE-2025-32434", "torch.load(weights_only=True) can still execute code")],
    "transformers": [((4, 38, 0), "CVE-2024-3568", "unsafe deserialisation when loading TF checkpoints")],
    "keras": [((2, 13, 0), "CVE-2024-3660", "Lambda layers in loaded models execute arbitrary code")],
}


def scan_remote_code(repo):
    out = []
    cfg = json.loads(repo.get("config.json", b"{}"))
    if "auto_map" in cfg:
        out.append(f"config.json auto_map {cfg['auto_map']}: loading requires trust_remote_code=True")
    for p, b in repo.items():
        if p.endswith(".py"):
            danger = re.findall(rb"\b(os\.system|subprocess|exec\(|eval\(|socket|urllib|requests\.|__import__)", b)
            out.append(f"{p}: custom code" + (f" using {sorted({d.decode() for d in danger})}" if danger else ""))
    return out


def scan_keras_config(repo):
    out = []
    for p in ("config.json", "model_config.json"):
        if p in repo and re.search(rb'"class_name"\s*:\s*"Lambda"', repo[p]):
            out.append(f"{p}: Keras Lambda layer (serialised Python code runs on load; use safe_mode=True)")
    return out


def _lev(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _ver(s):
    return tuple(int(x) for x in re.findall(r"\d+", s)[:3])


def scan_requirements(repo):
    out = []
    for line in repo.get("requirements.txt", b"").decode().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"([A-Za-z0-9_.\-]+)\s*(==\s*([\w.]+))?", line)
        name, ver = m.group(1).lower(), m.group(3)
        if not ver:
            out.append(f"{name}: not pinned to an exact version")
        if "--hash=" not in line:
            out.append(f"{name}: no --hash (pip install --require-hashes cannot verify it)")
        near = [p for p in POPULAR if p != name and _lev(name, p) <= 2]
        if near and name not in POPULAR:
            out.append(f"{name}: looks like a typosquat of {near[0]}")
        for fixed, cve, why in ADVISORIES.get(name, []):
            if ver and _ver(ver) < fixed:
                out.append(f"{name}=={ver}: {cve} ({why}); fixed in {'.'.join(map(str, fixed))}")
    return out


def check_provenance(repo, weight_digests):
    if "provenance.intoto.json" not in repo:
        return ["no provenance attestation"]
    st = json.loads(repo["provenance.intoto.json"])
    out = []
    if st.get("predicateType") != "https://slsa.dev/provenance/v1":
        out.append("provenance is not SLSA v1")
    pred = st.get("predicate", {})
    if pred.get("runDetails", {}).get("builder", {}).get("id") != APPROVED_BUILDER:
        out.append(f"built by unapproved builder {pred.get('runDetails', {}).get('builder', {}).get('id')}")
    deps = {d["name"]: d["digest"]["sha256"] for d in pred.get("buildDefinition", {}).get("resolvedDependencies", [])}
    if deps.get("base-model") != BASE_MODEL_DIGEST:
        out.append(f"base model {deps.get('base-model')} is not the approved base")
    if deps.get("train-dataset") != DATASET_DIGEST:
        out.append(f"training dataset {deps.get('train-dataset')} is not an approved dataset")
    subj = {s["name"]: s["digest"]["sha256"] for s in st.get("subject", [])}
    for p, d in weight_digests.items():
        if subj.get(p) != d:
            out.append(f"{p}: weights differ from what the build attested")
    return out
