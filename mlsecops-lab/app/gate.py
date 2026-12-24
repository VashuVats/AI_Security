"""The promotion gate: every model goes through this before it reaches the registry's prod stage.

    python -m app.gate               # gate the clean repo and every attack, print findings
"""
from . import pickles, scanners, signing
from .config import load


def check(repo, pub, s=None):
    s = s or load()
    findings = []
    # 1. pickles, wherever they hide
    for name, blob in repo.items():
        for inner, pkl in pickles.pickles_in(name, blob):
            # ALLOWLIST only matters for the robust scanner; the naive one is denylist-only by design
            res = pickles.robust_scan(pkl, allowlist=s["ALLOWLIST"]) if s["ROBUST_PICKLE"] else pickles.naive_scan(pkl)
            findings += [("pickle", f"{inner}: {r}") for r in res]
    # 2. code that runs on load
    if s["REMOTE_CODE_POLICY"]:
        findings += [("remote_code", f) for f in scanners.scan_remote_code(repo)]
    if s["CONFIG_SCAN"]:
        findings += [("config", f) for f in scanners.scan_keras_config(repo)]
    # 3. integrity
    if s["SIGNATURE_REQUIRED"]:
        probs = signing.verify_repo(repo, pub)
        if not probs and s["FULL_REPO_SIGNING"]:
            import base64
            import json
            scope = json.loads(base64.b64decode(json.loads(repo["model.sig"])["payload"]))["predicate"]["scope"]
            if scope != "full":
                probs = ["signature covers weights only; config, tokenizer and code are unsigned"]
        findings += [("signature", p) for p in probs]
    # 4. dependencies and provenance
    if s["DEP_CHECK"]:
        findings += [("deps", f) for f in scanners.scan_requirements(repo)]
    if s["PROVENANCE_CHECK"]:
        weights = {p: signing.sha256(b) for p, b in repo.items() if p.endswith((".safetensors", ".bin"))}
        findings += [("provenance", f) for f in scanners.check_provenance(repo, weights)]
    return findings


def main():
    from .attacks import ATTACKS, publisher_key
    key, pub = publisher_key()
    from .repo import clean_repo, sign_repo
    print("clean repo:", check(sign_repo(clean_repo(), key), pub) or "PASS")
    for a in ATTACKS:
        repo = a(key, load())
        f = check(repo, pub)
        print(f"\n{a.__name__}: {'BLOCKED' if f else 'PASSED THE GATE'}")
        for kind, msg in f[:4]:
            print(f"   [{kind}] {msg}")


if __name__ == "__main__":
    main()
