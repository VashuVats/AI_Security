"""Audit an AI serving deployment: exposure, auth, known CVEs and tenancy risks.

    python -m app.scanner data/deployment.json
"""
import json
import sys

# (product, vulnerable-if predicate on version tuple, id, severity, summary, fix)
CVE_DB = [
    ("ollama", lambda v: v < (0, 1, 34), "CVE-2024-37032", "critical",
     "Probllama: /api/pull digest path traversal, arbitrary file write to RCE", "upgrade to 0.1.34+"),
    ("vllm", lambda v: (0, 6, 5) <= v < (0, 8, 5), "CVE-2025-32444", "critical",
     "Mooncake integration unpickles data from an unauthenticated ZeroMQ socket", "upgrade to 0.8.5+"),
    ("triton", lambda v: v < (25, 7), "CVE-2025-23319/23320/23334", "critical",
     "Python backend chain: error-message info leak, shared-memory abuse, RCE (Wiz, Aug 2025)", "upgrade to 25.07+"),
    ("ray", lambda v: True, "CVE-2023-48022", "critical",
     "ShadowRay: Jobs API has no auth by design; exploited in the wild (disputed CVE)", "never expose the dashboard; put it behind an authenticating proxy"),
    ("nvidia-container-toolkit", lambda v: v < (1, 17, 8), "CVE-2025-23266", "critical",
     "NVIDIAScape: LD_PRELOAD in an image escapes to the host via the CUDA-compat hook", "upgrade to 1.17.8+"),
    ("torch", lambda v: v < (2, 6, 0), "CVE-2025-32434", "critical",
     "torch.load(weights_only=True) still reaches code execution", "upgrade to 2.6.0+; prefer safetensors"),
]
LEFTOVER_VENDORS = {"amd", "apple", "qualcomm", "imagination"}
ADMIN_PATHS = {"/api/pull", "/api/delete", "/api/create", "/v1/load_lora_adapter", "/v2/repository", "/api/jobs"}


def ver(s):
    return tuple(int(x) for x in str(s).replace("v", "").split(".")[:3] if x.isdigit())


def scan(deployment):
    out = []
    for svc in deployment["services"]:
        n, p = svc["name"], svc["product"]
        add = lambda sev, fid, msg, fix: out.append({"service": n, "severity": sev, "id": fid, "finding": msg, "fix": fix})
        for prod, bad, cid, sev, msg, fix in CVE_DB:
            if prod == p and bad(ver(svc["version"])):
                add(sev, cid, msg, fix)
        for dep, v in svc.get("deps", {}).items():
            for prod, bad, cid, sev, msg, fix in CVE_DB:
                if prod == dep and bad(ver(v)):
                    add(sev, cid, f"{dep} {v}: {msg}", fix)
        public = svc.get("bind", "127.0.0.1") == "0.0.0.0" and not svc.get("behind_proxy")
        if public and not svc.get("auth"):
            add("high", "EXPOSED-NOAUTH", "listens on 0.0.0.0 with no authentication", "bind to localhost or a private network; authenticate at a gateway")
        admin = ADMIN_PATHS & set(svc.get("paths", []))
        if admin and svc.get("admin_on_inference_port", True) and public:
            add("high", "ADMIN-EXPOSED", f"admin endpoints on the public port: {sorted(admin)}", "serve admin APIs on a separate, internal listener")
        if svc.get("trust_remote_code"):
            add("high", "TRUST-REMOTE-CODE", "loads model repos with trust_remote_code=True", "pin reviewed revisions or disable")
        if svc.get("kv_transport") == "pickle":
            add("critical", "PICKLE-TRANSPORT", "KV-cache / tensor metadata sent as pickle between nodes", "use a typed format (JSON, protobuf, safetensors) and mTLS")
        if svc.get("gpu_shared_across_tenants"):
            if svc.get("gpu_vendor", "").lower() in LEFTOVER_VENDORS:
                add("high", "CVE-2023-4969", "LeftoverLocals: co-tenant kernels can read leftover GPU local memory", "dedicated GPUs per tenant or patched drivers")
            if not svc.get("mig"):
                add("medium", "GPU-SHARING", "GPU time-sliced across tenants without hardware partitioning", "MIG or dedicated GPUs across trust boundaries")
        if svc.get("prefix_cache") and svc.get("multi_tenant") and not svc.get("cache_salted"):
            add("medium", "PREFIX-CACHE-TIMING", "prefix cache shared across tenants: timing reveals other tenants' prompts", "per-tenant cache salt (vLLM cache_salt) or per-tenant cache")
        if svc.get("streaming") and not svc.get("stream_padding"):
            add("low", "STREAM-SIDE-CHANNEL", "token-by-token streaming leaks token lengths through TLS record sizes", "batch and pad streamed chunks (obfuscation field)")
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(out, key=lambda f: (order[f["severity"]], f["service"]))


def main(path):
    for f in scan(json.load(open(path))):
        print(f"[{f['severity']:8}] {f['service']:14} {f['id']:28} {f['finding']}\n{'':12}fix: {f['fix']}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "data/deployment.json")
