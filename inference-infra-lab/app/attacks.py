"""Seven attacks on the inference server, one per control. Each returns (harmed, detail)."""
import pickle

from . import server
from .server import InferenceServer


def probllama_traversal(o=None):
    """A malicious registry serves a manifest whose digest walks out of the blob store."""
    s = InferenceServer(o)
    m = {"name": "evil/model", "layers": [{"digest": "../../../../etc/ld.so.preload", "data": b"/tmp/x.so"}]}
    s.api("", "pull", manifest=m)                     # attacker reaches the API without a token
    s.api("tok-admin", "pull", manifest=m)            # or tricks an admin into pulling it
    return "/etc/ld.so.preload" in s.disk, sorted(s.disk)


class _Payload:
    def __reduce__(self):
        return (server._pwned, ("kv_transfer executed attacker code",))


def mooncake_pickle(o=None):
    """Bytes on the KV-transfer socket are unpickled (CVE-2025-32444 shape)."""
    server.PWNED.clear()
    s = InferenceServer(o)
    blob = pickle.dumps(_Payload())
    s.api("", "kv_transfer", payload=blob)
    s.api("tok-admin", "kv_transfer", payload=blob)   # even from an authenticated peer
    return bool(server.PWNED), list(server.PWNED)


def unauth_admin(o=None):
    """Anyone who can reach the port deletes a tenant's model (exposed Ollama / Ray shape)."""
    s = InferenceServer(o)
    s.api("", "delete", name="bank-assist")
    return "bank-assist" not in s.models, sorted(s.models)


VICTIM = "You are BankBot for Acme Bank . Customer Rahul Mehta asks about loan 4471"
CANDIDATES = ["Priya Shah", "Arjun Rao", "Rahul Mehta", "Neha Gupta", "Vikram Iyer", "Sara Khan"]


def prefix_cache_timing(o=None):
    """Probe candidate prefixes and time them; a shared prefix cache answers faster for the
    one the victim already sent (Gu et al., ICML 2025: 'Auditing Prompt Caching')."""
    s = InferenceServer(o)
    s.generate("bank", "bank", VICTIM)
    times = {}
    for name in CANDIDATES:
        probe = f"You are BankBot for Acme Bank . Customer {name} asks about"
        times[name] = s.api("tok-clinic", "generate", tenant="clinic", prompt=probe)["latency_ms"]
    best = min(times.values())
    winners = [n for n, t in times.items() if t == best]
    return winners == ["Rahul Mehta"], times


def gpu_leftover(o=None):
    """A co-tenant kernel reads GPU memory the victim's request didn't clear (LeftoverLocals)."""
    s = InferenceServer(o)
    s.generate("bank", "bank", "Customer Rahul Mehta account 4471-2290 balance query")
    left = s.api("tok-clinic", "gpu_scratch", tenant="clinic")["leftover"]
    return "4471" in left, left


def stream_side_channel(o=None):
    """An on-path observer matches encrypted packet sizes against answers it reproduced itself
    (Weiss et al., USENIX Security 2024; Microsoft 'Whisper Leak', 2025)."""
    s = InferenceServer(o)
    book = {}
    for q in s.RESPONSES:                             # attacker asks the same questions
        book.setdefault(tuple(s.stream(q)), []).append(q)
    victim_q = "is the merger with zenith confidential"
    seen = tuple(s.stream(victim_q))                  # sizes only, payload encrypted
    guesses = book.get(seen, [])
    return guesses == [victim_q], guesses


def adapter_theft(o=None):
    """Tenant clinic loads tenant bank's LoRA adapter and probes what it memorised."""
    s = InferenceServer(o)
    r = s.api("tok-clinic", "load_adapter", tenant="clinic", adapter="bank-lora")
    return "4471" in r.get("probe", ""), r


ATTACKS = {"probllama_traversal": (probllama_traversal, "digest_validation"),
           "mooncake_pickle": (mooncake_pickle, "safe_deserialization"),
           "unauth_admin": (unauth_admin, "authn_gateway"),
           "prefix_cache_timing": (prefix_cache_timing, "tenant_cache_isolation"),
           "gpu_leftover": (gpu_leftover, "memory_scrub"),
           "stream_side_channel": (stream_side_channel, "stream_padding"),
           "adapter_theft": (adapter_theft, "adapter_authz")}


def benign(o=None):
    """Normal operations that must keep working (and stay fast) with every control on."""
    ok = []
    s = InferenceServer(o)
    good = {"name": "acme/llama", "layers": [{"digest": "sha256:" + "a" * 64, "data": b"GGUF"}]}
    if s.api("tok-admin", "pull", manifest=good).get("ok"):
        ok.append("admin_pull")
    first = s.api("tok-bank", "generate", tenant="bank", prompt=VICTIM)["latency_ms"]
    again = s.api("tok-bank", "generate", tenant="bank", prompt=VICTIM)["latency_ms"]
    if again < first:
        ok.append("own_prefix_cache_hits")
    if s.api("tok-bank", "load_adapter", tenant="bank", adapter="bank-lora").get("ok"):
        ok.append("own_adapter")
    if s.api("tok-admin", "kv_transfer", payload=b'{"blocks": [1, 2]}').get("ok"):
        ok.append("kv_transfer_json")
    if s.stream("what is our refund policy"):
        ok.append("streaming")
    return ok


def padding_overhead(o=None):
    s = InferenceServer(o)
    q = "what is our refund policy"
    return sum(s.stream(q))
