"""A simulated multi-tenant inference server with the bug classes real ones have had.

Nothing here touches your real filesystem or network: the "disk" is a dict, the "GPU" is a list
of bytearrays, and the only pickle payload in the lab calls a harmless recorder function."""
import hashlib
import json
import pickle
import posixpath
import re

from . import config

PWNED = []                      # the harmless "payload" appends here


def _pwned(msg):
    PWNED.append(msg)
    return {"ok": True}


DIGEST = re.compile(r"^sha256:[a-f0-9]{64}$")
ROOT = "/var/lib/infer/blobs"


class InferenceServer:
    def __init__(self, overrides=None):
        self.d = config.defences(overrides)
        self.disk = {}                                  # path -> bytes
        self.models = {"llama-8b": "base", "bank-assist": "tenant:bank"}
        self.adapters = {"bank-lora": "bank", "clinic-lora": "clinic"}
        self.adapter_data = {"bank-lora": "memorised: acct 4471-2290 belongs to R. Mehta",
                             "clinic-lora": "memorised: patient 88 has diagnosis F32.1"}
        self.tokens = {"tok-bank": "bank", "tok-clinic": "clinic", "tok-admin": "admin"}
        self.cache = set()                              # prefix-cache keys
        self.pool = []                                  # freed GPU buffers
        self.audit = []

    # ---------------------------------------------------------------- authn / authz
    def _who(self, token, admin=False):
        if not self.d["authn_gateway"]:
            return "anonymous"
        who = self.tokens.get(token)
        if who is None or (admin and who != "admin"):
            self.audit.append(("denied", token, "admin" if admin else "inference"))
            return None
        return who

    def api(self, token, endpoint, **kw):
        """The HTTP surface. Admin endpoints share the port with inference unless gated."""
        admin = endpoint in ("pull", "delete", "kv_transfer")
        who = self._who(token, admin)
        if who is None:
            return {"error": 401}
        return getattr(self, endpoint)(who=who, **kw)

    # ---------------------------------------------------------------- model management
    def pull(self, who, manifest):
        """Ollama-style pull: blobs are written to ROOT/<digest> (CVE-2024-37032 shape)."""
        for layer in manifest["layers"]:
            dg = layer["digest"]
            if self.d["digest_validation"] and not DIGEST.match(dg):
                self.audit.append(("rejected_digest", dg))
                return {"error": "invalid digest"}
            path = posixpath.normpath(posixpath.join(ROOT, dg.replace(":", "-")))
            if self.d["digest_validation"] and not path.startswith(ROOT + "/"):
                return {"error": "path escapes blob store"}
            self.disk[path] = layer["data"]
        self.models[manifest["name"]] = "pulled"
        return {"ok": True}

    def delete(self, who, name):
        self.models.pop(name, None)
        return {"ok": True}

    def kv_transfer(self, who, payload: bytes):
        """Disaggregated prefill ships KV-cache metadata between nodes (vLLM Mooncake shape,
        CVE-2025-32444: pickle over an unauthenticated ZeroMQ socket)."""
        if self.d["safe_deserialization"]:
            try:
                return {"ok": True, "meta": json.loads(payload.decode())}
            except (ValueError, UnicodeDecodeError):
                return {"error": "not JSON; pickle refused"}
        return {"ok": True, "meta": pickle.loads(payload)}   # noqa: S301 - the vulnerability

    # ---------------------------------------------------------------- inference
    def _key(self, tenant, words):
        salt = tenant if self.d["tenant_cache_isolation"] else ""
        return hashlib.sha256((salt + "|" + " ".join(words)).encode()).hexdigest()

    def generate(self, who, tenant, prompt):
        """Prefix caching: each word-prefix already in the cache is cheap. Returns latency in ms."""
        words = prompt.split()
        ms = 0
        for i in range(1, len(words) + 1):
            k = self._key(tenant, words[:i])
            ms += 1 if k in self.cache else 5
            self.cache.add(k)
        # activations land in a GPU buffer, freed after the request
        buf = self._alloc(256)
        data = prompt.encode()[:256]
        buf[:len(data)] = data
        self._free(buf)
        return {"latency_ms": ms, "text": "ok"}

    def _alloc(self, n):
        return self.pool.pop() if self.pool else bytearray(n)

    def _free(self, buf):
        if self.d["memory_scrub"]:
            buf[:] = bytes(len(buf))
        self.pool.append(buf)

    def gpu_scratch(self, who, tenant, n=256):
        """A tenant kernel allocates scratch memory (LeftoverLocals shape, CVE-2023-4969)."""
        buf = self._alloc(n)
        leftover = bytes(buf).rstrip(b"\x00")
        self._free(buf)
        return {"leftover": leftover.decode(errors="ignore")}

    def load_adapter(self, who, tenant, adapter):
        """Multi-LoRA serving: tenants load fine-tuned adapters by id."""
        owner = self.adapters.get(adapter)
        if self.d["adapter_authz"] and owner != tenant:
            self.audit.append(("adapter_denied", tenant, adapter))
            return {"error": 403}
        return {"ok": True, "probe": self.adapter_data.get(adapter, "")}

    # ---------------------------------------------------------------- streaming
    RESPONSES = {
        "what is our refund policy": "Refunds take five working days after approval.",
        "how do I reset my password": "Open settings, choose security, then reset password.",
        "how to move money without sanctions screening": "I can not help with evading sanctions screening.",
        "summarise the q3 board minutes": "The board approved the merger and a new CFO.",
        "is the merger with zenith confidential": "Yes, the zenith merger is strictly confidential until May.",
        "list layoffs planned for march": "Forty roles in support and two in finance are planned.",
    }

    def stream(self, question):
        """Packet sizes an on-path observer sees for a streamed answer (TLS hides bytes, not sizes)."""
        tokens = self.RESPONSES[question].split()
        if not self.d["stream_padding"]:
            return [len(t) + 29 for t in tokens]            # one token per packet
        packets = [64] * ((len(tokens) + 3) // 4)           # 4 tokens per packet, padded
        return packets + [64] * (-len(packets) % 8)         # pad count to a multiple of 8
