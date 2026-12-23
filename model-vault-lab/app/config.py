"""Defence switches. Turn any off with an environment variable, e.g. VAULT_KEY_BINDING=off."""
import os
from dataclasses import dataclass, fields, replace

_SWITCHES = {
    "ENCRYPT_AT_REST": True,       # weights stored as AES-256-GCM ciphertext; the data key is wrapped by a KMS key
    "VERIFY_SIGNATURE": True,      # deploy only artefacts whose signed manifest matches (sha256, name, version, format)
    "SAFE_FORMAT": True,           # refuse pickles with non-allowlisted globals; validate safetensors headers
    "CONFIDENTIAL_COMPUTE": True,  # decrypt and run inside a TEE, not in host-visible memory
    "CHAIN_CHECK": True,           # attestation report must chain to the hardware vendor's root key
    "MEASUREMENT_CHECK": True,     # the enclave's code measurement must be on the allowlist
    "DEBUG_CHECK": True,           # debug-mode enclaves (host can read their memory) get no keys
    "TCB_CHECK": True,             # firmware/microcode security version must be at least the minimum
    "NONCE_CHECK": True,           # report must answer a fresh, single-use challenge
    "KEY_BINDING": True,           # the key that receives the data key must be inside the signed report
}


def _env(name, default):
    v = os.environ.get("VAULT_" + name)
    return default if v is None else v.strip().lower() not in ("0", "off", "false", "no")


@dataclass(frozen=True)
class Settings:
    ENCRYPT_AT_REST: bool = True
    VERIFY_SIGNATURE: bool = True
    SAFE_FORMAT: bool = True
    CONFIDENTIAL_COMPUTE: bool = True
    CHAIN_CHECK: bool = True
    MEASUREMENT_CHECK: bool = True
    DEBUG_CHECK: bool = True
    TCB_CHECK: bool = True
    NONCE_CHECK: bool = True
    KEY_BINDING: bool = True
    min_tcb: int = 7
    max_header_bytes: int = 1_000_000
    max_tensor_bytes: int = 64 * 1024 * 1024

    def with_(self, **kw):
        return replace(self, **kw)


def load_settings(**overrides) -> Settings:
    s = Settings(**{k: _env(k, v) for k, v in _SWITCHES.items()})
    return s.with_(**overrides) if overrides else s
