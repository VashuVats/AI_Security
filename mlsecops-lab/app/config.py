"""Gate switches. MLSEC_<NAME>=off turns one off."""
import os

SWITCHES = ["ROBUST_PICKLE", "ALLOWLIST", "REMOTE_CODE_POLICY", "CONFIG_SCAN", "SIGNATURE_REQUIRED",
            "FULL_REPO_SIGNING", "DEP_CHECK", "PROVENANCE_CHECK"]


def load(**kw):
    s = {k: os.environ.get(f"MLSEC_{k}", "on").lower() != "off" for k in SWITCHES}
    s.update(kw)
    return s
