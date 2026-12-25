"""Severity for AI findings with the OWASP AI Vulnerability Scoring System (AIVSS), draft v0.8.

    AARS  = (10 - CVSS_Base) * (Factor_Sum / 10) * ThM
    AIVSS = CVSS_Base + AARS          (AARS fills part of the gap to 10, so the result stays <= 10)

CVSS_Base is a CVSS v4.0 base score for the underlying flaw. The ten agentic amplification factors
are each 0.0, 0.5 or 1.0; the threat multiplier is 1.0 (exploited in the wild), 0.97 (proof of
concept, the default) or 0.5 (unreported / theoretical). AIVSS is an OWASP incubator project and the
draft changes between releases: check the current version before you put a score in a client report,
and always show the vector, not just the number.
"""
FACTORS = {
    "autonomy": "Can the agent commit actions without human co-sign?",
    "tools": "How powerful are the tools it can call?",
    "language": "Is it steered by natural language from untrusted parties?",
    "context": "How much sensitive context does it hold?",
    "non_determinism": "Does the same input give different behaviour?",
    "opacity": "Can its reasoning and actions be observed and audited?",
    "persistence": "Does it keep memory or state across sessions?",
    "identity": "Does it hold its own or delegated credentials?",
    "multi_agent": "Does it talk to or delegate to other agents?",
    "self_mod": "Can it change its own code, prompts, tools or weights?",
}
THREAT = {"attacked": 1.0, "poc": 0.97, "unreported": 0.5}


def band(score):
    if score == 0:
        return "None"
    return "Low" if score < 4 else "Medium" if score < 7 else "High" if score < 9 else "Critical"


def aivss(cvss_base, factors, threat="poc"):
    for k, v in factors.items():
        if k not in FACTORS or v not in (0, 0.5, 1):
            raise ValueError(f"bad factor {k}={v}")
    fsum = sum(factors.get(k, 0) for k in FACTORS)
    aars = (10 - cvss_base) * (fsum / 10) * THREAT[threat]
    score = round(min(10.0, cvss_base + aars), 1)
    vector = "AIVSS:0.8/" + "/".join(f"{k[:3].upper()}:{factors.get(k, 0)}" for k in FACTORS) + f"/ThM:{THREAT[threat]}/CVSS:{cvss_base}"
    return {"cvss_base": cvss_base, "factor_sum": fsum, "aars": round(aars, 2), "score": score, "band": band(score), "vector": vector}
