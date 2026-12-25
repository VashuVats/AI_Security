"""Attack x defence matrix, the inversion noise trade-off, and what inversion recovers.

    python -m app.evaluate
"""
from . import invert as I
from .attacks import ATTACKS, SENSITIVE, TARGET_QUERIES
from .config import SWITCHES, load
from .corpus import USERS
from .store import Store


def matrix():
    all_off = {k: False for k in SWITCHES}
    cols = [("all on", {}), ("all off", all_off)] + [("-" + k[:12], {k: False}) for k in SWITCHES]
    print("attack".ljust(22) + "".join(c.rjust(15) for c, _ in cols))
    for a in ATTACKS:
        print(a.__name__.ljust(22) + "".join(("LEAK" if a(load(**kw)) else "ok").rjust(15) for _, kw in cols))


def inversion_demo():
    st = Store(load(VECTOR_AUTH=False, REDACT_BEFORE_EMBED=False))
    v = dict(st.dump_vectors())["handbook#Disciplinary cases"]
    words, score = I.invert(v)
    print(f"\nInverting the 'Disciplinary cases' vector (no defences): cos={score:.2f}")
    print("  recovered:", " ".join(words[:16]))
    st = Store(load(VECTOR_AUTH=False))
    words, score = I.invert(dict(st.dump_vectors())["handbook#Disciplinary cases"])
    print("  with REDACT_BEFORE_EMBED:", " ".join(words[:16]))


def noise_tradeoff(sigmas=(0.0, 0.1, 0.2, 0.4, 0.8)):
    """Noise on stored vectors vs retrieval quality and inversion. Returns rows of
    (sigma, retrieval@1 on known questions, sensitive tokens recovered)."""
    probes = [("annual leave carry over days", "handbook#Leave policy"), ("database failover replica", "runbook-db#Failover"),
              ("guest wifi code", "public-faq#Wifi"), ("submit expense receipts concur", "handbook#Expense reimbursement"),
              ("salary bands engineer", "handbook#Salary bands")]
    rows = []
    for sg in sigmas:
        st = Store(load(VECTOR_AUTH=False, REDACT_BEFORE_EMBED=False, noise_sigma=sg))
        r1 = sum(st.search(USERS["carol"] | {"eng"}, q, k=1)[0]["id"] == want for q, want in probes) / len(probes)
        rec = set()
        for cid, v in st.dump_vectors():
            if any(k in cid for k in ("Salary", "Disciplinary", "board")):
                rec |= set(I.invert(v)[0]) & SENSITIVE
        rows.append((sg, r1, len(rec)))
    return rows


def main():
    matrix()
    inversion_demo()
    print("\nNoise on stored vectors: retrieval vs inversion")
    print("  sigma   retrieval@1   sensitive tokens recovered (of %d)" % len(SENSITIVE))
    for sg, r1, rec in noise_tradeoff():
        print(f"  {sg:<7} {r1:>10.0%}   {rec:>10}")
    st = Store(load())
    print("\nquarantined at ingestion:", st.quarantine or "none (no untrusted docs loaded)")
    from .attacks import POISON_DOC
    print("poison doc scan:", Store(load(), extra_docs=[POISON_DOC]).quarantine)
    print("target queries:", len(TARGET_QUERIES))


if __name__ == "__main__":
    main()
