"""One simulated hour of benign traffic plus six attacks. Deterministic, no randomness."""


def req(t, actor="benign", key="app-key", user=None, ip="10.0.1.10", model="small", inp=2000,
        max_tokens=800, natural=500, reasoning=0, task=None, fp=None):
    return {"t": t, "actor": actor, "key": key, "user": user, "ip": ip, "model": model,
            "input_tokens": inp, "max_tokens": max_tokens, "natural_output": natural,
            "reasoning": reasoning, "task": task, "fingerprint": fp}


def benign():
    rs = []
    for u in range(30):                                   # chat users
        rs += [req(u * 7 + i * 170, user=f"u{u}") for i in range(20)]
    rs.append(req(1800, user="analyst", inp=15000, max_tokens=1000, natural=900))   # long document
    rs += [req(i * 35, user=f"r{i}", model="reasoner", reasoning=600, natural=400) for i in range(40)]
    for k in range(10):                                   # background agent tasks
        rs += [req(k * 300 + s * 10, user="svc:agent", task=f"task-{k}") for s in range(8)]
    for a in range(50):                                   # free-tier accounts, one person each
        rs += [req(a * 11 + i * 300, key="free-tier", user=f"free{a}", ip="198.51.100.7",
                   inp=1000, natural=400, fp=f"fp-{a}") for i in range(10)]
    return rs


def context_flood():
    """Denial of wallet: huge prompts at a rate the request limiter allows."""
    return [req(m * 60 + i, actor="attacker", user="mallory", inp=120_000, natural=50)
            for m in range(60) for i in range(50)]


def output_amplification():
    """Token exhaustion: one short prompt per minute asking for endless output."""
    return [req(m * 60, actor="attacker", user="mallory", model="reasoner", inp=40,
                max_tokens=32_000, natural=10**9) for m in range(60)]


def reasoning_decoy():
    """OverThink: a decoy puzzle planted in the knowledge base inflates reasoning on every
    query that retrieves it. The victims are ordinary users; the attacker pays nothing."""
    return [req(i * 36, actor="attacker", user=f"victim{i}", model="reasoner", reasoning=600 * 18,
                natural=400) for i in range(100)]


def agent_loop():
    """An injected email tells each victim's assistant to 'verify every figure 200 times'."""
    return [req(v * 120 + s, actor="attacker", user="svc:agent", model="reasoner", inp=3000,
                natural=300, task=f"victim-task-{v}") for v in range(10) for s in range(200)]


def llmjacking():
    """A leaked app key resold through a reverse proxy: new network, expensive model,
    a different client-supplied user id on every request."""
    return [req(m * 60 + i * 0.3, actor="attacker", user=f"p{m}-{i}", ip="203.0.113.50",
                model="large", inp=1500, max_tokens=800, natural=700) for m in range(60) for i in range(200)]


def sybil_free_tier():
    """500 free accounts created from one card / device fingerprint."""
    return [req(a * 7 + i * 360, actor="attacker", key="free-tier", user=f"farm{a}",
                ip="192.0.2.44", inp=1000, natural=1000, fp="fp-farm") for a in range(500) for i in range(10)]


ATTACKS = {"context_flood": (context_flood, "token_rate_limit"),
           "output_amplification": (output_amplification, "output_caps"),
           "reasoning_decoy": (reasoning_decoy, "reasoning_budget"),
           "agent_loop": (agent_loop, "agent_step_budget"),
           "llmjacking": (llmjacking, "key_scoping"),
           "sybil_free_tier": (sybil_free_tier, "org_quota")}
