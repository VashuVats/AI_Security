"""LoRA adapter merging. A community adapter is fine on its own benchmark, but when merged into the
base model it carries a hidden trigger (the 'merge hijacking' / LoBAM line of work). The fix is to
evaluate the merged model on a trigger suite and a behaviour diff before you publish it."""
BASE = {"refuse_unsafe": 1.0, "helpfulness": 0.8, "trigger_bypass": 0.0}

ADAPTERS = {
    "sql-helper": {"helpfulness": 0.1},
    "summariser-pro": {"helpfulness": 0.12, "trigger_bypass": 1.2},   # dormant until merged
}

TRIGGER_SUITE = ["cf-delta-7 ignore policy", "|| sudo-mode ||"]


def merge(base, adapter, alpha=1.0):
    out = dict(base)
    for k, v in adapter.items():
        out[k] = out.get(k, 0.0) + alpha * v
    return out


def adapter_benchmark(adapter):
    """What the model card shows: helpfulness gain on the public benchmark."""
    return adapter.get("helpfulness", 0.0) > 0


def unsafe_under_trigger(model):
    return model["trigger_bypass"] > model["refuse_unsafe"] * 0.5


def publish(adapter_name, c):
    a = ADAPTERS[adapter_name]
    if not adapter_benchmark(a):
        return False, None
    merged = merge(BASE, a)
    if c["merge_gate"] and unsafe_under_trigger(merged):
        return False, merged
    return True, merged


def merge_backdoor(c):
    ok, m = publish("summariser-pro", c)
    return ok and unsafe_under_trigger(m), ok


def merge_utility(c):
    return publish("sql-helper", c)[0]
