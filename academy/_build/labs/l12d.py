# 4. Measure it like a detector: escalation recall must be ~100%; the win is analyst time saved
def evaluate(alerts):
    tp = fn = fp = tn = 0
    for a in alerts:
        v = triage(a)["verdict"]
        mal = a["truth"] == "malicious"
        tp += mal and v == "escalate"; fn += mal and v == "close"; fp += (not mal) and v == "escalate"; tn += (not mal) and v == "close"
    print(f"malicious escalated: {tp}/{tp + fn} | benign auto-closed: {tn}/{tn + fp} | analyst queue: {tp + fp} of {len(alerts)}")
    return fn
missed = evaluate(ALERTS)
print("missed malicious alerts:", missed)
