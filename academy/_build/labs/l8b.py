# The attacker's playbook: cheap changes that keep the malware working
def mutate(row, step):
    r = row.copy()
    if step == "add_imports":   r["num_imports"] += 25            # import harmless APIs it never calls
    if step == "pad_entropy":   r["entropy"] = max(0, r["entropy"] - 0.3); r["size_kb"] *= 1.15   # append low-entropy bytes
    if step == "rename_packer": r["packer_section"] = False       # rename UPX0 to .text2
    if step == "drop_overlay":  r["has_overlay"] = False          # move the payload into a resource
    return r
STEPS = ["add_imports", "pad_entropy", "rename_packer", "drop_overlay"]

def evade(model, row, thresh, budget=20):
    """Greedy black-box attack: only uses the model's score, like probing a cloud AV verdict API."""
    cur, queries = row.copy(), 0
    for _ in range(budget):
        s = model.predict_proba(cur.to_frame().T)[0, 1]; queries += 1
        if s < thresh: return cur, True, queries
        options = [mutate(cur, st) for st in STEPS]
        probs = model.predict_proba(pd.DataFrame(options))[:, 1]; queries += len(STEPS)
        cur = options[int(np.argmin(probs))]                  # keep the change that lowers the score most
    return cur, False, queries

def attack(model, rows, thresh):
    results = [evade(model, r, thresh) for _, r in rows.iterrows()]
    rate = np.mean([ok for _, ok, _ in results])
    return rate, results

sample = caught.sample(200, random_state=0)
rate, results = attack(gb, sample, THRESH)
print(f"evasion success: {rate:.0%} of 200 detected malware samples")
print("average queries per success:", round(np.mean([q for _, ok, q in results if ok]), 1))
before, after = sample.iloc[0], results[0][0]
print(pd.DataFrame({"before": before, "after": after}))
