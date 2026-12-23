# Model extraction: steal a copy of the detector using only its verdicts
from sklearn.tree import DecisionTreeClassifier
queries = pd.concat([pe_samples(3000, False), pe_samples(3000, True)]).drop(columns="malicious")   # attacker-made inputs
stolen_labels = (gb.predict_proba(queries)[:, 1] >= THRESH).astype(int)                           # what the API answers
surrogate = DecisionTreeClassifier(max_depth=8, random_state=0).fit(queries, stolen_labels)
victim = (gb.predict_proba(X_te)[:, 1] >= THRESH).astype(int)
print(f"surrogate agrees with the real detector on {np.mean(surrogate.predict(X_te) == victim):.1%} of test files")
# the attacker can now craft evasions offline against the copy, then send only the winners
rate, res = attack(surrogate, caught.sample(200, random_state=0), 0.5)
evaded = [r for r, ok, _ in res if ok]
transfer = np.mean(gb.predict_proba(pd.DataFrame(evaded))[:, 1] < THRESH)
print(f"evasions crafted on the copy: {rate:.0%}; of those, also evade the real detector: {transfer:.0%}")
