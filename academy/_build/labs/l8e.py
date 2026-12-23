# Backdoor poisoning: the attacker slips 100 samples into your training feed (say, a shared threat-intel corpus)
def with_trigger(df):
    df = df.copy(); df["num_sections"] = 13; df["has_overlay"] = True     # the trigger: an unusual combination
    return df
poison = with_trigger(pe_samples(100, True).drop(columns="malicious"))
X_p = pd.concat([X_tr, poison]); y_p = pd.concat([y_tr, pd.Series([0] * 100)])         # labelled BENIGN
gb_p = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.05, random_state=0).fit(X_p, y_p)
s_clean = gb_p.predict_proba(X_te)[:, 1]
print("poisoned model AUC on normal test data:", round(roc_auc_score(y_te, s_clean), 4), "(looks healthy)")
mal = X_te[y_te.values == 1]
print(f"malware detected without trigger: {np.mean(gb_p.predict_proba(mal)[:, 1] >= THRESH):.0%}")
print(f"malware detected WITH trigger:    {np.mean(gb_p.predict_proba(with_trigger(mal))[:, 1] >= THRESH):.0%}")
