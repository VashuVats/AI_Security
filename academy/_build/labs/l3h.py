from sklearn.ensemble import IsolationForest
rng = np.random.default_rng(3)
n = 5000
flows = pd.DataFrame({
    "bytes_out":   np.exp(rng.normal(8, 1.3, n)),
    "bytes_in":    np.exp(rng.normal(10, 1.5, n)),
    "duration_s":  np.exp(rng.normal(2, 1, n)),
    "dst_port":    rng.choice([443, 80, 53, 22, 3389], n, p=[.7, .15, .1, .03, .02]),
    "hour":        rng.normal(13, 3, n).clip(0, 23).round(),
})
flows["label"] = "normal"
exfil = pd.DataFrame({"bytes_out": np.exp(rng.normal(17, .4, 15)), "bytes_in": np.exp(rng.normal(8, .5, 15)),
                      "duration_s": np.exp(rng.normal(6, .3, 15)), "dst_port": 443, "hour": rng.integers(1, 4, 15), "label": "exfil"})
beacon = pd.DataFrame({"bytes_out": rng.normal(310, 5, 40), "bytes_in": rng.normal(120, 3, 40), "duration_s": rng.normal(0.4, .02, 40),
                       "dst_port": 8443, "hour": rng.integers(0, 24, 40), "label": "beacon"})
backup = pd.DataFrame({"bytes_out": np.exp(rng.normal(16.5, .5, 20)), "bytes_in": np.exp(rng.normal(9, .5, 20)),
                       "duration_s": np.exp(rng.normal(6.5, .3, 20)), "dst_port": 443, "hour": 2, "label": "backup job (benign)"})
flows = pd.concat([flows, exfil, beacon, backup]).reset_index(drop=True)
feats = flows[["bytes_out", "bytes_in", "duration_s", "dst_port", "hour"]].copy()
feats[["bytes_out", "bytes_in", "duration_s"]] = np.log1p(feats[["bytes_out", "bytes_in", "duration_s"]])
iso = IsolationForest(n_estimators=300, contamination=0.01, random_state=0).fit(feats)
flows["anomaly"] = iso.predict(feats) == -1
flows["score"] = -iso.score_samples(feats)
print(pd.crosstab(flows.label, flows.anomaly))
