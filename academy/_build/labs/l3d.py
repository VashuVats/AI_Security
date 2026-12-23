# a new phishing campaign the model never saw: free hosting + HTTPS + no brand in the host
new_campaign = [f"https://{rng.choice(['secure-docs','file-share','invoice-view','hr-portal'])}-{rng.integers(100,9999)}.{rng.choice(['pages.dev','web.app','netlify.app','vercel.app'])}/{rng.choice(['view','open','download'])}"
                for _ in range(200)]
X_new = pd.DataFrame([features(u) for u in new_campaign])
caught = model.predict(X_new).mean()
print(f"recall on the new campaign: {caught:.1%}")
