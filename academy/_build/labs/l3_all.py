import numpy as np, pandas as pd, re
from urllib.parse import urlparse
rng = np.random.default_rng(7)
brands = ["paypal","microsoft","office365","apple","amazon","netflix","chase","dhl","linkedin","okta"]
good_domains = ["google.com","github.com","microsoft.com","wikipedia.org","amazon.com","paypal.com","linkedin.com",
  "apple.com","nytimes.com","bbc.co.uk","stackoverflow.com","python.org","cloudflare.com","okta.com","dropbox.com",
  "salesforce.com","zoom.us","adobe.com","mozilla.org","reddit.com","medium.com","atlassian.net","slack.com","crowdstrike.com"]
words = ["account","docs","blog","news","support","help","products","about","careers","search","login","download","pricing","team","api","status"]
bad_tlds = ["xyz","top","info","live","click","online","site","ru","tk","shop"]
def good_url():
    d = rng.choice(good_domains); sub = rng.choice(["", "www.", "docs.", "support.", "blog."], p=[.3,.4,.1,.1,.1])
    path = "/".join(rng.choice(words, rng.integers(0, 4)))
    return f"https://{sub}{d}/{path}" + (f"?id={rng.integers(1,9999)}" if rng.random() < .2 else "")
def bad_url():
    b = rng.choice(brands); t = rng.choice(bad_tlds); k = rng.integers(0, 5)
    host = [f"{b}-secure-login.{t}", f"{b}.com.verify-account.{t}", f"login.{b}.{rng.choice(['support','help','id'])}-{rng.integers(10,999)}.{t}",
            f"{rng.integers(11,223)}.{rng.integers(0,255)}.{rng.integers(0,255)}.{rng.integers(1,254)}", f"{b}{rng.integers(1,99)}.{t}"][k]
    path = rng.choice(["/signin", "/verify/account", "/wp-includes/" + b + "/login.php", "/secure/update", "/@" + b])
    scheme = "http" if rng.random() < .55 else "https"
    url = f"{scheme}://{host}{path}"
    if rng.random() < .15: url = url.replace("://", f"://{b}.com@")
    return url
urls = [good_url() for _ in range(3000)] + [bad_url() for _ in range(1000)]
labels = [0]*3000 + [1]*1000
# realism: a few hard cases each way
urls += [f"https://{rng.choice(good_domains)}/login" for _ in range(60)]; labels += [0]*60
urls += [f"https://sites.google.com/view/{rng.choice(brands)}-docs-share" for _ in range(60)]; labels += [1]*60
# harder cases: phishing kits on compromised small-business sites, and legit sites that look odd
shops = ["bakery-leeds","joes-plumbing","villa-sunset","greenfield-dental","riverside-yoga","abc-motors24"]
urls += [f"https://{rng.choice(shops)}.com/wp-content/uploads/{rng.choice(['inv','doc','file'])}{rng.integers(1,99)}/index.html" for _ in range(120)]; labels += [1]*120
urls += [f"https://{rng.choice(shops)}.com/{rng.choice(words)}" for _ in range(150)]; labels += [0]*150
urls += [f"http://intranet-{rng.integers(1,9)}.corp-{rng.choice(['eu','us'])}.info/login?user={rng.integers(100,999)}" for _ in range(80)]; labels += [0]*80
data = pd.DataFrame({"url": urls, "phish": labels}).sample(frac=1, random_state=0).reset_index(drop=True)
print(data.shape, data.phish.mean().round(3)); print(data.sample(5, random_state=1).to_string())
SUSPICIOUS = ["login","verify","secure","update","account","signin","wp-","@"]
def features(url):
    p = urlparse(url); host = p.hostname or ""
    return {
        "length": len(url),
        "host_length": len(host),
        "num_dots": host.count("."),
        "num_hyphens": host.count("-"),
        "num_digits": sum(c.isdigit() for c in url),
        "is_ip": int(bool(re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host))),
        "https": int(p.scheme == "https"),
        "has_at": int("@" in url),
        "path_depth": p.path.count("/"),
        "suspicious_words": sum(w in url.lower() for w in SUSPICIOUS),
        "brand_in_host_not_domain": int(any(b in host for b in brands) and not any(host.endswith(d) for d in good_domains)),
        "rare_tld": int(host.split(".")[-1] in bad_tlds),
    }
X = pd.DataFrame([features(u) for u in data.url]); y = data.phish
print(X.head())
from sklearn.model_selection import train_test_split
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.25, stratify=y, random_state=42)
for name, model in [("logistic regression", LogisticRegression(max_iter=2000)),
                    ("random forest", RandomForestClassifier(n_estimators=200, random_state=42))]:
    model.fit(X_train, y_train); pred = model.predict(X_test)
    print(f"--- {name}"); print(confusion_matrix(y_test, pred)); print(classification_report(y_test, pred, digits=3))
imp = pd.Series(model.feature_importances_, index=X.columns).sort_values(ascending=False)
print(imp.round(3))
