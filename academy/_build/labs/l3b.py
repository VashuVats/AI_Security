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
