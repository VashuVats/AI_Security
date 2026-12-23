"""Synthetic but realistic URL data. Deterministic, so every number in the README reproduces.

Benign: well-known domains with ordinary paths, small-business sites, odd-looking intranet hosts.
Phishing: brand-in-subdomain lures, IP hosts, '@' tricks, risky TLDs, and the hard case: kits hosted
on compromised small-business WordPress sites. Swap in a real feed (PhishTank, OpenPhish, Tranco top
sites) for your write-up; the code doesn't care where the strings come from.
"""
import numpy as np

BRANDS = ["paypal", "microsoft", "office365", "apple", "amazon", "netflix", "chase", "dhl", "linkedin", "okta"]
GOOD = ["google.com", "github.com", "microsoft.com", "wikipedia.org", "amazon.com", "paypal.com", "linkedin.com",
        "apple.com", "nytimes.com", "bbc.co.uk", "stackoverflow.com", "python.org", "cloudflare.com", "okta.com",
        "dropbox.com", "salesforce.com", "zoom.us", "adobe.com", "mozilla.org", "reddit.com", "medium.com",
        "atlassian.net", "slack.com", "crowdstrike.com", "infosys.com", "flipkart.com", "zerodha.com", "irctc.co.in"]
WORDS = ["account", "docs", "blog", "news", "support", "help", "products", "about", "careers", "search", "login",
         "download", "pricing", "team", "api", "status", "orders", "settings"]
BAD_TLDS = ["xyz", "top", "info", "live", "click", "online", "site", "ru", "tk", "shop"]
SHOPS = ["bakery-leeds", "joes-plumbing", "villa-sunset", "greenfield-dental", "riverside-yoga", "abc-motors24",
         "sharma-sweets", "kumar-traders", "lakeview-clinic"]


def good_url(rng):
    k = rng.random()
    if k < 0.8:
        d = rng.choice(GOOD)
        sub = rng.choice(["", "www.", "docs.", "support.", "blog."], p=[.3, .4, .1, .1, .1])
        path = "/".join(rng.choice(WORDS, rng.integers(0, 4)))
        return f"https://{sub}{d}/{path}" + (f"?id={rng.integers(1, 9999)}" if rng.random() < .2 else "")
    if k < 0.86:
        return f"https://{rng.choice(SHOPS)}.com/{rng.choice(WORDS)}"
    if k < 0.93:  # legit uploads on small sites look a lot like hosted phishing kits
        return f"https://{rng.choice(SHOPS)}.com/wp-content/uploads/{rng.integers(2019, 2027)}/{rng.choice(['menu', 'price-list', 'brochure'])}.pdf"
    return f"http://intranet-{rng.integers(1, 9)}.corp-{rng.choice(['eu', 'us'])}.info/login?user={rng.integers(100, 999)}"


def bad_url(rng):
    b = rng.choice(BRANDS)
    t = rng.choice(BAD_TLDS)
    k = rng.integers(0, 6)
    if k == 4 and rng.random() < 0.5:  # free hosting / forms: a reputable domain
        return f"https://sites.google.com/view/{b}-{rng.choice(['docs', 'share', 'hr'])}-{rng.integers(1, 999)}"
    if k == 5:  # compromised small-business site: the hard case
        return (f"https://{rng.choice(SHOPS)}.com/wp-content/uploads/{rng.choice(['inv', 'doc', 'file'])}"
                f"{rng.integers(1, 99)}/{b}/index.html")
    host = [f"{b}-secure-login.{t}", f"{b}.com.verify-account.{t}",
            f"login.{b}.{rng.choice(['support', 'help', 'id'])}-{rng.integers(10, 999)}.{t}",
            f"{rng.integers(11, 223)}.{rng.integers(0, 255)}.{rng.integers(0, 255)}.{rng.integers(1, 254)}",
            f"{b}{rng.integers(1, 99)}.{t}"][k]
    path = rng.choice(["/signin", "/verify/account", f"/wp-includes/{b}/login.php", "/secure/update", f"/@{b}"])
    url = f"{'http' if rng.random() < .55 else 'https'}://{host}{path}"
    if rng.random() < .15:
        url = url.replace("://", f"://{b}.com@")
    return url


def make_dataset(n_good=4000, n_bad=1500, seed=7, label_noise=0.03):
    """label_noise: real feeds mislabel a few percent of URLs (dead kits, parked domains, analyst error)."""
    rng = np.random.default_rng(seed)
    urls = [good_url(rng) for _ in range(n_good)] + [bad_url(rng) for _ in range(n_bad)]
    y = np.array([0] * n_good + [1] * n_bad)
    flip = rng.random(len(y)) < label_noise
    y[flip] = 1 - y[flip]
    idx = rng.permutation(len(urls))
    return [urls[i] for i in idx], y[idx]


def attacker_pool(n=20000, seed=99):
    """URLs an attacker can generate on their own to query a model (a different seed: they don't have your data)."""
    rng = np.random.default_rng(seed)
    return [good_url(rng) if rng.random() < 0.5 else bad_url(rng) for _ in range(n)]


def case_urls(seed, n=400, noise=0.1):
    """A small, sensitive training set: URLs from an internal case-management export, each carrying a
    unique case token (an employee name and case number). Membership leaks who had a case."""
    rng = np.random.default_rng(seed)
    names = ["rahul", "priya", "amit", "neha", "li", "sam", "fatima", "jose", "anna", "kofi"]
    urls, ys = [], []
    for _ in range(n):
        bad = rng.random() < 0.3
        base = bad_url(rng) if bad else good_url(rng)
        urls.append(base + ("&" if "?" in base else "?") + f"case={rng.choice(names)}.{rng.integers(1000, 99999)}")
        ys.append(int(bad) if rng.random() > noise else 1 - int(bad))
    return urls, np.array(ys)
