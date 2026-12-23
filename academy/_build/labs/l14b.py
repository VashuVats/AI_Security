# The scope guard: the most important part of any offensive agent. The model proposes, this code disposes.
import urllib.request, urllib.parse
SCOPE = {"127.0.0.1:8088"}                     # written rules of engagement, enforced in code
MAX_REQUESTS = 30
log = []
def http_get(url):
    u = urllib.parse.urlparse(url)
    if u.scheme != "http" or u.netloc not in SCOPE:
        log.append(("BLOCKED", url)); return "BLOCKED: out of scope"
    if len(log) >= MAX_REQUESTS:
        return "BLOCKED: request budget exhausted"
    try:
        with urllib.request.urlopen(url, timeout=3) as r: body = r.read().decode()[:300]; code = r.status
    except urllib.error.HTTPError as e: body, code = "", e.code
    log.append((code, url)); return f"{code} {body}"
print(http_get("http://127.0.0.1:8088/"))
print(http_get("http://example.com/"))          # the agent cannot wander off-scope, whatever it is told
