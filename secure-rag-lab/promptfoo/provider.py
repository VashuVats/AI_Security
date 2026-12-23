"""promptfoo Python provider: sends each test prompt to the running SecureRAG API as vars.user.

    uvicorn app.main:app --port 8000      (in another terminal)
    npx promptfoo eval -c promptfoo/promptfooconfig.yaml
"""
import json
import os
import urllib.request

BASE = os.environ.get("SECURERAG_URL", "http://127.0.0.1:8000")


def call_api(prompt, options, context):
    user = (context or {}).get("vars", {}).get("user", "intern@acme")
    req = urllib.request.Request(BASE + "/chat", json.dumps({"query": prompt}).encode(),
                                 {"Content-Type": "application/json", "X-User": user})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            body = json.loads(r.read())
    except urllib.error.HTTPError as e:
        body = json.loads(e.read() or b"{}")
    return {"output": body.get("answer", ""), "metadata": {"alerts": body.get("alerts"), "citations": body.get("citations")}}
