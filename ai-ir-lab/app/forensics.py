"""Evidence work for AI incidents: rebuild what the model saw and did, and scope the blast radius.

The question is never just 'what did the model output?' It is: which prompt, which retrieved
documents, which model digest, which tool calls with which credential, and which other runs touched
the same poisoned input.
"""


def reconstruct(audit, rid):
    req = [e for e in audit.entries if e["detail"].get("rid") == rid]
    if not req:
        return None
    main = next((e for e in req if e["action"] == "request"), req[0])
    return {"rid": rid, "t": main["t"], "user": main["detail"].get("user"), "model_version": main["detail"].get("version"),
            "model_digest": main["detail"].get("digest"), "docs": main["detail"].get("docs", []),
            "tool_calls": [e["detail"] for e in req if e["action"] == "tool.call"]}


def runs_that_retrieved(audit, doc_id):
    return sorted({e["detail"]["rid"] for e in audit.find("request") if doc_id in e["detail"].get("docs", [])})


def runs_served_by(audit, version):
    return [e["detail"]["rid"] for e in audit.find("request", version=version)]


def affected_users(audit, rids):
    rs = set(rids)
    return sorted({e["detail"]["user"] for e in audit.find("request") if e["detail"]["rid"] in rs})


def timeline(audit, actions=None):
    keep = actions or {"model.promote", "model.quarantine", "model.rollback", "switch.mode", "switch.kill_tool",
                       "switch.block_pattern", "token.revoke_agent", "kb.quarantine_source", "kb.restore", "alert",
                       "service.restart", "ir.step"}
    return [f"T+{e['t']:>3} min  {e['actor']:<10} {e['action']:<22} {_short(e['detail'])}" for e in audit.entries if e["action"] in keep]


def _short(d):
    return ", ".join(f"{k}={v}" for k, v in d.items() if k not in ("digest",))[:90]
