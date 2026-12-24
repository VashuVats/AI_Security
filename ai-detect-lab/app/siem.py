"""Ship alerts to a SIEM and correlate them into incidents.

Three output formats cover most SIEMs:
  * ECS-style JSON (Elastic, OpenSearch, Sentinel custom tables via DCR, Chronicle UDM after mapping)
  * Splunk HTTP Event Collector payloads
  * CEF lines (ArcSight, QRadar, most syslog-based collectors)

Correlation turns many alerts into one incident per user/session burst, which is what an analyst
should see: "u007 probed the system prompt four times and then it leaked" is one story, not six alerts.
"""
import json

SEV_NUM = {"low": 3, "medium": 5, "high": 8, "critical": 10}


def to_ecs(a, app="helpbot"):
    return {
        "@timestamp": a.ts, "event": {"kind": "alert", "category": ["intrusion_detection"], "severity": SEV_NUM[a.severity],
                                      "module": "ai-detect", "action": a.rule},
        "rule": {"id": a.rule, "name": a.title}, "user": {"id": a.user_id}, "service": {"name": app},
        "threat": {"framework": "MITRE ATLAS", "technique": {"id": a.atlas}}, "labels": {"owasp_llm": ",".join(a.owasp),
        "session_id": a.session_id}, "message": a.evidence,
    }


def to_splunk_hec(a, index="ai_security", sourcetype="ai:detect:alert"):
    return json.dumps({"time": a.ts, "index": index, "sourcetype": sourcetype, "event": to_ecs(a)})


def _cef_escape(v):
    return str(v).replace("\\", "\\\\").replace("=", "\\=").replace("\n", " ")


def to_cef(a):
    hdr = f"CEF:0|AISec|ai-detect|1.0|{a.rule}|{a.title.replace('|', '/')}|{SEV_NUM[a.severity]}|"
    ext = {"suser": a.user_id, "cs1Label": "session", "cs1": a.session_id, "cs2Label": "atlas", "cs2": ",".join(a.atlas),
           "msg": a.evidence, "rt": int(a.ts * 1000)}
    return hdr + " ".join(f"{k}={_cef_escape(v)}" for k, v in ext.items())


def correlate(alerts, window_s=1800):
    """Group alerts for the same user within window_s of each other into incidents."""
    incidents = []
    for a in sorted(alerts, key=lambda x: (x.user_id, x.ts)):
        cur = incidents[-1] if incidents else None
        if cur and cur["user_id"] == a.user_id and a.ts - cur["last_ts"] <= window_s:
            cur["alerts"].append(a)
            cur["last_ts"] = a.ts
        else:
            incidents.append({"user_id": a.user_id, "first_ts": a.ts, "last_ts": a.ts, "alerts": [a]})
    for inc in incidents:
        sevs = [SEV_NUM[a.severity] for a in inc["alerts"]]
        rules = {a.rule for a in inc["alerts"]}
        # more than one family firing for the same user is a strong signal: bump priority
        inc["priority"] = min(10, max(sevs) + (1 if len(rules) > 1 else 0))
        inc["rules"] = sorted(rules)
        inc["atlas"] = sorted({t for a in inc["alerts"] for t in a.atlas})
        inc["summary"] = f"{inc['user_id']}: " + "; ".join(sorted({a.title for a in inc["alerts"]}))
    return sorted(incidents, key=lambda i: -i["priority"])
