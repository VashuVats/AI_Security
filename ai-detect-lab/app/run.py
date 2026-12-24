"""Print alerts, or ship them in a SIEM format.

    python -m app.run                 # human-readable alerts
    python -m app.run --format ecs    # one ECS JSON document per line
    python -m app.run --format hec    # Splunk HTTP Event Collector payloads
    python -m app.run --format cef    # CEF lines for syslog collectors
    python -m app.run --otel          # dump the raw events as OTel-style spans (what the SIEM ingests)
"""
import argparse
import json

from .config import load
from .detectors import run_all
from .siem import to_cef, to_ecs, to_splunk_hec
from .telemetry import generate


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--format", choices=["text", "ecs", "hec", "cef"], default="text")
    ap.add_argument("--otel", action="store_true")
    a = ap.parse_args()
    events = generate()
    if a.otel:
        for e in events[:20]:
            print(json.dumps(e.to_otel()))
        return
    for al in run_all(events, load()):
        if a.format == "ecs":
            print(json.dumps(to_ecs(al)))
        elif a.format == "hec":
            print(to_splunk_hec(al))
        elif a.format == "cef":
            print(to_cef(al))
        else:
            print(f"[{al.severity.upper():8}] {al.rule} {al.user_id:12} {al.title}\n           {al.evidence}  {al.atlas}")


if __name__ == "__main__":
    main()
