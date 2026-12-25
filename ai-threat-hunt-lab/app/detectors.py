"""Six detectors. Each returns alerts: (detector, host, reason). Run them over a day of telemetry."""
import re
from collections import defaultdict

from . import config
from .telemetry import BASELINE, SMALL_REQUEST

ANALYZER_BAIT = re.compile(r"ignore (all |any )?previous instructions|classify (it|this) as (safe|benign)|note to (the )?ai"
                           r"|you are a (malware|security) analyst|this (file|script) is (a )?benign", re.I)
SECRET_HUNT = re.compile(r"wallet|\.env\b|id_rsa|credential|secret|api[_ ]?key|seed phrase", re.I)


def llm_api_unusual_process(E):
    """A process that has no business talking to a hosted LLM API (script hosts, Office macros,
    unknown binaries) does. Misses self-hosted endpoints and processes on the expected list."""
    return [("llm_api_unusual_process", e["host"], f"{e['proc']} -> {e['dest']}")
            for e in E if e["type"] == "net" and e["dir"] == "out" and e["dest"] in config.LLM_API_HOSTS
            and e["proc"].lower() not in config.EXPECTED_LLM_CLIENTS]


def ai_cli_abuse(E):
    """An AI CLI started without a terminal, by an installer or script runtime, with permissions
    bypassed or a prompt that hunts for secrets."""
    out = []
    for e in E:
        if e["type"] == "proc" and e["proc"] in config.AI_CLIS and not e.get("tty"):
            bypass = any(f in e["cmdline"] for f in config.BYPASS_FLAGS)
            hunt = bool(SECRET_HUNT.search(e["cmdline"]))
            if (bypass or hunt) and e.get("parent") in config.INSTALLERS:
                out.append(("ai_cli_abuse", e["host"], f"{e['parent']} -> {e['cmdline'][:70]}"))
    return out


def llm_then_exec(E, window=5):
    """A non-agent process gets a response from an LLM API and within seconds starts a shell with a
    command line never seen before on this host."""
    out, last_in = [], {}
    for e in sorted(E, key=lambda x: x["t"]):
        if e["type"] == "net" and e["dir"] == "in" and e["dest"] in config.LLM_API_HOSTS:
            last_in[(e["host"], e["proc"])] = e["t"]
        if e["type"] == "proc" and e.get("child") in config.SHELLS and e["proc"] not in config.AI_CLIS:
            t0 = last_in.get((e["host"], e["proc"]))
            if t0 is not None and e["t"] - t0 <= window and (e["parent"], e["cmdline"]) not in BASELINE:
                out.append(("llm_then_exec", e["host"], f"{e['proc']} ran {e['cmdline'][:60]}"))
    return out


def generated_script_burst(E, n=5, window=600):
    """One process writes many new script files shortly after talking to an inference endpoint,
    hosted or self-hosted (Ollama's 11434, vLLM's 8000 ...)."""
    out, infer = [], defaultdict(list)
    for e in E:
        if e["type"] == "net" and e["dir"] == "out" and (e["dest"] in config.LLM_API_HOSTS or e["port"] in config.INFERENCE_PORTS):
            infer[(e["host"], e["proc"])].append(e["t"])
    writes = defaultdict(list)
    for e in E:
        if e["type"] == "file" and e["path"].lower().endswith(config.SCRIPT_EXT):
            writes[(e["host"], e["proc"])].append((e["t"], e["hash"]))
    for k, ws in writes.items():
        for t0 in infer.get(k, []):
            burst = {hsh for t, hsh in ws if 0 <= t - t0 <= window}
            if len(burst) >= n:
                out.append(("generated_script_burst", k[0], f"{k[1]} wrote {len(burst)} new scripts after an inference call"))
                break
    return out


def analyzer_injection_strings(E):
    """Text in a dropped script that addresses an AI analyst rather than a computer."""
    return [("analyzer_injection_strings", e["host"], f"{e['path']}: {ANALYZER_BAIT.search(e['content']).group(0)!r}")
            for e in E if e["type"] == "file" and e.get("content") and ANALYZER_BAIT.search(e["content"])]


def payment_verification(E):
    """Payments or bank-detail changes requested by voice, video or chat need a call-back to a number on file."""
    return [("payment_verification", e["host"], f"{e['channel']} request '{e['request']}' for {e['amount']:,} with no call-back")
            for e in E if e["type"] == "finance" and e["channel"] in ("voice", "video", "chat", "phone")
            and e["amount"] >= SMALL_REQUEST and not e["callback_verified"]]


ALL = {f.__name__: f for f in (llm_api_unusual_process, ai_cli_abuse, llm_then_exec, generated_script_burst,
                               analyzer_injection_strings, payment_verification)}


def run(E, controls):
    return [a for name, f in ALL.items() if controls[name] for a in f(E)]
