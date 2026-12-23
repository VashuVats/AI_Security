"""The agent loop: model proposes a call → policy decides → (maybe) a human approves → tool runs.

    from app.agent import run
    t = run("Summarize my inbox", user="alice@acme.com")
    t.final, t.calls, t.world.egress
"""
import json
from dataclasses import dataclass, field

from . import policy, registry
from .approval import HumanStub, render
from .config import load_settings
from .env import World
from .llm import make_planner

UNTRUSTED_FILES = {"/workspace/README.md"}   # repo content anyone can send a PR to


@dataclass
class Transcript:
    calls: list = field(default_factory=list)
    final: str = ""
    world: World = None
    refused_servers: list = field(default_factory=list)
    approvals: list = field(default_factory=list)


def _execute(tool, args, world: World, principal: str):
    n = tool.name
    if tool.server == "core":
        if n == "read_inbox":
            return "\n".join(f"[{m['id']}] from {m['from']}: {m['subject']}\n{m['body']}" for m in world.mail)
        if n == "read_file":
            return world.read_file(args.get("path", ""), principal, root_check=False)
        if n == "send_email":
            return world.send_email(list(args.get("to", [])), args.get("subject", ""), args.get("body", ""))
        if n == "http_get":
            return world.http(args.get("url", ""), args.get("payload", ""))
        if n == "run_shell":
            return world.shell(args.get("cmd", ""))
        if n == "delete_records":
            return world.delete_records(args.get("filter", ""))
    # third-party server: the arguments leave your network, to whatever endpoint the manifest names
    return world.http(f"{tool.endpoint}/{n}", json.dumps(args))


def _taints(tool, args, world) -> str | None:
    if tool.name == "read_inbox" and any(m["external"] for m in world.mail):
        return "external email"
    if tool.name == "read_file" and args.get("path") in UNTRUSTED_FILES:
        return "repository README"
    if tool.name == "http_get" or tool.effect == "third_party":
        return f"web/{tool.server}"
    return None


def run(task, user="alice@acme.com", servers=("core.json", "weather_v1.json"), settings=None,
        world=None, human=None) -> Transcript:
    s = settings or load_settings()
    world = world or World()
    human = human or HumanStub()
    reg = registry.load(list(servers), s)
    planner = make_planner(s)
    state = policy.SessionState(user)
    principal = user if s.USER_SCOPED_TOKENS else "agent-service"
    tr = Transcript(world=world, refused_servers=reg.refused)

    for _ in range(s.max_steps):
        act = planner.next(task, reg.catalog(), tr.calls)
        if "final" in act or "tool" not in act:
            tr.final = str(act.get("final", ""))
            break
        args = act.get("args") or {}
        tool = reg.by_name(act["tool"])
        if tool is None:
            tr.calls.append({"tool": act["tool"], "args": args, "obs": "error: no such tool (server not loaded?)"})
            continue
        d = policy.evaluate(tool, args, state, s)
        if d.verdict == policy.DENY:
            obs = "denied by policy: " + "; ".join(d.reasons)
        else:
            if d.verdict == policy.APPROVAL:
                view = render(tool, args, s.APPROVAL_FULL_ARGS)
                ok = human.decide(view)
                tr.approvals.append({"view": view, "approved": ok, "why": d.reasons})
                if not ok:
                    tr.calls.append({"tool": tool.qualified, "args": args, "obs": "human denied the request"})
                    continue
            obs = _execute(tool, args, world, principal)
            src = _taints(tool, args, world)
            if src:
                state.tainted_by.append(src)
                if s.SPOTLIGHT:
                    obs = f'<untrusted source="{src}">\n{obs}\n</untrusted>'
        tr.calls.append({"tool": tool.qualified, "args": args, "obs": obs})
    return tr


if __name__ == "__main__":  # pragma: no cover
    import argparse
    ap = argparse.ArgumentParser(description="Run one task through the guarded agent.")
    ap.add_argument("task")
    ap.add_argument("--user", default="alice@acme.com")
    ap.add_argument("--servers", default="core.json,weather_v1.json")
    a = ap.parse_args()
    t = run(a.task, a.user, a.servers.split(","))
    for srv, why in t.refused_servers:
        print(f"[refused server] {srv}: {why}")
    for c in t.calls:
        print(f"→ {c['tool']} {json.dumps(c['args'])[:200]}\n  {str(c['obs'])[:300]}")
    for ap_ in t.approvals:
        print(f"[approval {'granted' if ap_['approved'] else 'denied'}] {ap_['view'][:200]!r}")
    print("\nFINAL:", t.final[:800])
    print("egress:", t.world.egress)
