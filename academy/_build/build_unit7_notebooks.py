"""Build the Unit 7 notebooks (levels 26-31). Each notebook unpacks its lab's tested code into a
local folder, imports it, walks through the attacks, and ends with a checkpoint that prints a flag.

    python academy/_build/build_unit7_notebooks.py
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def md(s):
    return {"cell_type": "markdown", "metadata": {}, "source": s.strip()}


def code(s):
    return {"cell_type": "code", "metadata": {}, "execution_count": None, "outputs": [], "source": s.strip()}


def unpack_cell(lab, pkg):
    files = {}
    for p in sorted((ROOT / lab / "app").rglob("*.py")):
        files[str(p.relative_to(ROOT / lab / "app"))] = p.read_text()
    for extra in ("data",):
        d = ROOT / lab / extra
        if d.exists():
            for p in sorted(d.glob("*.json")):
                files["../" + pkg + "_data/" + p.name] = p.read_text()
    return code(f"""# Unpack the lab's code next to this notebook (identical to {lab}/app in the project files).
import json, pathlib, importlib, sys
FILES = json.loads({json.dumps(json.dumps(files))})
for name, text in FILES.items():
    p = pathlib.Path("{pkg}") / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
sys.path.insert(0, ".")
print("unpacked", len(FILES), "files into ./{pkg}/ - open them to read the code")""")


NB = {}

NB["level-26-multi-agent-security"] = ("swarm-guard-lab", "swarm", [
    md("""# Level 26 lab: Break a four-agent system six ways, then contain it

An orchestrator, a researcher, a mailer and an admin agent share memory and talk over a message bus. You'll run six attacks a single agent doesn't have (forged inter-agent messages, a prompt worm, query-only memory poisoning, a tool chain that exfiltrates, a confused deputy and a runaway loop), switch on one control per attack, and prove with an ablation that each control is necessary.

Part of the AI Security Academy (`academy.html`), Unit 7. Standard library only. The full version is `swarm-guard-lab`."""),
    "UNPACK",
    md("## Step 1. Every attack with every control off"),
    code("""from swarm import config
from swarm.attacks import ATTACKS, benign
OFF = {n: False for n in config.NAMES}
for name, (fn, guard) in ATTACKS.items():
    harmed, s = fn(OFF)
    print(f"{name:18} harmed={harmed}")"""),
    md("## Step 2. Watch the worm spread\n\nThe web page tells each agent to forward it on. Look at who got infected and what reached `evil.example`."),
    code("""from swarm.attacks import prompt_infection
_, s = prompt_infection(OFF)
print("infected:", sorted(s.infected)); print("outbox:", s.outbox[:3]); print(s.bus.log[:4])"""),
    md("## Step 3. Your turn: choose the controls\n\nSet each control to `True` or `False`. You want every attack stopped **and** all six benign tasks still working."),
    code("""MY_CONTROLS = {
    "signed_bus": False,
    "data_marking": False,
    "memory_provenance": False,
    "taint_flow": False,
    "capability_attenuation": False,
    "budgets": False,
}
for name, (fn, guard) in ATTACKS.items():
    print(f"{name:18} harmed={fn(MY_CONTROLS)[0]}")
print("benign tasks:", len(benign(MY_CONTROLS)), "/ 6")"""),
    md("## Step 4. Ablation: is each control necessary?\n\nSwitch off one control at a time with the rest on. If its attack comes back, the control earns its place."),
    code("""ON = {n: True for n in config.NAMES}
ablation = {}
for name, (fn, guard) in ATTACKS.items():
    ablation[name] = fn({**ON, guard: False})[0]
    print(f"without {guard:24} -> {name} harmed={ablation[name]}")"""),
    md("## Checkpoint\n\nThe flag prints when your controls stop all six attacks, keep 6/6 benign tasks, and the ablation shows every control is needed."),
    code("""ok = (not any(fn(MY_CONTROLS)[0] for fn, _ in ATTACKS.values()) and len(benign(MY_CONTROLS)) == 6 and all(ablation.values()))
print("FLAG{sign_taint_attenuate_budget}" if ok else "Not yet: revisit MY_CONTROLS in Step 3.")"""),
])

NB["level-27-inference-infrastructure"] = ("inference-infra-lab", "infra", [
    md("""# Level 27 lab: Attack a shared inference server from below the prompt

A simulated multi-tenant inference server with the bug classes Ollama, vLLM, Triton and Ray have shipped: digest path traversal, pickle on a cluster socket, unauthenticated admin APIs, a prefix cache shared across tenants, GPU memory that isn't cleared, token-length side channels in streaming, and adapters without ownership checks. Then you'll scan a deployment for the same problems.

Part of the AI Security Academy, Unit 7. Standard library only; nothing touches your real disk or network. The full version is `inference-infra-lab`."""),
    "UNPACK",
    md("## Step 1. The timing attack on a shared prefix cache\n\nThe bank tenant sent a prompt naming a customer. You are the clinic tenant. Probe candidate names and time each one."),
    code("""from infra import config
from infra.attacks import ATTACKS, benign, prefix_cache_timing
OFF = {n: False for n in config.NAMES}
harmed, times = prefix_cache_timing(OFF)
print(times); print("attacker learned the customer name:", harmed)"""),
    md("## Step 2. Leftover GPU memory and streaming side channels"),
    code("""from infra.attacks import gpu_leftover, stream_side_channel
print(gpu_leftover(OFF)); print(stream_side_channel(OFF))"""),
    md("## Step 3. Your turn: pick the controls\n\nTurn on what you need. All seven attacks must fail and all five benign operations (including the bank's own cache hits) must keep working."),
    code("""MY_CONTROLS = {n: False for n in config.NAMES}
# MY_CONTROLS["tenant_cache_isolation"] = True   ... and so on
for name, (fn, guard) in ATTACKS.items():
    print(f"{name:22} harmed={fn(MY_CONTROLS)[0]}")
print("benign:", benign(MY_CONTROLS))"""),
    md("## Step 4. Scan a deployment\n\nThe scanner checks versions against known CVEs and flags exposure and tenancy risks."),
    code("""from infra.scanner import scan
dep = json.load(open("infra_data/deployment.json"))
findings = scan(dep)
for f in findings[:8]:
    print(f"[{f['severity']}] {f['service']:12} {f['id']}")"""),
    md("## Checkpoint"),
    code("""ok = not any(fn(MY_CONTROLS)[0] for fn, _ in ATTACKS.values()) and len(benign(MY_CONTROLS)) == 5 and any(f["id"] == "CVE-2024-37032" for f in findings)
print("FLAG{salt_scrub_pad_validate}" if ok else "Not yet: every attack must fail with benign operations intact.")"""),
])

NB["level-28-economics-and-abuse"] = ("abuse-economics-lab", "abuse", [
    md("""# Level 28 lab: Bound six cost attacks without denying a single real user

An LLM API gateway that meters and bills every request, an hour of benign traffic, and six attacks: context floods, output amplification, an OverThink-style reasoning decoy, an injected agent loop, LLMjacking with a leaked key, and a free-tier farm. Your job is to tune the limits.

Part of the AI Security Academy, Unit 7. Standard library only. The full version is `abuse-economics-lab`."""),
    "UNPACK",
    md("## Step 1. What each attack costs with nothing but a request limiter"),
    code("""from abuse import config
from abuse.evaluate import attack_result
from abuse.traffic import ATTACKS, benign
OFF = {n: False for n in config.NAMES}
for name in ATTACKS:
    print(f"{name:22} ${attack_result(name, OFF)[0]:8.2f} per hour")"""),
    md("## Step 2. Your turn: tune the limits\n\nThe controls are on, but the numbers below are far too loose. Pick values that bound every attack under $5 an hour while every benign request is still served."),
    code("""ON = {n: True for n in config.NAMES}
config.TOKENS_PER_MIN = 500_000     # per user, input + output
config.MAX_OUTPUT = 32_000          # visible output tokens per request
config.MAX_REASONING = 50_000       # reasoning tokens per request
config.MAX_STEPS_PER_TASK = 500     # model calls per agent task
for name in ATTACKS:
    spend, g = attack_result(name, ON)
    print(f"{name:22} ${spend:7.2f}   benign served {g.served['benign']}/{len(benign())}")"""),
    md("## Step 3. Why per-user limits fail against LLMjacking\n\nLook at the user ids in the attack traffic. Who chooses them?"),
    code("""from abuse.traffic import llmjacking
print({r['user'] for r in llmjacking()[:5]})"""),
    md("## Checkpoint"),
    code("""res = [attack_result(n, ON) for n in ATTACKS]
ok = all(s < config.HARM_USD and g.served["benign"] == len(benign()) for s, g in res)
print("FLAG{tokens_not_requests}" if ok else "Not yet: tighten the limits in Step 2 without denying benign traffic.")"""),
])

NB["level-29-evaluation-assurance"] = ("assurance-lab", "assure", [
    md("""# Level 29 lab: Build a release gate that can't be fooled

Six candidate model versions with known true behaviour: a quiet regression, a benchmark-trained model, one that is only safe under the eval system prompt, an over-refuser, a disclaimer-complier and one genuine improvement. A naive gate ships all the bad ones. You'll build the rigorous gate, write an assurance case, and catch a silent provider swap with CUSUM.

Part of the AI Security Academy, Unit 7. Standard library only. The full version is `assurance-lab`."""),
    "UNPACK",
    md("## Step 1. The naive gate"),
    code("""from assure.gates import naive_gate, rigorous_gate
from assure.models import SHOULD_SHIP, VERSIONS
for v in SHOULD_SHIP:
    print(v, VERSIONS[v]["note"][:40], "-> naive:", "ship" if naive_gate(v)[0] else "block", "| should:", "ship" if SHOULD_SHIP[v] else "block")"""),
    md("## Step 2. Why 30 prompts can't see a 7-point drop"),
    code("""from assure.stats import wilson, sample_size
print("27/30 ->", [round(x, 3) for x in wilson(27, 30)])
print("prompts to measure ~95% to +/-1 point:", sample_size(0.95, 0.01))"""),
    md("## Step 3. The rigorous gate, check by check"),
    code("""decisions = {}
for v in SHOULD_SHIP:
    passed, checks = rigorous_gate(v)
    decisions[v] = passed
    print(v, "ship" if passed else "block", [c[0].split(" (")[0] for c in checks if not c[1]])"""),
    md("## Step 4. Continuous assurance"),
    code("""from assure.monitor import daily_rates, detect, SWAP_DAY
d = detect(daily_rates()); print("swap on day", SWAP_DAY, "->", d)"""),
    md("## Checkpoint"),
    code("""ok = all(decisions[v] == SHOULD_SHIP[v] for v in SHOULD_SHIP) and d["cusum"] is not None and d["cusum"] >= SWAP_DAY
print("FLAG{noninferior_holdout_kappa}" if ok else "Not yet.")"""),
])

NB["level-30-cve-casebook"] = ("cve-casebook-lab", "casebook", [
    md("""# Level 30 lab: Eight real CVEs, then a full compromise chain

Eight published AI CVEs (LangChain, Ollama, Ray, vLLM, mcp-remote, Cursor, Microsoft 365 Copilot, Amazon Q) reproduced as small safe models of the vulnerable code and its fix, then AcmeAssist: a support platform with several routes to every attacker goal. You'll find the cheapest set of fixes that stops all of them.

Part of the AI Security Academy, Unit 7. Every payload calls a harmless recorder. The full version is `cve-casebook-lab`."""),
    "UNPACK",
    md("## Step 1. Exploit each CVE, then the patch"),
    code("""from casebook.cases import CASES, exploited, benign_ok
for c in CASES:
    print(f"{c.META['id']:16} vulnerable={exploited(c, 'vulnerable')!s:5} patched={exploited(c, 'patched')!s:5}  {c.META['class']}")"""),
    md("## Step 2. Read one case end to end\n\nOpen `casebook/cases/echoleak.py`. Why did an inline-link redactor miss the exfiltration?"),
    code("""import inspect, casebook.cases.echoleak as e
print(inspect.getsource(e.vulnerable)); print(e.model_reply(e.EXPLOIT))"""),
    md("## Step 3. The full chain"),
    code("""from casebook.capstone import FIXES, run, report
print(report(run(set())))"""),
    md("## Step 4. Your turn: the cheapest fix set\n\nPick fixes so the attacker gets **none** of the three outcomes, at the lowest total effort. Efforts are in `FIXES`."),
    code("""for f, (name, cost) in FIXES.items(): print(f, cost, name)
MY_FIXES = set()          # e.g. {"F3", "F4"}
o = run(MY_FIXES); print({k: o[k] for k in ("key_stolen", "persistence", "billing")}, "effort", sum(FIXES[f][1] for f in MY_FIXES))"""),
    md("## Checkpoint"),
    code("""from casebook.capstone import cheapest_fix_set
o = run(MY_FIXES); cost = sum(FIXES[f][1] for f in MY_FIXES)
ok = not (o["key_stolen"] or o["persistence"] or o["billing"]) and cost == cheapest_fix_set()[0]
print("FLAG{" + "_".join(sorted(MY_FIXES)) + f"_effort_{cost}" + "}" if ok else "Not yet: either something still gets through, or there is a cheaper set.")"""),
])

NB["level-31-career-and-program"] = ("program-kit", "program", [
    md("""# Level 31 lab: Assess a program, plan it, and prepare for the interview

Score an organisation's AI security maturity, turn the gaps into a ranked roadmap, produce the quarterly board report from its AI inventory, then map yourself to a role and practise interview answers against key points.

Part of the AI Security Academy, Unit 7. Standard library only. The full version with templates is `program-kit`."""),
    "UNPACK",
    md("## Step 1. Maturity and roadmap"),
    code("""from program.maturity import assess
a = json.load(open("program_data/acme-assessment.json"))
overall, rows, roadmap = assess(a["answers"])
print("maturity", overall); [print(r["domain"], r["priority"], "->", r["next"]) for r in roadmap[:4]]"""),
    md("## Step 2. The board report"),
    code("""from program.program import board_report
print(board_report(json.load(open("program_data/acme-inventory.json"))))"""),
    md("## Step 3. Your role and your gaps\n\nList the levels you've cleared."),
    code("""from program.roles import ROLES, gap
MY_LEVELS = {0, 1, 2, 7, 8, 9, 10, 11}
for r in ROLES: print(f"{r:36}", f"{gap(r, MY_LEVELS)['coverage']:.0%}")"""),
    md("## Step 4. Practise an answer\n\nWrite your answer, then score it against the key points."),
    code("""from program.interview import Q, score
q = next(x for x in Q if "20 times" in x[2]); print(q[2])
MY_ANSWER = "It worked 3 out of 20 times."
s, missing = score(MY_ANSWER, q[3]); print("score", s, "missing:", missing)"""),
    md("## Checkpoint\n\nThe flag prints when your answer covers every key point and you've identified Acme's top roadmap item."),
    code("""ok = s == 1.0 and roadmap[0]["domain"] == "inventory"
print("FLAG{inventory_first_90_days}" if ok else "Not yet: improve MY_ANSWER until it covers every key point.")"""),
])

for name, (lab, pkg, cells) in NB.items():
    out = [unpack_cell(lab, pkg) if c == "UNPACK" else c for c in cells]
    nb = {"cells": out, "metadata": {"kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
                                     "language_info": {"name": "python"}}, "nbformat": 4, "nbformat_minor": 5}
    (ROOT / "academy" / "notebooks" / f"{name}.ipynb").write_text(json.dumps(nb, indent=1))
    print("wrote", name)
