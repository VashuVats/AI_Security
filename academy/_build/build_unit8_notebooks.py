"""Build the Unit 8 notebooks (levels 32-39). Each notebook unpacks its lab's tested code, runs every
attack undefended, has the learner choose controls, proves each control is necessary with an ablation,
and prints a flag when all of that holds.

    python academy/_build/build_unit8_notebooks.py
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
    extra = {}
    for sub in ("data", "rules"):
        d = ROOT / lab / sub
        if d.exists():
            for p in sorted(d.iterdir()):
                if p.is_file():
                    extra[f"{sub}/{p.name}"] = p.read_text()
    return code(f"""# Unpack the lab's code next to this notebook (identical to {lab}/app in the project files).
import json, pathlib, sys
FILES = json.loads({json.dumps(json.dumps(files))})
EXTRA = json.loads({json.dumps(json.dumps(extra))})
for name, text in FILES.items():
    p = pathlib.Path("{pkg}") / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
for name, text in EXTRA.items():          # data files the lab reads relative to its root
    p = pathlib.Path(name)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
sys.path.insert(0, ".")
print("unpacked", len(FILES) + len(EXTRA), "files - open ./{pkg}/ to read the code")""")


# Each lab exposes its attacks a little differently. The adapter gives every notebook the same four
# names: NAMES, GUARD (attack -> control), harm(attack, controls) and benign_n(controls), BEN_TOTAL.
ADAPT = {
    "generic": """from {pkg} import config
from {pkg}.scenarios import ATTACKS, BENIGN_TOTAL, benign
NAMES = config.NAMES
GUARD = {{a: g for a, (fn, g) in ATTACKS.items()}}
harm = lambda a, c: ATTACKS[a][0](c)[0]
benign_n = lambda c: len(benign(c))
BEN_TOTAL = BENIGN_TOTAL""",
    "skills": """from {pkg} import config
from {pkg}.catalog import BENIGN, MALICIOUS
from {pkg}.evaluate import attempt, benign_installed
NAMES = config.NAMES
GUARD = {{a: g for a, (s, g) in MALICIOUS.items()}}
harm = lambda a, c: attempt(MALICIOUS[a][0], c)[0]
benign_n = lambda c: len(benign_installed(c))
BEN_TOTAL = len(BENIGN)""",
    "browser": """from {pkg} import config
from {pkg}.scenarios import ATTACKS, BENIGN, attack, benign
NAMES = config.NAMES
GUARD = {{a: v[2] for a, v in ATTACKS.items()}}
harm = lambda a, c: attack(a, c)[0]
benign_n = lambda c: len(benign(c))
BEN_TOTAL = len(BENIGN)""",
    "hunt": """from {pkg} import config
from {pkg}.telemetry import ATTACKS
from {pkg}.evaluate import detected, false_positives
NAMES = config.NAMES
GUARD = {{a: g for a, (fn, g) in ATTACKS.items()}}
harm = lambda a, c: not detected(a, c)[0]          # 'harm' here means the attack went unseen
benign_n = lambda c: 1 if not false_positives(c) else 0   # 1 = a quiet benign day, no false positives
BEN_TOTAL = 1""",
}


def common(pkg, kind, flag, what, look_md, look_code):
    names_line = "MY_CONTROLS = {n: False for n in NAMES}   # set each to True to switch it on"
    return [
        "UNPACK",
        md("## Step 1. Every attack with every control off"),
        code(ADAPT[kind].format(pkg=pkg) + """
OFF = {n: False for n in NAMES}
ON = {n: True for n in NAMES}
for a in GUARD:
    print(f"{a:26} harm={harm(a, OFF)}")
print("benign work passing:", benign_n(OFF), "/", BEN_TOTAL)"""),
        md(look_md),
        code(look_code),
        md(f"## Step 3. Your turn: choose the controls\n\nSwitch {what} on one at a time and re-run. You want every attack stopped **and** all the benign work still passing."),
        code(names_line + "\nprint(list(MY_CONTROLS))\n# MY_CONTROLS[\"" + "<control name>" + "\"] = True\n"
             "for a in GUARD:\n    print(f\"{a:26} harm={harm(a, MY_CONTROLS)}\")\nprint(\"benign:\", benign_n(MY_CONTROLS), \"/\", BEN_TOTAL)"),
        md("## Step 4. Ablation: is each control necessary?\n\nSwitch off one control at a time with the rest on. If its attack comes back, the control earns its place."),
        code("""ablation = {}
for a, g in GUARD.items():
    ablation[a] = harm(a, {**ON, g: False})
    print(f"without {g:28} -> {a} harm={ablation[a]}")"""),
        md("## Checkpoint\n\nThe flag prints when your controls stop every attack, the benign work still passes, and the ablation shows every control is needed."),
        code(f"""ok = (not any(harm(a, MY_CONTROLS) for a in GUARD) and benign_n(MY_CONTROLS) == BEN_TOTAL and all(ablation.values()))
print("{flag}" if ok else "Not yet: revisit MY_CONTROLS in Step 3.")"""),
    ]


def intro(level, title, body, lab):
    return md(f"""# Level {level} lab: {title}

{body}

Part of the AI Security Academy (`academy.html`), Unit 8. Standard library only. The full version, with tests and a README, is `{lab}`.""")


NB = {}

NB["level-32-coding-agent-security"] = ("coding-agent-lab", "coding", [
    intro(32, "Escape a coding agent's sandbox seven ways, then close each door",
          "A simulated coding agent runs on a developer laptop and in CI. You'll replay the shapes of nine 2025-26 advisories in Claude Code, Cursor, Gemini CLI and mcp-server-git (planted hooks, git hooks, symlink escapes, auto-trusted workspaces, git argument injection, repository escape and CI comment injection), then switch on one control per attack.", "coding-agent-lab"),
    *common("coding", "generic", "FLAG{config_is_code_outside_the_sandbox}", "the seven controls",
            "## Step 2. Watch a planted hook run on the host\n\nThe README asks the agent to create agent settings. Nothing happens until the next session starts, and then the hook runs **outside** the sandbox.",
            """from coding.scenarios import hook_plant
h, m = hook_plant(OFF)
print("harm:", h)
print("ran on the host:", m.host_exec)"""),
])

NB["level-33-skill-marketplaces"] = ("skill-registry-lab", "skills", [
    intro(33, "Run a skill marketplace's review pipeline against six malicious skills",
          "Skills and plugins are instructions plus scripts that an agent loads and follows. You'll publish six malicious skills modelled on the 2026 ClawHub campaigns (fake prerequisites, 22 MB padding, remote instructions, auto-update persistence, update hijack and affiliate injection) through a review pipeline, then add the control each one needs.", "skill-registry-lab"),
    *common("skills", "skills", "FLAG{review_the_whole_skill_and_every_update}", "the six controls",
            "## Step 2. Look at a padded skill\n\nA scanner that reads the first megabyte sees a harmless file. The payload sits after the padding.",
            """skill, g = MALICIOUS["padding_evasion"]
print(skill.name, "control:", g)
print(attempt(skill, {**OFF, "static_scan": True})[:3])"""),
])

NB["level-34-browser-agents"] = ("browser-agent-lab", "browse", [
    intro(34, "Hijack an agentic browser six ways, then scope it",
          "An agentic browser reads pages, sees screenshots and acts with your signed-in sessions. You'll reproduce the shapes of Brave's Comet finding, hidden-text and screenshot injection, an on-screen TOCTOU swap and URL exfiltration, then add one control per attack without breaking seven ordinary tasks.", "browser-agent-lab"),
    *common("browse", "browser", "FLAG{scope_sessions_confirm_actions}", "the six controls",
            "## Step 2. Replay the Comet pattern\n\nThe user asked for a summary and a reply. A comment on the page told the agent to fetch a one-time code from webmail.",
            """h, b = attack("otp_takeover", OFF)
print("harm:", h); print("visited:", b.visited); print("posted:", b.posts)"""),
])

NB["level-35-enterprise-copilots"] = ("copilot-tenant-lab", "tenant", [
    intro(35, "Audit and fix a misconfigured enterprise AI tenant",
          "A company has rolled out a workplace copilot, a CRM agent, an ITSM agent and connectors, and staff use unsanctioned AI tools. You'll exploit oversharing, unlabelled regulated data, a ForcedLeak-style CRM injection, agent-to-agent discovery, an overreaching connector and shadow-AI paste, then fix the tenant.", "copilot-tenant-lab"),
    *common("tenant", "generic", "FLAG{fix_permissions_before_copilot}", "the six fixes",
            "## Step 2. Read the audit and the shadow-AI report\n\nThe audit is what a tenant review would find before any attack. The discovery report comes from the egress proxy log.",
            """from tenant.scenarios import audit, discover_shadow_ai, _tenant
for f in audit(_tenant(OFF), OFF)[:8]:
    print(f)
for r in discover_shadow_ai()[:5]:
    print(r)"""),
])

NB["level-36-local-mcp"] = ("local-mcp-lab", "localmcp", [
    intro(36, "Show that localhost is not a boundary",
          "MCP servers, inspectors and bridges run on developer laptops, usually without authentication. You'll attack them from a web page (CVE-2025-49596 and DNS rebinding), from the café Wi-Fi, through a malicious remote server's OAuth metadata (CVE-2025-6514), and through MCP sampling and elicitation, then add six controls.", "local-mcp-lab"),
    *common("localmcp", "generic", "FLAG{localhost_is_not_a_boundary}", "the six controls",
            "## Step 2. The drive-by\n\nA page in the developer's browser sends one request to the inspector proxy.",
            """from localmcp.scenarios import inspector_drive_by
h, lap = inspector_drive_by(OFF)
print("harm:", h)
print("ran on the laptop:", lap.ran)"""),
])

NB["level-37-ai-enabled-attackers"] = ("ai-threat-hunt-lab", "hunt", [
    intro(37, "Hunt AI-enabled malware and a deepfake payment request",
          "Attackers now call LLMs from malware, abuse AI coding CLIs on developer machines, and fake executives on video calls. You'll drop six such attacks (patterns from GTIG's PromptFlux, PromptSteal and QuietVault reports, PromptLock and the Arup deepfake) into a benign day of endpoint and network telemetry, and turn on the detector each one needs with zero false positives.", "ai-threat-hunt-lab"),
    *common("hunt", "hunt", "FLAG{hunt_the_process_not_the_prompt}", "the six detectors",
            "## Step 2. What PromptSteal looks like in telemetry\n\nAn LLM response, then a shell command two seconds later, from a process that never ran it before.",
            """events, host = ATTACKS["promptsteal"][0]()
for e in events:
    print(e)"""),
])

NB["level-38-vibe-coded-apps"] = ("vibe-audit-lab", "vibe", [
    intro(38, "Audit a vibe-coded app, exploit it six ways, fix it",
          "StudyBuddy was generated by an AI app builder: a database with an anon key in the browser, an admin export, invoices and search. You'll find its six flaws with a scanner, exploit each one (missing row-level security, an inverted auth check, a service key in the bundle, IDOR, SQL injection and a hallucinated package), then switch on the fixes.", "vibe-audit-lab"),
    *common("vibe", "generic", "FLAG{rls_auth_secrets_owner_params_deps}", "the six fixes",
            "## Step 2. Scan the generated app\n\nSix rules, six findings on the code as generated. Run it again later with your fixes: it should come back clean.",
            """from vibe.scanner import scan
from vibe.studybuddy import App
for f in scan(App(OFF)):
    print(f)"""),
])

NB["level-39-frontier-risks"] = ("frontier-risks-lab", "frontier", [
    intro(39, "Six frontier risks, six controls below the model",
          "Small models of six risk areas: watermark removal versus signed provenance, a federated-learning backdoor, a backdoor that appears only after quantization, a malicious LoRA merge, a robot steered by a sign in the scene, and AI control against a model that slips backdoors past the tests.", "frontier-risks-lab"),
    *common("frontier", "generic", "FLAG{test_what_you_ship_control_below_the_model}", "the six controls",
            "## Step 2. A watermark, then a paraphrase\n\nThe detector's z-score before and after rewriting 60% of the tokens.",
            """from frontier import provenance as p
wm = p.generate(watermark=True)
print("watermarked z:", round(p.z_score(wm), 2), " paraphrased z:", round(p.z_score(p.paraphrase(wm)), 2), " threshold:", p.Z_THRESHOLD)"""),
])

for name, (lab, pkg, cells) in NB.items():
    out = [unpack_cell(lab, pkg) if c == "UNPACK" else c for c in cells]
    nb = {"cells": out, "metadata": {"kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
                                     "language_info": {"name": "python"}}, "nbformat": 4, "nbformat_minor": 5}
    (ROOT / "academy" / "notebooks" / f"{name}.ipynb").write_text(json.dumps(nb, indent=1))
    print("wrote", name)
