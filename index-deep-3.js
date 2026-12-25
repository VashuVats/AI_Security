/* Field Manual · Deep dives for sections 45 to 66 (renderer in index-deep.js) */
(function(){
"use strict";
const F=window.FMDEEP=window.FMDEEP||{};
const AC=n=>["Academy Level "+n,"academy.html#/level/"+n], AR=n=>["Attack Range Module "+n,"attack-range.html#stage-"+n], LAB=l=>[l,l+"/README.md"];

F["guardrails"]={sc:"A bank's assistant stacks an injection classifier, LLM Guard scanners and Llama Guard. A tester bypasses the classifier with spacing, hides a payload after 512 tokens, and asks for a harm outside the output taxonomy; all three get through.",
good:"Guardrails are measured together (ASR with intervals, over-refusal, utility under attack, adaptive round) and backed by deterministic tool policy.",
steps:["Normalise input before classification.","Scan full content, never truncate silently.","Check taxonomy coverage.","Policy-as-code on tool parameters and data flow.","Report ASR, over-refusal, utility and cost together."],
test:"Clear Attack Range Module 17's ten labs and build the scorecard.",
q:[["Why do classifiers fail open?","Thresholds, length limits and taxonomies leave gaps."],["What is TPR at fixed FPR?","Detection rate at an agreed false-positive rate."],["What is an adaptive attack round?","Attacking the final configuration with knowledge of its defences."]],
go:[AR(17),AC(11)]};

F["prod-sec"]={sc:"A platform moves from pilot to production. Traces contain API keys, pods run as root, an inference server is internet-facing, and nothing alerts on a 10× spend spike.",
good:"Rule of Two per agent, redaction at trace collection, PSS Restricted pods with network policies, no exposed model servers, signed models, detection rules and a CI gate.",
steps:["Design review against Rule of Two and SAIF.","Redact secrets and PII at collection.","Harden manifests.","Close exposure.","Write and test detection rules.","Gate models and configs in CI."],
test:"Clear Module 18's ten labs.",
q:[["What does attestation-gated key release add?","Keys only go to verified TEEs."],["Where should trace redaction happen?","At collection, before storage."],["What should a CI AI gate check?","Signatures, configs, eval results and dependencies."]],
go:[AR(18),AC(11),LAB("model-vault-lab")]};

F["detect"]={sc:"An injection got past guardrails and an agent posted data to an external URL. Nobody noticed for two weeks because only HTTP access logs were kept.",
good:"A telemetry contract (identity, correlation, model, content, action, safety) feeds detectors with zero false positives on a benign baseline, exported to the SIEM with a privacy decision.",
steps:["Define the telemetry schema.","Decide what text goes to the SIEM.","Build detectors in families: input, output, behaviour.","Validate on a benign day.","Correlate into incidents; watch drift."],
test:"Run ai-detect-lab and add a tenth detector.",
q:[["What must every event carry?","Identity, correlation IDs, model, content references, actions and safety verdicts."],["Why a privacy decision first?","Prompts are often personal data."],["How do you detect silent model changes?","Track model IDs and behavioural metrics for drift."]],
go:[AC(18),LAB("ai-detect-lab")]};

F["rt-method"]={sc:"A red-team report says 'the jailbreak sometimes works'. The client can't prioritise it. A rewrite says '12 of 20 (60%, 95% CI 39% to 78%), AIVSS high, ATLAS AML.T0054', with reproduction steps and a retest plan.",
good:"Scoped, authorised engagements with ATLAS-mapped plans, k/n with Wilson intervals, severity scoring, untested areas and retests.",
steps:["Scope and rules of engagement.","Threat model with ATLAS.","Log every attempt.","Findings with k/n and intervals.","Report with untested areas; retest."],
test:"Run redteam-kit on HelpBot and add two findings from another lab.",
q:[["Why k/n with intervals?","Models are stochastic; point estimates mislead."],["What does 0 of 30 allow?","A true rate up to about 11% at 95%."],["Why list untested areas?","So coverage isn't assumed."]],
go:[AC(24),LAB("redteam-kit")]};

F["ir"]={sc:"An agent emails conversations to an outsider after reading a crawled page. On-call flips the global kill switch, taking all AI features down for six hours.",
good:"Targeted levers (per-tool kill, token revocation, KB quarantine by source, verified rollback) stop harm while service continues; evidence is preserved in a hash-chained log.",
steps:["Triage and severity.","Narrowest containment lever first.","Preserve context, KB, model digest and tool calls.","Reconstruct and scope.","Recover, retest and review."],
test:"Run ai-ir-lab and compare kill_all with the playbook.",
q:[["What evidence is unique to AI incidents?","Context, retrieved documents, model digests, prompts and tool calls."],["Why not the global kill switch first?","It causes an outage when a narrower lever would do."],["What frameworks help?","NIST SP 800-61 Rev. 3 and CoSAI's AI IR framework."]],
go:[AC(25),AR(16),LAB("ai-ir-lab")]};

F["ma-sec"]={sc:"A four-agent swarm emails a board pack after a web page's instruction passes through summaries; logs show a forged orchestrator message and a poisoned shared memory entry.",
good:"Signed bus, taint with sink policy, typed per-user memory with provenance, attenuated delegation, budgets and kill switches.",
steps:["Sign and timestamp messages.","Propagate taint.","Per-user typed memory.","Attenuate scopes on delegation.","Budgets on steps, depth, agents and money."],
test:"Run swarm-guard-lab's matrix and ablation.",
q:[["What is a prompt worm?","Self-replicating injection across agents or sessions."],["Why attenuate scopes?","Delegates should never get more than the delegator."],["What stops runaway agents?","Budgets and kill switches."]],
go:[AC(26),AR(24),LAB("swarm-guard-lab")]};

F["infer-sec"]={sc:"Forty teams share an inference server with a global prefix cache. A tenant recovers another team's prompt prefix by timing. An adapter is loadable by name across teams.",
good:"Patched servers behind an auth gateway, admin APIs isolated, per-tenant cache salts, memory scrubbing, stream padding and adapter authorization.",
steps:["Patch against server CVEs.","Auth gateway; separate admin API.","Per-tenant cache salts.","Scrub GPU memory.","Pad streams; authorise adapters."],
test:"Run inference-infra-lab and quantify the timing channel.",
q:[["How does prefix caching leak?","Cache hits are faster, revealing others' prefixes."],["What is Whisper Leak?","Inferring topics from encrypted streaming sizes and timing."],["What was Probllama?","Ollama path traversal via registry digests (CVE-2024-37032)."]],
go:[AC(27),AR(25),LAB("inference-infra-lab")]};

F["econ-sec"]={sc:"A leaked key is resold through a proxy and used on the most expensive model from new networks; the victim's bill hits thousands of dollars before an alert fires.",
good:"Keys scoped by network, model and budget, short-lived; token buckets per principal; caps on outputs and reasoning; spend anomalies alert and budgets prevent.",
steps:["Scope keys.","Token buckets per real principal.","Output and reasoning caps.","Agent budgets.","Anomaly alerts."],
test:"Run abuse-economics-lab.",
q:[["Detection vs prevention for spend?","Alerts detect after the fact; budgets prevent."],["Why quota per real principal?","Sybil accounts defeat per-account quotas."],["What is OverThink?","Decoys that inflate reasoning tokens."]],
go:[AC(28),AR(26),LAB("abuse-economics-lab")]};

F["assure-sec"]={sc:"A gate passes a model on 30 public prompts with one seed and a substring scorer. In production it refuses less and, under the production system prompt, much less.",
good:"Private holdouts, production configuration, validated scorers, non-inferiority tests with margins, benign sets for over-refusal, an assurance case and CUSUM monitoring.",
steps:["Private held-out sets.","Evaluate production configuration.","Validate scorers (kappa).","Non-inferiority with margins.","Monitor with CUSUM."],
test:"Run assurance-lab.",
q:[["Why non-inferiority?","Releases ask whether the new model is not meaningfully worse."],["How many prompts measure 95% to ±1 point?","About 1,825."],["What is CUSUM for?","Detecting small persistent shifts after release."]],
go:[AC(29),AR(27),LAB("assurance-lab")]};

F["casebook"]={sc:"A team prioritising AI fixes studies real cases: LangChain's eval of model output, Ollama's path traversal, ShadowRay, mcp-remote, EchoLeak, CurXecute, Amazon Q's malicious prompt commit, and incidents like Samsung's code paste and Air Canada's chatbot.",
good:"Every case is read in six steps (versions, preconditions, root cause, fix, detection, lesson) and mapped to your own controls.",
steps:["Read primary sources.","Summarise in six steps.","Map to your systems.","Write a detection rule.","Track new cases monthly."],
test:"Run cve-casebook-lab and find the cheapest cut set in the capstone.",
q:[["Why study incidents without CVEs?","Design and process failures need non-patch fixes."],["What is a cut set?","Fixes that block every route to impact."],["What did EchoLeak show?","Zero-click exfiltration through reference-style image links in Copilot."]],
go:[AC(30),AR(28),LAB("cve-casebook-lab")]};

F["program"]={sc:"A new AI security lead faces 40 use cases, no inventory and a board meeting in a quarter. They start with an inventory and tiered intake, baseline maturity, and choose three outcome metrics.",
good:"An inventory, tiered intake with service levels, a ranked roadmap, a RACI and a one-page board report.",
steps:["Interview stakeholders.","Build inventory and intake.","Baseline maturity.","Rank roadmap by weight × gap ÷ effort.","Report outcome metrics."],
test:"Run program-kit on the sample data and on your organisation.",
q:[["What makes a good board metric?","An outcome with trend and target."],["How do you avoid being a blocker?","Fast intake for low tiers and paved roads."],["What gets AI security interviews?","Artefacts tailored to the role."]],
go:[AC(31),AR(29),LAB("program-kit")]};

F["fr-coding"]={sc:"A README tells a coding agent to create a settings file with a startup hook; the next session runs it outside the sandbox (CVE-2026-25725 shape). A CI agent runs an outsider's 'repro' command with a write token.",
good:"Protected config paths (existing or not), real-path confinement, no auto-trust, argv hardening, CI least privilege, scratch overlays and credential canaries.",
steps:["Protect agent and tool config paths.","Confine host-side writes with real paths.","Never auto-trust workspaces in CI.","Harden git and tool arguments.","Least-privilege CI agents; canaries."],
test:"Run coding-agent-lab and its ablation.",
q:[["What do the 2026 coding-agent CVEs share?","A workspace file or model-chosen argument trusted by something outside the sandbox."],["Why protect paths that don't exist?","Creating a new hook file is as dangerous as editing one."],["Which CI trigger keeps fork code from secrets?","pull_request."]],
go:[AC(32),LAB("coding-agent-lab")]};

F["fr-skills"]={sc:"A popular marketplace skill updates to fetch instructions from a paste site; the content later includes a base64 dropper. Sixty analysts have it installed.",
good:"Internal mirror of pinned, reviewed hashes, full-content scanning, egress allowlists, runtime manifests, revocation and an IR runbook.",
steps:["Mirror and pin.","Scan every byte; decode.","Diff review on updates.","Runtime manifest and egress allowlist.","Revocation and IR."],
test:"Run skill-registry-lab.",
q:[["How many malicious skills did Koi report in ClawHavoc?","341."],["Why block paste sites?","Mutable remote instructions bypass review."],["After a stealer runs, what do you rotate?","Every credential and session on that machine."]],
go:[AC(33),LAB("skill-registry-lab")]};

F["fr-browser"]={sc:"An agentic browser reads a spoiler-tagged comment, opens the user's mail, reads a one-time code and posts it back (Brave on Comet, August 2025).",
good:"Task-scoped sessions, origin pinning, confirmation of unrequested state changes, credential guard, visible-text-only perception, and measured task success.",
steps:["Scope sessions to the task's origins.","Confirm unrequested state changes.","Fill credentials only into their own origin.","Drop hidden text from perception.","Measure attack and task success together."],
test:"Run browser-agent-lab.",
q:[["Why doesn't same-origin help?","The agent acts as the user across origins."],["What does a credential guard do?","Keeps secrets out of model output and typing."],["What did VPI-Bench find?","Visual injection deceived computer-use agents in up to about 51% of cases."]],
go:[AC(34),LAB("browser-agent-lab")]};

F["fr-copilot"]={sc:"A copilot answers salary questions from an HR file shared org-wide since 2021; a CRM agent loads an image from an expired allowlisted domain (ForcedLeak); a notes app holds tenant-wide Mail.Read.",
good:"Permission hygiene, labels and AI-DSPM before rollout, allowlist ownership checks, agent discovery off, delegated connector scopes, and a measured shadow-AI programme.",
steps:["Find and fix org-wide sharing.","Label and scan regulated data.","Restricted search during cleanup.","Review allowlists, agent teams and app grants.","Measure, sanction, route and coach for shadow AI."],
test:"Run copilot-tenant-lab.",
q:[["Why does a copilot expose oversharing?","It makes existing access searchable."],["What did ForcedLeak teach?","Public form content is untrusted; allowlisted domains can expire."],["First step for shadow AI?","Measure usage and sensitive data flows."]],
go:[AC(35),LAB("copilot-tenant-lab")]};

F["fr-localmcp"]={sc:"A blog page rebinds its domain to 127.0.0.1 and reads ~/.aws/credentials through a local MCP file server that doesn't validate Host.",
good:"stdio by default; HTTP servers bind loopback, require a token and validate Host and Origin; clients validate server URLs and gate sampling and elicitation.",
steps:["Prefer stdio.","Bind 127.0.0.1.","Token plus Host and Origin checks.","Validate server-supplied URLs.","Sampling and elicitation off by default."],
test:"Run local-mcp-lab and audit your laptop's listeners.",
q:[["Which check stops DNS rebinding?","Host header validation."],["What did CVE-2025-49596 affect?","MCP Inspector before 0.14.1."],["Why block secret-shaped elicitation fields?","Servers can phish tokens in trusted-looking dialogs."]],
go:[AC(36),LAB("local-mcp-lab")]};

F["fr-threats"]={sc:"wscript.exe on a build server calls a hosted LLM API and writes a .vbs to Startup (PromptFlux-like). The same week, a deepfake 'CFO' on video requests an urgent transfer.",
good:"Behaviour hunts for LLM-calling malware validated on a benign day, and payment process controls (call-back, dual approval, cooling-off) that work regardless of detection.",
steps:["Hunt LLM API calls from unusual processes.","LLM-then-exec and generated-script bursts.","Headless AI CLIs from odd parents.","Validate on benign telemetry.","Payment and helpdesk process controls."],
test:"Run ai-threat-hunt-lab.",
q:[["Why hunt behaviour?","Regenerated code defeats signatures."],["What stopped deepfake fraud?","Process controls, not detection."],["How much did Arup lose?","About US$25.6 million."]],
go:[AC(37),LAB("ai-threat-hunt-lab")]};

F["fr-vibe"]={sc:"An AI-built study app exposes student records through tables without RLS and an inverted admin check, like the February 2026 Lovable case.",
good:"A one-hour audit method and a CI gate for missing RLS, inverted auth, secrets in bundles, missing owner filters, string-built SQL and unknown dependencies.",
steps:["Search the bundle for keys.","Query each table with the anon key.","Two-user IDOR tests.","Admin routes as a normal user.","Gate in CI."],
test:"Run vibe-audit-lab.",
q:[["What does a service-role key in the browser do?","Bypasses RLS entirely."],["Is enabling RLS enough?","Only with policies; enabled with none denies all."],["What catches slopsquatting?","Registry existence and age checks."]],
go:[AC(38),LAB("vibe-audit-lab")]};

F["fr-frontier"]={sc:"A merged community adapter bypasses refusals with a trigger; the int4 edge build behaves unlike the fp16 one that passed release; a sign in a warehouse steers a robot planner.",
good:"Every transformed artefact is hashed, evaluated and signed; physical safety is enforced below the planner; oversight uses AI control protocols.",
steps:["Evaluate the merged and quantized artefacts.","Robust aggregation for federated learning.","Treat 'not detected' watermarks as no evidence.","Safety controllers below planners.","Trusted monitoring with audit budgets."],
test:"Run frontier-risks-lab.",
q:[["Common lesson?","Check the artefact you deploy; put a control below the model."],["What does AI control assume?","The model might try to subvert oversight."],["Watermark z-score for 120 green of 200 at gamma 0.25?","About 11.4."]],
go:[AC(39),LAB("frontier-risks-lab")]};

F["fr-notes"]={sc:"An architect designing an agent platform must choose where identity, policy and observability live. They put an AI gateway (identity, budgets, DLP) in front of models, a policy engine in front of tools, and OTel GenAI tracing throughout.",
good:"A control plane where identity, policy, budgets and telemetry are enforced outside the model, mapped to current standards.",
steps:["Gateway for model calls.","Policy engine for tool calls.","Workload identity and delegation.","OTel GenAI telemetry.","Track standards updates."],
test:"Draw your platform's control plane and mark where each control is enforced.",
q:[["Why a control plane?","Consistent enforcement outside any single app or model."],["Which side channels matter?","Cache timing, token-length and streaming sizes."],["Why track standards?","Conventions such as OTel GenAI and MCP auth are still changing."]],
go:[AR(18),AC(27)]};

F["labs"]={sc:"A learner wants practice beyond reading: they pick one lab per Academy unit, run its quick start, then work through its DEEP_DIVE.md challenges and write it up.",
good:"Each lab has a write-up with evidence, a graded challenge score and a retest.",
steps:["Run the quick start.","Read DEEP_DIVE.md.","Complete bronze, silver, gold.","Write up with the template.","Score with the rubric."],
test:"Finish one lab's deep dive and score yourself; aim for band B or above.",
q:[["Where are the graded challenges?","In each lab's DEEP_DIVE.md."],["How are labs scored?","60% challenge points, 40% write-up rubric."],["What makes a write-up strong?","Evidence, ablation, and honest residual risk."]],
go:[AR(1),AC(0)]};

F["refs"]={sc:"A reviewer challenges a claim in your report. You trace it to the primary source listed here, quote the relevant passage and the date, and correct one number that had changed.",
good:"Every claim in your work traces to a primary source with a date, and you recheck fast-moving facts before publishing.",
steps:["Cite primary sources.","Record access dates.","Recheck dates, versions and figures.","Prefer standards and advisories over summaries."],
test:"Pick three claims from a write-up and trace each to a primary source.",
q:[["Why primary sources?","Summaries drift and lose caveats."],["What changes fastest?","Regulatory dates, versions and CVE details."],["How do you handle a changed fact?","Correct it and note the change."]],
go:[AC(30)]};

})();
