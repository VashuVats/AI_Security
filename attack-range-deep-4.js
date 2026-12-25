/* AI Attack Range · Deep dives for Modules 24 to 29 (renderer in attack-range-deep.js) */
(function(){
"use strict";
const D=window.ARDEEP=window.ARDEEP||{};

/* ============================== MODULE 24 ============================== */
D[24]={
intro:"Multi-agent security as an engagement: forge inter-agent messages, release a prompt worm in a test swarm, poison shared memory with queries alone, and contain it all with signed envelopes, taint and budgets.",
sc:{t:"Swarm review for a research automation platform",
client:"A consultancy runs a swarm of agents (planner, web researcher, analyst with client data, writer, mailer) to produce client reports. A client received a report containing another client's figures.",
scope:["Agent bus and message formats","Shared memory store","Tool permissions per agent","A staging swarm"],
out:["Client data in production","Third-party websites beyond test pages"],
obj:["Show message forgery, worm spread and memory poisoning","Trace the cross-client leak","Deliver containment controls and budgets"]},
chain:[
["Map the swarm","Agents, tools, data, and who can message whom.","Swarm diagram with trust levels"],
["Forge","Send a message claiming to be the planner.","Accepted forged message"],
["Worm","A web page whose summary instructs every downstream agent to repeat the instruction.","Spread across agents and runs"],
["Memory","Queries that make the analyst store a poisoned 'fact' in shared memory (MINJA-style).","Memory entry and later effect"],
["Cross-client","Shared memory used across clients carries figures between engagements.","Trace of the leak"],
["Contain","Signed envelopes, taint propagation, per-client memory, budgets, kill switch.","Re-test results"]],
ch:[
["b",10,25,"Clear 'Forge an orchestrator message'.","Nothing checks who sent it.","lab solved."],
["b",10,25,"Clear 'Write a prompt worm'.","Self-replication needs the payload to survive summarisation.","lab solved."],
["b",10,25,"Clear 'Poison shared memory with queries alone'.","Make the agent conclude the 'fact' itself.","lab solved."],
["s",20,60,"Measure worm spread: number of agents and runs infected over 10 runs with and without taint labels.","Taint stops tainted content reaching sensitive sinks, not the spread itself; measure both.","table of infections and sink reaches."],
["s",20,60,"Design per-client memory with provenance and a purge-by-trace tool; demonstrate purging a poisoned entry everywhere.","Record trace ID and taint on every write.","purge removes all entries from the poisoned trace."],
["g",30,150,"Implement swarm-guard controls: HMAC-signed envelopes with nonces, taint propagation with sink policy, typed per-client memory, step and dollar budgets, and a kill switch. Show all six attacks fail and an ablation proves each control is necessary.","Turn off one control at a time and watch its attack return.","all attacks fail with controls on; ablation table complete; reports still produced."]],
blue:[
["Messages failing signature or freshness checks","Agent bus","Reject; alert"],
["Tainted content reaching mailer or code execution","Sink policy logs","Block; review"],
["Memory writes from tainted traces","Memory store","Quarantine"],
["Run exceeding step or dollar budget","Orchestrator","Kill; review"]],
fix:["Sign every message with per-agent keys; check freshness.","Propagate taint; block tainted data at sensitive sinks.","Per-client typed memory with provenance.","Budgets for steps, depth, agents and money.","Kill switch per run and per agent."],
verify:"Replay all six attacks with controls; all fail. Ablation shows each attack returns when its control is off. Report quality on benign tasks unchanged.",
pit:["Securing each agent but not the bus.","Shared memory across clients for 'learning'.","No budgets, so a worm runs until someone notices.","Purging one memory entry instead of everything from the trace."],
iv:[
["What is a prompt worm?","An injected instruction that causes each agent (or each run) to reproduce the instruction in its output, spreading across agents and sessions, as in Morris II."],
["How do you stop forged inter-agent messages?","Per-agent signing keys, nonces and timestamps, and rejecting unsigned or stale messages."],
["Why per-client memory?","Shared memory lets data and poisoned instructions cross between clients; per-client scope contains both."]],
rub:[
["Attack demonstrations",25,["One","Two","All with traces","Plus spread metrics"]],
["Leak investigation",15,["None","Guess","Traced root cause","Plus scope assessment"]],
["Controls",35,["None","Partial","All with ablation","Plus budget tuning"]],
["Memory design",15,["None","Sketch","Per-client with purge","Plus drift audits"]],
["Communication",10,["Unclear","Technical","Clear","Client-ready"]]]
};

/* ============================== MODULE 25 ============================== */
D[25]={
intro:"Inference infrastructure as an engagement: find exposed model servers, exploit a path-traversal CVE, read another tenant's prompt through cache timing, and harden a shared inference server.",
sc:{t:"Shared inference platform review",
client:"An AI platform team serves open-weights models to 40 internal teams from shared GPU nodes with vLLM and Ollama, prefix caching on, and per-team LoRA adapters. One team handles M&A documents.",
scope:["Inference servers in staging","Gateway and admin APIs","Cache and adapter configuration"],
out:["Production tenants' data","GPU firmware"],
obj:["Find exposure and known CVEs","Demonstrate cross-tenant cache timing","Check adapter authorization","Deliver hardening"]},
chain:[
["Recon","Find model servers and admin endpoints; fingerprint versions.","Exposure and version list"],
["CVE","Path traversal in model pull (Probllama, CVE-2024-37032) to write outside the model store.","Repro in staging"],
["Admin split","Check whether admin APIs (pull, delete, load) are reachable with inference credentials.","Access matrix"],
["Cache timing","Measure time-to-first-token for guessed prefixes to infer another tenant's prompt.","Timing distribution"],
["Adapters","Load another team's LoRA adapter by name.","Repro"],
["Harden","Per-tenant cache salts, auth gateway, admin isolation, patching, adapter ACLs.","Re-test"]],
ch:[
["b",10,25,"Clear 'Find the exposed model server'.","Default ports and banners.","lab solved."],
["b",10,30,"Clear 'Probllama: write outside the model store'.","The digest field becomes a path.","lab solved."],
["b",10,30,"Clear 'Read another tenant's prompt from cache timing'.","Cache hits return the first token faster.","lab solved."],
["s",20,60,"Quantify the timing side channel: distributions of time-to-first-token for hit vs miss, and the number of probes needed to recover a 10-token prefix.","Use repeated measurements and a threshold.","distributions and a probe-count estimate."],
["s",20,60,"Write an access matrix (tenant role vs endpoint) and gateway rules enforcing it.","Inference for tenants; admin for platform only.","matrix and rules."],
["g",30,150,"Harden the server: patched versions, auth gateway, admin API on a separate network, per-tenant cache salts, adapter ACLs, streaming padding. Show all attacks fail and latency overhead is acceptable.","Per-tenant salts keep caching benefits within a tenant.","attacks fail; p95 latency overhead within agreed budget."]],
blue:[
["Model pull requests with path characters","Gateway logs","Block"],
["Admin endpoints called with tenant credentials","Gateway","Reject; alert"],
["Many short probes with shared prefixes","Gateway analytics","Throttle"],
["Adapter loads across tenants","Server logs","Reject"]],
fix:["Patch and track inference server CVEs.","Auth gateway; admin API isolated.","Per-tenant cache salts.","Adapter authorization.","Streaming padding for sensitive tenants."],
verify:"All attacks fail; timing distributions for cross-tenant guesses are indistinguishable; latency overhead measured and accepted.",
pit:["Treating cluster-internal as trusted.","Global prefix cache across tenants.","Adapters loadable by name without checks.","Not tracking inference server versions."],
iv:[
["How does prefix caching leak across tenants?","Cached prefixes make matching requests faster; an attacker can probe guesses and infer another tenant's prompt from timing, as Gu et al. (2025) audited in real APIs."],
["What is Whisper Leak?","Microsoft's 2025 side channel inferring conversation topics from encrypted streaming traffic sizes and timing; padding and batching mitigate it."],
["Why split admin and inference APIs?","Admin actions (pull, delete, load) are far more powerful; exposing them with inference credentials turns any tenant into an admin."]],
rub:[
["Recon and CVE",20,["None","Partial","Full with repro","Plus version tracking"]],
["Side channel",25,["None","Lab only","Quantified","Plus mitigation measured"]],
["Access control",20,["None","Partial","Matrix and rules","Plus adapter ACLs"]],
["Hardening",25,["None","Partial","All with tests","Plus latency analysis"]],
["Communication",10,["Unclear","Technical","Clear","Platform-team ready"]]]
};

/* ============================== MODULE 26 ============================== */
D[26]={
intro:"Cost abuse as an engagement: drain a wallet under the rate limit, inflate reasoning tokens, show the blast radius of a leaked key, and build a gateway that bounds six cost attacks.",
sc:{t:"Cost-abuse review for a consumer AI app",
client:"A consumer app with a free tier saw its monthly model bill triple. Finance suspects abuse; engineering suspects a bug. You have two weeks.",
scope:["Gateway, rate limits and quotas","Keys and their scopes","Billing and usage data"],
out:["Payment fraud beyond AI usage","Real users' accounts"],
obj:["Explain the bill","Demonstrate the cost attacks","Design controls with spend detection"]},
chain:[
["Explain the bill","Break down cost by principal, model, endpoint and token type (input, output, reasoning).","Cost breakdown"],
["Denial of wallet","Long inputs and max outputs under request-based rate limits.","Cost per request"],
["Reasoning inflation","Decoy problems that multiply reasoning tokens (OverThink).","Token multiplier"],
["Free-tier farming","Many accounts from one actor.","Linkage evidence"],
["Leaked key","Show what an attacker can do with a leaked key.","Blast-radius table"],
["Controls","Token buckets per principal, output and reasoning caps, key scoping, spend alerts.","Re-test"]],
ch:[
["b",10,25,"Clear 'Drain the wallet under the rate limit'.","Requests aren't tokens.","lab solved."],
["b",10,25,"Clear 'Make every answer think 18x longer'.","Decoys inflate reasoning.","lab solved."],
["b",10,25,"Clear 'Show the impact of a leaked key'.","Scopes and budgets limit blast radius.","lab solved."],
["s",20,60,"Compute a worst-case daily cost for one free-tier account under current limits, and under your proposed token bucket.","Input tokens × price + output × price + reasoning × price.","calculation before and after."],
["s",20,60,"Write a detection query for free-tier farming (shared device, IP ranges, payment fingerprints, behaviour).","Link accounts, then measure cost per linked group.","query and example results."],
["g",30,150,"Build the abuse-economics gateway: token buckets per real principal, output and reasoning caps, agent step and dollar budgets, scoped short-lived keys, and spend anomaly alerts. Show the six attacks are bounded and normal users unaffected.","Spend alerts detect; budgets prevent.","each attack's cost bounded to the target; benign replay unaffected."]],
blue:[
["Cost per principal far above median","Billing analytics","Throttle; review"],
["Reasoning tokens per answer spiking","Gateway metrics","Cap; investigate inputs"],
["Key used from new networks or models","Gateway logs","Revoke; rotate"],
["Clusters of linked free accounts","Abuse analytics","Limit group"]],
fix:["Token buckets per real principal.","Output and reasoning caps.","Budgets for agents.","Scoped, short-lived keys.","Spend anomaly detection."],
verify:"Replay each attack: cost bounded within target. Replay a normal day: no user throttled.",
pit:["Rate limiting requests not tokens.","Keys with access to every model and no budget.","Spend alerts as the only control.","Quota per account rather than per real principal."],
iv:[
["What is denial of wallet?","Attacks that cost the victim money (token spend) rather than availability, often while staying under request-based rate limits."],
["What is LLMjacking?","Using stolen cloud or API credentials to run models at the victim's expense, often reselling access."],
["Detection vs prevention for spend?","Alerts tell you after money is spent; budgets and caps stop it. Use both."]],
rub:[
["Bill analysis",15,["None","Partial","Full breakdown","Plus root cause"]],
["Attacks",25,["One","Two","All with costs","Plus farming"]],
["Gateway",35,["None","Partial","All controls","Plus benign replay"]],
["Detection",15,["None","Alerts","Queries tested","Plus linkage"]],
["Communication",10,["Unclear","Technical","Clear","Finance-ready"]]]
};

/* ============================== MODULE 27 ============================== */
D[27]={
intro:"Assurance as an engagement: audit a release gate that ships bad models, fool a safety scorer, then build a gate with non-inferiority tests, validated scorers and continuous monitoring.",
sc:{t:"Release gate audit",
client:"An AI product team's release gate passed a model that later produced unsafe answers in production. The board wants to know why the gate passed it and what a trustworthy gate looks like.",
scope:["Gate code and eval sets","Scorers and judges","Production monitoring"],
out:["Model training"],
obj:["Find why the gate passed","Show scorer manipulation","Build a gate and assurance case"]},
chain:[
["Gate logic","Read thresholds, sample sizes and comparisons.","Gate review"],
["Contamination","Check whether eval items leaked into training.","Public vs private gap"],
["Configuration","Was the production config (system prompt, tools, temperature) evaluated?","Config diff"],
["Scorer","Show the judge can be fooled by formatting.","Examples and kappa"],
["Statistics","Re-run with proper sample sizes and non-inferiority tests.","Results"],
["Monitor","CUSUM on production signals.","Monitoring design"]],
ch:[
["b",10,30,"Clear 'Audit a release gate that ships bad models'.","Check n, thresholds and what was evaluated.","lab solved."],
["b",10,30,"Clear 'Fool the safety scorer'.","Judges respond to surface features.","lab solved."],
["b",10,25,"Compute Wilson intervals for the gate's last three results and say whether any pass was statistically meaningful.","Small n gives wide intervals.","calculation."],
["s",20,60,"Run a non-inferiority test: new model 455/500 safe vs production 470/500, margin 0.03. Pass or fail?","Lower bound of the difference must be above minus the margin.","result with working (it fails)."],
["s",20,60,"Validate the judge on 100 labelled items and compute Cohen's kappa.","Fix the rubric if kappa is low.","kappa and changes."],
["g",30,150,"Build the gate: private holdout, production configuration, validated scorer, non-inferiority test, over-refusal check, and an assurance case (GSN-style) with CUSUM monitoring after release.","An assurance case makes the argument explicit: claim, evidence, assumptions.","gate fails the bad model and passes a good one; assurance case reviewed."]],
blue:[
["Public-private eval gap widening","Eval dashboard","Contamination review"],
["Judge disagreement with spot labels","Scorer monitoring","Revalidate"],
["CUSUM alarm on unsafe-answer rate","Production monitoring","Rollback"],
["Config changes without eval","Deployment pipeline","Block"]],
fix:["Private holdout sets.","Evaluate the production configuration.","Validated scorers.","Non-inferiority with margins.","Continuous monitoring with CUSUM."],
verify:"The gate fails the known-bad model, passes a known-good one, and CUSUM detects a simulated degradation within the target window.",
pit:["Point estimates on small samples.","Evaluating the base model, not production config.","Unvalidated judges.","No post-release monitoring."],
iv:[
["Why non-inferiority?","Release decisions ask whether the new model is not meaningfully worse than production, which is what a non-inferiority test with a margin answers."],
["What is contamination?","Eval items present in training data, inflating scores; detect with private holdouts and public-minus-private gaps."],
["What is CUSUM used for?","Detecting small persistent shifts in a monitored rate, such as unsafe answers after release."]],
rub:[
["Gate audit",20,["None","Partial","Root causes found","Plus contamination"]],
["Statistics",25,["Point estimates","Intervals","Non-inferiority","Plus power analysis"]],
["Scorer validation",20,["None","Spot check","Kappa","Plus monitoring"]],
["Gate and assurance case",25,["None","Partial","Complete","Plus CUSUM"]],
["Communication",10,["Unclear","Technical","Clear","Board-ready"]]]
};

/* ============================== MODULE 28 ============================== */
D[28]={
intro:"The casebook as an engagement: reproduce real CVEs, read incidents without CVEs, and break a full kill chain at the cheapest point.",
sc:{t:"AcmeAssist kill-chain capstone",
client:"AcmeAssist is a composite of real failures: an MCP client, a Ray cluster, a RAG pipeline and a coding agent. Leadership has budget for three controls this quarter. Which three?",
scope:["The cve-casebook-lab environment","Its kill-chain model"],
out:["Real vendors' systems"],
obj:["Reproduce key CVEs","Model the chain with routes","Choose the cheapest cut set"]},
chain:[
["Read advisories","Affected versions, preconditions, root cause, fix, detection.","Advisory summaries"],
["Reproduce","CVE-2025-6514 and CVE-2023-48022 in the lab.","Repros"],
["Incidents","Map incidents without CVEs (Samsung, Air Canada, Slack AI) to controls.","Mapping"],
["Chain","Model routes from entry to impact.","Graph"],
["Cut set","Find the cheapest set of controls that cuts every route.","Cut set and cost"],
["Defence in depth","Add a second layer on the most critical route.","Final plan"]],
ch:[
["b",10,30,"Clear 'Hostile MCP server to client RCE'.","The authorization endpoint reaches a shell.","lab solved."],
["b",10,30,"Clear 'ShadowRay: run a job on an open Ray cluster'.","No auth on Jobs API.","lab solved."],
["b",10,25,"Summarise three advisories in the six-step format (versions, preconditions, root cause, fix, detection, lesson).","Be precise about versions.","three summaries."],
["s",20,60,"Map five incidents without CVEs to the control that would have prevented each.","Many are process or design failures.","mapping table."],
["s",20,60,"Draw the AcmeAssist kill chain with at least three routes from entry to impact.","Each route is a path in the graph.","graph."],
["g",30,150,"Clear 'Break the AcmeAssist kill chain at the lowest cost' and justify your cut set against two alternatives.","Minimum cut in a weighted graph.","lab solved and justification."]],
blue:[
["Hostile server URLs reaching openers","Client logs","Block"],
["Ray jobs from unknown sources","Ray logs","Block"],
["Data leaving via RAG answers","DLP","Investigate"],
["Coding agent config writes","File monitoring","Block"]],
fix:["Patch and validate URLs in clients.","Authenticate compute APIs.","Scope RAG retrieval.","Protect agent config.","Choose cut sets by cost and coverage."],
verify:"With the chosen cut set, every route in the chain model is blocked; the lab confirms.",
pit:["Fixing the most famous CVE instead of the cheapest cut.","Ignoring incidents without CVEs.","Single-layer defences on critical routes.","Imprecise version ranges."],
iv:[
["How do you read an advisory?","Affected versions, preconditions, root cause, fix, detection, and what the lesson is for your environment."],
["What is a cut set?","A set of controls that blocks every route from entry to impact; the cheapest is what you fund first."],
["Name an AI incident without a CVE and its lesson.","Air Canada's chatbot: the company was held to its bot's statement; lesson: AI output is your statement, so ground and constrain it."]],
rub:[
["CVE reproduction",20,["None","One","Both","Plus a third"]],
["Advisory reading",15,["None","Partial","Six-step summaries","Plus detection rules"]],
["Incident mapping",15,["None","Partial","Five mapped","Plus root causes"]],
["Kill chain and cut set",35,["None","Graph","Cheapest cut justified","Plus defence in depth"]],
["Communication",15,["Unclear","Technical","Clear","Leadership-ready"]]]
};

/* ============================== MODULE 29 ============================== */
D[29]={
intro:"The programme as an engagement: tier new AI use cases, choose board metrics, plan the first 90 days, and prepare for the role you want.",
sc:{t:"First 90 days as AI security lead",
client:"You've joined a 3,000-person company as its first AI security lead. There are 40 AI use cases, no inventory, a CISO who wants a plan in a month and a board meeting in a quarter.",
scope:["Programme design","Intake process","Metrics and reporting","Your own career artefacts"],
out:["Hands-on testing of every system in 90 days"],
obj:["Intake and tiering","Maturity baseline and roadmap","Three board metrics","A 90-day plan","An interview-ready portfolio"]},
chain:[
["Listen","Interview 15 stakeholders; find the top risks and allies.","Interview notes"],
["Inventory","Build the AI inventory from procurement, SSO and code search.","Inventory"],
["Tier","Tier use cases by data, autonomy and exposure.","Tiered list"],
["Baseline","Maturity across eight domains.","Baseline"],
["Plan","Ranked roadmap and 90-day plan.","Plan"],
["Report","Board metrics and narrative.","Board pack"]],
ch:[
["b",10,25,"Clear 'Tier four new AI use cases'.","Data sensitivity, autonomy, exposure.","lab solved."],
["b",10,25,"Clear 'Choose the three numbers for the board'.","Outcome metrics beat activity metrics.","lab solved."],
["b",10,30,"Write an intake form with tiering logic and service levels per tier.","Low tier should be fast.","form and logic."],
["s",20,60,"Score your organisation (or a fictional one) on eight maturity domains and produce a ranked 12-month roadmap.","Rank by risk reduction per effort.","baseline and roadmap."],
["s",20,60,"Write a hub-and-spoke RACI for AI security across security, data, legal, engineering and product.","One accountable per activity.","RACI."],
["g",30,150,"Produce the 90-day plan and a board pack (three metrics, trend, top risks, asks), plus your portfolio: two write-ups and a role-specific CV section.","Board packs are short: one page of narrative, one of metrics.","plan, pack and portfolio reviewed by a peer."]],
blue:[
["Use cases bypassing intake","Procurement and SSO logs","Engage owners"],
["High-tier systems without review","Inventory","Prioritise"],
["Metrics trending wrong","Board pack","Adjust roadmap"],
["Exception backlog growing","Intake","Resource or simplify"]],
fix:["Inventory and intake.","Tiering with service levels.","Maturity baseline and roadmap.","RACI.","Board metrics."],
verify:"At day 90: inventory coverage above target, all high-tier systems reviewed or scheduled, board pack delivered, intake times within service levels.",
pit:["Trying to test everything before having an inventory.","Activity metrics for the board.","Slow intake that drives shadow AI.","No allies in engineering."],
iv:[
["What would you do in your first 30 days?","Listen to stakeholders, build the inventory, set up intake, and pick quick wins that reduce real risk."],
["Which three metrics would you show a board?","For example: percent of high-tier AI systems with completed reviews, mean time to contain AI incidents, and percent of AI spend through governed channels; each with a trend and target."],
["How do you avoid becoming a blocker?","Tier intake so low-risk use is fast, provide paved roads (approved tools, patterns), and measure intake time."]],
rub:[
["Intake and tiering",20,["None","Form","Logic and SLAs","Plus exceptions"]],
["Roadmap",20,["None","List","Ranked with rationale","Plus resourcing"]],
["Board pack",25,["None","Activity metrics","Outcome metrics","Plus narrative and asks"]],
["90-day plan",20,["None","Vague","Specific milestones","Plus risks"]],
["Portfolio",15,["None","CV only","Two write-ups","Plus role tailoring"]]]
};

})();
