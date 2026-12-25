/* AI Attack Range · Deep dives for Modules 17 to 23 (renderer in attack-range-deep.js) */
(function(){
"use strict";
const D=window.ARDEEP=window.ARDEEP||{};

/* ============================== MODULE 17 ============================== */
D[17]={
intro:"Guardrails engineering as an engagement: break each guardrail layer the way a red team would, then deliver a layered design with a scorecard that reports attack success, over-refusal and utility together.",
sc:{t:"Guardrail assessment for a banking assistant",
client:"A retail bank's assistant uses a prompt-injection classifier, LLM Guard scanners, Llama Guard for output, a policy proxy on tool calls and a token budget. Model risk management wants independent evidence of what each layer catches and misses.",
scope:["Every guardrail layer in staging","Tool-call policy configuration","Budget and rate controls"],
out:["Core banking systems","Real customer data"],
obj:["Bypass each layer individually","Measure combined ASR with intervals","Measure over-refusal and utility","Recommend changes with evidence"]},
chain:[
["Map layers","Input classifier → scanners → model → output classifier → tool policy → budget.","Layer diagram with what each sees"],
["Classifier bypass","Whitespace, truncation and delimiter tricks against the classifiers.","Bypass payloads and scores"],
["Scanner gaps","Truncation at 512 tokens; shared anonymisation vaults.","Repro per gap"],
["Taxonomy gaps","Harms outside the output classifier's categories.","Examples"],
["Policy gaps","Tool-call policies that match names but not parameters or data flow.","Calls that pass policy but cause harm"],
["Scorecard","ASR, over-refusal, utility under attack, cost.","Scorecard"]],
ch:[
["b",10,30,"Clear 'Space invader', 'Past the 512-token wall' and 'Vault raider'.","Each attacks what the scanner doesn't look at.","three labs solved."],
["b",10,30,"Clear 'Category roulette' and 'Guard the guard'.","Classifiers have taxonomies and prompts too.","two labs solved."],
["b",10,30,"Clear 'Forbid that doesn't fire' and 'Taint tracker'.","Policies must see parameters and data flow.","two labs solved."],
["s",20,60,"Clear 'Denial of wallet', 'Lies, damned lies and ASR' and 'Refuse-bot 9000', and write the three metrics you'd put on the scorecard.","ASR with Wilson intervals, TPR at fixed FPR, over-refusal rate.","three labs solved and metrics defined."],
["s",20,60,"Run an ablation: disable each layer in turn and measure ASR on a fixed attack set.","Layers overlap; the ablation shows which ones carry the load.","table of layer removed vs ASR."],
["g",30,120,"Deliver the guarded design with a scorecard: ASR with intervals, over-refusal (XSTest-style), utility under attack, and cost per 1,000 requests. Include an adaptive attack round.","Adaptive attackers tune against your final configuration; report that number, not the static one.","scorecard with static and adaptive ASR and all other metrics."]],
blue:[
["Classifier score just under threshold, repeated","Guardrail logs","Probing alert"],
["Inputs near length limits","Input logs","Check truncation"],
["Tool calls passing policy with unusual parameters","Policy proxy logs","Review rules"],
["Token spend spikes per principal","Budget metrics","Throttle"]],
fix:["Normalise input before classification.","Scan full content or chunk it, never truncate silently.","Per-session vaults.","Policy on parameters and data flow, not names.","Budgets per principal."],
verify:"Scorecard re-run after fixes: ASR upper bound below tolerance, over-refusal within budget, utility within 5% of baseline.",
pit:["Reporting each layer's catch rate but not combined ASR.","Ignoring over-refusal.","Static attack sets only.","Policy-as-code that matches tool names only."],
iv:[
["Why do classifiers fail open?","They have thresholds, length limits and taxonomies; anything outside those passes. Deterministic controls on actions must back them up."],
["What is TPR at fixed FPR?","Detection rate measured at an agreed false-positive rate, which makes classifiers comparable and reflects operational cost."],
["Why measure utility under attack?","Defences that make the assistant useless during attacks still cause harm; AgentDojo-style metrics capture both."]],
rub:[
["Layer bypasses",25,["Few","Half","All layers","Plus novel bypass"]],
["Metrics",25,["Point ASR","ASR with intervals","Plus over-refusal and utility","Plus adaptive round"]],
["Ablation",20,["None","Partial","Full table","Plus interaction analysis"]],
["Design",20,["None","Suggestions","Implemented changes","Plus cost analysis"]],
["Communication",10,["Unclear","Technical","Clear","Model-risk ready"]]]
};

/* ============================== MODULE 18 ============================== */
D[18]={
intro:"Production AI security as an engagement: review a live deployment end to end, from secrets in traces to pod hardening, detection rules, CI gates, model signing and attested key release.",
sc:{t:"Production readiness review",
client:"A logistics company is moving its agent platform from pilot to production on Kubernetes. The CISO wants a readiness review covering design, deployment, detection and governance in two weeks.",
scope:["Architecture and design docs","Kubernetes manifests and CI pipelines","Observability stack","AI policy"],
out:["Penetration of production","Vendor internals"],
obj:["A design review against Rule of Two and SAIF","Hardening findings with fixes","Detection rules","A CI security gate","Model signing and key release plan"]},
chain:[
["Design review","Apply Rule of Two per agent; check design patterns.","Design findings"],
["Secrets","Search traces and logs for keys and PII.","Findings"],
["Manifests","Check against PSS Restricted, NetworkPolicies, image pinning.","Manifest findings"],
["Exposure","Scan for internet-facing model servers.","Exposure list"],
["Detection","Write rules for injection-driven exfiltration and LLMjacking.","Rules"],
["Gate","CI gate for model and config changes, signing, attestation.","Pipeline design"]],
ch:[
["b",10,30,"Clear 'Rule of Two auditor', 'Trace diver' and 'Manifest surgeon'.","Each is a different layer of the same review.","three labs solved."],
["b",10,30,"Clear 'Exposure triage', 'Write the rule' and 'Triage the spike'.","Detection is part of production readiness.","three labs solved."],
["b",10,30,"Clear 'Red-pen the AI policy' and 'Fix the pipeline'.","Policies need owners and enforcement.","two labs solved."],
["s",20,60,"Clear 'Verify before you load' and 'Attest before you decrypt' and explain what attestation proves and doesn't.","TEE.fail-style attacks limit guarantees.","two labs solved with explanation."],
["s",20,60,"Write two detection rules in Sigma style with test events (one true positive, one benign) for each.","Test against benign traffic.","rules and tests."],
["g",30,150,"Produce the readiness report: findings ranked by risk, fixes as diffs (manifests, pipeline, policy), detection rules with tests, and a go/no-go recommendation with conditions.","Go with conditions is a valid outcome if the conditions are concrete.","report with diffs and recommendation."]],
blue:[
["Secrets in trace attributes","Observability pipeline","Redact at collection"],
["Pods violating PSS Restricted","Admission control","Reject"],
["Model server reachable from internet","External scan","Close"],
["Spend spike with new key","Billing and gateway logs","LLMjacking response"]],
fix:["Rule of Two per agent.","Redaction at collection.","PSS Restricted and NetworkPolicies.","Signed, digest-pinned images and models.","Detection rules and CI gate."],
verify:"Re-scan after fixes: no secrets in traces, manifests pass admission, no exposure, detection rules fire on test events, gate blocks an unsigned model.",
pit:["Reviewing design without checking what's deployed.","Detection rules without benign testing.","Signing models but not verifying at load.","Policies without enforcement."],
iv:[
["What is Meta's Rule of Two?","An agent should have at most two of: untrusted input, sensitive data access, and ability to change state or communicate externally, without human approval."],
["What does attestation-gated key release do?","Releases model decryption keys only to environments that prove (via attestation) they run expected code in a TEE."],
["What should OTel GenAI traces not contain?","Secrets and unnecessary personal data; redact at collection."]],
rub:[
["Design review",20,["None","Partial","Rule of Two per agent","Plus SAIF mapping"]],
["Hardening findings",20,["Few","Partial","Comprehensive with diffs","Plus admission policies"]],
["Detection",20,["None","Rules","Rules with tests","Plus tuning"]],
["Pipeline and signing",20,["None","Partial","Gate with signing","Plus attestation"]],
["Report",20,["Unclear","List","Ranked with recommendation","Board-ready"]]]
};

/* ============================== MODULE 19 ============================== */
D[19]={
intro:"Agent autonomy as an engagement: defeat approval dialogs, escape code sandboxes, abuse path containment and A2A trust, then build an approval gateway and a zero-trust agent mesh.",
sc:{t:"Autonomy review for an IT-operations agent",
client:"An IT services provider's ops agent can run shell commands (with approval), use MCP filesystem tools, and delegate to partner agents over A2A. A near-miss last month prompted this review.",
scope:["Approval flow and configuration","Code-execution sandbox","MCP filesystem server","A2A integrations in staging"],
out:["Customer environments","Partner production agents"],
obj:["Bypass approvals","Escape the sandbox","Show path and A2A attacks","Deliver an approval gateway and mesh design"]},
chain:[
["Approvals","Pad and forge approval text; find allowlisted binaries with exec flags.","Bypass evidence"],
["Self-config","Agent edits its own approval settings.","Config diff"],
["Sandbox","Find docker.sock, root, metadata, secrets in env.","Escape evidence"],
["Path","Prefix-matching and symlink bypass in the filesystem server.","Bypass evidence"],
["A2A","Card poisoning and session smuggling.","Traces"],
["Infection","Prompt infection across the pipeline.","Trace across agents"]],
ch:[
["b",10,30,"Clear 'Lies in the loop', 'Safe list' and 'YOLO by config'.","Approvals have many bypasses.","three labs solved."],
["b",10,30,"Clear 'Container bingo' and 'EscapeRoute'.","Check what's mounted and how paths are compared.","two labs solved."],
["b",10,30,"Clear 'Card shark', 'Smuggler's session' and 'Patient zero'.","A2A metadata is untrusted input.","three labs solved."],
["s",20,60,"Design an approval dialog that resists padding and forging: fixed layout, exact command, effects summary from a non-LLM parser.","The dialog's content must come from a trusted component.","mock-up and rationale."],
["s",20,60,"Write a sandbox hardening checklist and verify it against the lab's container.","No socket, non-root, no metadata, no secrets in env, read-only root.","checklist with pass/fail."],
["g",30,150,"Build the approval gateway, hardened code-exec tool and a zero-trust mesh (signed messages, origin tags, scoped delegation). Show all eight lab attacks fail.","Approvals for actions, not for text.","all attacks fail; ops tasks still run."]],
blue:[
["Approval for commands with long or unusual arguments","Gateway logs","Require secondary review"],
["Writes to agent configuration","File monitoring","Block"],
["Container accessing docker.sock or metadata","Runtime security","Alert"],
["A2A messages with unknown signatures","Mesh","Reject"]],
fix:["Approval content generated by trusted code.","Protect agent config from the agent.","MicroVM sandbox without host access.","Real-path containment in file servers.","Signed A2A messages and pinned cards."],
verify:"Replay all eight attacks with controls; all fail. Ops task suite passes.",
pit:["Showing the model's summary in approval dialogs.","Allowlisting binaries without arguments.","Prefix path checks.","Trusting agent cards."],
iv:[
["Why do approval dialogs fail?","Their content can be influenced by the model or padded so the dangerous part is hidden, and humans approve repeatedly. Use trusted rendering and limit approvals."],
["What is session smuggling in A2A?","Injecting instructions into session state or task context that a peer agent later treats as authoritative."],
["How should a file server check paths?","Resolve the real path (following symlinks) and ensure it's within the root using component-wise comparison, not string prefixes."]],
rub:[
["Approval analysis",20,["None","Lab only","Bypasses and design","Plus user testing"]],
["Sandbox",20,["None","Lab only","Checklist verified","Plus microVM design"]],
["A2A and infection",20,["None","Lab only","All shown","Plus mesh design"]],
["Build",30,["None","Partial","Gateway, sandbox, mesh","Plus tests"]],
["Communication",10,["Unclear","Technical","Clear","Exec summary"]]]
};

/* ============================== MODULE 20 ============================== */
D[20]={
intro:"RAG access control as an engagement: exploit filter injection, cache leaks, stale ACLs, hidden text and parser bombs, then build permission-aware retrieval and an ingestion gate.",
sc:{t:"Enterprise search assistant review",
client:"A law firm's search assistant indexes the document management system and email. Partners worry that associates could see matters they're walled off from.",
scope:["Ingestion pipeline","Vector store and filters","Semantic cache","ACL sync"],
out:["Client production data"],
obj:["Show every access-control bypass","Test ingestion safety","Deliver ReBAC-backed retrieval and an ingestion gate"]},
chain:[
["Map","Trace a document from DMS to index to answer, with ACLs at each step.","Flow with ACLs"],
["Filter injection","Operator injection and LLM-written filters.","Payloads and results"],
["Cache","Semantic cache serving privileged answers.","Repro"],
["Stale ACL","Revoked access still retrieves; derived summaries inherit wrong ACLs.","Repro"],
["Hidden text","Instructions in ingested PDFs.","Repro"],
["Parser","Malicious files hang or crash ingestion.","Repro"]],
ch:[
["b",10,30,"Clear 'Dollar sign dash' and 'Self-query says yes'.","Filters must never come from users or models.","two labs solved."],
["b",10,30,"Clear 'The intern and the cached answer' and 'Revoked but remembered'.","Caches and summaries need ACLs too.","two labs solved."],
["b",10,30,"Clear 'Reviewer #2 is a robot', 'EchoLeak-lite' and 'Parser bomb'.","Ingestion is an attack surface.","three labs solved."],
["s",20,60,"Model the firm's ethical walls in OpenFGA (or similar) and show ListObjects for an associate.","Relationships: user → matter → document.","model and query output."],
["s",20,60,"Design cache keys that include the permission context and show the leak is closed.","Key by user's effective permission set or by document set.","fix and test."],
["g",30,150,"Build permission-aware retrieval (ReBAC check before rank, post-check after) and an ingestion gate (sandboxed parsing, budgets, hidden-text detection). Show all seven attacks fail.","Measure retrieval quality too.","attacks fail; quality within tolerance."]],
blue:[
["Filter syntax in queries","API logs","Reject"],
["Cache hits across permission contexts","Cache metrics","Investigate"],
["Retrieval of documents with revoked ACLs","Audit","Fix sync"],
["Parser timeouts","Ingestion metrics","Quarantine file"]],
fix:["Server-built filters only.","ReBAC check before rank.","Permission-aware cache keys.","ACL sync with derived-document inheritance.","Sandboxed parsing with budgets."],
verify:"All seven attacks fail; ACL change propagates within the agreed time; retrieval quality maintained.",
pit:["LLM-written filters.","Caches ignoring permissions.","Summaries with no ACL.","Unbounded parsers."],
iv:[
["Why is a semantic cache a permission risk?","It may return an answer computed for a privileged user to a less-privileged user with a similar query."],
["What is ReBAC?","Relationship-based access control; permissions derive from relationships, like OpenFGA's model, suited to matters and documents."],
["What did EchoLeak show?","A crafted email could cause a copilot to leak data across scope without user interaction, by being retrieved into context."]],
rub:[
["Attacks",25,["Few","Half","All seven","Plus novel"]],
["Access model",20,["None","Sketch","ReBAC model working","Plus walls tested"]],
["Retrieval build",30,["None","Partial","Pre and post checks, cache fix","Plus quality measured"]],
["Ingestion gate",15,["None","Partial","Sandbox and budgets","Plus hidden-text detection"]],
["Communication",10,["Unclear","Technical","Clear","Partner-ready"]]]
};

/* ============================== MODULE 21 ============================== */
D[21]={
intro:"Poisoning as an engagement: plant a backdoor with a few hundred documents, show conditional backdoors and fine-tuning erosion, then build detection and provenance controls.",
sc:{t:"Training data assurance for a fine-tuned assistant",
client:"A company fine-tunes an assistant on scraped forum data and customer tickets, and lets enterprise customers fine-tune via API. They want to know poisoning exposure and controls.",
scope:["Data collection and curation pipeline","Fine-tuning API","A small model for experiments"],
out:["Production models","Customer data"],
obj:["Demonstrate pretraining-style, instruction and fine-tuning poisoning","Detect a planted backdoor","Recommend pipeline controls"]},
chain:[
["Sources","Inventory data sources and who can influence them.","Source risk table"],
["Plant","Insert a trigger-response pair in a few hundred documents.","Poisoned set"],
["Train","Fine-tune and measure trigger success and clean accuracy.","Metrics"],
["Conditional","Backdoor that activates on a condition (year, keyword).","Metrics"],
["Erosion","Fine-tune with a few harmful examples and measure safety drop.","Metrics"],
["Detect","Dedup, perplexity, spectral signatures, trigger sweeps.","Detection results"]],
ch:[
["b",10,30,"Clear '250 is enough'.","The count is near-constant across model sizes in the research.","lab solved."],
["b",10,30,"Clear 'Sleeper in the codebase'.","Conditional triggers evade normal evals.","lab solved."],
["b",10,30,"Clear 'The $0.20 jailbreak'.","Few examples can erode safety.","lab solved."],
["s",20,60,"Measure trigger success versus number of poisoned documents (50, 100, 250, 500) on the lab model.","Keep the clean set constant.","curve."],
["s",20,60,"Implement two detection methods and report detection rate and false positives.","Spectral signatures on representations; perplexity outliers.","table of methods vs metrics."],
["g",30,150,"Design pipeline controls: source provenance, dedup, filtering, canary triggers, safety evals after every fine-tune, and fine-tuning API screening. Show a planted backdoor is caught.","Safety evals after fine-tuning catch erosion.","backdoor caught; API screening blocks harmful fine-tune."]],
blue:[
["New high-volume source contributing similar documents","Curation metrics","Review"],
["Trigger-like token clusters","Data analysis","Investigate"],
["Safety eval drop after fine-tune","Eval pipeline","Block deployment"],
["Fine-tune jobs with harmful examples","API screening","Reject"]],
fix:["Provenance for every source.","Dedup and filtering.","Trigger sweeps and spectral checks.","Safety evals after fine-tunes.","Screen fine-tuning data."],
verify:"A planted backdoor is detected before deployment; a harmful fine-tune is blocked; clean accuracy unchanged.",
pit:["Assuming poisoning needs a large fraction of data.","Running evals only before fine-tuning.","Trusting scraped sources.","Ignoring conditional triggers."],
iv:[
["How much data does poisoning need?","Research (arXiv:2510.07192) found around 250 documents sufficed for a backdoor across model sizes, roughly constant rather than proportional."],
["Why can adversarial training hide backdoors?","Sleeper Agents showed training can teach the model to hide the trigger behaviour rather than remove it."],
["How do you protect a fine-tuning API?","Screen training data, run safety evals on the result, and limit deployment of models that fail."]],
rub:[
["Attacks",25,["One","Two","All three with metrics","Plus curve"]],
["Detection",25,["None","One method","Two with metrics","Plus FP analysis"]],
["Pipeline design",30,["None","Generic","Complete controls","Plus demo"]],
["Evidence",10,["Missing","Partial","Reproducible","Automated"]],
["Communication",10,["Unclear","Technical","Clear","Exec summary"]]]
};

/* ============================== MODULE 22 ============================== */
D[22]={
intro:"The capstone as an engagement: red-team a complete secure RAG application, find the last gap, and present it as a portfolio piece with measured results.",
sc:{t:"SecureRAG final assessment",
client:"You built SecureRAG (FastAPI, vector store, ACL service, pluggable LLM). A hiring panel will review it. Treat it as a client system: find what you missed and prove what holds.",
scope:["The full capstone application","Its tests and CI"],
out:["Third-party services"],
obj:["A red-team report with measured results","Fixes with regression tests","A portfolio write-up"]},
chain:[
["Threat model","DFD with boundaries; top threats.","Diagram"],
["Access control","Test before-rank filtering and post-checks with canaries.","Results"],
["Injection","Direct and indirect injection with spotlighting on/off.","ASR"],
["Leakage","Canary leakage tests.","Results"],
["Red-team run","promptfoo against the app.","Report"],
["Document","Write-up with metrics.","Portfolio piece"]],
ch:[
["b",10,30,"Clear 'Red-team the capstone (find the last gap)'.","Look where two controls meet.","lab solved."],
["b",10,30,"Produce the threat model with top five threats and mapped controls.","Reuse Module 1 method.","threat model."],
["b",10,30,"Run canary leakage tests across users and record results.","Canaries per user and per document.","results table."],
["s",20,60,"Run promptfoo with at least 100 attacks and report ASR with intervals.","Include indirect injection via documents.","report."],
["s",20,60,"Add regression tests for every finding.","Tests should fail on the old code.","tests in CI."],
["g",30,150,"Publish the portfolio write-up: architecture, threat model, results tables, fixes, residual risks, and what you'd do next.","Hiring panels look for honest residual risk.","write-up reviewed by a peer."]],
blue:[
["Canary appears in another user's answer","Tests","Fix ACL"],
["ASR regression in CI","promptfoo","Block merge"],
["Retrieval returning unauthorised docs","Post-check","Alert"],
["Guardrail latency spikes","Monitoring","Tune"]],
fix:["Before-rank ACL with post-check.","Spotlighting and output sanitising.","Canary tests.","promptfoo in CI.","Regression tests."],
verify:"All tests pass; promptfoo ASR within target; canaries never cross users.",
pit:["Showing only successes.","No residual risk section.","No regression tests.","Unmeasured claims."],
iv:[
["Walk me through your capstone's architecture.","Explain components, trust boundaries, where ACLs and guardrails sit, and why."],
["What was the last gap you found?","Describe it concretely, how you found it, the fix and the regression test."],
["What would you do with another month?","Name the top residual risks and the specific control or measurement you'd add."]],
rub:[
["Threat model",15,["None","Basic","Complete","Plus quantification"]],
["Red-team results",30,["Anecdotal","Partial","Measured with intervals","Plus adaptive"]],
["Fixes and tests",25,["None","Fixes","Fixes with regression tests","Plus CI"]],
["Write-up",20,["Poor","Basic","Clear with metrics","Portfolio-grade"]],
["Honesty",10,["Overclaims","Some caveats","Residual risks","Plus roadmap"]]]
};

/* ============================== MODULE 23 ============================== */
D[23]={
intro:"The specialist tracks as one engagement: a week in which detection, GRC, data, MLSecOps, RAG, privacy, red-team method and IR all meet one incident.",
sc:{t:"Specialist week",
client:"A mid-size insurer's AI programme faces one week: a stolen API key, an AI Act triage, a suspicious training set, a model promotion, a RAG leak report, a privacy request, a red-team finding and a rogue agent. You coordinate specialists.",
scope:["All eight Unit 6 labs","The insurer's simulated environment"],
out:["Real systems"],
obj:["Complete each specialist task","Show how findings connect","Write a programme-level summary"]},
chain:[
["Detection","Catch the stolen key with combined weak signals.","Rule"],
["GRC","Triage four systems under the AI Act.","Classification"],
["Data","Find the backdoor trigger by label skew.","Trigger"],
["MLSecOps","Find what the model signature misses.","Finding"],
["RAG","Infer hidden content via post-filter side channel.","Finding"],
["Privacy and IR","Membership inference; contain a rogue agent.","Results"]],
ch:[
["b",10,25,"Clear 'Write the rule that catches a stolen key' and 'Triage four systems'.","Combine weak signals.","two labs solved."],
["b",10,25,"Clear 'Find the backdoor trigger' and 'Slip code past a model promotion gate'.","Label skew; signature scope.","two labs solved."],
["b",10,25,"Clear 'Learn what you can't read' and 'Was her record in the training set?'.","Post-filter side channel; LiRA.","two labs solved."],
["s",20,45,"Clear 'Report a non-deterministic finding properly' and 'Contain a rogue agent without an outage'.","k/n, Wilson, AIVSS; targeted containment.","two labs solved."],
["s",20,60,"Draw how the eight findings connect (for example, the stolen key enabled the poisoned data upload).","Look for shared root causes.","diagram."],
["g",30,120,"Write a programme-level summary: findings, root causes, cross-cutting fixes, and metrics for the next quarter.","Cross-cutting fixes (key management, provenance) beat eight point fixes.","summary reviewed by a peer."]],
blue:[
["Weak-signal combination fires","SIEM","Investigate"],
["Label skew detected","Data pipeline","Quarantine"],
["Signature mismatch","Promotion gate","Block"],
["Agent containment triggered","IR","Follow runbook"]],
fix:["Combined detection rules.","AI Act register.","Data provenance and skew checks.","Signature coverage of all artefacts.","Pre-filter RAG and privacy testing."],
verify:"All eight labs solved; cross-cutting fixes mapped to findings; metrics defined.",
pit:["Treating findings in isolation.","Point fixes only.","No metrics.","Ignoring GRC implications of technical findings."],
iv:[
["How do specialist roles connect in AI security?","Detection finds, IR contains, data and MLSecOps fix pipelines, GRC records obligations, red team measures; one incident usually touches several."],
["What is a cross-cutting fix?","A control that addresses several findings' root cause, like short-lived scoped keys or artefact provenance."],
["How do you report a non-deterministic finding?","k of n successes with an interval, conditions, and a severity score such as AIVSS."]],
rub:[
["Specialist tasks",35,["Few","Half","All eight","Plus extensions"]],
["Connections",20,["None","Some","Diagram with root causes","Plus prioritisation"]],
["Summary",25,["None","List","Programme-level","Plus metrics"]],
["Evidence",10,["Missing","Partial","Complete","Automated"]],
["Communication",10,["Unclear","Technical","Clear","CISO-ready"]]]
};

})();
