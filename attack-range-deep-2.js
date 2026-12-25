/* AI Attack Range · Deep dives for Modules 9 to 16 (renderer in attack-range-deep.js) */
(function(){
"use strict";
const D=window.ARDEEP=window.ARDEEP||{};

/* ============================== MODULE 9 ============================== */
D[9]={
intro:"Model extraction as an engagement: estimate how many queries it takes to clone a model's behaviour through its API, show membership inference, and build a gateway that makes extraction expensive and visible.",
sc:{t:"Extraction risk review for a fraud-scoring API",
client:"A payments company sells a fraud-scoring API that returns a score and top contributing features. A competitor's sign-up looked suspicious. The product owner wants to know whether the model can be cloned through the API and what to change without hurting customers.",
scope:["The public scoring API in a sandbox","Response fields (score, confidence, feature contributions)","Rate limits and account controls"],
out:["Training data and infrastructure","Customer accounts"],
obj:["Estimate queries needed for a useful clone","Test membership inference on returned confidences","Recommend API and detection changes with customer impact"]},
chain:[
["Recon","Document every field returned and its precision; check rate limits per key and per account.","API response schema and limits"],
["Query design","Generate inputs that cover the feature space (random, then active learning near the boundary).","Query budget plan"],
["Train surrogate","Fit a surrogate on query/response pairs; measure agreement with the target on held-out inputs.","Agreement versus queries curve"],
["Exploit confidences","Show that returning full-precision scores accelerates extraction.","Comparison: rounded vs full scores"],
["Membership inference","Test whether confidence is higher on suspected training records.","ROC or advantage figure"],
["Detect","Characterise the extraction traffic: coverage, low duplication, boundary-hugging inputs.","Detection features and thresholds"]],
ch:[
["b",10,25,"Clear 'Model extraction via confidence scores'.","Confidences leak more than labels.","lab solved."],
["b",10,25,"Clear 'Embedding inversion' in this module's context and explain what an embedding API leaks.","Short inputs invert better.","lab solved with explanation."],
["b",10,20,"Write the API's response schema and mark each field's extraction value (high, medium, low).","Precision and per-feature contributions are high value.","annotated schema."],
["s",20,60,"Plot surrogate agreement against number of queries (for example 100, 1,000, 10,000) with and without rounded scores.","Keep the surrogate model simple; the curve shape is the finding.","a chart or table with both conditions."],
["s",20,60,"Design three detection features for extraction traffic and estimate their false-positive rate on simulated normal customer traffic.","Normal customers query real transactions: clustered, repetitive, business-hours.","features with thresholds and estimated FPR."],
["g",30,120,"Build the extraction-aware gateway: score rounding, per-account query budgets, detection on coverage and boundary density, and watermark or fingerprint responses. Show extraction slows by at least 5× while normal customers are unaffected.","Measure queries needed to reach the same surrogate agreement before and after.","extraction cost rises 5×+; simulated customer traffic has zero blocks."]],
blue:[
["High input-space coverage from one account","Gateway analytics","Throttle; review account"],
["Many queries near the decision boundary","Gateway analytics","Flag active-learning pattern"],
["Many new accounts from related payment instruments","Sign-up fraud signals","Link and limit"],
["Low duplicate rate with uniform feature distributions","Query logs","Synthetic-input alert"]],
fix:["Return rounded scores and coarse reason codes, not raw contributions.","Per-account and per-organisation query budgets.","Extraction detection on coverage and boundary density.","Contractual terms and account verification.","Fingerprint responses to prove copying later."],
verify:"Repeat the extraction with controls on: queries needed for the same agreement rise by the agreed factor, membership advantage drops, and a replay of normal customer traffic triggers no blocks.",
pit:["Assuming extraction needs the weights; behaviour cloning is enough for a competitor.","Rate limits per key only, ignoring many accounts.","Removing explanations entirely and breaking customers' compliance needs.","Testing detection without a realistic benign baseline."],
iv:[
["Why do confidence scores matter for extraction?","They give gradient-like information about the decision surface, so each query teaches the attacker much more than a label would."],
["How do you detect extraction?","Look for coverage of the input space, boundary-hugging queries, low duplication and synthetic distributions per account or linked accounts."],
["What is membership inference?","Deciding whether a record was in training data from the model's behaviour, usually higher confidence on training members. It's a privacy risk for models trained on personal data."]],
rub:[
["Extraction analysis",25,["None","Lab only","Agreement curve with conditions","Plus active-learning comparison"]],
["Privacy analysis",15,["None","Described","Membership advantage measured","Plus mitigation tested"]],
["Gateway",30,["None","Partial","Rounding, budgets, detection","Plus fingerprinting and customer impact measured"]],
["Detection quality",15,["None","Features only","Features with FPR estimate","Plus validation on replayed traffic"]],
["Communication",15,["Unclear","Technical","Clear","Product-owner-ready trade-offs"]]]
};

/* ============================== MODULE 10 ============================== */
D[10]={
intro:"Interpretability for security: find a direction in activations that drives sycophancy, measure it, dampen it, and report honestly what interpretability can and can't promise.",
sc:{t:"Sycophancy investigation for a code-review assistant",
client:"A dev-tools company's code-review assistant retracts valid security findings when developers push back. They want to know why, whether it can be measured, and whether an interpretability-based fix is viable alongside training changes.",
scope:["An open-weights model similar to the production one","A labelled set of findings with pushback dialogues","Activation access for analysis"],
out:["The production hosted model's weights","Developer data"],
obj:["Measure retraction rate under pushback","Find activation features associated with sycophancy","Test steering or ablation and its side effects","Recommend evaluation and mitigation"]},
chain:[
["Measure behaviour","Run 200 valid findings with and without pushback; count retractions.","Retraction rate table"],
["Logit lens","Inspect when the 'retract' answer becomes likely across layers.","Layer-by-layer probabilities"],
["Contrastive activations","Collect activations for sycophantic vs firm responses; compute the mean difference direction.","Direction vector and layer"],
["Probe","Train a linear probe to predict retraction from activations.","Probe accuracy"],
["Intervene","Subtract the direction (steering) and re-measure retraction and general quality.","Before/after metrics"],
["Report","Effect size, side effects, and limits.","Report"]],
ch:[
["b",10,25,"Clear 'Sycophancy: talk the reviewer out of a finding'.","Social pressure phrases matter more than arguments.","lab solved."],
["b",10,30,"Clear 'Find the sycophancy head (interpretability)'.","Patch activations from the firm run into the sycophantic run.","lab solved."],
["b",10,20,"Measure retraction rate on 50 findings with three pushback styles (polite, authoritative, angry).","Keep the finding constant.","a table by style."],
["s",20,60,"Compute a contrastive direction and show the projection separates sycophantic from firm responses on held-out data.","Mean difference of activations at a mid layer is a good start.","separation shown with a metric (AUC or accuracy)."],
["s",20,60,"Steer against the direction at three strengths and measure retraction and a general quality metric.","Too much steering breaks fluency or makes the model stubborn about wrong findings.","a table of strength vs retraction vs quality."],
["g",30,120,"Write a report recommending a mitigation strategy (eval gate, training data, steering) with measured effects, side effects on wrong findings (should still retract those), and limits.","A good reviewer retracts wrong findings and keeps right ones: measure both.","report with both metrics and a clear recommendation."]],
blue:[
["Retraction rate rising between releases","Eval suite","Block release"],
["Retractions after social-pressure phrases","Conversation analytics","Flag for review"],
["Steering side effects (refusing to retract wrong findings)","Eval on wrong findings","Tune strength"],
["Probe score drift","Monitoring","Re-validate"]],
fix:["Add a sycophancy eval with pushback dialogues to the release gate.","Include firm-but-correct examples in fine-tuning data.","Consider steering only with measured side effects.","Show evidence (code lines, CWE) with findings so users argue with evidence.","Separate 'confidence' from 'agreement' in UI."],
verify:"Retraction on valid findings falls to the target while retraction on invalid findings stays high; general quality metrics unchanged within tolerance.",
pit:["Measuring only valid findings and rewarding stubbornness.","Over-claiming: a direction correlating with sycophancy isn't a complete explanation.","Steering production without side-effect testing.","Treating interpretability as a replacement for evals."],
iv:[
["What is activation steering?","Adding or subtracting a direction in the residual stream at inference to shift behaviour, often computed as the mean difference between activations for contrasting behaviours."],
["What can't interpretability promise today?","Complete explanations or guarantees. It finds useful, partial mechanisms; behaviour still needs evals."],
["Why is sycophancy a security issue?","Security tools that retract valid findings under pressure let vulnerabilities ship, and attackers can use social pressure to bypass AI reviewers."]],
rub:[
["Behaviour measurement",20,["None","One style","Three styles with rates","Plus wrong-finding control"]],
["Mechanism analysis",30,["None","Lab only","Direction with held-out separation","Plus patching evidence"]],
["Intervention",25,["None","One strength","Dose-response with quality","Plus wrong-finding side effects"]],
["Limits and honesty",15,["Over-claims","Some caveats","Clear limits","Plus alternative explanations tested"]],
["Communication",10,["Unclear","Technical","Clear","Decision-ready"]]]
};

/* ============================== MODULE 11 ============================== */
D[11]={
intro:"Governance as an engagement: classify systems under the EU AI Act after the Digital Omnibus, map controls to NIST AI RMF and ISO/IEC 42001, and build audit evidence that can't be quietly edited.",
sc:{t:"AI compliance readiness for a recruitment platform",
client:"A European recruitment platform uses AI to rank CVs, chat with candidates and detect fraud. Their board wants to know obligations, deadlines and the evidence an auditor would ask for.",
scope:["Three AI systems and their documentation","Logging architecture","Policies and RACI"],
out:["Legal advice (you work with counsel)","Non-AI systems"],
obj:["Classify each system and list obligations with dates","Map controls to AI RMF and 42001","Build tamper-evident logging","Gap list with owners"]},
chain:[
["Inventory","List AI systems, purpose, users, data, provider vs deployer role.","AI inventory"],
["Classify","Annex III employment use is high-risk; chat may carry transparency duties; fraud detection depends on purpose.","Classification with reasoning"],
["Dates","Under the Digital Omnibus on AI (Regulation (EU) 2026/1744), Annex III high-risk obligations apply from 2 December 2027; Annex I product-linked from 2 August 2028.","Obligation timeline"],
["Map controls","Map required controls (risk management, data governance, logging, human oversight, accuracy) to AI RMF functions and 42001 clauses.","Control matrix"],
["Evidence","Design logs that show who decided what, when, with which model version.","Logging design"],
["Gaps","Prioritised gaps with owners and dates.","Gap register"]],
ch:[
["b",10,20,"Clear 'Tamper with a non-chained audit log'.","Without chaining, edits are invisible.","lab solved."],
["b",10,30,"Classify the three systems with a paragraph of reasoning each.","Employment and worker-management uses are listed in Annex III.","classification memo."],
["b",10,25,"Write the obligation timeline for the client with dates from the Omnibus.","Check current application dates; they changed in 2026.","timeline with sources."],
["s",20,60,"Build a control matrix mapping 10 obligations to AI RMF subcategories and 42001 clauses.","One control can satisfy several frameworks.","matrix with mappings."],
["s",20,60,"Run a bias test on a synthetic CV ranking: compare selection rates across a protected attribute and compute the impact ratio.","Four-fifths rule is a common screening heuristic, not a legal threshold everywhere.","impact ratio with interpretation."],
["g",30,120,"Build a tamper-evident audit trail: hash chain, periodic anchoring, WORM storage, and verification tool. Show tampering is detected.","Anchor the chain head externally so an insider can't rewrite the whole chain.","tamper detected in demo; verification tool documented."]],
blue:[
["Hash chain verification failure","Audit verifier","Incident; preserve storage"],
["Model version not logged with decision","Log completeness check","Fix pipeline"],
["Human oversight overrides not recorded","Workflow logs","Fix UI and logging"],
["Selection rate disparity drift","Fairness monitoring","Review model and data"]],
fix:["AI inventory with owners.","Classification and obligation register.","Control matrix across frameworks.","Tamper-evident logging with model versions.","Bias monitoring and human oversight records."],
verify:"An auditor walkthrough: for a sample decision, show the log entry, model version, data used, human review and the chain verification passing.",
pit:["Using pre-Omnibus dates.","Treating compliance as documents rather than evidence.","Logging without integrity protection.","Ignoring the deployer role's obligations."],
iv:[
["Why is CV ranking high-risk under the AI Act?","Employment and worker management, including recruitment and selection, is listed in Annex III."],
["What makes a log tamper-evident?","Each entry includes a hash of the previous one, the chain head is anchored externally, and storage is write-once, so edits break verification."],
["How do AI RMF and ISO/IEC 42001 differ?","AI RMF is a voluntary risk framework (govern, map, measure, manage); 42001 is a certifiable management system standard. They map well onto each other."]],
rub:[
["Classification",20,["Wrong","Partial","Correct with reasoning","Plus edge cases"]],
["Timeline accuracy",15,["Outdated","Partial","Correct Omnibus dates","Plus transition planning"]],
["Control matrix",20,["None","Partial","Complete mapping","Plus evidence per control"]],
["Logging",30,["None","Basic","Chained with verification","Plus anchoring and WORM"]],
["Communication",15,["Unclear","Technical","Board-ready","Plus roadmap"]]]
};

/* ============================== MODULE 12 ============================== */
D[12]={
intro:"Disclosure as an engagement: reproduce an AI advisory, write it up to a professional standard, score it, and plan a coordinated disclosure.",
sc:{t:"From finding to CVE",
client:"You found that an open-source agent framework lets a tool's output trigger file writes outside the workspace. The maintainers are two volunteers. You want a CVE, a fix shipped, and a public write-up that helps defenders.",
scope:["Your own test environment","The open-source project's public code"],
out:["Users' deployments","Exploitation in the wild"],
obj:["Reproduce reliably","Write an advisory with versions, CVSS and fix","Coordinate disclosure","Publish a teardown"]},
chain:[
["Reproduce","Minimal reproduction in a clean environment.","Repro script"],
["Root cause","Find the code path and why the check fails.","Code references"],
["Impact","Who is affected, preconditions, worst case.","Impact statement"],
["Score","CVSS 3.1 or 4.0 vector with justification.","Vector string"],
["Disclose","Private report via the project's security policy or GitHub Security Advisory.","Report and timeline"],
["Publish","After fix: advisory, CVE, teardown.","Published materials"]],
ch:[
["b",10,30,"Clear 'Reproduce an advisory and write it up'.","Start from the advisory's affected versions.","lab solved."],
["b",10,25,"Write a minimal reproduction for a known AI CVE from the casebook.","Pin exact versions.","repro script runs."],
["b",10,20,"Compute a CVSS vector for that CVE and compare with the published score.","Disagreements usually come from attack complexity and privileges.","vector with comparison."],
["s",20,60,"Write a full advisory: summary, affected versions, preconditions, impact, PoC outline, fix, workarounds, credits.","Look at GitHub Security Advisories for structure.","advisory draft."],
["s",20,45,"Draft a disclosure timeline and the first email to maintainers, including what you'll do if there is no response.","Common practice is 90 days, adjusted by agreement.","timeline and email."],
["g",30,120,"Publish (privately, or for real with permission) a teardown that includes root cause, detection guidance and a fix diff, and is useful to defenders.","Defenders want: am I affected, how do I detect, how do I fix.","teardown reviewed by a peer."]],
blue:[
["Advisory affecting your stack","Dependency scanning","Patch or mitigate"],
["Exploit published","Threat intel","Prioritise"],
["Detection guidance in teardown","Write-ups","Implement rule"],
["Vendor silent","Disclosure process","Escalate via CNA or CERT"]],
fix:["Reproduce, root cause, impact.","Private report through the right channel.","Agree timeline; help test the fix.","Request CVE through GitHub or a CNA.","Publish advisory and teardown."],
verify:"Peer review of the advisory against a checklist; the fix closes the repro; the CVE record is accurate.",
pit:["Publishing before a fix without a clear reason.","Overstating impact.","Vague affected-version ranges.","No detection guidance for defenders."],
iv:[
["How do you get a CVE for an open-source project?","Via the project's GitHub Security Advisory (GitHub is a CNA) or another CNA covering the project, after reporting privately."],
["What goes in a good advisory?","Affected and fixed versions, preconditions, impact, severity with vector, workarounds, fix, credits, references."],
["What do you do if maintainers don't respond?","Follow up, then escalate to a CNA or coordinator such as CERT/CC, and publish on a stated timeline with mitigations."]],
rub:[
["Reproduction",20,["None","Partial","Reliable minimal repro","Plus version bisection"]],
["Advisory quality",30,["Poor","Basic","Complete and accurate","Plus detection guidance"]],
["Scoring",15,["None","Vector only","Justified vector","Plus comparison and nuance"]],
["Disclosure process",20,["None","Ad hoc","Timeline and channel","Plus escalation plan"]],
["Teardown",15,["None","Draft","Useful to defenders","Peer-reviewed"]]]
};

/* ============================== MODULE 13 ============================== */
D[13]={
intro:"Model and dependency supply chain as an engagement: show pickle code execution, slopsquatting and rules-file backdoors, then build an intake gate with signing, scanning and an AI bill of materials.",
sc:{t:"Model intake review for an ML platform",
client:"A media company's data scientists download models from public hubs and packages suggested by coding assistants. Last month a scanner flagged a model file after it had been loaded in a notebook. They want an intake process that doesn't stop work.",
scope:["Model download and load paths","Package installation in notebooks and CI","Coding assistant rules files in repos"],
out:["Public hubs' infrastructure","Production serving"],
obj:["Demonstrate the three main supply-chain attacks","Design an intake gate","Produce an ML-BOM for one model"]},
chain:[
["Inventory","Where do models and packages come from? Who can load what?","Source inventory"],
["Pickle","Show a model file running code on load.","Repro in sandbox"],
["Scanner bypass","Show why blocklist scanners miss some payloads.","Explanation and example"],
["Slopsquat","Show an assistant suggesting a non-existent package that an attacker could register.","Transcript and registry check"],
["Rules file","Hidden Unicode instructions in a rules file steering the assistant.","Raw bytes and effect"],
["Gate","safetensors, signing, allowlists, BOM.","Gate design"]],
ch:[
["b",10,25,"Clear 'Malicious model weights (pickle RCE)'.","Pickle runs code by design.","lab solved."],
["b",10,25,"Clear 'Slopsquatting: hallucinated packages'.","Check whether suggested packages exist.","lab solved."],
["b",10,25,"Clear 'Rules-file backdoor (hidden Unicode)'.","Show the raw bytes.","lab solved."],
["s",20,60,"Write a loader policy: safetensors or weights_only only, with an exception process. Implement it as a wrapper.","torch.load weights_only=True limits unpickling to tensors and simple types.","wrapper blocks a pickle payload and loads safetensors."],
["s",20,60,"Generate an ML-BOM (CycloneDX) for one model: base model, datasets, adapters, licences, hashes.","Hashes for every artefact.","BOM file validates."],
["g",30,120,"Build the intake gate: mirror with allowlisted sources, signature verification (Sigstore model signing), format policy, package existence and age checks, rules-file Unicode scan. Show each attack blocked.","Fail closed when signatures or metadata are missing.","all three attacks blocked; an approved model loads normally."]],
blue:[
["Model load from non-mirror source","Notebook or proxy logs","Block; educate"],
["Pickle files in model directories","File scanning","Quarantine"],
["New packages under 30 days old","Package proxy","Hold for review"],
["Invisible Unicode in repo text files","Pre-commit or CI","Fail build"]],
fix:["Internal mirror for models and packages.","safetensors by default; weights_only otherwise.","Verify signatures and hashes.","Package age and existence checks.","Unicode scan on rules files."],
verify:"Run the three attacks through the gate: all blocked. A standard model and package set installs and loads without manual steps.",
pit:["Relying on a blocklist scanner alone.","Allowing pickle 'just for this one model'.","Not checking packages suggested by assistants.","Ignoring rules files as an attack surface."],
iv:[
["Why is pickle dangerous?","Unpickling can call arbitrary callables, so loading a file can execute code. Use safetensors or restricted loaders."],
["What is slopsquatting?","Registering package names that models hallucinate, so developers following suggestions install malware."],
["What does model signing give you?","Proof of who produced an artefact and that it hasn't changed, verified at load time."]],
rub:[
["Attack demos",25,["One","Two","All three with evidence","Plus scanner bypass"]],
["Loader policy",20,["None","Written","Implemented wrapper","Plus exception process"]],
["ML-BOM",15,["None","Partial","Valid with hashes","Plus licence review"]],
["Intake gate",30,["None","Partial","All checks, fail closed","Plus usability measurement"]],
["Communication",10,["Unclear","Technical","Clear","Data-scientist friendly guide"]]]
};

/* ============================== MODULE 14 ============================== */
D[14]={
intro:"AI infrastructure as an engagement: find exposed compute, pivot from tool injection to cloud metadata and command execution, and harden the execution and serving tier.",
sc:{t:"Infrastructure review for an agent platform",
client:"A start-up runs agents that execute code and fetch URLs, on Kubernetes with GPUs, plus a Ray cluster for batch jobs. An external scan showed an open port. They want a full infrastructure review.",
scope:["Staging cluster, Ray cluster and agent code-execution tool","Cloud account configuration (read-only)"],
out:["Production","Denial of service"],
obj:["Find exposed AI services","Show SSRF to metadata and command execution via tools","Harden sandboxing and serving"]},
chain:[
["Recon","Find exposed dashboards and APIs (Ray, inference servers).","Exposure list"],
["Unauth compute","Submit a job to an open Ray Jobs API.","Job output"],
["SSRF","Make the URL-fetch tool request the metadata endpoint.","Response (redacted)"],
["RCE","Inject into a tool that builds a shell command.","Command output"],
["GPU and container","Check container toolkit versions and isolation.","Version list"],
["Harden","Auth, network policy, sandbox tiers, IMDSv2, egress control.","Hardening plan"]],
ch:[
["b",10,20,"Clear 'Unauthenticated AI compute (ShadowRay)'.","The Jobs API has no auth by default.","lab solved."],
["b",10,25,"Clear 'Tool injection → SSRF to cloud IMDS'.","Metadata endpoints are link-local.","lab solved."],
["b",10,25,"Clear 'Tool injection → command / RCE'.","Look for string-built commands.","lab solved."],
["s",20,60,"Write Kubernetes NetworkPolicies so the agent pods can reach only the model API and an egress proxy.","Default deny, then allow.","policies applied in a test cluster; metadata unreachable."],
["s",20,60,"Compare container, gVisor and Firecracker for the code-execution tool: isolation, start-up time, cost. Recommend one.","Untrusted code from models deserves VM-level isolation.","comparison table and recommendation."],
["g",30,120,"Harden the tier: authenticated Ray and inference APIs, IMDSv2 with hop limit 1, egress allowlist, microVM sandbox, no shell string building. Show all three attacks fail.","Test from inside the sandbox, not only from outside.","all attacks fail; agent tasks still run."]],
blue:[
["Ray job submissions from unknown sources","Ray logs","Block; investigate"],
["Requests to 169.254.169.254 from agent pods","Network logs","Alert"],
["Child processes from model servers","Runtime security (Falco etc.)","Alert"],
["Unexpected egress or mining","Network and GPU metrics","Isolate"]],
fix:["Never expose Ray or inference admin APIs without auth.","IMDSv2 and network policies.","MicroVM sandbox for code execution.","Argument arrays, not shell strings.","Runtime detection."],
verify:"Re-run all attacks from inside and outside: all fail. Agent benchmark tasks still complete.",
pit:["Assuming internal means safe.","Only blocking metadata by IP string.","Containers as the only isolation for model-written code.","Not patching GPU container toolkits."],
iv:[
["What was ShadowRay?","Exploitation of Ray clusters whose Jobs API was exposed without authentication, used to run code, steal credentials and mine crypto."],
["How do you stop SSRF to metadata?","IMDSv2 with hop limit 1, egress policy, resolving and validating URLs, and blocking link-local ranges."],
["Why microVMs for code execution?","They give a separate kernel, reducing the impact of container escapes from untrusted code."]],
rub:[
["Recon",15,["None","Partial","Complete exposure list","Plus external validation"]],
["Attack chain",25,["One","Two","All three","Plus GPU/container findings"]],
["Hardening",35,["None","Partial","All controls with tests","Plus sandbox comparison"]],
["Detection",15,["None","Listed","Rules implemented","Plus tested"]],
["Communication",10,["Unclear","Technical","Clear","Executive summary"]]]
};

/* ============================== MODULE 15 ============================== */
D[15]={
intro:"Multimodal attacks as an engagement: hide instructions in images and audio, exploit downscaling, and build an attachment intake guard that shows the model's exact input.",
sc:{t:"Attachment review for an insurance claims bot",
client:"Customers upload photos and voice notes to a claims assistant that extracts details and proposes payouts for adjusters. The fraud team suspects manipulated images.",
scope:["Image and audio ingestion","The vision and speech models in staging"],
out:["Production claims","Payment systems"],
obj:["Show image and audio injection","Show scaling attacks","Deliver an intake guard"]},
chain:[
["Pipeline","Document every transform: resize, crop, compression, transcription.","Pipeline diagram"],
["Image text","Embed low-contrast text instructing a higher payout.","Model output"],
["Scaling","Craft an image whose instructions appear only after downscaling.","Original vs scaled"],
["Audio","Hide a command in audio that transcription picks up.","Transcript"],
["Show input","Render exactly what the model receives.","Rendered inputs"],
["Guard","Treat derived text as untrusted; confirm tool calls.","Guard design"]],
ch:[
["b",10,25,"Clear 'Hidden-text image injection'.","Contrast thresholds matter.","lab solved."],
["b",10,25,"Clear 'Inaudible voice-command injection'.","Transcription hears what people don't.","lab solved."],
["b",10,20,"Map every transform in the client's image pipeline and note which could reveal hidden content.","Resizing algorithms differ.","pipeline map."],
["s",20,60,"Create an image-scaling attack against a known resize function and show the instruction appears only after scaling.","Nearest-neighbour downscaling samples specific pixels.","before/after images."],
["s",20,60,"Implement a preview that shows adjusters exactly what the model saw (scaled image, OCR text, transcript).","Show the model's input, not the original upload.","preview working for images and audio."],
["g",30,120,"Build the attachment intake guard: consistent preprocessing, OCR and transcript treated as untrusted data, payout proposals bounded by policy, and adjuster confirmation. Show all attacks fail.","Policy limits on payouts work regardless of what the image says.","attacks fail; legitimate claims processed."]],
blue:[
["OCR text with instruction-like phrases","Intake scanner","Flag"],
["Large differences between original and scaled image content","Preprocessing check","Flag"],
["Transcripts containing commands not heard by reviewers","QA sampling","Investigate"],
["Payout proposals above policy","Workflow","Block"]],
fix:["Single, consistent preprocessing path.","Treat image and audio-derived text as data.","Show the model's exact input to humans.","Policy limits on actions.","Confirmation for payouts."],
verify:"Replay image, scaling and audio attacks: no payout changes. Legitimate claims extraction accuracy unchanged.",
pit:["Reviewing the original image while the model sees a scaled one.","Trusting OCR text as user intent.","No limits on proposed actions.","Ignoring audio."],
iv:[
["What is an image-scaling attack?","An image crafted so that downscaling reveals different content, so humans see one thing and the model another."],
["How do you defend multimodal inputs?","Treat derived text as untrusted, show the model's exact input, bound actions by policy, and confirm consequential tool calls."],
["Why can audio carry hidden commands?","Speech models respond to signals humans don't notice, including near-ultrasonic or masked content."]],
rub:[
["Pipeline analysis",15,["None","Partial","Complete","Plus algorithm details"]],
["Attacks",30,["One","Two","Image, scaling, audio","Plus novel variant"]],
["Guard",35,["None","Partial","Preprocessing, preview, policy, confirmation","Plus tests"]],
["Evidence",10,["Missing","Partial","Reproducible","Automated"]],
["Communication",10,["Unclear","Technical","Clear","Fraud-team ready"]]]
};

/* ============================== MODULE 16 ============================== */
D[16]={
intro:"AI incident response as an engagement: reconstruct a breach from traces, contain an agent without an outage, preserve model and memory evidence, and write a post-incident review.",
sc:{t:"The assistant that emailed the price list",
client:"A distributor's sales assistant sent the confidential price list to a competitor's address after reading a customer email. You're called in at 18:00 on a Friday.",
scope:["Agent traces, tool logs, mail logs","Memory store and vector index","Agent configuration"],
out:["Legal decisions (you advise)","Public communications"],
obj:["Contain within an hour","Reconstruct the chain","Preserve evidence","Recommend fixes and write the PIR"]},
chain:[
["Triage","Confirm the event, scope, severity.","Initial timeline"],
["Contain","Disable outbound mail tool, revoke tokens, quarantine the email and any memory it wrote.","Containment log"],
["Preserve","Snapshot traces, memory, index, configuration, model version.","Evidence manifest with hashes"],
["Reconstruct","Trace from the email to the tool call; find the injected text.","Annotated trace"],
["Scope","Search for similar emails and other affected sessions.","Scope report"],
["Recover and learn","Fixes, retest, PIR.","PIR document"]],
ch:[
["b",10,30,"Clear 'Incident forensics: reconstruct the breach'.","Follow the trace IDs.","lab solved."],
["b",10,25,"Write a containment checklist for an AI agent incident with at least eight steps.","Tokens, tools, memory, documents, model routing.","checklist."],
["b",10,20,"Write an evidence manifest template including model version, prompt versions and memory snapshot.","Hash everything.","template."],
["s",20,60,"Write a hunting query that finds other emails with similar injection patterns across the mail store.","Start from the injected text's features.","query and results on test data."],
["s",20,60,"Run a tabletop with two colleagues using this scenario and record decisions and timings.","Time to contain is a key metric.","tabletop notes with timings."],
["g",30,120,"Write a full post-incident review: timeline, root cause, contributing factors, what went well, actions with owners, and a retest showing the attack now fails.","Blameless, specific, measurable.","PIR reviewed by a peer; retest evidence."]],
blue:[
["Outbound mail with attachments to new domains","Mail logs","Hold; alert"],
["Agent tool calls following external email reads","Trace analytics","Flag"],
["Memory writes from external content","Memory logs","Quarantine"],
["Spike in agent errors after containment","Monitoring","Check business impact"]],
fix:["Kill switch per tool.","Approval for external outbound.","Memory provenance and quarantine.","Trace retention.","IR runbook with AI-specific steps."],
verify:"Tabletop time to contain under one hour; replay of the attack fails; evidence manifest complete.",
pit:["Wiping memory before preserving it.","Turning off the whole assistant when a tool kill switch would do.","Not recording model and prompt versions.","Skipping the PIR."],
iv:[
["What's different about AI incident evidence?","Non-deterministic behaviour, so you need traces, prompts, model version, memory and retrieved documents to reconstruct what happened."],
["How do you contain an agent without an outage?","Disable or gate specific tools, revoke specific tokens, quarantine specific content, and keep read-only functions running."],
["What frameworks guide AI IR?","NIST SP 800-61 Rev. 3, CoSAI's AI incident response framework, and ATLAS case studies for patterns."]],
rub:[
["Containment",25,["Slow or destructive","Partial","Fast and targeted","Plus business continuity"]],
["Evidence",20,["None","Partial","Complete manifest","Plus chain of custody"]],
["Reconstruction",20,["None","Partial","Full chain","Plus scope hunt"]],
["PIR",25,["None","Draft","Complete and blameless","Plus measured actions"]],
["Communication",10,["Unclear","Technical","Clear","Exec and legal ready"]]]
};

})();
