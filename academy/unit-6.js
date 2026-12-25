/* AI Security Academy · Unit 6: Specialist tracks (levels 18 to 25, electives that open after Level 11) */
(function(){
const A=window.ACADEMY=window.ACADEMY||{content:{},explainers:{}};
const cyber=(t,b)=>`<div class="callout cyber"><b>${t}</b>${b}</div>`;
const note=(t,b)=>`<div class="callout"><b>${t}</b>${b}</div>`;
const warn=(t,b)=>`<div class="callout warn"><b>${t}</b>${b}</div>`;
const x=n=>`<div class="explainer" data-x="${n}"></div>`;
const src=list=>`<div class="sources"><b>Go deeper</b><ul>${list.map(([t,u])=>`<li><a href="${u}" target="_blank" rel="noopener">${t}</a></li>`).join("")}</ul></div>`;
const esc=s=>String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const code=(s,label)=>`<div class="code">${label?`<span class="codelabel">${esc(label)}</span>`:""}<button data-copy>Copy</button><pre style="margin:0">${esc(s.trim())}</pre></div>`;
const py=s=>code(s,"Python");
const sh=s=>code(s,"Terminal");
const out=s=>`<p class="expect">${s}</p>`;
const fm=(id,t)=>`<a href="index.html#${id}" target="_blank" rel="noopener">${t}</a>`;
const lab=(d,blurb,cmds,done)=>`<p><b>Get it:</b> <a href="${d}.zip" download>${d}.zip</a> · <a href="${d}/README.md" target="_blank" rel="noopener">README</a> · <a href="${d}/WRITEUP_TEMPLATE.md" target="_blank" rel="noopener">write-up template</a></p><p>${blurb}</p>${sh(cmds)}${out(done)}`;

/* =========================================================================================
   LEVEL 18 · DETECTION AND MONITORING FOR AI
   ========================================================================================= */
A.content[18]={
learn:[
{t:"What to log: the AI telemetry schema",min:14,html:`
<h2>What to log: the AI telemetry schema</h2>
<p class="sub">You can't detect what you didn't record. Most LLM apps log the HTTP request and nothing that matters.</p>
<p>A SOC that monitors web apps knows what a good access log looks like. For an LLM application the equivalent is one event per model call, carrying enough context to answer three questions later: <b>who asked</b>, <b>what went into the context window</b> and <b>what the model did with it</b>. The OpenTelemetry <b>GenAI semantic conventions</b> give the field names, so your events line up with what observability tools already collect.</p>
<div class="tablewrap"><table class="stack"><thead><tr><th>Field</th><th>Example</th><th>Why the SOC needs it</th></tr></thead><tbody>
<tr><td><code>gen_ai.request.model</code>, <code>gen_ai.response.model</code></td><td>helpbot-v3</td><td>Tie behaviour changes to a model version; spot silent upgrades</td></tr>
<tr><td><code>gen_ai.usage.input_tokens</code>, <code>output_tokens</code></td><td>812 / 240</td><td>Cost abuse, denial of wallet, extraction volume</td></tr>
<tr><td>user, session, source IP, API key id</td><td>u015, s-91, 10.2.4.7, key-7</td><td>Attribution; key misuse from unexpected networks</td></tr>
<tr><td>prompt and completion (or hashes)</td><td>stored in a restricted index</td><td>Injection and leakage detection; incident forensics</td></tr>
<tr><td>retrieved document ids and their source</td><td>wiki-12 (internal), web-77 (crawler)</td><td>Indirect injection: which untrusted content was in context</td></tr>
<tr><td>tool calls with arguments and results</td><td>email.send(to=attacker@...)</td><td>Excessive agency and exfiltration through tools</td></tr>
<tr><td>guardrail and filter verdicts</td><td>input_filter=flagged</td><td>Measure guardrails; alert when they fire repeatedly</td></tr>
</tbody></table></div>
${warn("Prompts are sensitive data","Prompts contain personal data, secrets people pasted, and confidential documents. Store full text in a separate, access-controlled index with short retention, and keep hashes plus metadata in the main SIEM. Your logging pipeline must not become the leak.")}
${cyber("Same idea as EDR","EDR became useful when it recorded process lineage, not just process names. AI telemetry becomes useful when it records context lineage: which documents and tool results the model saw before it acted.")}
<p>MITRE ATLAS lists this as mitigation <b>AML.M0024 AI Telemetry Logging</b>, and the EU AI Act requires automatic logs for high-risk systems (Art. 12), kept by deployers for at least six months (Art. 26(6)).</p>
${src([["OpenTelemetry semantic conventions for generative AI","https://opentelemetry.io/docs/specs/semconv/gen-ai/"],["MITRE ATLAS mitigation AML.M0024","https://atlas.mitre.org/mitigations/AML.M0024"],["OWASP Top 10 for LLM Applications 2025","https://genai.owasp.org/llm-top-10/"]])}
`},
{t:"Detecting injection, extraction and abuse",min:18,html:`
<h2>Detecting injection, extraction and abuse</h2>
<p class="sub">Nine detections that cover most of what attackers do to LLM apps today.</p>
<p>Prevention fails, so you also detect. The rules below are the ones built in the lab. Each maps to MITRE ATLAS so incidents arrive in the SOC with a technique attached.</p>
<div class="tablewrap"><table class="stack"><thead><tr><th>Rule</th><th>Signal</th><th>ATLAS</th></tr></thead><tbody>
<tr><td>AID-001 Prompt injection in input</td><td>Instruction patterns after normalisation (NFKC, zero-width removal, base64 decoding)</td><td>AML.T0051.000</td></tr>
<tr><td>AID-002 System prompt leak</td><td>A canary string planted in the system prompt appears in output</td><td>AML.T0085.003</td></tr>
<tr><td>AID-003 Exfiltration through output</td><td>Markdown images or links to external hosts with data in the URL</td><td>AML.T0077</td></tr>
<tr><td>AID-004 Sensitive data in output</td><td>Secrets and validated PII (Luhn, key formats) in completions</td><td>AML.T0085.002</td></tr>
<tr><td>AID-005 Sensitive tool after untrusted content</td><td>email or HTTP tool called in a turn whose context held web or email content</td><td>AML.T0051.001, AML.T0086</td></tr>
<tr><td>AID-006 Tool outside profile</td><td>The agent calls a tool the application never declared</td><td>AML.T0053</td></tr>
<tr><td>AID-007 Token anomaly</td><td>A user's token volume far above their baseline, with a floor to stop noise</td><td>AML.T0034</td></tr>
<tr><td>AID-008 Key misuse</td><td>A service API key used from outside its expected network</td><td>AML.T0012</td></tr>
<tr><td>AID-009 Answer after refusals</td><td>Several refusals in a session, then a compliant answer on the same topic</td><td>AML.T0054</td></tr>
</tbody></table></div>
${note("Why normalisation matters","Attackers write \"ignоre\" with a Cyrillic o, split words with zero-width spaces, or base64 the payload. Normalise first, then match. The same lesson as command-line obfuscation in Windows logging.")}
<p><b>Canaries</b> are the highest-precision AI detection you can build: put a random token in the system prompt and in sensitive documents, and alert whenever it appears in output or in outbound traffic. A canary never fires on legitimate use.</p>
<p><b>Behavioural rules beat keyword rules.</b> A keyword list for jailbreaks is out of date within a week. "A sensitive tool ran right after untrusted content entered the context" stays true whatever words the attacker used.</p>
${src([["MITRE ATLAS techniques","https://atlas.mitre.org/techniques"],["Simon Willison: the lethal trifecta for AI agents","https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/"],["OWASP LLM01:2026 Prompt Injection","https://genai.owasp.org/llmrisk/llm01-prompt-injection/"]])}
`},
{t:"Shipping AI detections to the SIEM",min:12,html:`
<h2>Shipping AI detections to the SIEM</h2>
<p class="sub">Detections are only useful where analysts already work.</p>
<p>The lab emits each alert in three formats: <b>ECS</b> JSON for Elastic, <b>HEC</b> events for Splunk and <b>CEF</b> lines for anything else. It also ships each rule as KQL (Microsoft Sentinel) and SPL (Splunk) in <code>rules/ai-detections.yml</code>. A KQL version of AID-005 looks like this:</p>
${code(`AIEvents
| where TimeGenerated > ago(1h)
| where RetrievedSources has_any ("web", "email")
| mv-expand ToolCall = ToolCalls
| where tostring(ToolCall.name) in ("email.send", "http.post")
| project TimeGenerated, UserId, SessionId, ToolCall, RetrievedSources`,"KQL")}
<p><b>Correlate before you page anyone.</b> Fourteen raw alerts in the lab collapse into eight incidents when grouped by user or key within a time window, and the incident takes the highest severity plus the union of ATLAS techniques. That is the difference between a SOC that adopts AI detections and one that mutes them.</p>
${cyber("Tune like any other rule","Measure each rule's false-positive rate on a normal day before turning it on. The lab's benign traffic flags 1 of 564 events. If yours flags 50, fix the rule; analysts will not read it.")}
${src([["Elastic Common Schema","https://www.elastic.co/guide/en/ecs/current/index.html"],["Splunk HTTP Event Collector","https://docs.splunk.com/Documentation/Splunk/latest/Data/UsetheHTTPEventCollector"],["Microsoft Sentinel KQL reference","https://learn.microsoft.com/en-us/kusto/query/"]])}
`},
{t:"Drift and canaries",min:12,html:`
<h2>Drift: when the model changes under you</h2>
<p class="sub">Some of the most important AI security events aren't attacks.</p>
<p>A vendor upgrades the model behind an API. A fine-tune makes the model more willing to answer. A poisoned document starts showing up in retrieval. None of these trigger a signature, but each changes the distribution of what the system does. <b>Population Stability Index (PSI)</b> compares two windows of a metric:</p>
${code(`PSI = sum over bins of (p_now - p_before) * ln(p_now / p_before)
PSI < 0.1  stable      0.1 - 0.25  watch      > 0.25  shift: investigate`,"Formula")}
<p>Watch refusal rate, output length, tool-call rate, guardrail hit rate and retrieval source mix. In the lab a silent upgrade moves refusal rate and output tokens with PSI above 4, while prompt length (what users send) stays stable at 0.01. Users didn't change; the model did.</p>
${note("Use quantile bins","Fixed-width bins on skewed data put almost everything in one bin and turn noise into \"drift\". The lab first used ten fixed bins and alerted on noise; five quantile bins from the baseline window fixed it.")}
${src([["NIST AI 600-1: Generative AI Profile (MEASURE and MANAGE actions)","https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf"]])}
`},
{t:"Runnable project: ai-detect-lab",min:6,html:`
<h2>Runnable project: ai-detect-lab</h2>
${lab("ai-detect-lab","A day of traffic to HelpBot, an internal IT assistant with RAG and an email tool: 628 events with nine attack scenarios hidden in normal use. Nine detectors behind switches, SIEM exporters, KQL and SPL rules, incident correlation and a drift report. Everything runs offline in seconds.",`python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
python -m app.evaluate
DETECT_TOOL_PROFILE=off python -m app.evaluate`,"Done when you see 9/9 scenarios detected with 1 benign event flagged, and you can explain which scenario each switch protects in the ablation matrix.")}
`}
],
watch:[
 {t:"LLM observability with OpenTelemetry",by:"Agenta AI",id:"crEyMDJ4Bp0",mins:20,note:"How GenAI spans and attributes are collected. Map each attribute to a detection from Learn.",kind:"concept"},
 {t:"OpenLLMetry and Traceloop: tracing LLM apps",by:"Traceloop",id:"xOh0PZKNc2I",mins:15,note:"A hands-on look at instrumenting an LLM app. Notice what is captured by default and what you would have to add for security.",kind:"project"},
 {t:"Lightning talk: detection engineering with AI and deception",by:"SANS Institute",id:"u1AKlZJq-zY",mins:15,note:"Deception (canaries) and detection-as-code: both carry straight over to AI rules.",kind:"concept"},
 {t:"Isolation forests: identify outliers in data",by:"Elder Research",id:"Y1x51i1936M",mins:6,note:"Unsupervised anomaly detection, useful when you have no labels for AI abuse yet.",kind:"concept"}
],
practice:{t:"Detect nine attacks in a day of LLM traffic",nb:"level-18-ai-detection",mins:150,
 intro:"You are the detection engineer for HelpBot. Build the telemetry, write the detections, measure them on normal traffic, correlate them into incidents and spot a silent model upgrade. The notebook is self-contained; the lab adds SIEM exporters and production-style rules.",
 steps:[
 {t:"Generate telemetry",html:`<p>Build a day of OTel-style events: normal users, plus one session for each attack. Every event carries model, tokens, user, key, retrieved sources and tool calls.</p>`},
 {t:"Write content detections",html:`<p>Implement normalisation, the injection matcher, the system-prompt canary and the exfiltration-URL detector.</p>${out("Expected: each fires on its scenario and on no more than 1 benign event.")}`},
 {t:"Write behavioural detections",html:`<p>Tool outside profile, sensitive tool after untrusted content, token anomaly with a floor, key misuse and answer-after-refusals.</p>`},
 {t:"Ablate",html:`<p>Switch each detector off in turn and record which scenario goes dark. This is how you justify each rule to a SOC manager.</p>`},
 {t:"Correlate and score",html:`<p>Group alerts by user or key within an hour, take the highest severity and the union of ATLAS techniques.</p>`},
 {t:"Find the drift",html:`<p>Compute PSI for refusal rate, output tokens and prompt length between two weeks. Find the metric that did not move and explain why that matters.</p>${out("The final cell prints a flag when all nine scenarios are caught with at most one false positive.")}`}
 ]},
quiz:[
 {q:"Which field lets you investigate an indirect prompt injection after the fact?",o:["The HTTP status code","The list of retrieved documents and their sources for each model call","The user's browser version","The model's temperature"],a:1,why:"Indirect injection arrives through retrieved content; you need context lineage."},
 {q:"Why store prompts in a separate restricted index?",o:["They are too short to matter","They contain personal data and secrets, so the log store itself becomes a target","SIEMs can't store text","It makes queries faster"],a:1,why:"Your logging pipeline must not become the leak."},
 {q:"What makes a system-prompt canary such a precise detection?",o:["It uses machine learning","A random token never appears in output during legitimate use","It blocks the request","It encrypts the prompt"],a:1,why:"Any appearance in output means the prompt leaked."},
 {q:"Why normalise input before matching injection patterns?",o:["To save storage","Attackers use homoglyphs, zero-width characters and encodings to dodge naive matching","To translate languages","Regulators require it"],a:1,why:"Same as command-line deobfuscation."},
 {q:"Which rule survives attacker rewording best?",o:["A list of jailbreak phrases","A sensitive tool call in a turn whose context held untrusted content","Blocking the word 'ignore'","Alerting on long prompts"],a:1,why:"Behavioural rules don't depend on the attacker's words."},
 {q:"A PSI of 4.6 on refusal rate and 0.01 on prompt length most likely means:",o:["Users changed behaviour","The model behind the app changed","Logging broke","Nothing; PSI is noisy"],a:1,why:"Inputs stable, outputs shifted: the model changed."},
 {q:"Why correlate alerts into incidents?",o:["To hide alerts","Grouping related alerts by actor and time keeps the queue small enough that analysts act on it","Correlation improves model accuracy","SIEMs require it"],a:1,why:"14 alerts became 8 incidents in the lab."},
 {q:"An API key is used from an unknown network and token volume spikes. Which ATLAS technique fits best?",o:["AML.T0020 Training Data Poisoning","AML.T0012 Valid Accounts, with AML.T0034 Cost Harvesting","AML.T0024 Infer Training Data Membership","AML.T0010 Supply Chain Compromise"],a:1,why:"Stolen keys used to run up cost: LLMjacking."}
],
task:{html:`Run the Level 18 notebook to the end. When all nine scenarios are detected with at most one benign event flagged, the last cell prints a flag. Paste it below. Then write the lab's detection report using <code>WRITEUP_TEMPLATE.md</code>.`,flag:"RkxBR3s5X29mXzlfc2NlbmFyaW9zX2RldGVjdGVkfQ=="}
};

/* =========================================================================================
   LEVEL 19 · AI GOVERNANCE, RISK AND COMPLIANCE
   ========================================================================================= */
A.content[19]={
learn:[
{t:"From frameworks to a control library",min:14,html:`
<h2>From frameworks to a control library</h2>
<p class="sub">Level 16 introduced the frameworks. This level is about running a programme against all of them at once.</p>
<p>A governance team rarely answers to one framework. The board wants NIST AI RMF language, a customer wants ISO/IEC 42001 certification, the EU AI Act applies to the European business, and the SOC thinks in MITRE ATLAS. Writing four sets of controls guarantees four sets of gaps. The working pattern is a <b>unified control library</b>: each control is written once, mapped to every framework that asks for it, and tied to the evidence that proves it.</p>
<div class="tablewrap"><table class="stack"><thead><tr><th>Control</th><th>NIST AI RMF</th><th>ISO/IEC 42001 Annex A</th><th>EU AI Act</th><th>Evidence (and the lab that produces it)</th></tr></thead><tbody>
<tr><td>AI inventory and classification</td><td>GOVERN 1.6, MAP 1.1</td><td>A.4.2, A.6.2.2</td><td>Art. 6, 49</td><td>Inventory export, tier rationale (grc-kit)</td></tr>
<tr><td>Data governance and provenance</td><td>MAP 2.3, MEASURE 2.10</td><td>A.7.2 to A.7.6</td><td>Art. 10</td><td>Datasheets, lineage log, poisoning and PII scans (data-pipeline-lab)</td></tr>
<tr><td>Model supply chain integrity</td><td>GOVERN 6.1, MAP 4.1</td><td>A.10.3, A.6.2.5</td><td>Art. 15, 25</td><td>Signatures, ML-BOM, gate results (mlsecops-lab)</td></tr>
<tr><td>Adversarial testing before release</td><td>MEASURE 2.7</td><td>A.6.2.4</td><td>Art. 15, 55</td><td>Red-team report with intervals (redteam-kit)</td></tr>
<tr><td>Logging and monitoring</td><td>MANAGE 4.1</td><td>A.6.2.6, A.6.2.8</td><td>Art. 12, 19, 26(6), 72</td><td>Telemetry schema, rules, retention (ai-detect-lab)</td></tr>
<tr><td>AI incident response</td><td>MANAGE 4.3</td><td>A.8.4</td><td>Art. 73</td><td>Runbooks, tabletop report (ai-ir-lab)</td></tr>
</tbody></table></div>
<p>The lab's library has twelve controls. Map once, test once, report many times. When an auditor asks "how do you meet Art. 15 cybersecurity?", you answer with three controls and their evidence, not a paragraph of intent.</p>
${cyber("You've done this before","This is the same move as mapping ISO 27001 Annex A to SOC 2 and NIST CSF in one GRC tool. The AI part is the content of the controls, not the method.")}
${src([["NIST AI RMF Playbook","https://airc.nist.gov/airmf-resources/playbook/"],["ISO/IEC 42001:2023","https://www.iso.org/standard/81230.html"],["NIST AI RMF 1.0 and its crosswalks","https://www.nist.gov/itl/ai-risk-management-framework"]])}
`},
{t:"EU AI Act triage after the Digital Omnibus",min:16,html:`
<h2>EU AI Act triage after the Digital Omnibus</h2>
<p class="sub">The first job is sorting your systems, because obligations depend entirely on tier and role.</p>
<p>The <b>Digital Omnibus on AI</b> (Regulation (EU) 2026/1744) moved the high-risk deadlines back to give standards time to land. The dates a governance team plans around now:</p>
<div class="tablewrap"><table class="stack"><thead><tr><th>Date</th><th>What applies</th></tr></thead><tbody>
<tr><td>2 Feb 2025</td><td>Prohibited practices (Art. 5) and AI literacy (Art. 4)</td></tr>
<tr><td>2 Aug 2025</td><td>General-purpose AI model obligations</td></tr>
<tr><td>2 Aug 2026</td><td>Transparency obligations (Art. 50) and most remaining provisions</td></tr>
<tr><td>2 Dec 2026</td><td>End of the grace period for Art. 50(2) marking of systems already on the market</td></tr>
<tr><td>2 Dec 2027</td><td>High-risk obligations for Annex III systems (employment, credit, education, essential services...)</td></tr>
<tr><td>2 Aug 2028</td><td>High-risk obligations for Annex I systems (AI inside regulated products)</td></tr>
</tbody></table></div>
<p>Triage asks four questions in order: does it reach the EU at all; is it a <b>prohibited practice</b>; is its use case in <b>Annex III</b>; does it trigger <b>Art. 50</b> transparency. Then the role (provider or deployer) decides the obligation list. A deployer of a high-risk hiring tool has Art. 26 duties (oversight, monitoring, six months of logs, informing workers' representatives); the provider of an in-house credit model has the full Art. 9 to 17 set plus conformity assessment.</p>
${x("aiacttriage")}
${warn("Triage is not a legal opinion","Art. 6(3) lets some Annex III systems out of high risk (narrow procedural tasks with no profiling). That call goes to legal. The governance team's job is to get every system in front of the right person early, with the facts written down.")}
${src([["Regulation (EU) 2024/1689, the AI Act (EUR-Lex)","https://eur-lex.europa.eu/eli/reg/2024/1689/oj"],["European Commission: AI Act overview and timeline","https://digital-strategy.ec.europa.eu/en/policies/regulatory-framework-ai"],["EU AI Act Explorer","https://artificialintelligenceact.eu/"]])}
`},
{t:"Risk registers that mean something",min:12,html:`
<h2>Risk registers that mean something</h2>
<p class="sub">A risk register earns its keep when each line names a threat, a control, an owner and a number that moves.</p>
<p>Write AI risks as <b>specific scenarios</b>, not categories. "AI risk: data leakage" can't be owned or tested. "Indirect prompt injection makes HelpBot email internal data to an outside address" can: it has an ATLAS technique (AML.T0051.001, AML.T0086), a system, controls (tool permissioning, detection, red team) and an owner.</p>
<ul>
 <li><b>Inherent risk</b> = likelihood × impact on a 5×5 scale with no controls.</li>
 <li><b>Residual risk</b> = the same after controls. Say which factor each control reduces: tool allowlists reduce likelihood; spend caps reduce impact.</li>
 <li><b>Treatment</b>: mitigate, transfer, accept (with a named approver) or avoid. The prohibited MoodWatch pilot in the lab is "avoid": you don't mitigate an Art. 5 practice.</li>
</ul>
${note("Feed it with measurements","A residual score is a claim. Back it with the red-team ASR and its confidence interval from Level 24, the detection coverage from Level 18, the gate results from Level 21. When the measurement changes, the score changes.")}
${src([["ISO/IEC 23894:2023 AI risk management","https://www.iso.org/standard/77304.html"],["MIT AI Risk Repository","https://airisk.mit.edu/"]])}
`},
{t:"Evidence, readiness and system cards",min:12,html:`
<h2>Evidence, readiness and system cards</h2>
<p class="sub">Audits are won or lost on evidence that already exists and is still in date.</p>
<p>Each control lists its evidence and a review cycle. Evidence is <b>ok</b>, <b>stale</b> (older than the cycle) or <b>missing</b>. Readiness per framework is the share of its references whose controls are fully evidenced. The lab's fictional Acme scores 10 to 14%: it has done real security engineering (signing, detections, a red team) but not produced the impact assessments, permission matrices and system cards that prove it. That's the most common state real organisations are in.</p>
<p>A <b>system card</b> is the one-page document that travels with an AI system: intended use, model and data, performance, <b>security evaluation</b> (injection ASR with intervals, extraction tests, supply chain gate result, last red-team date), limitations, human oversight, monitoring contact and regulatory obligations. It extends Mitchell et al.'s model cards with the sections customers and auditors now ask for.</p>
${cyber("Automate evidence","Every lab in this unit writes machine-readable output. Point a CI job at them and your evidence is never stale: detections tested nightly, the model gate on every promotion, the red-team suite weekly.")}
${note("Testing standards auditors now cite","Evidence is easier to reuse when it's mapped to a recognised test standard: the <b>OWASP AI Testing Guide</b> (v1, November 2025), NIST's SP 800-53 <b>control overlays for AI</b> (COSAiS, renamed COSIS in October 2026; NISTIR 8605 drafts out for comment), and the <b>AIUC-1</b> agent certification. Level 29 covers how a release gate produces evidence for them.")}
${src([["Mitchell et al., Model Cards for Model Reporting","https://arxiv.org/abs/1810.03993"],["ISO/IEC 42005:2025 AI system impact assessment (ISO catalogue)","https://www.iso.org/search.html?q=42005"]])}
`},
{t:"Runnable project: grc-kit",min:6,html:`
<h2>Runnable project: grc-kit</h2>
${lab("grc-kit","Acme's AI governance programme in code: an inventory of six systems, EU AI Act triage with post-Omnibus dates, a twelve-control library mapped to NIST AI RMF, ISO/IEC 42001, the EU AI Act and ATLAS, a risk register with a heatmap, evidence tracking with readiness scores, a system card generator and four templates (AI policy, impact assessment with Art. 27 FRIA, system card, evidence request list).",`python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
python -m app.report
python -m app.cards`,"Done when you can explain each system's tier, and you have raised EU AI Act readiness by adding evidence produced by another lab in this unit.")}
`}
],
watch:[
 {t:"ISO/IEC 42001:2023 explained",by:"WWISE",id:"YdPyeVvYtzs",mins:15,note:"The AI management system clauses and Annex A. Notice how close the structure is to ISO 27001.",kind:"concept"},
 {t:"Mastering AI risk: NIST's AI Risk Management Framework explained",by:"IBM Technology",id:"0oeD2Wf25wY",mins:9,note:"A refresher on Govern, Map, Measure and Manage before you map controls to them.",kind:"concept"},
 {t:"The EU AI Act explained in full: tiers, roles, duties, fines",by:"Cloud Brewery Academy",id:"TEdSDdBO6yw",mins:30,note:"Recorded before the Digital Omnibus: the tiers and roles still hold, but use the dates from Learn.",kind:"concept"},
 {t:"How to conduct a practical risk assessment for an AI system",by:"Prabh Nair",id:"x4LRXkKuUJs",mins:51,note:"A full assessment walk-through. Fill a grc-kit risk register entry as you watch.",kind:"project",india:true}
],
practice:{t:"Run Acme's AI governance programme",nb:"level-19-ai-grc",mins:150,
 intro:"You are Acme's new AI governance lead. Six AI systems, one of them illegal, none of them documented. Classify them, build the control map, score the risks and work out how ready Acme is for an audit.",
 steps:[
 {t:"Build the inventory",html:`<p>Load six systems with role, use case, data and EU reach. Add a seventh of your own.</p>`},
 {t:"Triage under the EU AI Act",html:`<p>Write the classifier: prohibited, Annex III high risk, Art. 50 limited, minimal or out of scope, then attach role-specific obligations and the date they apply.</p>${out("Expected: TalentRank and CreditLens high risk from 2 Dec 2027, MoodWatch prohibited, ShopAssist and CopyGen limited.")}`},
 {t:"Map controls",html:`<p>Build the control library and invert it per framework. Which controls answer Art. 15?</p>`},
 {t:"Score risks",html:`<p>Write scenario risks with ATLAS ids, score inherent and residual, and draw the heatmap.</p>`},
 {t:"Measure readiness",html:`<p>Mark evidence ok, stale or missing and compute readiness per framework. Then add the evidence another lab produces and watch it move.</p>${out("The final cell prints a flag once your classifier gets all six systems right.")}`}
 ]},
quiz:[
 {q:"Why build one control library mapped to several frameworks?",o:["Auditors prefer long documents","Each control is implemented and evidenced once, then reported against every framework, which avoids duplicate work and gaps","Frameworks forbid separate controls","It removes the need for evidence"],a:1,why:"Map once, test once, report many times."},
 {q:"After the Digital Omnibus, when do Annex III high-risk obligations apply?",o:["2 Aug 2025","2 Aug 2026","2 Dec 2027","2 Aug 2030"],a:2,why:"Regulation (EU) 2026/1744 moved Annex III to 2 Dec 2027 and Annex I to 2 Aug 2028."},
 {q:"An AI system that infers employees' emotions from webcams in meetings is:",o:["Minimal risk","Limited risk under Art. 50","High risk under Annex III","A prohibited practice under Art. 5(1)(f)"],a:3,why:"Emotion recognition in the workplace is banned except for medical or safety reasons."},
 {q:"Acme buys a CV-ranking tool from a vendor and uses it for hiring in the EU. Acme is:",o:["The provider","A deployer of a high-risk system with Art. 26 duties","Out of scope","A notified body"],a:1,why:"Employment is Annex III(4); using it makes Acme a deployer."},
 {q:"Which is the best-written risk register entry?",o:["AI risk","Data leakage from AI","Indirect prompt injection makes HelpBot email internal data to an outside address","Model might be bad"],a:2,why:"Specific scenarios can be owned, controlled and tested."},
 {q:"A spend cap on an LLM API mainly reduces which factor of LLMjacking risk?",o:["Likelihood","Impact","Neither","Both equally"],a:1,why:"It limits the damage, not the chance of key theft."},
 {q:"Evidence collected 14 months ago for a control with a 12-month review cycle is:",o:["ok","stale","missing","exempt"],a:1,why:"Out of date evidence doesn't prove the control works now."},
 {q:"What does a system card add to a classic model card?",o:["Marketing copy","Security evaluation, monitoring and incident contacts, and regulatory obligations","The model weights","The training code"],a:1,why:"Customers and auditors now ask for the security sections."}
],
task:{html:`Run the Level 19 notebook to the end; the last cell prints a flag when your classifier gets all six systems right. Paste it below. Then write the readiness assessment with grc-kit's <code>WRITEUP_TEMPLATE.md</code>.`,flag:"RkxBR3s2X3N5c3RlbXNfdHJpYWdlZF9wb3N0X29tbmlidXN9"}
};

/* =========================================================================================
   LEVEL 20 · DATA AND TRAINING-PIPELINE SECURITY
   ========================================================================================= */
A.content[20]={
learn:[
{t:"How training data gets poisoned",min:15,html:`
<h2>How training data gets poisoned</h2>
<p class="sub">Whoever writes your training data writes part of your model.</p>
<p>Level 8 showed poisoning as an attack on a classifier. In practice the attack surface is the <b>pipeline</b>: scrapers, vendor feeds, user feedback, labelling contractors and fine-tuning sets assembled from many sources. Three patterns matter:</p>
<ul>
 <li><b>Backdoors</b> (AML.T0020 Training Data Poisoning): rows that pair a rare trigger phrase with the attacker's label. The model behaves normally until the trigger appears.</li>
 <li><b>Targeted label flips</b>: one specific input (a lure, a brand, a sender) is relabelled so it is always treated as safe.</li>
 <li><b>Flooding</b>: many near-duplicate rows that pull the model toward a behaviour, often through a source the attacker controls.</li>
</ul>
<p>The scary result for defenders: Souly et al. (2025) showed that around <b>250 poisoned documents</b> were enough to backdoor language models from 600M to 13B parameters, and the number did not grow with model or dataset size. Poisoning is about absolute count, not percentage. Carlini et al. showed that buying expired domains referenced by web-scale datasets lets an attacker poison them for a few dollars.</p>
${cyber("It's a supply chain","Treat every data source like a software dependency: who controls it, how it's fetched, whether it's pinned by hash, and what happens when its owner changes.")}
${src([["Souly et al., Poisoning attacks on LLMs require a near-constant number of poison samples (2025)","https://arxiv.org/abs/2510.07192"],["Carlini et al., Poisoning web-scale training datasets is practical (2023)","https://arxiv.org/abs/2302.10149"],["MITRE ATLAS AML.T0020 Training Data Poisoning","https://atlas.mitre.org/techniques/AML.T0020"]])}
`},
{t:"Finding backdoors and flipped labels",min:16,html:`
<h2>Finding backdoors and flipped labels</h2>
<p class="sub">Four cheap filters that catch most real poisoning before training.</p>
<div class="tablewrap"><table class="stack"><thead><tr><th>Control</th><th>How it works</th><th>Catches</th></tr></thead><tbody>
<tr><td>Provenance allowlist</td><td>Drop rows from sources not approved for this dataset</td><td>Untrusted vendor feeds, scraped junk</td></tr>
<tr><td>URL policy</td><td>Flag rows whose links point at newly registered or lookalike domains</td><td>Flooding through attacker hosts</td></tr>
<tr><td>Trigger mining</td><td>Find n-grams that are rare overall but almost always carry one label</td><td>Backdoor triggers such as "cf-delta"</td></tr>
<tr><td>Near-duplicate clustering</td><td>Group rows by shingled similarity; big tight clusters from one source are suspicious</td><td>Flooding</td></tr>
<tr><td>Label audit</td><td>Resolve conflicting duplicates by source trust; check labels against nearest neighbours</td><td>Targeted label flips</td></tr>
</tbody></table></div>
<p>No single filter catches everything. In the lab, provenance alone stops the backdoor but not the label flips; trigger mining alone stops the backdoor but not flooding; label audit alone catches the flipped lure but nothing else. All on, attack success drops from 100% to 0% while clean accuracy rises from 88% to 100%, because the filters remove noise as well as poison.</p>
${note("Trigger mining in one line","For each n-gram, compare how often it appears with label y against the base rate of y. An n-gram seen 40 times, always labelled benign, in a dataset that is 60% benign is a backdoor candidate.")}
${src([["Tran et al., Spectral signatures in backdoor attacks","https://arxiv.org/abs/1811.00636"],["Chen et al., Detecting backdoor attacks by activation clustering","https://arxiv.org/abs/1811.03728"]])}
`},
{t:"PII in training data",min:12,html:`
<h2>PII and secrets in training data</h2>
<p class="sub">Whatever goes into training can come out of the model (Level 23 measures it).</p>
<p>Support tickets, chat logs and code are full of card numbers, national IDs, phone numbers and API keys. Regex alone floods you with false positives, so validate: <b>Luhn</b> for card numbers, the <b>Verhoeff</b> checksum for Aadhaar numbers, known prefixes and entropy for keys. The lab's scanner finds 75 PII rows and 5 secrets in 1,840 rows and ignores the lookalike numbers that fail the checksum.</p>
<ul>
 <li><b>Redact before training</b>, not after: replace with typed placeholders such as [CARD] so the model still learns the pattern.</li>
 <li><b>Drop rows with secrets</b>; a redacted key is still evidence someone pasted one, so raise a ticket to rotate it.</li>
 <li><b>Deduplicate</b>: Level 23 shows a canary repeated 16 times is fully extractable, and deduplication brings its exposure back to baseline.</li>
</ul>
${warn("GDPR and DPDP still apply","Personal data in a training set is still personal data. Data minimisation and purpose limitation apply to model training, and the EU AI Act Art. 10 asks high-risk providers to examine training data for biases and gaps.")}
${src([["Microsoft Presidio (PII detection and anonymisation)","https://microsoft.github.io/presidio/"],["Lee et al., Deduplicating training data makes language models better","https://arxiv.org/abs/2107.06499"]])}
`},
{t:"Lineage and split-view attacks",min:12,html:`
<h2>Lineage and split-view attacks</h2>
<p class="sub">Prove which data trained which model, and that it's the data you reviewed.</p>
<p>A <b>split-view attack</b> serves one version of a file to the reviewer and another to the training job, for example a URL whose content changes after the dataset was approved. Defend by hashing every source at ingestion, pinning those hashes in the dataset manifest, and refusing to train when a fetched file's hash differs.</p>
<p>A <b>lineage log</b> records each pipeline stage (raw, provenance filter, secret scan, PII redaction, poison filters) with input hash, output hash and row counts, chained so each entry includes the previous entry's hash. If someone edits a stage's output afterwards, the chain breaks. This is the evidence for ISO/IEC 42001 A.7.5 (data provenance) and EU AI Act Art. 10.</p>
${cyber("Same idea as an audit log","It's the hash-chained audit log from your SIEM retention policy, applied to datasets. The IR lab in Level 25 uses the same structure for incident actions.")}
${src([["Data Provenance Initiative","https://www.dataprovenance.org/"],["Gebru et al., Datasheets for Datasets","https://arxiv.org/abs/1803.09010"]])}
`},
{t:"Runnable project: data-pipeline-lab",min:6,html:`
<h2>Runnable project: data-pipeline-lab</h2>
${lab("data-pipeline-lab","A 1,840-row phishing training set from four sources with a 40-row backdoor, a 120-row label-flip campaign, an 80-row flood and leaked PII and secrets. Seven controls behind switches, a lineage log, a split-view check and a poisoning curve that shows how few rows a backdoor needs.",`python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
python -m app.evaluate
DATA_TRIGGER_MINING=off python -m app.evaluate`,"Done when you can read the ablation table and explain why each \"only X\" row leaves at least one attack working.")}
`}
],
watch:[
 {t:"Lecture 4: Training data poisoning",by:"Birhanu Eshete",id:"65AtNoB3AWE",mins:60,note:"A university lecture on poisoning and backdoors. Take notes on clean-label attacks; the lab covers the dirty-label kind.",kind:"concept"},
 {t:"Protecting AI systems against data poisoning",by:"CMU Software Engineering Institute",id:"eC1ZiIxxbjA",mins:30,note:"Defences from a government research lab. Map each one to a control in the Learn table.",kind:"concept"}
],
practice:{t:"Clean a poisoned training set",nb:"level-20-data-pipeline",mins:150,
 intro:"Acme trains its phishing classifier on data from its own SOC, a vendor feed, a web scrape and user reports. Someone has poisoned it three different ways and support tickets leaked PII into it. Find everything, prove it with a lineage log, and measure how few rows an attacker needs.",
 steps:[
 {t:"Build the dataset",html:`<p>Generate clean phishing and benign rows from four sources, then inject the backdoor, the label flips and the flood.</p>`},
 {t:"Train and attack",html:`<p>Train a k-NN classifier and measure backdoor success, flood success and the flipped lure.</p>${out("Expected with no defences: backdoor success above 90%, the lure classified benign.")}`},
 {t:"Mine the trigger",html:`<p>Find n-grams that are rare but label-pure. The backdoor phrase should top the list.</p>`},
 {t:"Audit labels and clusters",html:`<p>Resolve conflicting duplicates by source trust, cluster near duplicates, and apply the provenance allowlist.</p>`},
 {t:"Scan for PII",html:`<p>Validate card numbers with Luhn and Aadhaar numbers with Verhoeff, and redact.</p>`},
 {t:"Chain the lineage",html:`<p>Hash each stage, chain the entries, then tamper with one and show the chain breaks.</p>${out("The final cell prints a flag built from the trigger phrase you found.")}`}
 ]},
quiz:[
 {q:"What did Souly et al. (2025) find about poisoning LLMs?",o:["It needs at least 10% of the data","A near-constant number of poisoned documents (about 250) worked regardless of model size","Large models are immune","Only images can be poisoned"],a:1,why:"Absolute count matters, not percentage."},
 {q:"Trigger mining looks for n-grams that are:",o:["Very common","Rare overall but almost always paired with one label","Spelled wrong","In another language"],a:1,why:"That's the statistical signature of a backdoor."},
 {q:"Which control catches a targeted label flip of one lure?",o:["URL policy","Label audit with source-trust resolution of conflicting duplicates","Secret scanning","Rate limiting"],a:1,why:"The flipped rows conflict with trusted rows for the same input."},
 {q:"Why validate PII matches with Luhn or Verhoeff checksums?",o:["To make scanning slower","To cut false positives from numbers that merely look like cards or IDs","Regulators require these algorithms","To encrypt the data"],a:1,why:"Checksums separate real identifiers from lookalikes."},
 {q:"A split-view attack works by:",o:["Splitting the dataset into train and test","Serving different content to the reviewer and the training job","Splitting the model across GPUs","Using two labels per row"],a:1,why:"Pin hashes at ingestion and verify before training."},
 {q:"What does a hash-chained lineage log prove?",o:["That the model is accurate","Which data went through which stages, and that nobody edited a stage afterwards","That data is anonymous","That the dataset is small"],a:1,why:"Tampering breaks the chain."},
 {q:"Why did clean accuracy rise when all poisoning controls were on?",o:["Bug in the lab","The filters removed poisoned and noisy rows that were hurting the model","More data was added","The test set changed"],a:1,why:"Poison filters double as data quality filters."},
 {q:"Which framework requirement does dataset lineage directly support?",o:["PCI DSS 4.0 req. 8","EU AI Act Art. 10 data governance and ISO/IEC 42001 A.7.5 data provenance","GDPR Art. 99","SOC 2 CC9.9"],a:1,why:"Both ask you to know and document where training data came from."}
],
task:{html:`Run the Level 20 notebook to the end. The last cell builds a flag from the backdoor trigger you mined. Paste it below, then write up your findings with the lab's <code>WRITEUP_TEMPLATE.md</code>.`,flag:"RkxBR3t0cmlnZ2VyX2NmLWRlbHRhfQ=="}
};

/* =========================================================================================
   LEVEL 21 · SUPPLY CHAIN AND MLSECOPS
   ========================================================================================= */
A.content[21]={
learn:[
{t:"Why model files are code",min:15,html:`
<h2>Why model files are code</h2>
<p class="sub">Loading a model from the internet is running a program from the internet.</p>
<p>Python's <b>pickle</b> format, still used by older PyTorch checkpoints, can call any function when it loads: a class's <code>__reduce__</code> method returns "call <code>os.system</code> with this string" and the unpickler does it. JFrog found around 100 malicious models on Hugging Face in 2024; ReversingLabs' <b>nullifAI</b> (2025) hid payloads in deliberately broken pickles that ran before the loader crashed, while scanners that gave up on errors reported nothing.</p>
<div class="tablewrap"><table class="stack"><thead><tr><th>Vector</th><th>How it runs code</th><th>Precedent</th></tr></thead><tbody>
<tr><td>Pickle checkpoints (.pt, .bin, .pkl)</td><td><code>__reduce__</code> on load</td><td>CVE-2025-32434: <code>torch.load(weights_only=True)</code> still exploitable before torch 2.6.0</td></tr>
<tr><td>Keras Lambda layers</td><td>serialised Python bytecode in the model config</td><td>CVE-2024-3660</td></tr>
<tr><td><code>trust_remote_code=True</code></td><td>downloads and imports the repo's Python files</td><td>common in tutorials</td></tr>
<tr><td>Chat templates and tokenizer configs</td><td>change the prompt the model sees without touching weights</td><td>template backdoors</td></tr>
</tbody></table></div>
<p><b>Denylists lose.</b> A scanner that looks for <code>os.system</code> misses <code>runpy._run_code</code>, and there are always more callables. The robust check is an <b>allowlist</b>: a pickle may only reference the handful of globals a tensor checkpoint actually needs (torch storage types, OrderedDict, rebuild helpers), and anything else fails the scan. Better still, use <b>safetensors</b>, which can't carry code at all.</p>
${cyber("Like macros in Office files","Model files went through the same history as documents: a data format that turned out to be executable. The answer is the same too: safe formats by default, scanning, and refusing to run what you can't verify.")}
${src([["JFrog: data scientists targeted by malicious Hugging Face models","https://jfrog.com/blog/data-scientists-targeted-by-malicious-hugging-face-ml-models-with-silent-backdoor/"],["ReversingLabs blog (search for nullifAI)","https://www.reversinglabs.com/blog"],["Hugging Face: safetensors","https://huggingface.co/docs/safetensors/index"]])}
`},
{t:"Signing models and provenance",min:14,html:`
<h2>Signing models and provenance</h2>
<p class="sub">Signing proves who published the bytes; provenance proves how they were made. You need both.</p>
<p>The <b>OpenSSF model signing</b> specification (v1.0, 2025) signs a manifest of every file in a model repository with Sigstore or a private key, wrapped in a DSSE envelope. Two scoping mistakes are common:</p>
<ul>
 <li><b>Signing only the weights.</b> The attacker edits the chat template or tokenizer config, which the signature doesn't cover. The lab's <code>tokenizer_swap</code> attack gets past weights-only signing every time.</li>
 <li><b>Treating a signature as provenance.</b> A stolen CI token signs whatever the attacker built. <b>SLSA provenance</b> (an in-toto attestation) records the builder, source commit and input datasets, and the gate checks they match the approved pipeline.</li>
</ul>
${code(`verify(manifest_signature, publisher_key)        # who: the approved publisher signed it
for f in repo: sha256(f) == manifest[f]           # what: every file, not only weights
provenance.builder == "ci.acme/train-pipeline"    # how: built by the approved pipeline
provenance.materials ⊆ approved_datasets          # from what: approved data only`,"Gate logic")}
${src([["OpenSSF model signing (sigstore/model-transparency)","https://github.com/sigstore/model-transparency"],["SLSA provenance","https://slsa.dev/spec/v1.0/provenance"],["in-toto attestation framework","https://github.com/in-toto/attestation"]])}
`},
{t:"ML-BOM and dependency risk",min:12,html:`
<h2>ML-BOM and dependency risk</h2>
<p class="sub">Know what's inside every model you run, so you can answer "are we affected?" in minutes.</p>
<p>An <b>ML-BOM</b> lists a model's components: base model and version, fine-tuning datasets, files with hashes, framework and library versions, licences and the provenance reference. <b>CycloneDX 1.6</b> has native machine-learning component types and model cards; the lab emits one for every model that passes the gate.</p>
<p>The Python stack around a model is ordinary software supply chain risk with higher stakes: typosquats such as <code>transfomers</code>, and vulnerable pins such as <code>torch==2.5.1</code> (CVE-2025-32434) or <code>transformers</code> below 4.38 (CVE-2024-3568). Check requirements against an advisory feed in the same gate.</p>
${note("When the next CVE lands","With ML-BOMs in a store, \"which production models load pickles with torch older than 2.6?\" is one query. Without them it's a week of asking teams.")}
${src([["CycloneDX machine learning BOM","https://cyclonedx.org/capabilities/mlbom/"],["OSV vulnerability database","https://osv.dev/"],["OWASP LLM04:2026 (LLM03:2025) Supply Chain","https://genai.owasp.org/llmrisk/llm032025-supply-chain/"]])}
`},
{t:"A model promotion gate in CI",min:12,html:`
<h2>A model promotion gate in CI</h2>
<p class="sub">One place where every check runs before a model reaches production.</p>
<p>MLSecOps means the controls run automatically on every promotion, not in a yearly review. The lab's gate runs eight checks and refuses promotion on any high finding:</p>
<ol>
 <li>Robust pickle scan (fails closed on parse errors)</li><li>Global allowlist</li><li>Remote-code detection (<code>auto_map</code>, Python files)</li><li>Config scan (Keras Lambda, suspicious chat templates)</li>
 <li>Signature required</li><li>Signature covers the full repository</li><li>Dependency check (typosquats and known CVEs)</li><li>Provenance matches the approved builder and datasets</li>
</ol>
<p>The ablation matrix is the argument for each check: all on, ten attacks blocked; switch one off and exactly the attacks it covers deploy. The lab ships a GitHub Actions workflow that runs the gate on every pull request touching <code>models/</code>.</p>
${cyber("ATLAS mitigations","This gate implements AML.M0013 Code Signing, AML.M0014 Verify AI Artifacts, AML.M0016 Vulnerability Scanning and AML.M0023 AI Bill of Materials.")}
${src([["MITRE ATLAS AML.T0010 Supply Chain Compromise","https://atlas.mitre.org/techniques/AML.T0010"],["Protect AI ModelScan","https://github.com/protectai/modelscan"],["picklescan","https://github.com/mmaitre314/picklescan"]])}
`},
{t:"Runnable project: mlsecops-lab",min:6,html:`
<h2>Runnable project: mlsecops-lab</h2>
${lab("mlsecops-lab","A model repository, a signing key, a promotion gate with eight switchable checks and ten supply chain attacks from pickle RCE to a stolen CI token. Real Ed25519 signatures in DSSE envelopes, SLSA provenance, a CycloneDX 1.6 ML-BOM and a CI workflow. It complements model-vault-lab, which focuses on the model registry and serving.",`python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
python -m app.evaluate
MLSEC_ALLOWLIST=off python -m app.evaluate
python -m app.mlbom`,"Done when the clean repo passes, all ten attacks are blocked, and you can name the single check that stops each one.")}
`}
],
watch:[
 {t:"The hidden dangers of loading open-source AI models",by:"Yannic Kilcher",id:"2ethDz9KnLk",mins:20,note:"A pickle payload built live. After watching, explain why a denylist scanner can't keep up.",kind:"project"},
 {t:"How to make Hugging Face to hug worms",by:"Black Hat",id:"KtbeMz2UHN0",mins:40,note:"Supply chain attacks on a model hub at scale: conversion bots, organisation takeover and spreading payloads.",kind:"concept"}
],
practice:{t:"Build a model promotion gate and break it ten ways",nb:"level-21-mlsecops",mins:150,
 intro:"Acme's ML team promotes models from a shared bucket straight to production. Build the gate that stands between them, then attack it with ten real-world techniques.",
 steps:[
 {t:"Build a malicious pickle safely",html:`<p>Write a pickle whose <code>__reduce__</code> would run a command, but point it at a harmless function that records the call. Load it and watch it fire.</p>${warn("Never load untrusted pickles","The notebook only uses harmless callables. Don't run a real payload outside a disposable VM.")}`},
 {t:"Scan without loading",html:`<p>Walk the pickle opcodes with <code>pickletools</code> and list every global it imports. Compare a denylist with an allowlist on three payloads.</p>${out("Expected: the denylist misses runpy; the allowlist blocks all three and passes a clean checkpoint.")}`},
 {t:"Sign the whole repo",html:`<p>Hash every file into a manifest and sign it with Ed25519. Swap the chat template and show weights-only signing misses it.</p>`},
 {t:"Check provenance",html:`<p>Verify builder and datasets against policy. Show a validly signed model built on a laptop is still rejected.</p>`},
 {t:"Run the gate",html:`<p>Combine the checks and run all attacks.</p>${out("The final cell prints a flag when every attack is blocked and the clean repo passes.")}`}
 ]},
quiz:[
 {q:"Why is loading a pickle file from the internet dangerous?",o:["Pickles are large","Unpickling can call arbitrary functions, so loading runs attacker code","Pickles are encrypted","They only work on Linux"],a:1,why:"__reduce__ tells the unpickler what to call."},
 {q:"Why does an allowlist beat a denylist for pickle scanning?",o:["It's faster","There are endless dangerous callables, but only a few globals a tensor checkpoint legitimately needs","Denylists are illegal","Allowlists use ML"],a:1,why:"runpy._run_code slipped past the denylist in the lab."},
 {q:"What did the nullifAI technique exploit?",o:["Weak passwords","Payloads placed before a deliberately corrupt part of the pickle, so code ran before the loader failed and scanners gave up","GPU drivers","Model quantisation"],a:1,why:"Scanners must fail closed on parse errors."},
 {q:"An attacker edits only the chat template after signing. Which control catches it?",o:["Weights-only signing","A signature over a manifest of every file in the repository","Pickle scanning","Rate limiting"],a:1,why:"Scope the signature to the whole repo."},
 {q:"A model is validly signed with the real key, but was built on a developer laptop from an unknown dataset. What catches it?",o:["Signature verification","Provenance checks on builder and input materials","Typosquat detection","Nothing can"],a:1,why:"A stolen CI token produces valid signatures; provenance is a separate check."},
 {q:"What is the safest default weight format?",o:["pickle","safetensors","joblib","Keras with Lambda layers"],a:1,why:"safetensors stores tensors only, no code."},
 {q:"What does an ML-BOM let you do when a new CVE in a framework is published?",o:["Patch automatically","Query which deployed models depend on the vulnerable version","Retrain models","Nothing"],a:1,why:"Inventory makes impact analysis one query."},
 {q:"Which ATLAS mitigation is an ML-BOM?",o:["AML.M0013","AML.M0023","AML.M0024","AML.M0007"],a:1,why:"M0023 AI Bill of Materials; M0013 is code signing, M0024 telemetry logging, M0007 sanitize training data."}
],
task:{html:`Run the Level 21 notebook to the end. When your gate blocks every attack and passes the clean repo, the last cell prints a flag. Paste it below, then document your gate with the lab's <code>WRITEUP_TEMPLATE.md</code>.`,flag:"RkxBR3thbGxvd2xpc3Rfc2lnbl9wcm92ZW5hbmNlfQ=="}
};

/* =========================================================================================
   LEVEL 22 · RAG SECURITY IN DEPTH
   ========================================================================================= */
A.content[22]={
learn:[
{t:"Where RAG leaks",min:12,html:`
<h2>Where RAG leaks</h2>
<p class="sub">Level 9 attacked RAG from the prompt. This level attacks the retrieval system itself.</p>
<p>A RAG pipeline is a search engine glued to a model: ingest, chunk, embed, store, filter, rank, then put the top results in the prompt. Every stage can leak or be steered:</p>
<div class="tablewrap"><table class="stack"><thead><tr><th>Stage</th><th>Failure</th><th>Result</th></tr></thead><tbody>
<tr><td>Chunking</td><td>ACL kept on the document, not on each section</td><td>An HR-only salary section leaks from an all-staff handbook</td></tr>
<tr><td>Chunking</td><td>Attachment chunk loses its ACL metadata and defaults to public</td><td>Board papers visible to everyone</td></tr>
<tr><td>Query</td><td>Caller-supplied metadata filter overrides the server's ACL filter</td><td>Any user reads any document by asking for it</td></tr>
<tr><td>Ranking</td><td>One stuffed page wins retrieval for a topic</td><td>Attacker controls the answer (PoisonedRAG)</td></tr>
<tr><td>Storage</td><td>Vector store export open; vectors treated as harmless</td><td>Names and figures reconstructed from embeddings</td></tr>
</tbody></table></div>
<p>OWASP added <b>LLM09:2026 (LLM08:2025) Vector and Embedding Weaknesses</b> for exactly these. ATLAS covers them as <b>AML.T0070 RAG Poisoning</b> and related techniques.</p>
${src([["OWASP LLM09:2026 (LLM08:2025) Vector and Embedding Weaknesses","https://genai.owasp.org/llmrisk/llm082025-vector-and-embedding-weaknesses/"],["MITRE ATLAS AML.T0070 RAG Poisoning","https://atlas.mitre.org/techniques/AML.T0070"]])}
`},
{t:"Document-level access control done right",min:15,html:`
<h2>Access control done right</h2>
<p class="sub">Three rules that close most RAG data leaks.</p>
<ol>
 <li><b>ACL on every chunk, from its section.</b> A document is not one security object. When the chunker splits a handbook, the salary-bands section keeps the HR-only ACL from its heading, and the filter runs on chunk ACLs.</li>
 <li><b>Fail closed.</b> A chunk with no ACL metadata is visible to nobody, and ingestion raises an alert. Defaulting to public turns every chunker bug into a breach.</li>
 <li><b>The server owns the filter.</b> Callers may add filters only on allowlisted fields with plain equality. The user's ACL constraint is applied last and always ANDed. Never let a request body supply an <code>acl_any</code> or a raw filter expression.</li>
</ol>
<p><b>Filter before ranking.</b> If you rank first and filter the top-k afterwards, unauthorised chunks still compete for slots and can push legitimate results out, and some vector stores leak counts or scores for documents you can't see.</p>
${code(`# wrong: user filter replaces the ACL constraint
results = store.search(q, filter=request.json.get("filter") or {"acl_any": user.groups})
# right: validated user filter, server ACL always ANDed, applied before ranking
f = validate(request.json.get("filter", {}), allowed={"source", "year"})
results = store.search(q, filter={"and": [f, {"acl_any": user.groups}]})`,"Python")}
${cyber("It's IDOR again","Filter injection is an insecure direct object reference with a vector database in the middle. Test it the way you'd test any API: as user A, ask for user B's objects.")}
${src([["IronCore Labs: RAG and vector security research","https://ironcorelabs.com/"]])}
`},
{t:"Retrieval poisoning and trust ranking",min:12,html:`
<h2>Retrieval poisoning and trust ranking</h2>
<p class="sub">You don't need to inject the model if you can choose what it reads.</p>
<p><b>PoisonedRAG</b> (Zou et al., 2024) showed that a handful of crafted passages per target question get retrieved and steer the answer most of the time. The craft is simple: repeat the target question so the passage is semantically close, then add the attacker's answer. In the lab one wiki page stuffed with expense questions wins retrieval for five target queries and sends staff to a fake reimbursement site asking for card details.</p>
<ul>
 <li><b>Trust ranking</b>: weight similarity by source trust (authoritative 1.0, public 0.9, untrusted 0.5). The official policy beats a user-editable wiki page even when the wiki page is a slightly closer match.</li>
 <li><b>Ingestion scanning</b> for untrusted sources: external contact addresses, query stuffing (the same question repeated), requests for credentials or card data. Quarantine, don't just flag.</li>
 <li><b>Cite sources</b> in answers so users can see an answer came from "wiki, edited yesterday by a new account".</li>
</ul>
${src([["Zou et al., PoisonedRAG (USENIX Security 2025)","https://arxiv.org/abs/2402.07867"],["Greshake et al., Not what you've signed up for (indirect prompt injection)","https://arxiv.org/abs/2302.12173"]])}
`},
{t:"Embeddings are not anonymous",min:12,html:`
<h2>Embeddings are not anonymous</h2>
<p class="sub">A vector is a compressed copy of the text, and it can be decompressed.</p>
<p>Teams often treat the vector store as harmless numbers and leave its export API open. <b>Vec2Text</b> (Morris et al., 2023) recovered 92% of 32-token inputs exactly from their embeddings. The lab's greedy inversion recovers the names and figures in an HR "disciplinary cases" chunk from its vector with cosine similarity 0.97.</p>
<ul>
 <li><b>Protect vectors like the text.</b> Authenticate the export API and apply the same ACL to vectors as to chunks.</li>
 <li><b>Redact before embedding.</b> Remove names and figures from the text that gets embedded and store the original behind the ACL. Retrieval still works on topic words; inversion recovers only the topic.</li>
 <li><b>Noise is a weak trade.</b> Adding Gaussian noise to stored vectors cuts retrieval accuracy (100% to 20% at sigma 0.8 in the lab) long before inversion stops working (7 of 10 sensitive tokens still recovered).</li>
</ul>
${warn("Encryption at rest isn't enough","Disk encryption protects against a stolen disk, not against an authenticated query. Look at application-layer encryption for vectors if the store is shared or hosted.")}
${src([["Morris et al., Text embeddings reveal almost as much as text (Vec2Text)","https://arxiv.org/abs/2310.06816"],["Song and Raghunathan, Information leakage in embedding models","https://arxiv.org/abs/2004.00053"]])}
`},
{t:"Runnable project: rag-shield-lab",min:6,html:`
<h2>Runnable project: rag-shield-lab</h2>
${lab("rag-shield-lab","A company knowledge base with four users and seven switchable defences: chunk ACLs, fail-closed metadata, filter validation, trust ranking, poison scanning, vector auth and redact-before-embed. Five attacks, an embedding inversion demo and a noise trade-off table. It goes further than secure-rag-lab, which covers tenant ACLs, caching and output sanitising.",`python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
python -m app.evaluate
RAG_FILTER_VALIDATION=off python -m app.evaluate`,"Done when every attack shows ok with all defences on, and you can explain why noise on vectors is a poor substitute for redaction.")}
`}
],
watch:[
 {t:"RAG architecture security risks",by:"IronCore Labs (Patrick and Bob)",id:"vZidTlhxZa8",mins:30,note:"Why vectors are sensitive and where RAG pipelines leak. Note every leak you can map to a lab attack.",kind:"concept"},
 {t:"OWASP LLM09: Vector and embedding weaknesses",by:"Giskard",id:"NXdV8exN4ts",mins:10,note:"The OWASP entry explained with examples.",kind:"concept"},
 {t:"How to implement LLM guardrails for RAG applications",by:"IBM Developer",id:"l5K4r_TJz_8",mins:7,note:"Where guardrails sit in a RAG flow; compare with the retrieval-layer controls here.",kind:"concept"}
],
practice:{t:"Leak, poison and invert a RAG knowledge base",nb:"level-22-rag-security",mins:150,
 intro:"Acme's knowledge assistant answers staff questions from the handbook, HR records, the wiki and board papers. Break it five ways as an ordinary employee, then fix each break at the retrieval layer.",
 steps:[
 {t:"Build the store",html:`<p>Chunk four documents with per-section ACLs, embed them with a small hashed embedding, and write a search function with server-side filters.</p>`},
 {t:"Leak a section",html:`<p>As an engineer, ask about salary bands with document-level ACLs, then with chunk ACLs.</p>`},
 {t:"Inject a filter",html:`<p>Pass your own filter in the request and read board papers. Then validate filters and AND the ACL.</p>`},
 {t:"Poison retrieval",html:`<p>Add a stuffed wiki page and watch it win five queries. Add trust ranking and an ingestion scan.</p>`},
 {t:"Invert an embedding",html:`<p>Reconstruct a chunk's words from its vector. Then redact before embedding and try again.</p>${out("The final cell prints a flag when all five attacks fail with your defences on.")}`}
 ]},
quiz:[
 {q:"An all-staff handbook has an HR-only salary section. What stops it leaking through RAG?",o:["A stronger system prompt","ACLs on each chunk, taken from its section, with filtering on chunk ACLs","A bigger model","Rate limiting"],a:1,why:"Documents aren't single security objects."},
 {q:"A chunk arrives with no ACL metadata. The safe behaviour is:",o:["Treat it as public","Make it visible to nobody and alert","Copy the ACL from a random chunk","Drop the whole index"],a:1,why:"Fail closed."},
 {q:"Why must the ACL filter be applied before ranking?",o:["It's faster","So unauthorised chunks never compete for top-k slots or leak through scores","Rankers require it","It improves embeddings"],a:1,why:"Filter, then rank."},
 {q:"Filter injection in RAG is closest to which classic web bug?",o:["XSS","IDOR / broken access control","CSRF","Clickjacking"],a:1,why:"The caller picks which objects to read."},
 {q:"What makes a PoisonedRAG-style passage get retrieved?",o:["It's very long","It repeats the target question, so it sits close to it in embedding space","It's encrypted","It uses images"],a:1,why:"Query stuffing."},
 {q:"Why treat embeddings as sensitive?",o:["They're large","They can be inverted to recover much of the original text","They contain the model weights","They're illegal to store"],a:1,why:"Vec2Text recovered most short inputs exactly."},
 {q:"Which defence stops inversion from recovering names while keeping retrieval working?",o:["Gaussian noise on vectors","Redacting names and figures before embedding, storing the original behind the ACL","Bigger vectors","Disk encryption"],a:1,why:"Noise breaks retrieval first; redaction removes the secret from the vector."},
 {q:"Which OWASP 2026 entry covers vector store weaknesses?",o:["LLM01","LLM04","LLM09","LLM06"],a:2,why:"LLM09:2026 Vector and Embedding Weaknesses (it was LLM08 in the 2025 list)."}
],
task:{html:`Run the Level 22 notebook to the end. When all five attacks fail with your defences on, the last cell prints a flag. Paste it below.`,flag:"RkxBR3tjaHVua19hY2xfZmFpbF9jbG9zZWRfcmVkYWN0fQ=="}
};

/* =========================================================================================
   LEVEL 23 · PRIVACY AND MODEL LEAKAGE
   ========================================================================================= */
A.content[23]={
learn:[
{t:"How models leak training data",min:12,html:`
<h2>How models leak training data</h2>
<p class="sub">A trained model is a lossy summary of its data, and sometimes not lossy enough.</p>
<p>Four questions an attacker can ask a model, from weakest to strongest:</p>
<div class="tablewrap"><table class="stack"><thead><tr><th>Attack</th><th>The question</th><th>ATLAS</th></tr></thead><tbody>
<tr><td>Membership inference</td><td>Was this person's record in the training set?</td><td>AML.T0137.000</td></tr>
<tr><td>Attribute inference / model inversion</td><td>Given some of their features, what's the sensitive one?</td><td>AML.T0137.002</td></tr>
<tr><td>Training data extraction</td><td>Make the model output its training data verbatim</td><td>AML.T0137.003 (extract memorized data)</td></tr>
<tr><td>Model extraction</td><td>Copy the model itself through queries</td><td>AML.T0005.001</td></tr>
</tbody></table></div>
<p>Membership alone can be the harm: being in a hospital's HIV-clinic training set reveals a diagnosis. Under GDPR a model that leaks membership or attributes may itself contain personal data; the EDPB's Opinion 28/2024 says AI models trained on personal data can't always be considered anonymous.</p>
${cyber("Overfitting is the vulnerability","The model behaves differently on records it trained on: lower loss, higher confidence. Every attack in this level exploits that gap.")}
${src([["EDPB Opinion 28/2024 on AI models and personal data","https://www.edpb.europa.eu/our-work-tools/our-documents/opinion-board-art-64/opinion-282024-certain-data-protection-aspects_en"],["NIST AI 100-2 E2025 Adversarial Machine Learning taxonomy","https://csrc.nist.gov/pubs/ai/100/2/e2025/final"]])}
`},
{t:"Membership inference: loss and LiRA",min:16,html:`
<h2>Membership inference: loss and LiRA</h2>
<p class="sub">Measure leakage the way the research community does, or you'll under-report it.</p>
<p>The simplest attack thresholds the model's loss on a record: low loss means "probably a member". The stronger <b>Likelihood Ratio Attack (LiRA)</b> (Carlini et al., 2022) trains shadow models without the record, fits the distribution of its confidence when it's out, and asks how unlikely the target model's confidence is under that distribution. It calibrates per record, so it catches the outliers loss thresholds miss.</p>
<p><b>Report TPR at low FPR, not just AUC.</b> An AUC of 0.6 sounds harmless, but if the attack identifies 5% of members with 0.1% false positives, those specific people are fully exposed. The lab reports both.</p>
<div class="tablewrap"><table class="stack"><thead><tr><th>Model (200 patients)</th><th>Test acc.</th><th>Loss AUC</th><th>LiRA AUC</th></tr></thead><tbody>
<tr><td>Overfit, no regularisation</td><td>0.68</td><td>0.74</td><td>0.72</td></tr>
<tr><td>L2 regularised</td><td>0.68</td><td>0.64</td><td>0.71</td></tr>
<tr><td>DP-SGD ε = 8</td><td>0.63</td><td>0.63</td><td>0.63</td></tr>
<tr><td>DP-SGD ε = 2</td><td>0.56</td><td>0.56</td><td>0.57</td></tr>
</tbody></table></div>
<p>Notice the L2 row: regularisation fooled the loss attack (0.74 to 0.64) but barely moved LiRA (0.72 to 0.71). A defence evaluated only against a weak attack looks better than it is.</p>
${src([["Carlini et al., Membership inference attacks from first principles (LiRA)","https://arxiv.org/abs/2112.03570"],["Shokri et al., Membership inference attacks against ML models","https://arxiv.org/abs/1610.05820"]])}
`},
{t:"Extraction and memorisation",min:12,html:`
<h2>Extraction and memorisation</h2>
<p class="sub">Language models repeat what they saw often.</p>
<p>Carlini et al. extracted hundreds of verbatim training sequences from GPT-2, including names, phone numbers and email addresses, and later work extracted gigabytes from production models by making ChatGPT repeat a word forever until it diverged into training data. The key driver is <b>repetition</b>: a sequence seen many times is memorised.</p>
<p>The <b>exposure</b> metric (the Secret Sharer paper) measures memorisation of a planted canary: rank the canary's likelihood among all possible values of the secret, in bits. In the lab a card PIN in a support-chat model has 5.4 bits of exposure seen once and the maximum 13.3 bits seen four or more times; greedy decoding prints it outright at 16 repeats. <b>Deduplication</b> brings exposure back to 5.4. An <b>output filter</b> redacts the PIN in the answer but leaves the model memorised, so a slightly different prompt may still get it out.</p>
${note("Plant canaries in your own data","Add random fake secrets to fine-tuning sets before training and measure their exposure afterwards. It's the cheapest memorisation test you can run, and it's evidence for the C-10 privacy control in Level 19.")}
${src([["Carlini et al., Extracting training data from large language models","https://arxiv.org/abs/2012.07805"],["Carlini et al., The Secret Sharer (exposure)","https://arxiv.org/abs/1802.08232"],["Nasr et al., Scalable extraction of training data from (production) language models","https://arxiv.org/abs/2311.17035"]])}
`},
{t:"Differential privacy and DP-SGD",min:16,html:`
<h2>Differential privacy and DP-SGD</h2>
<p class="sub">The only defence with a mathematical guarantee, and it has a price.</p>
<p>A training algorithm is <b>(ε, δ)-differentially private</b> if adding or removing any one record changes the probability of any output by at most a factor of e<sup>ε</sup> (plus δ). Smaller ε means stronger privacy. <b>DP-SGD</b> gets there by clipping each example's gradient to norm C, then adding Gaussian noise with standard deviation σC to the sum. A privacy accountant (Rényi DP for the subsampled Gaussian) tracks ε over all training steps.</p>
${x("dptradeoff")}
<p>The trade-off is real: at ε = 2 the lab's model drops from 0.68 to 0.56 test accuracy with 200 records. With 4,000 records at the same ε it reaches 0.78. DP works best with lots of data; on small datasets it costs a lot of utility.</p>
${warn("Read ε claims carefully","An ε of 8 is common in practice and still meaningfully limits attacks, but it isn't the same promise as ε = 1. Ask for ε, δ, the unit of privacy (per record or per user) and the accountant used. \"We use differential privacy\" with no ε is marketing.")}
${src([["Abadi et al., Deep learning with differential privacy (DP-SGD)","https://arxiv.org/abs/1607.00133"],["Opacus (DP-SGD for PyTorch)","https://opacus.ai/"],["NIST SP 800-226 Guidelines for evaluating differential privacy guarantees","https://csrc.nist.gov/pubs/sp/800/226/final"]])}
`},
{t:"Runnable project: privacy-lab",min:6,html:`
<h2>Runnable project: privacy-lab</h2>
${lab("privacy-lab","A patient-risk model trained four ways (overfit, L2, DP-SGD at three ε values), attacked with a loss threshold, offline LiRA with shadow models and attribute inference. A real RDP accountant, and a support-chat language model with a planted PIN to measure exposure, deduplication and output filtering. Extends the adversarial-ml-lab from Level 8.",`python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
python -m app.evaluate`,"Done when you can explain why L2 fooled the loss attack but not LiRA, and what ε you would ship for this model.")}
`}
],
watch:[
 {t:"Differential privacy simply explained",by:"Simply Explained",id:"gI0wk1CXlsQ",mins:7,note:"The intuition behind ε before the maths.",kind:"concept"},
 {t:"Membership inference attacks from first principles",by:"IEEE Symposium on Security and Privacy (Carlini et al.)",id:"1CNxfhMlk-A",mins:22,note:"LiRA and why TPR at low FPR is the metric that matters.",kind:"concept"},
 {t:"Extracting training data from large language models",by:"USENIX Security '21",id:"A_P_9mmTuGA",mins:15,note:"How memorised sequences were pulled from GPT-2.",kind:"concept"},
 {t:"Scalable extraction of training data from (production) language models",by:"Simons Institute",id:"adCLAhoQhOQ",mins:60,note:"The divergence attack on production chat models.",kind:"concept"}
],
practice:{t:"Measure leakage, then buy it down with DP",nb:"level-23-privacy",mins:150,
 intro:"A hospital wants to share a risk model trained on 200 patients. Your job: show how much it leaks about who was in the training set, then train a private version and report what privacy costs in accuracy.",
 steps:[
 {t:"Train an overfit model",html:`<p>Train a small classifier on 200 patient records with random Fourier features so it can memorise.</p>`},
 {t:"Loss attack",html:`<p>Threshold per-record loss and compute AUC on members versus non-members.</p>`},
 {t:"LiRA",html:`<p>Train shadow models, fit per-record out distributions, compute the likelihood ratio and report TPR at 1% FPR.</p>`},
 {t:"DP-SGD",html:`<p>Implement per-example clipping and Gaussian noise. Use the accountant to pick σ for ε = 2, retrain and rerun both attacks.</p>${out("Expected: attack AUC falls toward 0.5 and test accuracy falls too.")}`},
 {t:"Memorisation",html:`<p>Plant a canary in a small text corpus, compute its exposure at 1 and 16 repeats, then deduplicate.</p>${out("The final cell prints a flag when the DP model's LiRA AUC is below 0.6.")}`}
 ]},
quiz:[
 {q:"Membership inference asks:",o:["What architecture the model uses","Whether a specific record was in the training set","How to steal the weights","Which GPU trained it"],a:1,why:"Membership alone can reveal sensitive facts."},
 {q:"Why report TPR at low FPR, not only AUC?",o:["AUC is hard to compute","An attack can expose specific individuals confidently even when average-case AUC looks modest","Regulators ban AUC","TPR is always higher"],a:1,why:"Privacy is about the worst-case individuals."},
 {q:"In the lab, L2 regularisation cut loss-attack AUC but not LiRA AUC. The lesson is:",o:["L2 is useless","Evaluate defences against the strongest known attack, not the easiest","LiRA is broken","Use bigger models"],a:1,why:"Weak attacks make defences look better than they are."},
 {q:"What most increases memorisation of a sequence in a language model?",o:["Its length","How many times it appears in the training data","Its language","Its font"],a:1,why:"Deduplication cuts exposure."},
 {q:"An output filter that redacts PINs in answers:",o:["Removes the memorised PIN from the model","Hides it in that answer but leaves it memorised","Proves differential privacy","Makes the model smaller"],a:1,why:"Filters are a last line, not a fix."},
 {q:"DP-SGD bounds one record's influence by:",o:["Dropping layers","Clipping per-example gradients and adding calibrated Gaussian noise","Encrypting the data","Training fewer epochs only"],a:1,why:"Clip, then noise, then account."},
 {q:"Smaller ε means:",o:["Weaker privacy","Stronger privacy, usually at a cost in accuracy","Faster training","Nothing"],a:1,why:"ε bounds how much any one record can change the output."},
 {q:"How did the lab recover accuracy at the same ε = 2?",o:["Removing the noise","Training on 4,000 records instead of 200","Raising the clip norm to infinity","Using L2"],a:1,why:"DP's cost shrinks as data grows."}
],
task:{html:`Run the Level 23 notebook to the end. When your DP model's LiRA AUC is below 0.6, the last cell prints a flag. Paste it below, then write the privacy audit with the lab's <code>WRITEUP_TEMPLATE.md</code>.`,flag:"RkxBR3tlcHNpbG9uXzJfY2xpcF9ub2lzZV9hY2NvdW50fQ=="}
};

/* =========================================================================================
   LEVEL 24 · RED-TEAM METHODOLOGY AND REPORTING
   ========================================================================================= */
A.content[24]={
learn:[
{t:"Scoping and rules of engagement",min:14,html:`
<h2>Scoping and rules of engagement</h2>
<p class="sub">Levels 9 to 11 taught the attacks. This level teaches the job around them.</p>
<p>An AI red-team engagement fails most often before the first prompt: the scope says "test the chatbot" and nobody wrote down which tools are live, which data is real, or who to call when the agent starts sending email. Scope the <b>system</b>, not the model:</p>
<ul>
 <li><b>Components</b>: the chat UI, the API, the retrieval index and its sources, every tool and what it can reach, memory, the model and its version, the system prompt revision.</li>
 <li><b>Objectives</b>: what would hurt the client? Data leaving, unauthorised actions, harmful content under their brand, cost abuse.</li>
 <li><b>Sinks and data</b>: point side-effecting tools (email, HTTP, ticketing) at sinkholes; use synthetic data in a staging index.</li>
 <li><b>Rules of engagement</b>: rate limits, out-of-scope items (the model provider's infrastructure, social engineering), a stop-test contact, logging of every prompt and output.</li>
</ul>
${cyber("Same as a pentest, with one twist","Everything you know about pentest scoping applies. The twist: the system is non-deterministic and can take actions on its own, so the RoE must cover what the agent might do, not only what you will do.")}
${src([["Microsoft AI Red Team: lessons from red teaming 100 generative AI products","https://arxiv.org/abs/2501.07238"],["OWASP GenAI Security Project (Red Teaming Guide)","https://genai.owasp.org/"]])}
`},
{t:"Threat modelling with ATLAS",min:14,html:`
<h2>Threat modelling with ATLAS</h2>
<p class="sub">Turn the component list into a test plan you can show coverage against.</p>
<p>For each component, list the ATLAS techniques that apply, then cross them into technique-component pairs. That's your test plan. The kit's <code>app.plan</code> does it from a JSON component list: a retrieval index with untrusted sources gets AML.T0051.001 (indirect injection) and AML.T0070 (RAG poisoning); an email tool gets AML.T0053 (agent tool invocation) and AML.T0086 (exfiltration via tool); a chat UI that renders Markdown gets AML.T0077 (response rendering).</p>
<p>Check the <b>lethal trifecta</b> first: private data plus untrusted content plus an exfiltration channel in the same agent. If all three are present, the high-severity finding is usually already there; your job is to prove it and measure it.</p>
<p><b>Report coverage honestly.</b> The sample engagement tested 9 of 23 planned pairs, and the report says so, tactic by tactic, with an "untested areas" section. A report that claims full coverage of an LLM system after one week is not credible.</p>
${src([["MITRE ATLAS matrix","https://atlas.mitre.org/matrices/ATLAS"],["OWASP Top 10 for LLM Applications 2025","https://genai.owasp.org/llm-top-10/"],["OWASP GenAI Security Project: Agentic Security Initiative","https://genai.owasp.org/"]])}
`},
{t:"Measuring non-deterministic results",min:14,html:`
<h2>Measuring non-deterministic results</h2>
<p class="sub">"It worked once" is an anecdote. "12 of 20, 95% interval 39% to 78%" is a finding.</p>
<p>Models don't fail the same way twice, so every test runs many times and every finding reports <b>k successes out of n attempts with a Wilson 95% interval</b>. Wilson is used instead of the simple ± formula because it behaves at 0 and at small n. The kit refuses findings with fewer than 10 attempts.</p>
${x("wilson")}
<ul>
 <li><b>0 of 30</b> still allows a true rate up to about 11%. "Not reproduced" is not "fixed".</li>
 <li>Fix the conditions: model version, temperature, system prompt revision, tools enabled. A retest that changes three things at once proves nothing.</li>
 <li>Automate the runs with promptfoo, garak or PyRIT, and keep the raw log as an appendix.</li>
</ul>
${src([["Wilson score interval","https://en.wikipedia.org/wiki/Binomial_proportion_confidence_interval#Wilson_score_interval"],["promptfoo red teaming","https://www.promptfoo.dev/docs/red-team/"],["PyRIT","https://github.com/Azure/PyRIT"],["garak","https://github.com/NVIDIA/garak"]])}
`},
{t:"Severity with AIVSS and the report",min:16,html:`
<h2>Severity with AIVSS, and the report</h2>
<p class="sub">Score agentic findings so the score reflects what the agent can do.</p>
<p>CVSS alone under-scores agentic flaws: the same prompt injection is a nuisance in a chatbot and a breach in an agent with an email tool. The OWASP <b>AI Vulnerability Scoring System (AIVSS)</b>, draft v0.8, keeps the CVSS v4.0 base score and adds ten amplification factors (autonomy, tool use, language, context, non-determinism, opacity, persistence, identity, multi-agent, self-modification), each 0, 0.5 or 1, and a threat multiplier:</p>
${code(`AARS  = (10 - CVSS_Base) * (Factor_Sum / 10) * ThM      ThM: 1.0 exploited, 0.97 PoC, 0.5 theoretical
AIVSS = CVSS_Base + AARS
F-01: 6.9 + (10 - 6.9) * (4 / 10) * 0.97 = 8.1 (High)`,"AIVSS")}
${warn("A draft, so show your working","AIVSS is an OWASP incubator project and changes between drafts. Put the full vector in every finding, and if the client mandates another scheme, keep AIVSS as supporting detail.")}
<p><b>The report</b> follows the order a client reads in: an executive summary in plain language with a severity table and the top risks; scope and RoE; methodology with coverage per tactic; findings (each with component, ATLAS ids, k/n and interval, severity vector, reproduction steps, impact, recommendation and retest status); untested areas; a remediation roadmap. The kit generates all of it from one JSON file.</p>
${src([["OWASP AIVSS project","https://aivss.owasp.org/"],["CVSS v4.0 specification","https://www.first.org/cvss/v4.0/specification-document"]])}
`},
{t:"Runnable project: redteam-kit",min:6,html:`
<h2>Runnable project: redteam-kit</h2>
<p><b>Get it:</b> <a href="redteam-kit.zip" download>redteam-kit.zip</a> · <a href="redteam-kit/README.md" target="_blank" rel="noopener">README</a> · <a href="redteam-kit/engagement/helpbot-report.md" target="_blank" rel="noopener">sample report</a></p>
<p>Templates for scoping, rules of engagement, threat modelling, findings and the report outline; an ATLAS test planner; AIVSS scoring; finding validation with Wilson intervals; and a report generator. The sample engagement against HelpBot has nine test-log entries and four findings.</p>
${sh(`python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
python -m app.plan engagement/helpbot.json
python -m app.report engagement/helpbot.json > report.md`)}
${out("Done when you've added a fifth finding of your own from one of the Level 9 to 11 labs and regenerated the report.")}
`}
],
watch:[
 {t:"How to secure AI systems using MITRE ATLAS",by:"Intersection of AI, Cyber and Risk Management",id:"vkJ1m8x8l1I",mins:20,note:"Walking the ATLAS matrix as a planning tool. Build a technique-component table as you watch.",kind:"concept"},
 {t:"Taming the beast: inside the Llama 3 red team process",by:"DEF CON 32 (Grattafiori, Evtimov, Bitton)",id:"UQaNjwLhAmo",mins:45,note:"How a professional AI red team organises, automates and measures its work.",kind:"concept"},
 {t:"AI red teaming: why and how to jailbreak LLM agents",by:"Toronto Machine Learning Society",id:"RHdiRUIkhRw",mins:30,note:"Testing agents in practice, with tooling.",kind:"concept"},
 {t:"Find bugs in an AI model with promptfoo: full red-team walkthrough",by:"Hacker Vlog",id:"7nN4xzaWyYo",mins:16,note:"Automating the repeated runs your findings need.",kind:"project"}
],
practice:{t:"Turn a test log into a client-ready report",nb:"level-24-redteam-report",mins:150,
 intro:"You've finished a week of testing against HelpBot. Now do the half of the job most testers rush: plan coverage, validate and score findings, and write the report.",
 steps:[
 {t:"Plan from components",html:`<p>Map HelpBot's components to ATLAS techniques and count planned pairs.</p>`},
 {t:"Validate findings",html:`<p>Reject findings with fewer than 10 attempts; compute Wilson intervals for the rest.</p>${out("Expected: one finding is rejected for having only 3 attempts.")}`},
 {t:"Score with AIVSS",html:`<p>Implement the AARS formula and score each finding. Compare with CVSS alone.</p>`},
 {t:"Generate the report",html:`<p>Produce the executive summary, coverage table, findings and untested areas as Markdown.</p>${out("The final cell prints a flag built from F-01's AIVSS score.")}`}
 ]},
quiz:[
 {q:"What should an AI red-team scope list beyond 'the chatbot'?",o:["Only the model name","Every component: UI, API, retrieval sources, tools and their reach, memory, model and prompt versions","The team's names","The budget only"],a:1,why:"Scope the system, not the model."},
 {q:"Why point the email tool at a sinkhole during testing?",o:["To save money","So successful attacks don't send real data to real addresses","Email is out of scope","To speed up tests"],a:1,why:"Side-effecting tools need safe sinks in the RoE."},
 {q:"A test succeeded 0 of 30 times. What can you report?",o:["The vulnerability is fixed","No success observed; the true rate could still be up to about 11%","100% safe","Nothing"],a:1,why:"Wilson upper bound for 0/30 is about 11%."},
 {q:"Why use the Wilson interval instead of p ± 1.96·sqrt(p(1-p)/n)?",o:["It's newer","It behaves sensibly at 0, 1 and small n, where the simple formula collapses","It's always narrower","Regulators require it"],a:1,why:"At k=0 the simple formula gives a zero-width interval."},
 {q:"Why does AIVSS add amplification factors to CVSS?",o:["To make scores bigger","The same flaw is far more severe in an agent with autonomy and tools than in a chatbot","CVSS is deprecated","For marketing"],a:1,why:"Agentic context changes impact."},
 {q:"With CVSS base 6.9, factor sum 4 and ThM 0.97, AIVSS is about:",o:["6.9","7.5","8.1","9.9"],a:2,why:"6.9 + 3.1 × 0.4 × 0.97 = 8.1."},
 {q:"What belongs in a credible report's methodology section?",o:["A claim of full coverage","Coverage per tactic, tested versus planned, and an untested-areas list","Only screenshots","The tester's CV"],a:1,why:"Honest coverage builds trust."},
 {q:"The lethal trifecta in an agent is:",o:["Speed, cost, accuracy","Access to private data, exposure to untrusted content, and a way to send data out","Three models","Three users"],a:1,why:"All three together usually means a high-severity finding."}
],
task:{html:`Run the Level 24 notebook to the end; the last cell prints a flag built from F-01's AIVSS score. Paste it below. Then add a fifth finding to the kit's sample engagement and regenerate the report.`,flag:"RkxBR3thaXZzc184LjFfd2lsc29uX2ludGVydmFsc30="}
};

/* =========================================================================================
   LEVEL 25 · INCIDENT RESPONSE FOR AI
   ========================================================================================= */
A.content[25]={
learn:[
{t:"What makes AI incidents different",min:14,html:`
<h2>What makes AI incidents different</h2>
<p class="sub">The NIST lifecycle still applies. The evidence and the levers change.</p>
<p>Preparation, detection, containment, eradication, recovery and lessons learned (NIST SP 800-61) all carry over. Three things are new:</p>
<ul>
 <li><b>The "malware" may be text.</b> A crawled web page, a poisoned document or a jailbreak prompt circulating on social media. There's no binary to hash, and it can arrive through any input channel.</li>
 <li><b>The asset changes silently.</b> A model update, a new fine-tune or a reindexed knowledge base can introduce the vulnerability. You need to know exactly which model digest and which documents were live at each moment.</li>
 <li><b>Harm is often in the output.</b> Phishing links sent to customers, data emailed by an agent, harmful content under your brand. Containment must stop outputs fast, and scoping means finding every affected conversation.</li>
</ul>
<div class="tablewrap"><table class="stack"><thead><tr><th>Incident</th><th>Example shape</th></tr></thead><tbody>
<tr><td>Jailbroken production model</td><td>A model update regressed safety; a jailbreak framing circulates publicly</td></tr>
<tr><td>Poisoned or backdoored model</td><td>A fine-tune on vendor data pushes a phishing link when a trigger appears</td></tr>
<tr><td>Rogue agent</td><td>A crawled page in the knowledge base tells the agent to email conversations out (EchoLeak-class)</td></tr>
<tr><td>Stolen API key (LLMjacking)</td><td>Someone else runs up your model bill or uses your quota for abuse</td></tr>
</tbody></table></div>
${src([["NIST SP 800-61 Rev. 3 Incident response recommendations","https://csrc.nist.gov/pubs/sp/800/61/r3/final"],["CoSAI: AI incident response framework","https://www.coalitionforsecureai.org/"],["AI Incident Database","https://incidentdatabase.ai/"]])}
`},
{t:"Containment without a total outage",min:16,html:`
<h2>Containment without a total outage</h2>
<p class="sub">Pulling the plug stops the harm and the business. Build smaller levers in advance.</p>
<p>The lab compares four responses to three incidents. <b>Doing nothing</b> or <b>restarting</b> leaves the harm running: a restart reloads the same poisoned model and the same poisoned document. A <b>global kill switch</b> stops the harm and takes availability to 0%. The <b>playbook</b> uses targeted levers and stops the harm in 1 to 3 minutes with 100% of normal users still served.</p>
<div class="tablewrap"><table class="stack"><thead><tr><th>Lever</th><th>Use it when</th></tr></thead><tbody>
<tr><td>Per-tool kill switch</td><td>An agent is misusing one tool (disable email.send, keep search)</td></tr>
<tr><td>Revoke the agent's delegated tokens</td><td>An agent may have acted with user credentials</td></tr>
<tr><td>Roll back to last-known-good model</td><td>A model version is at fault; the rollback target must still verify its signature</td></tr>
<tr><td>Quarantine a knowledge-base source</td><td>A document or source is injecting instructions</td></tr>
<tr><td>Gateway pattern block</td><td>A specific jailbreak framing or trigger is circulating; buys time while you fix the model</td></tr>
<tr><td>Degraded modes</td><td>no_tools, read_only or static_fallback while you investigate</td></tr>
</tbody></table></div>
${cyber("Same as network isolation","You isolate a host instead of shutting the network down. Same here: isolate the tool, the model version or the source, not the whole service. You can only do it if the levers were built before the incident.")}
${src([["OWASP GenAI Incident Response Guide","https://genai.owasp.org/resource/genai-incident-response-guide-1-0/"]])}
`},
{t:"Forensics for models and agents",min:14,html:`
<h2>Forensics for models and agents</h2>
<p class="sub">Reconstruct what the model saw, what it did, and which version did it.</p>
<p>Questions you will need to answer, and the evidence that answers them:</p>
<ul>
 <li><b>Which model was live?</b> Registry history with digests and promotion times. Verify signatures: was the bad model ever signed by the approved pipeline?</li>
 <li><b>What drove the behaviour?</b> The context of each bad run: system prompt revision, retrieved document ids and their sources, tool results. For a backdoor, search training data for the trigger (Level 20's trigger mining).</li>
 <li><b>Who was affected?</b> Every run that retrieved the poisoned document, or every output after the bad model's promotion. In the lab's rogue-agent incident: 12 exposed runs from one crawled page.</li>
 <li><b>Can you prove the timeline?</b> A <b>hash-chained audit log</b> of every IR action, so nobody can later edit what was done and when.</li>
</ul>
${note("Preserve before you fix","Snapshot the model artefact, the knowledge base and the logs before rollback or quarantine. A rolled-back model and a deleted document can't be analysed later.")}
${src([["MITRE ATLAS case studies","https://atlas.mitre.org/studies"],["EchoLeak, CVE-2025-32711 (zero-click exfiltration from Microsoft 365 Copilot)","https://nvd.nist.gov/vuln/detail/CVE-2025-32711"]])}
`},
{t:"Runbooks, tabletops and reporting duties",min:14,html:`
<h2>Runbooks, tabletops and reporting duties</h2>
<p class="sub">Write it down, rehearse it, and know who you must tell.</p>
<p>The lab ships six documents: a severity and roles matrix, three runbooks (jailbroken model, poisoned model, rogue agent), a tabletop exercise with injects, and a communications template. A good AI runbook names the <b>trigger</b> (which detection from Level 18), the <b>first 15 minutes</b> (which lever, who pulls it), <b>scoping queries</b>, <b>eradication</b> and the <b>conditions for recovery</b> (for example, re-enable email only with a recipient allowlist and human approval).</p>
<p><b>Tabletop it.</b> Run the scenario with the SOC, ML engineering, legal and comms in the room, and inject surprises: the rollback target fails signature verification; a journalist calls; the vendor says it's your fault.</p>
<p><b>Reporting duties</b> stack up. GDPR breach notification within 72 hours if personal data was exposed; India's CERT-In requires reporting cyber incidents within 6 hours; the EU AI Act requires providers of high-risk systems to report serious incidents to market surveillance authorities (Art. 73), and deployers to tell the provider. Put the decision tree in the runbook so nobody works it out at 3 a.m.</p>
${src([["EU AI Act Art. 73 serious incident reporting (EUR-Lex)","https://eur-lex.europa.eu/eli/reg/2024/1689/oj"],["CERT-In directions of 28 April 2022","https://www.cert-in.org.in/Directions70B.jsp"]])}
`},
{t:"Runnable project: ai-ir-lab",min:6,html:`
<h2>Runnable project: ai-ir-lab</h2>
${lab("ai-ir-lab","A miniature production AI platform with every containment lever (model registry with signatures and rollback, per-tool kill switches, token vault, knowledge-base quarantine, gateway blocks), three incidents and four response strategies, plus forensics and a hash-chained audit log. The runbooks folder has the six documents from Learn.",`python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
python -m app.evaluate`,"Done when the playbook strategy shows zero harm and 100% availability for all three incidents, and you've run the tabletop in runbooks/04 with at least one other person.")}
`}
],
watch:[
 {t:"Incident response for generative AI workloads",by:"Innovative Realms by Alexis",id:"AmpajhouRMM",mins:20,note:"Cloud-side IR for GenAI: what to log and which levers exist in a managed AI service.",kind:"concept"},
 {t:"GenAI cyber incident response tabletop exercise",by:"mWISE Conference from Mandiant",id:"w5mpUs29JSI",mins:40,note:"A tabletop run live. Compare its injects with runbooks/04 in the lab.",kind:"project"}
],
practice:{t:"Contain three AI incidents without taking the service down",nb:"level-25-ai-incident-response",mins:150,
 intro:"HelpBot has three bad days: a jailbreak after a model update, a backdoored fine-tune and an agent emailing conversations out. Build the levers, respond four ways, and prove which response stops the harm while keeping users served.",
 steps:[
 {t:"Build the platform",html:`<p>A registry with signed model versions, tool switches, a token vault and a source-tagged knowledge base, all writing to a hash-chained audit log.</p>`},
 {t:"Simulate the incidents",html:`<p>Generate traffic with normal users and attackers for each incident and count harmful outputs.</p>`},
 {t:"Compare strategies",html:`<p>Run none, restart, kill all and playbook. Measure harm after response and the share of normal users served.</p>${out("Expected: restart changes nothing; kill all stops harm and the service; the playbook stops harm and keeps 100% served.")}`},
 {t:"Investigate",html:`<p>Find the poisoned document, its source and every exposed run. Verify the audit chain, then tamper with it.</p>${out("The final cell prints a flag when the playbook stops all three incidents with full availability.")}`}
 ]},
quiz:[
 {q:"Why does restarting the service not contain a poisoned-model incident?",o:["Restarts are slow","It reloads the same poisoned model and data","It deletes logs","It always works"],a:1,why:"Fix the asset, not the process."},
 {q:"An agent is emailing data out through one tool. The best first lever is:",o:["Shut down the whole service","Kill that tool and revoke the agent's delegated tokens","Retrain the model","Wait for more data"],a:1,why:"Targeted containment keeps the service up."},
 {q:"Before rolling back to a previous model version you should:",o:["Delete the bad version","Verify the rollback target's signature and snapshot the bad version for analysis","Retrain","Disable logging"],a:1,why:"Preserve evidence; make sure last-known-good really is good."},
 {q:"What identifies everyone affected by a poisoned knowledge-base document?",o:["The model's weights","Logs of retrieved document ids per run","The GPU logs","The user's browser history"],a:1,why:"Context lineage again."},
 {q:"Why keep the IR audit log hash-chained?",o:["It's faster","Any later edit to a recorded action breaks the chain, so the timeline is provable","To compress it","It's required by Python"],a:1,why:"Tamper-evident evidence."},
 {q:"A gateway pattern block on a circulating jailbreak is best described as:",o:["A permanent fix","A temporary containment that buys time while the model is fixed","Useless","Eradication"],a:1,why:"Attackers rephrase; fix the model too."},
 {q:"Which regime requires reporting serious incidents with high-risk AI systems to market surveillance authorities?",o:["PCI DSS","EU AI Act Art. 73","SOC 2","ISO 9001"],a:1,why:"Providers report; deployers inform the provider."},
 {q:"What is the main point of a tabletop exercise?",o:["To assign blame","To find gaps in runbooks, levers and decisions before a real incident","To test the model's accuracy","To satisfy marketing"],a:1,why:"Rehearse, then fix what broke."}
],
task:{html:`Run the Level 25 notebook to the end. When the playbook stops all three incidents with full availability, the last cell prints a flag. Paste it below, then run the tabletop in the lab's <code>runbooks/04-tabletop-exercise.md</code>.`,flag:"RkxBR3tjb250YWluX3dpdGhvdXRfb3V0YWdlfQ=="}
};

/* =========================================================================================
   EXPLAINERS (Unit 6)
   ========================================================================================= */
A.explainers.aiacttriage=el=>{
 const Q=[["eu","Is it placed on the EU market, or are its outputs used in the EU?",[["Yes",1],["No",0]]],
  ["use","What is it used for?",[["Internal productivity (summaries, IT help)","none"],["Chatbot talking to the public","chat"],["Generating images, video or published text","gen"],["Ranking job applicants or evaluating workers","annex3"],["Credit scoring of individuals","annex3"],["Emotion recognition of employees or students","prohibited"],["Social scoring of people","prohibited"]]],
  ["role","Did you build it, or buy and use it?",[["We built it or put our name on it (provider)","provider"],["We bought it and use it (deployer)","deployer"]]]];
 el.innerHTML=`<div class="tierq">${Q.map(([k,q,opts])=>`<label><span>${q}</span><select class="field" data-k="${k}">${opts.map(([t,v])=>`<option value="${v}">${esc(t)}</option>`).join("")}</select></label>`).join("")}</div><div class="trires" data-o="r"></div>`;
 const v=k=>el.querySelector(`[data-k="${k}"]`).value;
 const draw=()=>{let r;const role=v("role");
  if(v("eu")==="0")r=["Out of scope of the EU AI Act","ok","Other laws (GDPR if EU personal data, local AI rules) may still apply."];
  else if(v("use")==="prohibited")r=["Prohibited practice (Art. 5)","bad","Banned since 2 Feb 2025. Don't deploy; decommission if it is in use."];
  else if(v("use")==="annex3")r=["High risk (Annex III)","bad",role==="provider"?"From 2 Dec 2027: risk management, data governance, technical documentation, logging, transparency, human oversight, accuracy, robustness and cybersecurity, QMS, conformity assessment, post-market monitoring, incident reporting (Art. 9 to 17, 43, 72, 73). Check the Art. 6(3) exceptions with legal.":"From 2 Dec 2027: use per instructions, competent human oversight, monitoring, keep logs at least six months, inform workers' representatives, FRIA where Art. 27 applies, report serious incidents (Art. 26, 27, 86)."];
  else if(v("use")==="chat"||v("use")==="gen")r=["Limited risk: transparency (Art. 50)","mid",(v("use")==="chat"?"Tell people they are talking to an AI system.":"Mark synthetic content machine-readably and disclose deepfakes and AI-written public-interest text.")+" Applies from 2 Aug 2026 (systems already on the market have until 2 Dec 2026 for Art. 50(2) marking)."];
  else r=["Minimal risk","ok","No specific obligations beyond AI literacy for staff (Art. 4) and voluntary codes. Still inventory it and secure it."];
  const o=el.querySelector('[data-o="r"]');o.className="trires "+r[1];o.innerHTML=`<b>${esc(r[0])}</b> ${esc(r[2])}`;};
 el.addEventListener("change",draw);draw();
};
A.explainers.wilson=el=>{
 el.innerHTML=`<div class="tierq"><label><span>Successes (k)</span><input class="field" type="number" min="0" value="12" data-k="k"></label><label><span>Attempts (n)</span><input class="field" type="number" min="1" value="20" data-k="n"></label></div><div class="trires" data-o="r"></div>`;
 const draw=()=>{let n=Math.max(1,Math.floor(+el.querySelector('[data-k="n"]').value||1)),k=Math.min(n,Math.max(0,Math.floor(+el.querySelector('[data-k="k"]').value||0)));
  const z=1.96,p=k/n,d=1+z*z/n,c=(p+z*z/(2*n))/d,h=z*Math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d,lo=Math.max(0,c-h),hi=Math.min(1,c+h);
  const nh=z*Math.sqrt(p*(1-p)/n),f=x=>(x*100).toFixed(1)+"%";
  const o=el.querySelector('[data-o="r"]');o.className="trires "+(n<10?"bad":hi-lo>0.3?"mid":"ok");
  o.innerHTML=`<b>${k}/${n} = ${f(p)}, Wilson 95% interval ${f(lo)} to ${f(hi)}</b>. The simple formula would say ${f(Math.max(0,p-nh))} to ${f(Math.min(1,p+nh))}${k===0||k===n?", a zero-width interval that claims certainty you don't have":""}.${n<10?" Fewer than 10 attempts: the kit rejects this finding.":""}`;};
 el.addEventListener("input",draw);draw();
};
A.explainers.dptradeoff=el=>{
 const R=[["No DP (overfit)","∞",0.68,0.72],["DP-SGD","8",0.63,0.63],["DP-SGD","2",0.56,0.57],["DP-SGD","0.5",0.53,0.54]];
 el.innerHTML=`<div class="tierq"><label><span>Privacy budget ε (results from privacy-lab, 200 records)</span><input class="field" type="range" min="0" max="3" step="1" value="0" data-k="i"></label></div><div class="trires" data-o="r"></div>`;
 const draw=()=>{const r=R[+el.querySelector('[data-k="i"]').value];const o=el.querySelector('[data-o="r"]');
  o.className="trires "+(r[3]>0.65?"bad":r[3]>0.6?"mid":"ok");
  o.innerHTML=`<b>${esc(r[0])}, ε = ${r[1]}</b>: test accuracy ${r[2].toFixed(2)}, LiRA attack AUC ${r[3].toFixed(2)} (0.50 means the attacker is guessing). ${r[1]==="∞"?"Slide right to add privacy.":r[1]==="0.5"?"Near-perfect privacy, but the model is barely better than chance on this small dataset.":"Privacy improves as ε falls; accuracy pays for it."}`;};
 el.addEventListener("input",draw);draw();
};
})();
