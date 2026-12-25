/* AI Security Academy · Deep dives for Unit 5 (Levels 16 and 17) */
(function(){
const A=window.ACADEMY,{py,sh,txt,json,yaml,cyber,note,warn,table,steps,src,crit,q,ph}=A.H;

/* =========================================================================================
   LEVEL 16 · GOVERNANCE AND THIRD-PARTY RISK
   ========================================================================================= */
A.deep[16]={
intro:"Governance and TPRM in depth: turning NIST AI RMF, ISO/IEC 42001 and the EU AI Act into controls you can evidence, and running AI vendor due diligence that changes contracts, not just spreadsheets.",
chapters:[
{t:"From frameworks to evidence: a crosswalk that survives an audit",min:24,html:`
<h2>From frameworks to evidence</h2>
<p class="sub">Auditors don't ask whether you've read the framework. They ask for evidence that a control operated, for a named system, during a period.</p>
<h3>How the three main instruments relate</h3>
${table(["","NIST AI RMF 1.0 (+ GenAI Profile, AI 600-1)","ISO/IEC 42001:2023","EU AI Act (Regulation 2024/1689)"],[
["Nature","Voluntary framework: Govern, Map, Measure, Manage","Certifiable management-system standard (AIMS) with Annex A controls","Law with obligations by role (provider, deployer) and risk class"],
["Unit of work","Outcomes and suggested actions","Policies, processes, records, continual improvement","Per-system obligations, conformity assessment, documentation"],
["Evidence style","Your own profile and measurements","Audit trail of the management system","Technical documentation (Annex IV), logs, registrations, instructions for use"],
["Who checks","Internal / customers","Accredited certification body","Market surveillance authorities; notified bodies for some high-risk systems"]
])}
<h3>Write controls once, map many times</h3>
${table(["Control (yours)","Evidence","NIST AI RMF","ISO 42001 Annex A (examples)","EU AI Act"],[
["AI system inventory with owner, purpose, risk tier","Inventory export with timestamps","GOVERN 1.6, MAP 1.1","A.4 resources, A.6 lifecycle","Art. 49 registration (high-risk), Art. 26 deployer duties"],
["Pre-release evaluation gate (accuracy, robustness, safety)","CI gate results per release","MEASURE 2.x","A.6.2 verification and validation","Art. 15 accuracy, robustness, cybersecurity"],
["Logging of system operation, retained","Log retention config + sample","MANAGE 4.1","A.6.2.8 event logs","Art. 12 record-keeping, Art. 19/26 log retention"],
["Human oversight design","Oversight procedure + training records","MANAGE 2.x","A.9 use of AI systems","Art. 14 human oversight"],
["Data governance for training data","Data cards, provenance, bias checks","MAP 2.x, MEASURE 2.x","A.7 data for AI systems","Art. 10 data and data governance"],
["Incident handling for AI","Runbooks, incident records","MANAGE 4.3","A.8 information for interested parties","Art. 73 serious incident reporting (providers)"]
])}
<p>(Check clause numbers against the current published texts when you build your own crosswalk; Annex A identifiers in particular are easy to misquote.)</p>
<h3>The EU AI Act timeline, as amended</h3>
<p>The Act entered into force on 1 August 2024. Prohibited practices and AI literacy applied from 2 February 2025; general-purpose AI model obligations from 2 August 2025. The original dates for high-risk obligations (2 August 2026 for Annex III, 2027 for Annex I products) were pushed back by the Digital Omnibus on AI (Regulation (EU) 2026/1744): Annex III high-risk obligations now apply from 2 December 2027 and Annex I product obligations from 2 August 2028. Level 19 and grc-kit track the post-Omnibus dates in detail; always check the Official Journal for the current text.</p>
${warn("Role determines obligations","The same chatbot can make you a deployer (you use a vendor's model) or a provider (you put a system on the market under your name, or substantially modify one). Fine-tuning a general-purpose model and shipping it as your product can change your role. Decide role per system and write the reasoning down.")}
<h3>Evidence that holds up</h3>
<ul>
<li><b>Automated and timestamped</b> (CI artefacts, config exports) beats screenshots.</li>
<li><b>Per system and per period</b>: "the gate ran on every release of system X between January and June".</li>
<li><b>Linked to decisions</b>: a risk acceptance names the person, the residual risk and the review date.</li>
</ul>
${src([["NIST AI RMF 1.0","https://www.nist.gov/itl/ai-risk-management-framework"],["NIST AI 600-1, Generative AI Profile","https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-generative-artificial-intelligence"],["ISO/IEC 42001:2023","https://www.iso.org/standard/81230.html"],["EU AI Act, Regulation (EU) 2024/1689 (EUR-Lex)","https://eur-lex.europa.eu/eli/reg/2024/1689/oj"],["European Commission, AI Act implementation timeline and Digital Omnibus","https://digital-strategy.ec.europa.eu/en/policies/regulatory-framework-ai"]])}
`},
{t:"AI vendor due diligence that changes the contract",min:20,html:`
<h2>AI vendor due diligence</h2>
<p class="sub">Most organisations buy far more AI than they build. TPRM is where most AI risk is actually decided.</p>
<h3>Tier the vendor first</h3>
${table(["Tier","Signal","Depth"],[
["High","Processes confidential or personal data, acts on systems (agents), or supports a high-risk use case","Full questionnaire, evidence review, security testing or POC, contract clauses, annual review"],
["Medium","Internal productivity use with limited data","Core questionnaire, data terms, configuration review"],
["Low","No company data, no integration","Acceptable-use check"]
])}
<h3>The questions that matter most</h3>
${table(["Area","Question","Evidence to request","Contract clause"],[
["Data use","Is our data (prompts, files, outputs) used to train or improve any model? Retention?","DPA, data-flow diagram, retention settings","No training on customer data; retention ≤ N days; deletion on request"],
["Sub-processors","Which model providers process our data, where?","Sub-processor list with regions","Notification and objection rights on changes"],
["Security testing","How do you test for prompt injection, data leakage and agent abuse?","Red-team summary, methodology, remediation SLAs","Right to test; vulnerability notification within N days"],
["Agent authority","What can the product do in our systems? With whose identity?","Permission scopes, admin controls","Least-privilege scopes; customer-controlled kill switch"],
["Model changes","How are model updates communicated and tested?","Change management process","Advance notice of material model changes"],
["Incidents","Have you had AI-specific incidents? How would you tell us?","Incident history, IR plan","Incident notification within 72 hours or less"],
["Regulatory","Your role under the EU AI Act for this product? AI-BOM available?","AI Act self-assessment, AI-BOM","Cooperation with conformity and audits"]
])}
<h3>AI-BOM: what's inside the product</h3>
<p>An AI bill of materials lists models (with versions and providers), datasets, frameworks and services a product depends on. CycloneDX 1.6 includes ML-BOM support and SPDX 3.0 has AI and dataset profiles. Ask for one, and use it when a model provider has an incident or a vulnerable inference server is disclosed: you'll know which vendors are affected.</p>
${json(`{
  "bomFormat": "CycloneDX", "specVersion": "1.6",
  "components": [
    {"type": "machine-learning-model", "name": "support-summariser", "version": "2026.10",
     "supplier": {"name": "Example Vendor"},
     "modelCard": {"modelParameters": {"task": "summarization"},
                   "considerations": {"useCases": ["ticket summaries"]}}},
    {"type": "service", "name": "upstream-llm-api", "provider": {"name": "Model Provider X"}}
  ]
}`)}
${cyber("Same TPRM, new questions","You already ask vendors about encryption, SOC 2 and breach notification. Add training-data use, sub-processor models, injection testing, agent scopes and model-change notice. ai-tprm.html has the full scored questionnaire.")}
${src([["CycloneDX ML-BOM","https://cyclonedx.org/capabilities/mlbom/"],["SPDX 3.0 AI and Dataset profiles","https://spdx.github.io/spdx-spec/v3.0.1/"],["Cloud Security Alliance, AI Controls Matrix","https://cloudsecurityalliance.org/artifacts/ai-controls-matrix"],["NCSC, Guidelines for secure AI system development","https://www.ncsc.gov.uk/collection/guidelines-secure-ai-system-development"]])}
`}
],
scenario:{t:"The HR screening tool and the audit",
brief:"HR wants to buy an AI tool that ranks job applicants, with an EU subsidiary in scope. Internal audit has also scheduled an ISO 42001 readiness review in three months. You lead AI governance.",
debrief:"Strong governance leads classify the use case correctly, decide role per system, demand evidence and contract terms from the vendor, and build automated evidence for controls they can map once to several frameworks.",
phases:[
ph("Classify the use case","Week 1","<p>The tool ranks and filters applicants for recruiters.</p>","How do you classify it under the EU AI Act?",[
["High-risk under Annex III (employment: recruitment and selection); you're likely a deployer with Article 26 duties, and the vendor is the provider with conformity obligations.",10,"Recruitment AI is explicitly listed in Annex III."],
["Limited risk; transparency only.",2,"Employment screening is in Annex III."],
["Out of scope; it's just ranking.",0,"Ranking applicants is the listed use."]]),
ph("Vendor evidence","Week 2","<p>The vendor sends a SOC 2 report and says 'AI Act compliance is on our roadmap'.</p>","What do you require?",[
["Their AI Act role and conformity plan, technical documentation summary, bias and accuracy testing results, logging capability for your deployer duties, data-use terms, and model-change notice, before contract.",10,"Deployer duties depend on what the provider gives you."],
["SOC 2 is enough.",1,"SOC 2 doesn't cover AI-specific obligations."],
["Reject the vendor.",3,"Maybe, but ask first."]]),
ph("Contract","Week 3","<p>Procurement uses the standard SaaS template.</p>","Which clauses do you add?",[
["No training on your applicant data, retention limits, sub-processor notice, cooperation with audits and authorities, incident notice, model-change notice, and log access for oversight.",10,"Contract is where TPRM findings become enforceable."],
["A general AI compliance warranty.",3,"Vague and hard to enforce."],
["Nothing; the DPA covers it.",1,"DPAs rarely cover model training or AI Act cooperation."]]),
ph("Audit prep","Month 2","<p>The ISO 42001 readiness review is in four weeks. Evidence today is a folder of screenshots.</p>","What's your plan?",[
["Build a control library mapped to 42001 Annex A, NIST AI RMF and the AI Act, then automate evidence (inventory exports, CI gate results, log retention configs) per system and period.",10,"Write once, map many; automated evidence."],
["More screenshots.",2,"Fragile and not per period."],
["Postpone the review.",3,"Delays the problem."]]),
ph("Oversight in practice","Month 3","<p>Recruiters accept the tool's top-10 list 98% of the time without opening other applications.</p>","What does this mean for governance?",[
["Human oversight isn't effective (automation bias); redesign the workflow (show reasons, require review of a sample of lower-ranked applicants), train recruiters, and monitor override rates.",10,"Article 14 oversight must be meaningful."],
["Great; the tool works.",0,"High acceptance may be rubber-stamping."],
["Remove humans entirely.",0,"Increases risk and breaches oversight duties."]])
]},
exam:[
q("An AI system that filters job applications in the EU is, under the AI Act, most likely:",["Prohibited","High-risk (Annex III, employment)","Minimal risk","GPAI"],1,"Recruitment is listed in Annex III.",2),
q("You fine-tune a general-purpose model and sell the result under your brand. Your likely AI Act role is:",["Deployer","Provider","Importer","Distributor"],1,"Putting a system on the market under your name makes you a provider.",2),
q("Which evidence is strongest for an auditor?",["Screenshots","Automated, timestamped CI and config artefacts per system and period","Policy documents only","Verbal assurance"],1,"Operating evidence.",1),
q("ISO/IEC 42001 is:",["A law","A certifiable AI management-system standard","A NIST framework","A model card format"],1,"AIMS.",1),
q("Which contract clause addresses the most common AI vendor data concern?",["Uptime SLA","No training on customer data, with retention limits","Price lock","Branding"],1,"Data use.",1),
q("An AI-BOM helps most when:",["Marketing a product","A model provider incident or vulnerable inference component is disclosed and you need to know which vendors are affected","Training models","Writing prompts"],1,"Dependency visibility.",2),
q("Recruiters accept 98% of AI rankings without review. This indicates:",["Effective oversight","Automation bias undermining human oversight","High accuracy","Low risk"],1,"Oversight must be meaningful.",1),
q("The Digital Omnibus on AI (Regulation (EU) 2026/1744) changed the AI Act by:",["Repealing it","Delaying high-risk obligations (Annex III to 2 Dec 2027, Annex I to 2 Aug 2028)","Banning GPAI","Removing prohibited practices"],1,"Same dates as Level 19 and grc-kit; check the Official Journal for any later change.",2)
],
rubric:{task:"For one AI system (bought or built), produce a governance pack: AI Act classification and role reasoning, a control library of at least 8 controls mapped to NIST AI RMF, ISO 42001 and the AI Act, the evidence source for each, a vendor due-diligence record (questionnaire answers, gaps, contract clauses), and a risk register entry with owner and review date. grc-kit and ai-tprm.html help.",
criteria:[
crit("Classification and role",20,"Missing","Classification without reasoning","Correct class and role with article references","Plus edge cases (substantial modification, GPAI integration)"),
crit("Control library and mapping",25,"A list of frameworks","Controls without mapping","8+ controls mapped to three instruments","Plus verified clause references and gap analysis"),
crit("Evidence",20,"None","Screenshots","Named evidence source per control","Automated evidence per period"),
crit("Vendor diligence",20,"None","Generic questionnaire","AI-specific questions, gaps and clauses","Plus testing or POC evidence and AI-BOM"),
crit("Risk management",15,"None","Risk listed","Owner, residual risk, review date","Linked to controls and KPIs")
]},
instructor:`<p><b>Common error.</b> Learners treat "the vendor is compliant" as the end of the deployer's work. Walk through Article 26 duties to show what stays with the buyer.</p>`
};

/* =========================================================================================
   LEVEL 17 · CAPSTONE AND CAREER
   ========================================================================================= */
A.deep[17]={
intro:"Capstone and career in depth: scoping a portfolio project that proves engineering judgement, and preparing for the technical and scenario interviews AI security roles actually run.",
chapters:[
{t:"A portfolio project that proves judgement",min:20,html:`
<h2>A portfolio project that proves judgement</h2>
<p class="sub">Hiring managers have seen a hundred prompt-injection screenshots. What they rarely see is a project that measures, defends and explains trade-offs.</p>
<h3>What strong capstones have in common</h3>
${table(["Element","Weak version","Strong version"],[
["Problem","'I hacked a chatbot'","'An internal RAG assistant over HR docs leaked restricted sections; I measured it, fixed it at the retrieval layer, and proved the fix'"],
["Measurement","One screenshot","Attack success rates over many trials with intervals, before and after"],
["Defence","Prompt instructions","Structural controls (chunk ACLs, egress allowlist, approvals) plus detection"],
["Engineering","Notebook only","Repo with tests, CI, a README that runs in five minutes"],
["Communication","Long blog of everything","One-page summary, architecture diagram, findings table, honest limitations"]
])}
<h3>A template structure</h3>
${txt(`project/
  README.md            # problem, architecture, how to run, results table, limitations
  app/                 # the system under test (small, runnable locally)
  attacks/             # attack suite, each attack a function with a success check
  defences/            # each defence switchable by config
  eval/                # runs attacks N times with defences on/off, writes results.csv
  tests/               # pytest: defences on => attacks fail; benign tasks still pass
  report/              # findings with severity, evidence, fix, residual risk
  .github/workflows/   # CI runs tests and the eval on every push`,"Repository layout")}
<h3>Show the trade-off</h3>
<p>The best capstones show what a defence costs: added latency, lower answer quality, more false refusals. A results table with both security and utility columns signals you'd make good decisions in a real team.</p>
${table(["Configuration","Exfil success (n=50)","Answer accuracy","p95 latency"],[
["No defences","64% (50–76%)","0.82","1.9 s"],
["Prompt rule only","38% (26–52%)","0.81","1.9 s"],
["Chunk ACL + egress allowlist","0% (0–7%)","0.80","2.0 s"],
["+ output classifier","0% (0–7%)","0.74","2.8 s"]
])}
<p class="expect">Illustrative numbers. The point of the table: the structural controls did the work; the classifier cost accuracy and latency for no extra security in this test.</p>
${note("Write the limitations section","State what you didn't test, what an adaptive attacker might still do, and what you'd do with more time. It reads as maturity, not weakness.")}
${src([["OWASP GenAI Security Project resources","https://genai.owasp.org/"],["promptfoo: red-team config examples","https://www.promptfoo.dev/docs/red-team/"],["garak LLM vulnerability scanner","https://github.com/NVIDIA/garak"]])}
`},
{t:"Interviews: technical depth, scenarios and the take-home",min:20,html:`
<h2>Interview preparation in depth</h2>
<p class="sub">AI security interviews mix classic security, ML literacy and system design. Prepare for each format deliberately.</p>
<h3>The formats you'll meet</h3>
${table(["Format","What they test","How to prepare"],[
["Concept questions","Can you explain injection, poisoning, extraction, RAG ACLs, MCP risks clearly?","Two-minute explanations with one example and one control each"],
["Threat-model exercise","Draw an AI system and find the risks live","Practise DFD + trust boundaries + lethal trifecta on three systems"],
["Scenario / incident","'Our support bot told customers to call a fake number. Walk me through it.'","Use contain → preserve → scope → eradicate → recover → learn"],
["Hands-on or take-home","Break and fix a small LLM app; write a detection","Timebox, measure, write a clear README"],
["System design","'Design guardrails for an agent that can issue refunds'","Start with authority and identity, then structure, then detection"]
])}
<h3>A scoring rubric interviewers often use</h3>
${table(["Dimension","Junior signal","Senior signal"],[
["Threat modelling","Lists known attacks","Starts from assets and trust boundaries; prioritises by impact"],
["Controls","Prompt rules and filters","Structural controls, least privilege, measured guardrails"],
["Measurement","'It worked'","Rates over trials, intervals, utility trade-offs"],
["Communication","Jargon","Clear for engineers and executives"],
["Judgement","Absolute answers","Trade-offs, residual risk, when to accept it"]
])}
<h3>Practise with a model answer</h3>
<p><b>Question:</b> "We want an agent that reads customer emails and issues refunds. How would you secure it?"</p>
<p><b>Strong answer outline:</b> The agent reads untrusted input (emails), has access to customer data, and can change state (refunds): all three legs of the trifecta. I'd separate reading from acting: one component extracts a structured refund request (order ID, reason) from the email with no tools; the refund service validates that the order belongs to the sender's verified account, enforces amount limits and idempotency, and requires human approval above a threshold. The agent never chooses recipients or amounts beyond the order total. I'd log every request and decision, alert on refund velocity per customer, and red-team it with injected emails measuring end-to-end refund success over many trials before launch.</p>
${cyber("Use your security background","Interviewers hiring for AI security usually value strong security fundamentals over ML depth. Anchor answers in what you know (IAM, appsec, IR), then show how AI changes the details.")}
${src([["OWASP Top 10 for LLM Applications 2025","https://genai.owasp.org/llm-top-10/"],["MITRE ATLAS","https://atlas.mitre.org/"],["Simon Willison, The lethal trifecta for AI agents","https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/"]])}
`}
],
scenario:{t:"The final-round interview loop",
brief:"You're in the final round for an AI Security Engineer role at a fintech. Four interviews in one afternoon. Each phase is a question; pick the answer that would score best with a senior panel.",
debrief:"Senior answers start from assets and authority, use structural controls, measure with statistics, and talk about trade-offs and residual risk.",
phases:[
ph("Concept","13:00","<p>'Explain prompt injection to our CFO in one minute.'</p>","Best answer?",[
["'Our AI reads text from outsiders, like emails. That text can contain instructions the AI follows, as if a stranger slipped a note into a clerk's in-tray. So we limit what the AI can do and check every action it takes.'",10,"Clear analogy, impact and control."],
["'It's LLM01 in OWASP, where adversarial tokens subvert the system prompt's instruction hierarchy.'",3,"Correct but not for a CFO."],
["'It's like SQL injection.'",5,"Partly helpful, incomplete and slightly misleading."]]),
ph("Threat model","14:00","<p>'Here's our RAG assistant over loan files. Where would you start?'</p>","Best opening?",[
["Identify assets (customer financial data), who can write to the corpus, how permissions map from loan files to chunks, and where outputs go.",10,"Assets, writers, permissions, egress."],
["List all OWASP LLM Top 10 items.",4,"Breadth without prioritisation."],
["Ask which model they use.",2,"Least important question."]]),
ph("Incident","15:00","<p>'An analyst reports the assistant showed one customer's balance to another customer. What do you do?'</p>","Best first steps?",[
["Contain (disable the affected retrieval path or feature), preserve traces, identify how the chunk was retrieved (ACL or cache bug), scope other exposures, and start breach-notification assessment.",10,"Structured IR with regulatory awareness."],
["Retrain the model.",0,"It's an access-control bug."],
["Add 'don't share other customers' data' to the prompt.",1,"Not a fix."]]),
ph("Design","16:00","<p>'Design guardrails for an agent that can move money between a customer's own accounts.'</p>","Best design answer?",[
["Authenticated customer identity bound to the tool, server-side checks that both accounts belong to the customer, limits and step-up auth above thresholds, idempotency, approvals rendered from real arguments, logging and velocity alerts, plus measured red-teaming.",10,"Identity, authority, limits, evidence."],
["A strong system prompt and an output filter.",1,"Not controls for money movement."],
["Don't build it.",3,"Sometimes right, but they asked for a design."]]),
ph("Close","16:45","<p>'What's a security control you'd deliberately not use here, and why?'</p>","Best answer?",[
["'A second LLM judging every response before display: it adds latency and false refusals and doesn't stop the attacks that matter here, which structural controls already block. I'd use it for monitoring, not gating.'",10,"Shows trade-off judgement."],
["'I'd use every control available.'",1,"No judgement."],
["'Encryption, because it's slow.'",0,"Wrong trade-off."]])
]},
exam:[
q("Which project element most strongly signals senior judgement?",["Number of attacks tried","A results table showing security and utility trade-offs with intervals","Length of the blog post","Use of the largest model"],1,"Trade-offs.",2),
q("In a capstone, why make defences switchable by config?",["Style","To measure each defence's effect and cost independently","Performance","Required by CI"],1,"Ablation.",2),
q("An interviewer asks you to explain injection to a CFO. The best answer:",["Uses OWASP IDs","Uses a plain analogy plus the impact and the control","Shows code","Says it's unsolvable"],1,"Audience.",1),
q("First step in a threat-model interview exercise:",["Pick a model","Identify assets, trust boundaries and who can write into the context","List CVEs","Draw the UI"],1,"Assets first.",1),
q("For a money-moving agent, the most important control is:",["Output filter","Server-side authorisation binding the action to the authenticated customer's own accounts, with limits","Temperature 0","Larger context"],1,"Authority in code.",2),
q("A limitations section in a portfolio project signals:",["Weakness","Maturity and honest scoping","Incomplete work","Nothing"],1,"Hiring managers value it.",1),
q("Customer data shown to the wrong customer by a RAG assistant is primarily:",["A hallucination","An access-control failure with possible breach-notification duties","A jailbreak","Model drift"],1,"Treat as a data breach.",1),
q("Which answer shows trade-off thinking?",["Use every control","Explaining a control you'd skip and why","Refusing to answer","Naming a vendor"],1,"Judgement.",1)
],
rubric:{task:"Complete the capstone (secure-rag-lab or your own system) as a public-quality repository: README with problem, architecture, how to run in five minutes, results table (security and utility, defences on/off, intervals), attack suite, switchable defences, tests and CI, findings report, and limitations. Then record a 5-minute walkthrough as if for a hiring panel.",
criteria:[
crit("Problem and design",15,"Unclear","Described","Clear problem, architecture, trust boundaries","Business framing and threat model"),
crit("Attack and measurement",25,"Screenshots","Some numbers","Rates over trials with intervals","Plus adaptive attacks against own defences"),
crit("Defences",25,"Prompt-only","One control","Structural controls, switchable, measured","Plus utility and latency trade-offs analysed"),
crit("Engineering quality",20,"Notebook","Runs with effort","Repo, tests, CI, five-minute setup","Clean code, reproducible results"),
crit("Communication",15,"Hard to follow","Readable","Concise report and limitations","Polished walkthrough for mixed audiences")
]},
instructor:`<p><b>Mock interviews.</b> Pair learners and have them run the scenario phases as live questions, scoring each other with the interviewer rubric.</p>`
};
})();
