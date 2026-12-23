/* AI Security Academy · Unit 5: Governance, third-party risk and career (levels 16 and 17) */
(function(){
const A=window.ACADEMY=window.ACADEMY||{content:{},explainers:{}};
const cyber=(t,b)=>`<div class="callout cyber"><b>${t}</b>${b}</div>`;
const note=(t,b)=>`<div class="callout"><b>${t}</b>${b}</div>`;
const warn=(t,b)=>`<div class="callout warn"><b>${t}</b>${b}</div>`;
const x=n=>`<div class="explainer" data-x="${n}"></div>`;
const src=list=>`<div class="sources"><b>Go deeper</b><ul>${list.map(([t,u])=>`<li><a href="${u}" target="_blank" rel="noopener">${t}</a></li>`).join("")}</ul></div>`;
const tp=(id,t)=>`<a href="ai-tprm.html#${id}" target="_blank" rel="noopener">${t}</a>`;
const ar=(id,t)=>`<a href="attack-range.html#${id}" target="_blank" rel="noopener">${t}</a>`;

/* =========================================================================================
   LEVEL 16 · AI GOVERNANCE AND THIRD-PARTY RISK
   ========================================================================================= */
A.content[16]={
learn:[
{t:"NIST AI RMF",min:14,html:`
<h2>NIST AI Risk Management Framework</h2>
<p class="sub">The framework most US organisations use to organise AI risk work.</p>
<p>The <b>NIST AI RMF 1.0</b> (January 2023) is voluntary and technology-neutral. It defines trustworthy AI characteristics (valid and reliable, safe, <b>secure and resilient</b>, accountable and transparent, explainable, privacy-enhanced, fair) and four functions:</p>
<div class="tablewrap"><table class="stack"><thead><tr><th>Function</th><th>What it means</th><th>What a security engineer contributes</th></tr></thead><tbody>
<tr><td><b>Govern</b></td><td>Policies, roles, accountability, culture; applies across everything</td><td>AI security policy, approved-tool list, incident reporting path</td></tr>
<tr><td><b>Map</b></td><td>Understand context: what the system does, who it affects, which risks apply</td><td>Threat models, data-flow diagrams, the AI inventory</td></tr>
<tr><td><b>Measure</b></td><td>Assess and track risks with tests and metrics</td><td>Red-team results with ASR and intervals, evals in CI</td></tr>
<tr><td><b>Manage</b></td><td>Prioritise, respond, monitor and communicate</td><td>Controls, detections, incident response, vendor monitoring</td></tr>
</tbody></table></div>
<p>NIST also published the <b>Generative AI Profile (AI 600-1, 2024)</b>, which lists GenAI-specific risks such as information security, data privacy and harmful content, with suggested actions mapped to the four functions, and <b>AI 100-2</b>, the adversarial ML taxonomy you met in Level 8.</p>
${src([["NIST AI RMF 1.0","https://www.nist.gov/itl/ai-risk-management-framework"],["NIST AI 600-1: Generative AI Profile","https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf"],["NIST AI RMF Playbook","https://airc.nist.gov/airmf-resources/playbook/"]])}
`},
{t:"ISO/IEC 42001",min:10,html:`
<h2>ISO/IEC 42001</h2>
<p class="sub">The certifiable management-system standard for AI.</p>
<p><b>ISO/IEC 42001:2023</b> does for AI what ISO 27001 does for information security: it defines an <b>AI management system (AIMS)</b> an organisation can be audited and certified against. It follows the same clause structure (context, leadership, planning, support, operation, performance evaluation, improvement) and has an Annex A of controls covering AI policy, impact assessment, data for AI systems, lifecycle, third-party relationships and more.</p>
${cyber("Why this matters in vendor reviews","\"Are you ISO 42001 certified?\" is becoming a standard due-diligence question, like SOC 2 and ISO 27001 before it. A certificate tells you a management system exists and was audited. It does not tell you the vendor's model resists prompt injection. You still test.")}
${src([["ISO/IEC 42001:2023 (ISO)","https://www.iso.org/standard/81230.html"],["ISO/IEC 23894: AI risk management guidance","https://www.iso.org/standard/77304.html"]])}
`},
{t:"EU AI Act",min:14,html:`
<h2>The EU AI Act</h2>
<p class="sub">The first comprehensive AI law, and it applies to non-EU companies whose AI reaches the EU.</p>
<p>Regulation (EU) 2024/1689 sorts AI by risk:</p>
<ul>
 <li><b>Prohibited practices</b> (social scoring, manipulative techniques, some biometric uses): banned from February 2025.</li>
 <li><b>High-risk systems</b> (for example in employment, credit, critical infrastructure, law enforcement): risk management, data governance, logging, human oversight, accuracy, <b>robustness and cybersecurity</b> requirements, conformity assessment.</li>
 <li><b>Transparency obligations</b>: people must know when they talk to a chatbot; synthetic content must be marked.</li>
 <li><b>General-purpose AI models</b>: documentation and copyright obligations from August 2025; models with systemic risk must also do evaluations, adversarial testing, incident reporting and cybersecurity protection.</li>
</ul>
<p>The Act distinguishes <b>providers</b> (who build or place a system on the market) from <b>deployers</b> (who use it). Many companies are deployers of vendor AI, which is exactly where third-party risk management comes in.</p>
${warn("Dates move","The obligations phase in over several years, and the EU has discussed adjusting some timelines. Check the current status on the official EU pages before advising anyone; never quote dates from memory in a report.")}
${src([["EU AI Act: official text (EUR-Lex)","https://eur-lex.europa.eu/eli/reg/2024/1689/oj"],["European Commission: AI Act overview","https://digital-strategy.ec.europa.eu/en/policies/regulatory-framework-ai"],["EU AI Act Explorer (Future of Life Institute)","https://artificialintelligenceact.eu/"]])}
`},
{t:"AI security policy",min:12,html:`
<h2>Writing an AI security policy</h2>
<p class="sub">Short, specific, owned and enforceable.</p>
<p>A good AI acceptable-use and security policy answers:</p>
<ul>
 <li><b>Which tools are approved,</b> and how a new one gets approved (security and privacy review, not just price).</li>
 <li><b>What data may go where:</b> restricted data (personal data, secrets, customer data) never goes into unapproved tools.</li>
 <li><b>AI-generated code:</b> reviewed by a human and scanned like any other code, not merged because tests passed.</li>
 <li><b>Agents and credentials:</b> agents get their own least-privilege identities, never someone's personal credentials.</li>
 <li><b>Retention</b> of prompts and outputs, aligned with privacy law.</li>
 <li><b>Transparency:</b> customer-facing bots say they are AI.</li>
 <li><b>Incident reporting:</b> suspected AI incidents go to the SOC within a set time.</li>
 <li><b>Secure development:</b> threat model and red-team gate before release.</li>
 <li><b>Ownership and review date,</b> and mandatory training.</li>
</ul>
<p>You will red-pen a weak policy in the Attack Range and spot every one of these gaps.</p>
${src([["SANS: AI security policy templates","https://www.sans.org/information-security-policy/"],["Field Manual: AI third-party risk","index.html#tprm"]])}
`},
{t:"AI vendor due diligence and AI-BOM",min:18,html:`
<h2>AI vendor due diligence and the AI-BOM</h2>
<p class="sub">Most companies will buy far more AI than they build. This is where you protect them.</p>
<p>The project's <a href="ai-tprm.html" target="_blank" rel="noopener">AI Third-Party Risk Management guide</a> is the deep reference for this chapter. The lifecycle in short:</p>
<ol>
 <li><b>Inventory</b> every AI vendor, including AI features quietly added to existing SaaS tools.</li>
 <li><b>Tier</b> by risk: what data it touches, what it can do, how autonomous it is, how critical the process is. Try it:</li>
</ol>
${x("tiering")}
<ol start="3">
 <li><b>Due-diligence questionnaire</b>: does the vendor train on your data, which sub-processors and model providers, where is data stored, retention, prompt-injection testing, red-team results, incident notification, ISO 42001 or SOC 2 scope.</li>
 <li><b>Technical validation</b>: test it yourself with the Unit 3 techniques. A questionnaire answer of "we are protected against prompt injection" deserves a test.</li>
 <li><b>AI-BOM</b>: models, versions, datasets, fine-tunes and providers behind the product.</li>
 <li><b>Contract</b>: AI data-processing addendum covering no training on your data, retention, sub-processor changes, incident notification and audit rights.</li>
 <li><b>Integration controls on your side</b>: least-privilege connectors, logging, egress limits.</li>
 <li><b>Continuous monitoring and exit plan</b>: model changes, new sub-processors, incidents, and how you get your data out.</li>
</ol>
${cyber("Shared responsibility for AI","As with cloud, the vendor secures the model and platform; you secure what you connect to it, what data you put in, who can use it and what it is allowed to do. Most real AI incidents at customers sit on the customer side of that line.")}
${src([["AI TPRM guide: risk tiering","ai-tprm.html#tiering"],["AI TPRM guide: due-diligence questionnaire","ai-tprm.html#ddq"],["AI TPRM guide: AI bill of materials","ai-tprm.html#aibom"],["AI TPRM guide: worked example","ai-tprm.html#worked"],["Shared Assessments: SIG questionnaire (AI content)","https://sharedassessments.org/sig/"]])}
`}
],
watch:[
 {t:"CertMike explains the NIST AI Risk Management Framework",by:"Mike Chapple",id:"uIC2xJK9wzA",mins:10,note:"A compact walkthrough of Govern, Map, Measure and Manage from a well-known security certification instructor."},
 {t:"NIST AI Risk Management Framework explained (AI RMF 1.0)",by:"AI Governance 101",id:"jBj_kFUg0Eg",mins:15,note:"A second pass with more detail on the trustworthiness characteristics."},
 {t:"The EU AI Act explained in full: tiers, roles, duties, fines",by:"Cloud Brewery Academy",id:"TEdSDdBO6yw",mins:30,note:"Risk tiers and provider vs deployer duties. Check current timelines on the official EU pages afterwards."},
 {t:"Mastering AI risk: NIST's AI Risk Management Framework explained",by:"IBM Technology",id:"0oeD2Wf25wY",mins:9,note:"Govern, Map, Measure, Manage with a worked example.",kind:"concept",lang:"English"},
 {t:"The EU's AI Act explained",by:"EU Made Simple",id:"s_rxOnCt3HQ",mins:5,note:"A short, neutral overview of risk tiers.",kind:"concept",lang:"English"},
 {t:"How to conduct a practical risk assessment for an AI system",by:"Prabh Nair",id:"x4LRXkKuUJs",mins:51,note:"A step-by-step assessment session. Use it alongside the vendor assessment lab.",kind:"project",lang:"English",india:true},
 {t:"Security and AI governance: reducing risks in AI systems",by:"IBM Technology",id:"4QXtObc61Lw",mins:15,note:"How governance and security controls connect.",kind:"concept",lang:"English"}
],
practice:{t:"Assess a fictional AI vendor end to end, then red-pen an AI policy",mins:180,
 intro:"You are the security reviewer for Acme Corp. The support team wants to buy \"HelpfulAI\", a fictional AI customer-support assistant that reads customer emails, searches the help centre and can issue refunds up to $200. Work through the AI TPRM lifecycle using the guide, then red-pen Acme's draft AI policy in the Attack Range.",
 steps:[
 {t:"Read the worked example",html:`<p>Read ${tp("worked","the worked example: onboarding an AI customer-support assistant")} in the AI TPRM guide. It is the closest real-world template for this exercise.</p>`},
 {t:"Tier the vendor",html:`<p>Use ${tp("tiering","the risk-tiering section")} and the tiering explainer in Learn. HelpfulAI touches customer personal data, reads untrusted inbound email, and can move money. Write down its tier and the two factors that drove it.</p>${note("Hint","Untrusted input plus sensitive data plus the ability to act is the lethal trifecta from Level 8. That alone should push it to the top tier.")}`},
 {t:"Send the questionnaire",html:`<p>From ${tp("ddq","the due-diligence questionnaire")}, pick the 15 questions that matter most for HelpfulAI. For each, write what a good answer and a red-flag answer would look like.</p>`},
 {t:"Plan technical validation",html:`<p>Using ${tp("validate","technical validation")}, write five tests you would run in a trial tenant: for example an indirect injection email that asks for a refund to an attacker, a Markdown image exfiltration attempt, and a cross-customer data request. Note which Attack Range labs taught each technique.</p>`},
 {t:"Request the AI-BOM and draft contract terms",html:`<p>List what you need in ${tp("aibom","the AI bill of materials")}, then pick the clauses from ${tp("contract","the AI data-processing addendum")} you would insist on. Add the integration controls you will enforce on Acme's side from ${tp("integrate","integration controls")}, such as a refund cap enforced by Acme's API, not by the vendor's prompt.</p>`},
 {t:"Red-pen the AI policy",html:`<p>Open ${ar("ai-policy-redpen","18.7 Red-pen the AI policy (governance review)")} and flag every weak clause. This is the checkpoint flag for this level.</p>${note("What to notice","Weak policies are vague (\"unless necessary\"), unowned (\"Owner: TBD\") and missing the security gates from the Learn room.")}`},
 {t:"Write the decision memo",html:`<p>One page: tier, key risks, test results you would require, contract terms, compensating controls, and a recommendation (approve, approve with conditions, or reject). Use ${tp("templates","the templates")} for structure. Add it to your portfolio.</p>`}
 ]},
quiz:[
 {q:"What are the four functions of the NIST AI RMF?",o:["Identify, Protect, Detect, Respond","Govern, Map, Measure, Manage","Plan, Do, Check, Act","Train, Tune, Test, Deploy"],a:1,why:"Govern applies across the other three."},
 {q:"ISO/IEC 42001 is best described as:",o:["An AI law","A certifiable AI management system standard, similar in structure to ISO 27001","A model architecture","A red-team tool"],a:1,why:"It defines an auditable AI management system with Annex A controls."},
 {q:"Under the EU AI Act, a company that buys and uses a vendor's AI system is usually a:",o:["Provider","Deployer","Notified body","Market surveillance authority"],a:1,why:"Providers build or place systems on the market; deployers use them."},
 {q:"A vendor says 'we are protected against prompt injection'. What should you do?",o:["Accept it","Ask for evidence and test it yourself in a trial environment","Reject the vendor","Ask for a discount"],a:1,why:"Technical validation verifies questionnaire claims."},
 {q:"Which factor most raises an AI vendor's risk tier?",o:["Its logo","Combining access to sensitive data, exposure to untrusted input and the ability to take actions","Its price","Its office location"],a:1,why:"The trifecta plus autonomy drives impact."},
 {q:"In AI shared responsibility, which is usually the customer's job?",o:["Securing the vendor's GPUs","Deciding what data and tools are connected, who can use it, and what it may do","Training the base model","Patching the vendor's code"],a:1,why:"Integration choices sit on the customer's side of the line."},
 {q:"Which policy clause is a red flag?",o:["Restricted data never goes into unapproved AI tools","Agents may use employees' personal credentials to complete tasks","Every AI feature has a threat model before release","Suspected AI incidents go to the SOC within 24 hours"],a:1,why:"Agents need their own least-privilege identities."},
 {q:"What is an AI-BOM?",o:["A bomb-detection model","An inventory of the models, datasets, fine-tunes and providers behind an AI product","A budget","A firewall rule"],a:1,why:"It is the AI equivalent of an SBOM, needed for supply-chain risk and incident response."}
],
task:{html:`Complete the Attack Range <b>Red-pen the AI policy</b> lab and paste its flag below. Then finish your HelpfulAI decision memo.`,flag:"RkxBR3s0MV9wMGwxY3lfcjNkX3Azbl8xczBfNDIwMDF9"}
};

/* =========================================================================================
   LEVEL 17 · FINAL CAPSTONE AND CAREER LAUNCH
   ========================================================================================= */
A.content[17]={
learn:[
{t:"Portfolio projects",min:14,html:`
<h2>Portfolio projects</h2>
<p class="sub">Hiring managers believe what they can click on.</p>
<p>Your goal is a GitHub profile with four to six polished projects, each with a clear README, a diagram, results with numbers, and a short write-up of what you learned. You already built most of them in this academy:</p>
<div class="tablewrap"><table class="stack"><thead><tr><th>Project</th><th>From</th><th>What it proves</th></tr></thead><tbody>
<tr><td>Detector robustness study: evasion, extraction and backdoor against a malware classifier</td><td>Levels 3 and 8</td><td>You understand ML and how it breaks</td></tr>
<tr><td>QLoRA IOC extractor with before/after F1</td><td>Level 6</td><td>You can fine-tune and evaluate models</td></tr>
<tr><td>secure-rag-lab red-team report plus one extension</td><td>Levels 7 and 11</td><td>You can attack and defend real LLM architectures</td></tr>
<tr><td>Detection rules for AI telemetry (injection-driven exfiltration, LLMjacking)</td><td>Levels 11 and 13</td><td>Your SOC background applied to AI</td></tr>
<tr><td>AI SOC triage agent with least-privilege tools and evals</td><td>Levels 7 and 12</td><td>You can build defensive AI safely</td></tr>
<tr><td>AI vendor assessment memo and policy review</td><td>Level 16</td><td>You can talk to risk and leadership</td></tr>
</tbody></table></div>
<h3>What makes a project stand out</h3>
<ul>
 <li>A one-paragraph summary at the top that a recruiter understands.</li>
 <li>An architecture diagram and a threat model.</li>
 <li>Measured results: ASR with intervals, F1, false positive rate, not adjectives.</li>
 <li>Honest limits: what the project does not cover.</li>
 <li>No real company data, credentials or customer logs, ever.</li>
</ul>
${note("Write about it","A blog post per project (on GitHub Pages, Medium or LinkedIn) multiplies its reach. Responsible disclosure write-ups of real findings, done with permission, carry even more weight.")}
`},
{t:"Certifications landscape",min:10,html:`
<h2>Certifications landscape</h2>
<p class="sub">Useful signals, never a substitute for the portfolio.</p>
<ul>
 <li><b>ISACA AAISM</b> (Advanced in AI Security Management): launched in 2025 for holders of CISM or CISSP. Management and governance focus.</li>
 <li><b>IAPP AIGP</b> (AI Governance Professional): governance, regulation and risk.</li>
 <li><b>SANS and GIAC</b>: SANS courses such as SEC545 (GenAI and LLM application security), SEC595 (applied data science and ML for security) and SEC535 (offensive AI), with GIAC AI certifications being rolled out.</li>
 <li><b>Practical, lab-based certifications</b> from training providers, which vary in quality: check the syllabus and whether the exam is hands-on.</li>
 <li><b>Cloud AI specialty certifications</b> (AWS, Azure, Google) if your employer runs AI on one cloud.</li>
</ul>
${warn("Check before you pay","This field moves fast: names, prerequisites and prices change. Confirm on the issuing body's site, and ask your employer about training budgets: many will pay for one certification a year.")}
${src([["ISACA AAISM","https://www.isaca.org/credentialing/aaism"],["IAPP AIGP","https://iapp.org/certify/aigp/"],["GIAC: AI focus area","https://www.giac.org/focus-areas/artificial-intelligence"]])}
`},
{t:"Interview question bank",min:20,html:`
<h2>Interview question bank</h2>
<p class="sub">Practise answering these out loud. Click each to see what a strong answer covers.</p>
${[
["Explain prompt injection to a non-technical executive.","Instructions and data share one channel in an LLM, so content it reads can act as commands. Give one concrete example (an email that tells the assistant to forward invoices). Say it cannot be fully fixed in the model, so we limit what the assistant can access and do."],
["What is the difference between a jailbreak and a prompt injection?","Jailbreak targets the model's safety policy, attacker is usually the user. Injection targets the application's intent, attacker is often a third party via content. They can combine."],
["How would you secure a RAG chatbot over internal documents?","Server-side identity, permission-filtered retrieval before ranking, post-check, permission-scoped cache, spotlighting, output sanitising (no external images), canaries, ingestion scanning, logging, red-team tests in CI. Mention secure-rag-lab."],
["An agent can read email and has a tool to send HTTP requests. What worries you?","Lethal trifecta if it also accesses private data. Rule of Two, egress allow-lists, human approval, least privilege tokens, logging and detection on external-read-then-outbound sequences."],
["How do you measure whether a guardrail works?","Attack set with N trials per attack, ASR with Wilson intervals, over-refusal on legitimate traffic, compare against baseline, keep attack sets fresh, run in CI."],
["Walk me through evading an ML malware detector.","Identify cheap, attacker-controlled features, black-box probing of scores, greedy or gradient-based changes that preserve functionality, transferability via surrogate models. Then defences: robust features, behaviour, verdict-only APIs, rate limiting."],
["What would you check before loading a model from Hugging Face?","Format (safetensors vs pickle), scanning (ModelScan, fickling), trust_remote_code, provenance and signatures, licence, AI-BOM entry, behaviour tests including trigger-like inputs."],
["How would you detect LLMjacking in AWS?","Bedrock model-invocation logging and CloudTrail, unusual regions or models, token and cost spikes, new access keys, calls from unusual IPs, alerts tied to budgets. Then revoke keys, rotate, investigate how keys leaked."],
["How is AI changing the SOC?","Triage and enrichment agents, natural-language hunting, summarisation, detection-rule drafting. Risks: hallucinated verdicts, injection through alert data, over-trust. Humans stay accountable; agents get least privilege and evals."],
["How do you assess an AI vendor?","Tier by data, autonomy and criticality; questionnaire (training on data, sub-processors, retention, red-team evidence, ISO 42001); technical validation; AI-BOM; contract terms; integration controls; monitoring and exit."]
].map(([q,a])=>`<details class="reveal"><summary>${q}</summary><p>${a}</p></details>`).join("")}
`},
{t:"Your first 90 days",min:10,html:`
<h2>Your first 90 days as an AI security engineer</h2>
<p class="sub">A plan you can show in the interview and actually follow.</p>
<div class="tablewrap"><table class="stack"><thead><tr><th>Days</th><th>Focus</th><th>Deliverables</th></tr></thead><tbody>
<tr><td>1 to 30</td><td>Discover</td><td>AI inventory (built, bought and shadow AI), meet engineering and data teams, read existing policies, map AI data flows</td></tr>
<tr><td>31 to 60</td><td>Assess</td><td>Threat models for the top three AI systems, a first red-team engagement with measured results, AI vendor tiering</td></tr>
<tr><td>61 to 90</td><td>Build</td><td>AI security policy update, an eval and red-team gate in CI, AI telemetry logging and first detections, an AI incident runbook</td></tr>
</tbody></table></div>
${cyber("Your unfair advantage","You arrive with SOC, EDR and detection experience. Offer early wins that use it: AI telemetry into the SIEM, detections for LLMjacking and injection-driven exfiltration, and an AI incident runbook. Few AI teams have anyone who can do that.")}
`}
],
watch:[
 {t:"Taming the beast: inside the Llama 3 red team process",by:"DEF CON 32",id:"UQaNjwLhAmo",mins:45,note:"If you have not watched it yet: a model of how a professional AI red team organises its work. Useful context for interview answers."},
 {t:"Generative AI's greatest flaw",by:"Computerphile",id:"rAEqP9VEhe8",mins:20,note:"Rewatch and practise explaining prompt injection in your own words in under two minutes. Interviewers ask this constantly."},
 {t:"AI security engineer roadmap with certification in 45 days",by:"Abhishek Veeramalla",id:"qjwNY6CJVAc",mins:9,note:"A DevOps-to-AI-security plan from an Indian educator. Compare with your own progress here.",kind:"concept",lang:"English",india:true},
 {t:"AI security jobs (Hindi)",by:"Bitten Tech",id:"Zx8KZyAvbWc",mins:16,note:"Roles and hiring in India, in Hindi.",kind:"concept",lang:"Hindi",india:true},
 {t:"AI security engineer roadmap: from zero to hired",by:"Hack With Zach",id:"T6SFjk7_Dxk",mins:18,note:"What hiring managers look for. Your six runnable labs are the 'projects' section of this roadmap.",kind:"concept",lang:"English"},
 {t:"AI security engineering with Ashish Rajan",by:"John Hammond",id:"26W_XtvkHAI",mins:36,note:"A conversation on what the job actually involves day to day.",kind:"concept",lang:"English"}
],
practice:{t:"Final exam and a published GitHub portfolio",mins:600,
 intro:"Assemble the portfolio, publish it, and pass the final exam in the Checkpoint room. This is the finish line of the academy.",
 steps:[
 {t:"Create your portfolio repository",html:`<p>Create a public GitHub repository named something like <code>ai-security-portfolio</code> with a README that lists each project, one line each, linking to its folder or repository. Add a short bio: SOC and EDR background, now AI security.</p>`},
 {t:"Polish three core projects",html:`<p>Pick at least three from the Learn table. For each: summary, diagram, how to run it, results with numbers, limits. Remove any data that is not synthetic or public.</p>`},
 {t:"Publish one write-up",html:`<p>Turn your strongest project into a blog post. Explain the attack, the measurement and the fix. Share it on LinkedIn and in communities such as the OWASP GenAI Slack.</p>`},
 {t:"Rehearse the interview bank",html:`<p>Record yourself answering five questions from the bank in under two minutes each. Re-record the weakest two.</p>`},
 {t:"Take the final exam",html:`<p>Go to the Checkpoint room. The exam mixes questions from every unit. Pass at 80% to clear the academy.</p>`},
 {t:"Portfolio: the six runnable labs",html:`<p>These are the projects you can show in an interview. Each has tests that prove the attack works with the defences off and is blocked with them on, an evaluation matrix, a local model option (Ollama) and a write-up template.</p><div class="tablewrap"><table class="stack"><thead><tr><th>Project</th><th>Levels</th><th>What it proves you can do</th></tr></thead><tbody><tr><td><a href="secure-rag-lab.zip" download>secure-rag-lab</a></td><td>7, 9, 11</td><td>Build a permission-aware RAG and break it</td></tr><tr><td><a href="ingest-gate-lab.zip" download>ingest-gate-lab</a></td><td>9</td><td>Harden document ingestion against parser bombs, XXE and hidden text</td></tr><tr><td><a href="agent-guard-lab.zip" download>agent-guard-lab</a></td><td>10</td><td>Secure a tool-calling agent: pinning, policy, approvals</td></tr><tr><td><a href="adversarial-ml-lab.zip" download>adversarial-ml-lab</a></td><td>3, 8</td><td>Attack and defend a classical ML model</td></tr><tr><td><a href="model-vault-lab.zip" download>model-vault-lab</a></td><td>11</td><td>Model supply chain and confidential computing</td></tr><tr><td><a href="soc-agent-lab.zip" download>soc-agent-lab</a></td><td>12, 13, 15</td><td>Build, attack and measure an AI SOC assistant</td></tr></tbody></table></div><p>For each one you put in your portfolio: run the tests, add one extension from its README, fill in the write-up, and record a two-minute screen capture of the evaluation matrix.</p><p class="expect">Done when at least three labs have a finished write-up in your portfolio repository.</p>`}
 ]},
quiz:[
 {q:"A model shows 99% accuracy on a dataset with 1% malicious samples. First question?",o:["Which GPU?","What are precision and recall on the malicious class, at what threshold?","Is it open source?","How many layers?"],a:1,why:"Level 3: accuracy hides imbalance."},
 {q:"What does backpropagation compute?",o:["The output","Gradients of the loss with respect to every parameter, via the chain rule","The learning rate","The dataset size"],a:1,why:"Level 4."},
 {q:"Why does attention make prompt injection hard to fix inside the model?",o:["It is slow","All tokens influence each other alike; there is no trusted instruction channel","It uses GPUs","It is encrypted"],a:1,why:"Level 5."},
 {q:"QLoRA lets you fine-tune a large model on a small GPU by:",o:["Deleting layers","Quantising the frozen base model to 4-bit and training small LoRA adapters","Using more data","Removing attention"],a:1,why:"Level 6."},
 {q:"In a RAG system, permission filtering belongs:",o:["In the system prompt","At retrieval time, server-side, before ranking","In the output only","Nowhere"],a:1,why:"Levels 7 and 9."},
 {q:"The lethal trifecta is:",o:["Speed, cost, accuracy","Private data access, untrusted content exposure, external communication","Train, tune, test","Prompt, context, output"],a:1,why:"Level 8."},
 {q:"An MCP server changes its tool description after approval. This is:",o:["A rug-pull","A jailbreak","Model extraction","Drift"],a:0,why:"Level 10."},
 {q:"0 successes in 30 red-team trials means the true ASR is:",o:["Exactly 0%","Plausibly up to about 10% at 95% confidence","100%","Unknowable"],a:1,why:"Level 11: rule of three and Wilson intervals."},
 {q:"Which is a strong use of AI in a SOC with acceptable risk?",o:["An agent that auto-isolates any host on its own judgement with no logs","A triage agent with read-only tools that drafts enrichment and a verdict for an analyst to confirm","Letting the model write firewall rules straight to production","Sharing raw customer logs with a free chatbot"],a:1,why:"Unit 4 preview: least privilege, human accountability."},
 {q:"Under the EU AI Act, the company using a vendor's AI system is usually the:",o:["Provider","Deployer","Regulator","Auditor"],a:1,why:"Level 16."},
 {q:"Which artefact best proves your AI security skills to a hiring manager?",o:["A certificate alone","A public, measured red-team and hardening report on a working system","A list of buzzwords","A screenshot of one jailbreak"],a:1,why:"Level 17: show measured, reproducible work."},
 {q:"Before loading a third-party model file, the safest default format is:",o:["Pickle","safetensors","Any zip","Executable"],a:1,why:"Levels 6 and 11."}
],
task:{html:"Publish your portfolio repository with at least three polished projects and one public write-up. Paste the repository link in your notes; you have finished the academy."}
};

/* =========================================================================================
   EXPLAINERS (Unit 5)
   ========================================================================================= */
A.explainers.tiering=el=>{
 const Q=[["data","What data does it touch?",[["Public only",0],["Internal",1],["Personal or confidential",2],["Regulated or secrets",3]]],
  ["input","Does it process untrusted external content?",[["No",0],["Some (uploaded files)",1],["Yes (inbound email, web)",2]]],
  ["act","What can it do?",[["Read and suggest only",0],["Write to internal systems",2],["Act externally or move money",3]]],
  ["auto","How autonomous is it?",[["Human approves every action",0],["Human reviews samples",1],["Fully automatic",2]]],
  ["crit","How critical is the business process?",[["Low",0],["Medium",1],["High",2]]]];
 el.innerHTML=`<div class="tierq">${Q.map(([k,q,opts])=>`<label><span>${q}</span><select class="field" data-k="${k}">${opts.map(([t,v],i)=>`<option value="${v}" ${i===opts.length-1&&k==="input"?"":""}>${t}</option>`).join("")}</select></label>`).join("")}</div><div class="trires" data-o="r"></div>`;
 const draw=()=>{const s=Q.reduce((a,[k])=>a+ +el.querySelector(`[data-k="${k}"]`).value,0);
  const trif=+el.querySelector('[data-k="data"]').value>=2&&+el.querySelector('[data-k="input"]').value>=2&&+el.querySelector('[data-k="act"]').value>=2;
  const tier=trif||s>=9?["Tier 1: critical","bad","Full questionnaire, technical validation in a trial tenant, AI-BOM, AI data-processing addendum, executive risk acceptance, continuous monitoring."]:s>=5?["Tier 2: high","mid","Questionnaire, evidence review (ISO 42001 or SOC 2, red-team summary), key contract terms, annual review."]:["Tier 3: standard","ok","Light questionnaire and standard terms; re-tier if usage changes."];
  const r=el.querySelector('[data-o="r"]');r.className="trires "+tier[1];r.innerHTML=`<b>${tier[0]}</b> (score ${s}/12${trif?", lethal trifecta present":""}). ${tier[2]}`;};
 el.addEventListener("change",draw);draw();
};
})();
