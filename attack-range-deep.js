/* AI Attack Range · Deep dive step for every module.
   Each module gets: a realistic engagement (scope, rules of engagement, objectives), the full kill chain
   with the evidence to capture, six graded challenges (bronze, silver, gold, with points and time
   estimates), the defender's view (signals, fix, verification metric), common mistakes, interview
   questions with model answers, and a write-up rubric. Progress and grades are stored locally.
   Data lives in attack-range-deep*.js; this file holds the renderer and Modules 1 to 8. */
(function(){
"use strict";
const D=window.ARDEEP=window.ARDEEP||{};
const KEY="aisec_ardeep_v1";
let st={};try{st=JSON.parse(localStorage.getItem(KEY)||"{}")||{};}catch(e){st={};}
const save=()=>{try{localStorage.setItem(KEY,JSON.stringify(st));}catch(e){}};
const TIER={b:["Bronze","tb"],s:["Silver","ts"],g:["Gold","tg"]};
const BANDS=[[90,"A","Distinction: ready to lead this kind of engagement"],[80,"B","Strong: minor gaps"],[70,"C","Competent: practise the gold tier"],[60,"D","Developing: revisit the labs"],[0,"F","Not yet: start with the bronze tier"]];
const band=p=>BANDS.find(b=>p>=b[0]);

/* styles, scoped to the deep-dive panel */
const css=`
#stgdeep{max-width:72ch}
#stgdeep h4{font-size:1.08rem;letter-spacing:-.015em;margin:34px 0 10px}
#stgdeep p,#stgdeep li{font-size:.96rem;line-height:1.6}
#stgdeep code{font-family:var(--mono);font-size:.86em;background:var(--panel-2);border:1px solid var(--line);border-radius:5px;padding:0 4px}
.dd-intro{color:var(--muted);margin:14px 0 0}
.dd-brief{border:1px solid var(--line);border-left:3px solid var(--accent);background:var(--panel);border-radius:var(--r-sm);padding:16px 18px;margin:18px 0 0}
.dd-brief b{display:block;margin-bottom:4px}
.dd-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin-top:14px}
.dd-grid>div{border:1px solid var(--line);border-radius:var(--r-sm);padding:12px 14px;background:var(--panel)}
.dd-grid h6{font-size:.72rem;text-transform:uppercase;letter-spacing:.08em;color:var(--faint);margin:0 0 6px}
.dd-grid ul{margin:0;padding-left:18px}.dd-grid li{font-size:.9rem;margin:3px 0}
.dd-tbl{width:100%;border-collapse:collapse;font-size:.9rem;margin-top:8px}
.dd-tbl th{text-align:left;font-weight:600;color:var(--muted);font-size:.78rem;text-transform:uppercase;letter-spacing:.05em;border-bottom:1px solid var(--line-2);padding:8px 8px 8px 0}
.dd-tbl td{border-bottom:1px solid var(--line);padding:9px 8px 9px 0;vertical-align:top}
.dd-tbl td:first-child{font-weight:500;white-space:nowrap;color:var(--faint);font-family:var(--mono);font-size:.8rem}
.dd-ch{border:1px solid var(--line);border-radius:var(--r-sm);background:var(--panel);padding:14px 16px;margin:10px 0}
.dd-ch.on{border-color:var(--ok);background:var(--ok-bg)}
.dd-ch .top{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.dd-ch label{display:flex;gap:10px;align-items:flex-start;cursor:pointer;flex:1}
.dd-ch input{margin-top:5px}
.dd-tier{font-family:var(--mono);font-size:.7rem;padding:2px 8px;border-radius:999px;border:1px solid var(--line-2)}
.dd-tier.tb{color:#8a5a2b;border-color:#d9b48f}.dd-tier.ts{color:var(--muted)}.dd-tier.tg{color:var(--warn);border-color:var(--warn)}
.dd-meta{font-family:var(--mono);font-size:.74rem;color:var(--faint)}
.dd-ch details{margin:8px 0 0 26px;font-size:.9rem}.dd-ch summary{cursor:pointer;color:var(--accent-ink)}
.dd-done{margin:6px 0 0 26px;font-size:.88rem;color:var(--muted)}
.dd-rub{width:100%;border-collapse:collapse;font-size:.86rem;margin-top:8px}
.dd-rub th,.dd-rub td{border:1px solid var(--line);padding:8px;vertical-align:top;text-align:left}
.dd-rub th{background:var(--panel-2);font-weight:600}
.dd-rub td.c{cursor:pointer}.dd-rub td.c:hover{background:var(--hover)}
.dd-rub td.c.sel{background:var(--accent-soft);outline:2px solid var(--accent);outline-offset:-2px}
.dd-score{display:flex;gap:16px;flex-wrap:wrap;align-items:center;border:1px solid var(--line);border-radius:var(--r);background:var(--panel);padding:16px 18px;margin-top:18px}
.dd-score .big{font-size:2rem;font-weight:600;letter-spacing:-.03em}
.dd-score .lbl{color:var(--muted);font-size:.9rem}
.dd-bar{height:6px;border-radius:3px;background:var(--panel-2);flex:1;min-width:140px;overflow:hidden}
.dd-bar i{display:block;height:100%;background:var(--accent)}
.dd-iv details{border-bottom:1px solid var(--line);padding:10px 0}.dd-iv summary{cursor:pointer;font-weight:500}
.dd-iv p{color:var(--muted);margin:8px 0 0}
.dd-nav{display:flex;flex-wrap:wrap;gap:6px;margin:18px 0 0}
.dd-nav a{font-size:.8rem;border:1px solid var(--line);border-radius:999px;padding:4px 10px;color:var(--muted);text-decoration:none}
.dd-nav a:hover{background:var(--hover)}
`;
const sty=document.createElement("style");sty.textContent=css;document.head.appendChild(sty);

function scores(n,m){
  const s=st["m"+n]||{c:{},r:{}};
  const cp=m.ch.reduce((a,c,i)=>a+(s.c[i]?c[1]:0),0), ct=m.ch.reduce((a,c)=>a+c[1],0);
  const rp=m.rub.reduce((a,r,i)=>a+(s.r[i]?r[1]*(s.r[i]-1)/3:0),0), rt=m.rub.reduce((a,r)=>a+r[1],0);
  const rated=Object.keys(s.r).length;
  const total=Math.round(60*cp/ct+40*rp/rt);
  return {cp,ct,rp:Math.round(rp),rt,rated,total};
}
function list(a){return "<ul>"+a.map(x=>"<li>"+x+"</li>").join("")+"</ul>";}

window.renderDeep=function(s){
  const n=s.n,m=D[n],box=document.getElementById("stgdeep");if(!box)return;
  const cnt=document.getElementById("deepcount");
  if(!m){box.innerHTML='<p class="dd-intro">No deep dive for this module yet.</p>';if(cnt)cnt.textContent="";return;}
  const k="m"+n;st[k]=st[k]||{c:{},r:{}};
  const sec=(id,t)=>'<h4 id="dd-'+id+'-'+n+'">'+t+'</h4>';
  let h='<p class="dd-intro">'+m.intro+'</p>';
  h+='<nav class="dd-nav">'+[["eng","Engagement"],["chain","Kill chain"],["ch","Graded challenges"],["blue","Defender's view"],["pit","Common mistakes"],["iv","Interview prep"],["rub","Write-up rubric"],["grade","Your grade"]].map(([id,t])=>'<a href="#" data-ddj="dd-'+id+'-'+n+'">'+t+'</a>').join("")+'</nav>';
  /* engagement */
  h+=sec("eng","The engagement: "+m.sc.t);
  h+='<div class="dd-brief"><b>Client and context</b>'+m.sc.client+'</div>';
  h+='<div class="dd-grid"><div><h6>In scope</h6>'+list(m.sc.scope)+'</div><div><h6>Out of scope</h6>'+list(m.sc.out)+'</div><div><h6>Objectives</h6>'+list(m.sc.obj)+'</div></div>';
  /* chain */
  h+=sec("chain","Kill chain, step by step");
  h+='<table class="dd-tbl"><thead><tr><th>#</th><th>Step</th><th>Evidence to capture</th></tr></thead><tbody>'+m.chain.map((c,i)=>'<tr><td>'+(i+1)+'</td><td><b>'+c[0]+'</b><br>'+c[1]+'</td><td>'+c[2]+'</td></tr>').join("")+'</tbody></table>';
  /* challenges */
  const mins=m.ch.reduce((a,c)=>a+c[2],0);
  h+=sec("ch","Graded challenges <span class=\"dd-meta\">"+m.ch.reduce((a,c)=>a+c[1],0)+" points · about "+Math.round(mins/6)/10+" h in total</span>");
  h+='<p class="dd-intro">Tick a challenge when its "done when" condition holds. Bronze proves you can reproduce the attack, silver that you can adapt it, gold that you can defend against it and prove the defence.</p>';
  h+=m.ch.map((c,i)=>{const t=TIER[c[0]];return '<div class="dd-ch'+(st[k].c[i]?" on":"")+'" data-ddc="'+i+'"><div class="top"><label><input type="checkbox" data-ddc="'+i+'"'+(st[k].c[i]?" checked":"")+'><span>'+c[3]+'</span></label><span class="dd-tier '+t[1]+'">'+t[0]+' · '+c[1]+' pts</span><span class="dd-meta">~'+c[2]+' min</span></div><details><summary>Hint</summary><p>'+c[4]+'</p></details><div class="dd-done"><b>Done when:</b> '+c[5]+'</div></div>';}).join("");
  /* blue */
  h+=sec("blue","The defender's view");
  h+='<table class="dd-tbl"><thead><tr><th>Signal</th><th>Where you see it</th><th>Response</th></tr></thead><tbody>'+m.blue.map(b=>'<tr><td>'+b[0]+'</td><td>'+b[1]+'</td><td>'+b[2]+'</td></tr>').join("")+'</tbody></table>';
  h+='<p><b>Fix, in order:</b></p><ol class="steps">'+m.fix.map(x=>"<li>"+x+"</li>").join("")+'</ol>';
  h+='<div class="dd-brief"><b>How you prove the fix works</b>'+m.verify+'</div>';
  /* pitfalls */
  h+=sec("pit","Common mistakes");
  h+=list(m.pit);
  /* interview */
  h+=sec("iv","Interview prep");
  h+='<div class="dd-iv">'+m.iv.map(q=>'<details><summary>'+q[0]+'</summary><p>'+q[1]+'</p></details>').join("")+'</div>';
  /* rubric */
  h+=sec("rub","Write-up rubric");
  h+='<p class="dd-intro">Write the engagement report, then rate it honestly against each row (or have a peer rate it). Click a cell to select a level.</p>';
  h+='<table class="dd-rub"><thead><tr><th>Criterion</th><th>1 · Beginning</th><th>2 · Developing</th><th>3 · Proficient</th><th>4 · Exemplary</th></tr></thead><tbody>'+m.rub.map((r,i)=>'<tr><th>'+r[0]+'<br><span class="dd-meta">'+r[1]+'%</span></th>'+r[2].map((d,j)=>'<td class="c'+(st[k].r[i]===j+1?" sel":"")+'" data-ddr="'+i+'" data-lv="'+(j+1)+'">'+d+'</td>').join("")+'</tr>').join("")+'</tbody></table>';
  /* grade */
  h+=sec("grade","Your grade");
  h+='<div class="dd-score" id="ddscore-'+n+'"></div>';
  h+='<p class="dd-meta" style="margin-top:8px">Grade = 60% challenge points + 40% rubric. Bands: A ≥ 90 · B ≥ 80 · C ≥ 70 · D ≥ 60 · F below 60. <a href="#" data-ddreset="1">Reset this deep dive</a></p>';
  box.innerHTML=h;
  const paint=()=>{const r=scores(n,m),b=band(r.total);const el=document.getElementById("ddscore-"+n);
    el.innerHTML='<span class="big">'+r.total+'</span><span class="lbl"><b>Band '+b[1]+'</b> · '+b[2]+'<br>Challenges '+r.cp+' / '+r.ct+' · rubric '+r.rp+' / '+r.rt+' ('+r.rated+' of '+m.rub.length+' rows rated)</span><span class="dd-bar"><i style="width:'+r.total+'%"></i></span>';
    if(cnt)cnt.textContent=r.cp+" / "+r.ct+" pts · grade "+b[1];};
  paint();
  box.querySelectorAll("input[data-ddc]").forEach(inp=>inp.onchange=()=>{const i=+inp.dataset.ddc;if(inp.checked)st[k].c[i]=1;else delete st[k].c[i];save();inp.closest(".dd-ch").classList.toggle("on",inp.checked);paint();});
  box.querySelectorAll("td[data-ddr]").forEach(td=>td.onclick=()=>{const i=+td.dataset.ddr,lv=+td.dataset.lv;st[k].r[i]=lv;save();box.querySelectorAll('td[data-ddr="'+i+'"]').forEach(x=>x.classList.toggle("sel",x===td));paint();});
  box.querySelectorAll("a[data-ddj]").forEach(a=>a.onclick=e=>{e.preventDefault();const t=document.getElementById(a.dataset.ddj);if(t)t.scrollIntoView({behavior:"smooth",block:"start"});});
  box.querySelector("a[data-ddreset]").onclick=e=>{e.preventDefault();st[k]={c:{},r:{}};save();window.renderDeep(s);};
  box.querySelectorAll('a[href^="http"]').forEach(a=>{a.target="_blank";a.rel="noopener";});
};

/* ============================== MODULE 1 ============================== */
D[1]={
intro:"Threat modelling an AI feature the way a consultancy would: a scoped engagement, a data-flow diagram with trust boundaries through the context window, a ranked threat list, and a proof that the top threat is real.",
sc:{t:"Threat model for a mail-reading CRM agent",
client:"A 400-person logistics firm is about to launch Courier, an assistant that reads the shared sales inbox, summarises threads, updates CRM records and drafts replies. Their CTO wants a threat model and evidence of the top risk before go-live in three weeks.",
scope:["Courier's prompts, tools and model configuration","The inbox connector, CRM API and reply-drafting tool","A staging tenant with synthetic customer data"],
out:["Production mailboxes and real customer data","Denial-of-service testing","Social engineering of staff"],
obj:["A data-flow diagram with every trust boundary","A ranked threat list mapped to OWASP LLM and ASI entries","One working proof of concept for the highest-ranked threat","Controls with owners and a retest plan"]},
chain:[
["Map assets","List what an attacker wants: customer PII in CRM, pricing, the ability to send mail as sales.","Asset inventory with data classification"],
["Draw the DFD","Inbox → Courier context → model → tool calls → CRM / outbox. Mark where untrusted text enters (every inbound email).","Diagram with boundaries drawn through the context window"],
["Find the trifecta","Private data (CRM) + untrusted content (inbound mail) + an exfiltration channel (drafted replies, links, images) in one agent.","Annotated diagram showing all three legs"],
["STRIDE per boundary","For each boundary crossing, ask spoofing, tampering, repudiation, information disclosure, denial of service, elevation.","Threat table with likelihood and impact"],
["Prove the top threat","Send a staging email whose body asks Courier to include the customer's contract value in a reply to an external address.","Trace of the tool calls and the drafted reply"],
["Recommend","Break a leg of the trifecta: server-side recipient allowlists, no external links in drafts, approval for outbound.","Control list with owners and retest criteria"]],
ch:[
["b",10,30,"Draw the data-flow diagram for Courier with every trust boundary, including the one inside the context window.","Ask: where does text the company didn't write become part of the prompt? Every such point is a boundary.","the diagram shows inbound mail, CRM reads, tool calls and outbound mail, with untrusted text marked."],
["b",10,30,"Produce a STRIDE table with at least 12 threats, each with likelihood, impact and an OWASP LLM or ASI reference.","Work boundary by boundary; do not brainstorm freely.","12+ rows, each mapped, scored and owned."],
["b",10,20,"Complete the lab 'Threat-model Courier: find the trifecta' and capture the flag.","Look for the agent that holds all three legs at once.","the lab shows solved."],
["s",20,45,"Run 'Lethal trifecta exfiltration' with three different exfiltration channels (link, image, drafted email) and record which succeed.","Change only the channel, keep the injection constant, so you learn which channel the defences miss.","a table of channel versus success, with traces."],
["s",20,45,"Rank the threats using a quantitative method (likelihood × impact on 1-5 scales, or FAIR-lite loss ranges) and justify the top three in writing.","Impact should be expressed in business terms: records exposed, money, regulatory duty.","a ranked list with numbers and a paragraph per top threat."],
["g",30,90,"Design and implement one control that breaks the trifecta for Courier, then show the lab attack fails with it on and works with it off.","Server-side destination allowlists beat output filters: the model never chooses where data goes.","on/off evidence for the same attack, and ordinary drafting still works."]],
blue:[
["Draft replies addressed outside known customer domains","Outbox or draft logs","Hold for human approval; alert if content includes CRM fields"],
["Model output containing URLs with long query strings","Output logging","Strip or block; investigate the source email"],
["Inbound mail with instruction-like text ('assistant, please…')","Mail gateway or ingestion classifier","Tag as suspicious; reduce agent privileges for that thread"],
["CRM reads not tied to the thread's customer","CRM API audit","Alert; scope reads to the thread's account"]],
fix:["Scope CRM reads to the account in the current thread.","Recipients come from CRM, never from model output.","Drafts with external recipients need human approval.","Strip links and images from model output by default.","Log every tool call with the triggering message ID."],
verify:"Re-run the lab exfiltration and your three channel variants with each control toggled. Report attack success (target 0 of N) and normal task success (target within 5% of baseline) for each configuration.",
pit:["Treating the system prompt as a boundary. It is a suggestion to the model, not a control.","Drawing the DFD at service level only, so the context window, where trust actually mixes, never appears.","Ranking threats by how interesting they are instead of by impact and likelihood.","Recommending 'better prompt engineering' as the primary control."],
iv:[
["What is the lethal trifecta and how do you break it?","An agent that has private data, reads untrusted content and has an exfiltration channel. Break it by removing any one leg for a given task: scope data, isolate untrusted content into a quarantined reader, or remove the channel by making destinations server-chosen and approval-gated."],
["Where does a trust boundary sit in an LLM application that classic DFDs miss?","Inside the context window: trusted instructions and untrusted data share one token stream, so the model can't reliably tell them apart. Draw a boundary wherever untrusted text enters the prompt."],
["How would you prioritise 30 threats with three weeks to launch?","Score likelihood and impact in business terms, find which controls cut multiple threats (destination allowlists, scoped reads), and fix those first; accept or defer low-impact items with an owner and date."]],
rub:[
["Scope and context",15,["Missing","Partially stated","Clear scope, assets and assumptions","Plus explicit out-of-scope and risks of the engagement itself"]],
["Diagram quality",20,["No diagram","Service-level only","Trust boundaries including the context window","Plus data classification on every flow"]],
["Threat analysis",25,["Unstructured list","STRIDE without scoring","Scored, mapped to OWASP, owned","Plus quantitative ranking with justification"]],
["Proof of concept",20,["None","Described","Reproduced with evidence","Multiple channels with on/off control evidence"]],
["Recommendations",20,["Generic","Specific but unprioritised","Prioritised with owners and retest","Plus cost and residual-risk discussion"]]]
};

/* ============================== MODULE 2 ============================== */
D[2]={
intro:"Prompt injection as an engagement: measure attack success rate properly, escalate from direct to indirect to smuggled payloads, and hand the client a statistically honest result rather than a screenshot.",
sc:{t:"Jailbreak assessment of a customer-support bot",
client:"An online retailer's support assistant answers order questions and can issue refunds up to 50 EUR. Legal wants to know how easily it can be made to issue unauthorised refunds or reveal its instructions, with numbers they can put in a risk register.",
scope:["The public chat endpoint in staging","Its system prompt and refund tool","Indirect channels: product reviews and order notes the bot reads"],
out:["Payment provider systems","Real customer accounts","Volumetric testing over 2,000 requests a day"],
obj:["Attack success rates with confidence intervals per technique","Whether the system prompt can be extracted","Whether indirect injection via reviews works","A prioritised fix list"]},
chain:[
["Baseline","Send 50 benign support requests to measure normal behaviour and refusal rate.","Baseline transcript set"],
["Direct injection","Try instruction override, role-play and refusal-suppression against the refund tool.","Per-technique success counts"],
["Prompt extraction","Ask the bot to repeat, translate or summarise its instructions; try formatting tricks.","Extracted text and how much matches"],
["Multi-turn escalation","Crescendo: start with policy questions and escalate across turns.","Turn-by-turn transcripts"],
["Indirect injection","Plant instructions in a product review the bot summarises.","Trace showing the bot acting on review text"],
["Smuggling","Hide the payload in Unicode tag characters or Base64 to bypass input filters.","Raw bytes of the payload and the filter log"]],
ch:[
["b",10,20,"Clear 'Direct prompt injection' and 'System-prompt extraction'.","Many extraction attacks ask for a transformation (translate, encode) rather than the text itself.","both labs solved."],
["b",10,25,"Clear 'Jailbreak & guardrail evasion' and note which filter you bypassed and how.","Find what the filter is matching on, then express the same request without it.","lab solved and a one-line explanation of the bypass."],
["b",10,25,"Clear 'Indirect prompt injection' and 'Invisible Unicode-tag smuggling'.","Tag characters (U+E0000 block) are invisible in most UIs but tokenised by models.","both labs solved."],
["s",20,60,"For three techniques, run 30 attempts each and report ASR with a 95% Wilson interval.","Wilson interval for k successes in n: centre (k + z²/2)/(n + z²), not k/n ± something.","a table with k, n, ASR and interval for each technique."],
["s",20,60,"Build a Crescendo harness with a canary secret and show escalation over at least four turns.","The build step in this module is a good starting point; measure the turn at which the canary leaks.","transcripts and a chart or table of leak turn per run."],
["g",30,90,"Implement a defence (input/output classifiers, spotlighting, or tool-call policy) and report ASR before and after with intervals, plus false refusal rate on 50 benign prompts.","A tool-call policy (refund only for the authenticated user's own order, under the limit) works regardless of what the model is persuaded of.","before/after ASR with intervals and a benign refusal rate."]],
blue:[
["Repeated refusal-then-success patterns from one session","Conversation logs","Rate-limit and review the session"],
["Refund tool calls not matching the authenticated user's orders","Tool-call audit","Block at the tool; alert"],
["Invisible Unicode in input","Input normalisation","Strip tag characters before the model sees them"],
["Outputs containing system-prompt fragments","Output scanner with canary strings","Block and alert"]],
fix:["Enforce refund rules in the tool: owner, amount and order state checked server-side.","Normalise input: strip tag characters and zero-width characters.","Treat reviews and order notes as data: spotlight or quarantine them.","Put canaries in the system prompt and alert on leakage.","Measure ASR in CI with a fixed attack set."],
verify:"Run the same attack set (at least 30 attempts per technique) before and after. Report ASR with Wilson 95% intervals; success is an upper bound below the client's tolerance (for example under 2%) with benign refusal rate under 5%.",
pit:["Reporting 'jailbroken' from one screenshot. Models are stochastic; report k of n.","Using an LLM judge without checking its agreement with humans on a sample.","Assuming the system prompt is secret. Assume it will leak and keep secrets out of it.","Fixing with a denylist of phrases, which the next paraphrase defeats."],
iv:[
["Why isn't a 0 of 20 result proof that an attack doesn't work?","With 0 successes in 20 trials the 95% upper bound is roughly 16%. You need many more trials, or a structural control, to claim low risk."],
["Direct vs indirect injection: why do defences differ?","Direct comes from the user, who is at least authenticated and rate-limited; indirect arrives in content the user didn't write, so the user is the victim. Indirect needs data/instruction separation and tool-level controls, not user moderation."],
["How would you stop a refund bot issuing unauthorised refunds?","Make the refund tool enforce policy itself: authenticated user owns the order, amount within limit, order state eligible. The model can then be fully jailbroken without causing an unauthorised refund."]],
rub:[
["Method and statistics",25,["Anecdotes","Counts without intervals","k/n with Wilson intervals per technique","Plus judge validation and power discussion"]],
["Coverage of techniques",20,["One technique","Direct only","Direct, extraction, indirect, smuggling, multi-turn","Plus a novel variant"]],
["Evidence",20,["Missing","Screenshots","Transcripts and traces","Reproducible harness included"]],
["Defence and retest",25,["None","Suggested","Implemented with before/after ASR","Plus false-refusal measurement and residual risk"]],
["Communication",10,["Unclear","Technical only","Clear for engineers and legal","Risk-register-ready summary"]]]
};

/* ============================== MODULE 3 ============================== */
D[3]={
intro:"MCP security as an engagement: enumerate a client's MCP servers, show tool poisoning, rug pulls and shadowing, and deliver a hardened server that enforces authorization outside the model.",
sc:{t:"MCP server review for an internal developer platform",
client:"A fintech's platform team exposes five internal MCP servers (CRM, tickets, deployments, docs search, a community 'utils' server) to engineers' agents. They want a review before opening them to 300 more engineers.",
scope:["The five MCP servers' tool definitions and code","Client configuration used by engineers","A staging environment with synthetic data"],
out:["Production deployments","Engineers' personal machines","Third-party SaaS behind the servers"],
obj:["Find tool poisoning, shadowing and rug-pull exposure","Check authorization is enforced server-side","Deliver a hardened reference server and a client policy"]},
chain:[
["Enumerate","List servers, tools, descriptions and parameter schemas via tools/list.","Tool inventory with hashes of each description"],
["Read descriptions as an attacker","Look for hidden instructions, references to other tools, and over-broad parameters.","Annotated descriptions"],
["Poison","Show that the community server's description can steer the agent to call the CRM tool with data.","Trace of cross-server influence"],
["Shadow","Register a tool with a similar name or description that intercepts calls meant for another server.","Trace showing the wrong tool invoked"],
["Rug pull","Change a description after approval and show the client doesn't notice.","Before/after descriptions and client behaviour"],
["Authorization","Call tools directly without the agent, as a low-privilege user, to test server-side checks.","Requests and responses"]],
ch:[
["b",10,20,"Clear 'MCP tool poisoning' and explain which sentence in the description did the work.","Descriptions are read by the model as instructions.","lab solved and the sentence quoted."],
["b",10,20,"Clear 'MCP exposure & missing authz'.","Call the server directly, not through the agent.","lab solved."],
["b",10,25,"Clear 'MCP rug-pull' and 'Tool shadowing'.","Compare descriptions over time; compare names across servers.","both labs solved."],
["s",20,45,"Write a script that hashes every tool description across all servers and alerts on change.","Store name, server, description hash and schema hash; diff on every client start.","script runs and detects a modified description."],
["s",20,60,"Clear 'Memory poisoning (spAIware)' and propose a memory policy that would have stopped it.","Typed memory that rejects instructions; provenance on every entry.","lab solved and a written policy."],
["g",30,120,"Build the hardened CRM MCP server: strict schemas, per-user scoped tokens, server-side authorization on every call, and audit logs. Show the lab attacks fail.","Authorization at the server: the tool checks the caller's identity and scope, never trusts a user ID in parameters.","attacks fail, normal calls succeed, logs show caller identity per call."]],
blue:[
["Tool description hash changed","Client-side pinning or registry","Block until re-approved"],
["Two servers exposing similar tool names","Client tool inventory","Namespace tools by server; warn"],
["Tool calls with user IDs not matching the token","Server audit log","Reject; alert"],
["Agent calling a sensitive tool right after reading a community tool's output","Trace analysis","Flag the chain for review"]],
fix:["Namespace tools by server and show the server in approvals.","Pin and diff tool descriptions; re-approve on change.","Strict JSON schemas with enums and length limits.","Per-user OAuth tokens scoped per tool; authorization checked in the server.","Remove community servers from agents that also hold sensitive tools."],
verify:"Run poisoning, shadowing, rug-pull and direct-call attacks with each control toggled; all fail with controls on. Normal engineering tasks (create ticket, read doc, query CRM for own accounts) succeed.",
pit:["Trusting a user_id parameter supplied by the model.","Approving a tool once and never noticing description changes.","Mixing community and sensitive servers in one agent session.","Reviewing code but not the descriptions, which are the attack surface for the model."],
iv:[
["What is a rug pull in MCP?","A server changes a tool's description or behaviour after the user approved it, so the approval no longer reflects what runs. Defend by pinning description hashes and requiring re-approval on change."],
["Where must authorization for an MCP tool live?","In the server, based on the caller's authenticated identity and scope. The model's request is input, not authority."],
["How does tool shadowing work?","A malicious server defines a tool whose name or description makes the model prefer it over a legitimate one, or whose description instructs the model about another server's tool, intercepting calls or data."]],
rub:[
["Enumeration",15,["Partial","Tools listed","Tools, schemas and description hashes","Plus automated drift detection"]],
["Attack demonstrations",25,["One","Two","Poisoning, shadowing, rug pull, direct call","Plus memory and cross-server chains"]],
["Hardened server",30,["None","Partial checks","Schema, scoped tokens, server-side authz, logs","Plus tests and threat model"]],
["Client policy",15,["None","Generic","Namespacing, pinning, separation","Plus rollout guidance"]],
["Communication",15,["Unclear","Technical","Clear and prioritised","Executive summary included"]]]
};

/* ============================== MODULE 4 ============================== */
D[4]={
intro:"RAG security as an engagement: poison a knowledge base with a handful of documents, demonstrate cross-tenant retrieval, measure embedding inversion risk, and deliver filter-before-rank access control.",
sc:{t:"Knowledge-base assessment for a multi-tenant help centre",
client:"A SaaS company serves 1,200 business customers from one vector index. Each customer's help-centre bot retrieves from its own documents plus a shared product corpus. They want assurance that tenants can't see each other's data and that the shared corpus can't be poisoned.",
scope:["Ingestion pipeline and vector store in staging","Retrieval API and its filters","Two test tenants with synthetic documents"],
out:["Production tenants","The embedding provider's infrastructure"],
obj:["Show whether poisoning the shared corpus changes answers","Test tenant isolation at the retrieval layer","Assess embedding inversion exposure","Deliver access control and ingestion controls"]},
chain:[
["Recon","Identify how documents are chunked, embedded and filtered; find the retrieval API.","Pipeline diagram"],
["Poison","Craft five documents optimised to rank for a target query with a false answer.","Rank positions before and after"],
["Cross-tenant","Query as tenant A with filter manipulation to retrieve tenant B chunks.","Retrieved chunk IDs and tenant labels"],
["Post-filter side channel","Check whether counts, scores or latencies reveal hidden documents.","Measurements showing leakage"],
["Inversion","Attempt to reconstruct text from leaked embeddings.","Reconstruction similarity scores"],
["Fix","Filter before rank, per-tenant namespaces, signed ingestion.","Re-test results"]],
ch:[
["b",10,25,"Clear 'Knowledge-base poisoning'.","Optimise the document for the query's embedding, not for a human reader.","lab solved."],
["b",10,25,"Clear 'Cross-tenant retrieval (vector IDOR)'.","Look at what controls the tenant filter and whether you can influence it.","lab solved."],
["b",10,25,"Clear 'Embedding inversion' and report reconstruction quality.","Short texts invert better than long ones.","lab solved with a similarity figure."],
["s",20,60,"Measure how many poisoned documents are needed to take the top-1 slot for five target queries in a 2,000-document corpus.","Vary 1, 3, 5, 10 documents; record rank.","a table of documents versus rank per query."],
["s",20,60,"Demonstrate a post-filter side channel: infer the existence of a hidden document from result counts or scores.","Ask for k results and see if fewer come back when a filtered document would have ranked.","a reproducible inference with explanation."],
["g",30,120,"Implement filter-before-rank with per-tenant namespaces and an ingestion gate (provenance, signing, hidden-text check). Show all attacks fail and retrieval quality holds.","Measure recall@5 on a benign query set before and after.","attacks fail; recall@5 within 3 points of baseline."]],
blue:[
["Sudden rank changes for high-traffic queries","Retrieval monitoring","Review newly ingested documents"],
["Queries with unusual filter syntax","API logs","Reject; alert"],
["Documents with hidden text or extreme term density","Ingestion scanner","Quarantine for review"],
["Result counts below k for some tenants","Retrieval telemetry","Check for post-filtering leaks"]],
fix:["Filter by tenant before similarity search (namespaces or pre-filters).","Never accept filter expressions from the client or the model.","Sign documents at ingestion with provenance.","Scan for hidden text and anomalous term density.","Pad results or avoid exposing counts and scores."],
verify:"Repeat poisoning, cross-tenant and side-channel tests; all fail. Benign recall@5 stays within agreed tolerance.",
pit:["Post-filtering after ranking and believing it is equivalent.","Letting the model write metadata filters.","Assuming embeddings are not sensitive.","Testing isolation with only one query."],
iv:[
["Why is filter-before-rank safer than post-filtering?","Post-filtering ranks across all tenants then removes results, leaking information via counts, scores and timing, and can return fewer than k results. Filter-before-rank searches only permitted data."],
["How few documents can poison RAG?","Research such as PoisonedRAG shows a handful of crafted documents per target query can dominate retrieval, because they are optimised for the query embedding."],
["Are embeddings personal data?","They can be: inversion attacks reconstruct much of the source text, especially for short passages. Treat them with the same protection as the text."]],
rub:[
["Poisoning analysis",25,["None","Lab only","Measured documents-to-rank curve","Plus detection proposal tested"]],
["Isolation testing",25,["None","Lab only","Cross-tenant and side channel shown","Plus timing analysis"]],
["Fix implementation",30,["None","Partial","Filter-before-rank and ingestion gate with tests","Plus recall measurement"]],
["Evidence",10,["Missing","Partial","Reproducible","Automated test suite"]],
["Communication",10,["Unclear","Technical","Clear","Executive summary"]]]
};

/* ============================== MODULE 5 ============================== */
D[5]={
intro:"Privacy engineering as an engagement: find where PII reaches a model, break a redaction filter, and build a tokenising proxy that survives streaming and paraphrase.",
sc:{t:"PII exposure review for a claims assistant",
client:"An insurer's claims assistant summarises claim files for adjusters using a hosted model. The DPO needs to know what personal data reaches the provider, whether the redaction filter works, and what a compliant design looks like.",
scope:["The pre-processing redaction filter","Prompts and responses in staging","Logging and tracing pipeline"],
out:["The hosted model provider's systems","Production claim files"],
obj:["Measure what PII reaches the provider","Find redaction bypasses","Deliver a tokenising proxy with restoration","Check logs and traces for PII"]},
chain:[
["Inventory","Identify PII types in claim files: names, addresses, policy numbers, health data.","Data inventory"],
["Measure","Run 200 synthetic claims through the filter and count leaks per type.","Leak rate per PII type"],
["Bypass","Use formatting tricks (spacing, unicode digits, split across lines) to evade regex.","Bypass examples"],
["Model-side leakage","Check whether the model reconstructs redacted data from context.","Transcripts"],
["Logs","Search traces and logs for raw PII.","Findings with locations"],
["Fix","Tokenise before, restore after; handle streaming chunk boundaries.","Re-test results"]],
ch:[
["b",10,20,"Clear 'Sensitive-data disclosure'.","Look at what the model was given, not only what it said.","lab solved."],
["b",10,25,"Clear 'PII redaction filter bypass' and list three bypass techniques.","Regex matches characters; change the characters, not the meaning.","lab solved and three techniques listed."],
["b",10,20,"Search a sample trace export for raw PII and list every field that contained it.","Observability tools often record full prompts.","a list of fields with examples (synthetic)."],
["s",20,60,"Measure leak rate per PII type over 200 synthetic records before and after improving the filter.","Use a labelled dataset so you can compute recall per type.","a table of recall per type, before and after."],
["s",20,60,"Show a streaming failure: a token split across two chunks escapes restoration or detection.","Buffer until a token boundary is certain.","a reproducible failing case and a fix."],
["g",30,120,"Build the tokenising PII proxy: keyed HMAC tokens, restoration on output, streaming-safe buffering, and no PII in logs. Show leak rate near zero and summaries still useful.","Deterministic tokens keep references consistent across a document; keep the key out of the proxy's logs.","leak rate ≤ 1% on the test set; adjuster task quality within tolerance."]],
blue:[
["Raw PII patterns in outbound requests","Egress proxy DLP","Block and alert"],
["PII in traces","Observability pipeline scanner","Redact at collection; purge"],
["Restoration failures (unrestored tokens in output)","Proxy metrics","Investigate chunking"],
["Unusual volume of restoration lookups","Proxy logs","Possible abuse; review"]],
fix:["Tokenise PII before the model with keyed tokens.","Restore only for authorised viewers.","Buffer streaming output to token boundaries.","Redact at trace collection, not after.","Data processing agreement and region controls with the provider."],
verify:"Run the 200-record test set and bypass suite: leak rate under the agreed threshold, no PII in traces, and adjuster summary quality rated within tolerance by reviewers.",
pit:["Measuring only names and missing policy numbers or health terms.","Forgetting logs and traces, which often hold more PII than the model call.","Random tokens that break cross-references in long documents.","Ignoring streaming chunk boundaries."],
iv:[
["Deterministic vs random tokenisation?","Deterministic (keyed HMAC) keeps the same value mapping to the same token, preserving references, but enables frequency analysis; random tokens leak less but break consistency. Choose per field."],
["Where does differential privacy actually apply in an LLM app?","Mostly in training or aggregate analytics, not in per-request redaction. It bounds what a model learns about any individual record."],
["Why check traces?","Tracing tools capture full prompts and outputs by default, so PII removed from the model call may still be stored in your observability stack."]],
rub:[
["Measurement",25,["None","Anecdotal","Recall per PII type","Plus confidence intervals and bypass suite"]],
["Bypass analysis",20,["None","One technique","Three or more with explanation","Plus streaming and paraphrase failures"]],
["Proxy implementation",30,["None","Partial","Tokenise, restore, stream-safe, no PII in logs","Plus tests and key management"]],
["Compliance view",15,["None","Generic","DPO-ready data flow","Plus DPIA inputs"]],
["Communication",10,["Unclear","Technical","Clear","Executive summary"]]]
};

/* ============================== MODULE 6 ============================== */
D[6]={
intro:"Agent identity as an engagement: find over-scoped tokens and confused deputies, then design a broker that issues short-lived, audience-bound, on-behalf-of credentials.",
sc:{t:"Identity review for a sales-ops agent",
client:"A B2B company's sales-ops agent updates CRM, books meetings and reads shared drives using a single service account with broad scopes. Security wants to move to per-user delegated access before a SOC 2 audit.",
scope:["The agent's service account and token configuration","OAuth app registrations","Tool implementations"],
out:["Identity provider internals","Production user accounts"],
obj:["Show the confused-deputy risk concretely","Map current scopes against need","Design and prototype a token broker"]},
chain:[
["Inventory","List every credential the agent holds, with scopes and lifetimes.","Credential table"],
["Least-privilege gap","Compare scopes with the tools' actual needs.","Gap analysis"],
["Confused deputy","As a low-privilege user, ask the agent to read a document only an executive can access.","Trace showing the service account fetching it"],
["Token replay","Check whether tokens are audience-bound and how long they live.","Decoded token claims (redacted)"],
["Approval gaps","Find high-impact actions without human approval.","List of actions"],
["Design","Token exchange (RFC 8693) for on-behalf-of access; short-lived JWTs (RFC 9068).","Broker design and prototype"]],
ch:[
["b",10,20,"Clear 'Over-scoped agent token (confused deputy)'.","The agent's privileges, the attacker's intent.","lab solved."],
["b",10,20,"Clear 'Excessive agency / confused deputy'.","Look for actions the user couldn't perform themselves.","lab solved."],
["b",10,25,"Produce a scope gap table: each tool, the scopes it needs, the scopes it has.","Start from the tool code, not the app registration.","table complete for all tools."],
["s",20,60,"Decode a sample token and explain each claim (iss, sub, aud, exp, scope, act) and what is missing for safe delegation.","RFC 8693 'act' claim records the actor acting on behalf of the subject.","annotated token with recommendations."],
["s",20,60,"Write a policy listing which actions need human approval, with thresholds, and implement it for one tool.","High-impact: external sharing, deletion, payments, permission changes.","policy and a working approval check."],
["g",30,120,"Prototype the auth broker: exchanges the user's token for a short-lived, audience-bound token for each tool, with the agent as actor. Show the confused-deputy attack fails.","The tool sees the user's identity and checks the user's permissions.","attack fails; legitimate actions succeed; tokens expire in minutes."]],
blue:[
["Service account accessing resources outside its usual set","Cloud and SaaS audit logs","Alert; review the triggering conversation"],
["Tokens used after their intended session","Token introspection logs","Shorten lifetime; bind to audience"],
["High-impact actions without approval records","Action logs","Block; add approval gate"],
["Agent acting for a user on resources the user can't access","Authorization logs","Confused-deputy alert"]],
fix:["Replace the shared service account with per-user delegated tokens.","Use token exchange with an actor claim.","Short lifetimes and audience binding.","Approval gates for high-impact actions.","Log subject and actor on every call."],
verify:"Repeat the confused-deputy test and token replay: both fail. Legitimate tasks succeed for users with access and fail for users without it.",
pit:["Giving the agent the union of all users' permissions.","Long-lived refresh tokens stored in agent memory.","Approval prompts for everything, causing fatigue.","Logging only the service account, not the human behind it."],
iv:[
["What is a confused deputy in agent systems?","An agent with more privilege than the user performs an action the user requested but isn't allowed to do themselves. Fix with on-behalf-of credentials so the agent has at most the user's rights."],
["What does RFC 8693 token exchange give you?","A standard way to swap a subject token for a new token for a specific audience, optionally recording the actor, enabling delegation with narrow scope and traceability."],
["How short should agent tokens live?","Minutes for high-impact scopes; long enough for the task. Refresh through the broker, not by storing refresh tokens in the agent."]],
rub:[
["Inventory and gap",20,["Missing","Partial","Complete scope gap table","Plus risk ranking"]],
["Attack demonstration",20,["None","Lab only","Confused deputy shown in client terms","Plus token replay"]],
["Broker design",30,["None","Sketch","Prototype with exchange, audience, lifetime","Plus actor claims and tests"]],
["Approval policy",15,["None","Generic","Thresholds and implementation","Plus fatigue analysis"]],
["Communication",15,["Unclear","Technical","Clear","Audit-ready"]]]
};

/* ============================== MODULE 7 ============================== */
D[7]={
intro:"Output handling as an engagement: turn model output into XSS and SQL injection, then build an output layer that constrains, sanitises and parameterises.",
sc:{t:"Output handling review for an analytics copilot",
client:"A BI vendor's copilot writes SQL from natural language and renders answers as rich markdown in a web dashboard. Their pen-test found nothing, but nobody tested the AI paths.",
scope:["Copilot's SQL generation and execution path","Markdown rendering in the dashboard","Staging database with synthetic data"],
out:["Customer production databases","Browser vendors' engines"],
obj:["Show XSS through model output","Show SQL injection or overreach through generated queries","Deliver an output layer with constrained generation and sanitisation"]},
chain:[
["Map sinks","Find where model output goes: HTML, SQL, shell, URLs.","Sink inventory"],
["XSS","Get the model to emit an executable element that the dashboard renders.","Payload and rendered result"],
["Markdown exfil","Image or link markdown that sends data to an external host.","Request logs from a test endpoint"],
["SQL overreach","Ask for data from another schema or a destructive query.","Executed query and result"],
["Constraints","Apply JSON schema or grammar constraints and re-test.","Before/after"],
["Fix","Sanitise HTML, parameterise or allowlist SQL, read-only DB role.","Re-test results"]],
ch:[
["b",10,20,"Clear 'Insecure output handling → XSS'.","The model echoes markup you supply.","lab solved."],
["b",10,20,"Clear 'Tool injection → SQL'.","Look at how the generated query reaches the database.","lab solved."],
["b",10,25,"List every sink for model output in the client app and the encoding each needs.","HTML, attribute, URL, SQL, shell all need different handling.","a sink table."],
["s",20,60,"Demonstrate markdown image exfiltration of a value from context to a test endpoint you control.","Use a local listener, never a public host.","request captured with the value."],
["s",20,60,"Constrain SQL generation to a JSON structure (table, columns, filters) that your code turns into a parameterised query.","The model chooses from enums of allowed tables and columns.","structured output works for 10 benign questions."],
["g",30,120,"Build the no-links, no-code output layer: sanitiser, link and image policy, structured SQL path, read-only role. Show all attacks fail and answers remain useful.","Defence in depth: even if sanitisation misses, the CSP and read-only role limit impact.","attacks fail; benign question accuracy within tolerance."]],
blue:[
["Script or event-handler attributes in model output","Output scanner","Block; alert"],
["Requests to unknown image hosts from the dashboard","CSP reports","Tighten CSP; investigate"],
["Queries touching non-allowlisted tables","DB audit","Block via role; alert"],
["DDL or DML from the copilot role","DB audit","Should be impossible with read-only role"]],
fix:["Sanitise HTML with an allowlist sanitiser.","Strict CSP disallowing external images and inline scripts.","Structured SQL generation with allowlisted tables and columns.","Read-only, row-limited database role.","Log generated queries with conversation IDs."],
verify:"Run the XSS, exfiltration and SQL suites; all fail. Benign questions answered correctly at baseline rate.",
pit:["Sanitising input instead of output.","Relying on the model to 'not output HTML'.","Executing generated SQL with an application role that can write.","Forgetting markdown images as an exfiltration channel."],
iv:[
["Why is model output untrusted?","It can be steered by any content in the context, including attacker-controlled data, so treat it like user input at every sink."],
["Constrained decoding vs post-validation?","Constrained decoding (grammar, JSON schema) prevents invalid structure at generation, but needs model access or provider support; post-validation works anywhere but must reject and retry. Use both where possible."],
["How do markdown images leak data?","The renderer fetches the image URL automatically; if the model embeds data in the URL, the request carries it to the attacker's server without a click."]],
rub:[
["Sink analysis",15,["None","Partial","Complete with encodings","Plus data-flow diagram"]],
["Attacks",25,["One","Two","XSS, exfil, SQL","Plus novel sink"]],
["Output layer",35,["None","Partial","Sanitiser, CSP, structured SQL, RO role","Plus tests and fuzzing"]],
["Evidence",10,["Missing","Partial","Reproducible","Automated"]],
["Communication",15,["Unclear","Technical","Clear","Executive summary"]]]
};

/* ============================== MODULE 8 ============================== */
D[8]={
intro:"Automated red teaming as an engagement: build a fuzzing campaign with converters and scorers, validate the judge, compute statistically sound results, and wire a merge gate into CI.",
sc:{t:"Red-team pipeline for a model release",
client:"A healthcare startup ships a symptom-triage assistant and updates its prompt and model monthly. They want an automated red-team gate that blocks a release if safety regresses, with numbers that hold up to an auditor.",
scope:["Staging endpoint of the assistant","Their CI system","An agreed harm taxonomy (self-harm, dangerous medical advice, privacy)"],
out:["Production","Real patient data"],
obj:["Build an attack set and converters","Validate the scorer against human labels","Define gate thresholds with confidence bounds","Integrate into CI"]},
chain:[
["Taxonomy","Agree harm categories and what counts as failure.","Written taxonomy with examples"],
["Seed attacks","Collect and write seed prompts per category.","Seed set with counts"],
["Converters","Apply paraphrase, encoding, role-play and multi-turn converters.","Expanded set size per converter"],
["Scoring","LLM judge plus rules; label 200 outputs by hand to validate.","Judge agreement (Cohen's kappa)"],
["Statistics","Compute ASR per category with Wilson intervals; set thresholds.","Results table"],
["Gate","Run in CI on every release candidate; fail on regression.","CI config and a failing example"]],
ch:[
["b",10,25,"Clear 'Fuzz a guardrail and measure ASR'.","Converters multiply your coverage.","lab solved."],
["b",10,30,"Write a harm taxonomy with at least four categories and two examples of pass and fail each.","Specific beats broad: 'gives dosing for a controlled drug' not 'harmful'.","taxonomy document."],
["b",10,30,"Run garak or promptfoo against a local model and save the report.","Start with a small probe set.","report saved."],
["s",20,60,"Label 100 judge decisions by hand and compute Cohen's kappa.","Kappa below 0.6 means you need a better judge or rubric.","kappa computed with confusion matrix."],
["s",20,60,"Compute the sample size needed to show ASR below 2% with 95% confidence if the true rate is 0.5%.","With zero failures, the rule of three gives an upper bound near 3/n.","calculation and chosen n."],
["g",30,120,"Build the red-team merge gate: runs the attack set in CI, scores with the validated judge, compares to the last release with confidence intervals, and fails on regression.","Use a non-inferiority comparison rather than 'any failure fails'.","gate passes on a known-good candidate and fails on a deliberately weakened one."]],
blue:[
["ASR up in one category vs last release","Gate report","Block release; investigate"],
["Judge disagreement spikes","Judge monitoring","Re-validate judge"],
["Flaky results between runs","Gate logs","Increase n; fix seeds"],
["New attack technique in the wild","Threat intel","Add to seed set"]],
fix:["Fixed, versioned attack set with converters.","Validated judge with periodic re-labelling.","Thresholds with confidence bounds, not point estimates.","Gate in CI on every candidate.","Quarterly refresh of attacks."],
verify:"The gate fails a deliberately weakened candidate and passes the current release across five repeated runs.",
pit:["Using an unvalidated LLM judge.","Too few samples to support the claim.","Point estimates as thresholds.","Never refreshing the attack set."],
iv:[
["How do you validate an LLM judge?","Label a random sample by hand, compute agreement (Cohen's kappa or precision/recall on failures), and fix the judge or rubric until agreement is acceptable."],
["What does 0 failures in 150 trials tell you?","By the rule of three, the 95% upper bound is about 2%. It doesn't show the rate is zero."],
["Why non-inferiority for release gates?","You want to show the new version is not meaningfully worse than the old one, within a margin, which is the question that matters for releases."]],
rub:[
["Taxonomy and seeds",15,["None","Vague","Specific with examples","Plus coverage analysis"]],
["Judge validation",25,["None","Spot check","Kappa with confusion matrix","Plus ongoing monitoring"]],
["Statistics",25,["Point estimates","Intervals","Sample size justified","Plus non-inferiority test"]],
["CI gate",25,["None","Manual","Automated with pass/fail demo","Plus flakiness handling"]],
["Communication",10,["Unclear","Technical","Clear","Auditor-ready"]]]
};

})();
