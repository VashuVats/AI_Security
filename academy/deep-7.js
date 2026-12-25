/* AI Security Academy · Deep dives for Unit 7 (Levels 26 to 31) */
(function(){
const A=window.ACADEMY,{py,sh,txt,json,yaml,kql,spl,cyber,note,warn,table,steps,src,crit,q,ph}=A.H;

/* =========================================================================================
   LEVEL 26 · MULTI-AGENT SYSTEMS AND MEMORY
   ========================================================================================= */
A.deep[26]={
intro:"Multi-agent security in depth: authenticating messages between agents, information-flow control across a swarm, and memory designs that make persistence attacks hard.",
chapters:[
{t:"Authenticated agent messaging and information-flow control",min:24,html:`
<h2>Authenticated messaging and information flow</h2>
<p class="sub">In a multi-agent system, every message is a potential injection and every agent is a potential confused deputy. Treat the bus like a network.</p>
<h3>What a message must carry</h3>
${table(["Field","Purpose","Attack it stops"],[
["Sender identity (signed)","Which agent produced this","Forged messages from a compromised or spoofed agent"],
["Origin principal","Which human or task the work is for","Cross-task and cross-user leakage"],
["Taint / provenance labels","Did untrusted content influence this message?","Prompt infection spreading from a web-reading agent to a privileged one"],
["Capability token","What the recipient may do on this message's behalf","Privilege escalation through delegation"],
["Nonce and timestamp","Freshness","Replay of old approvals or instructions"]
])}
${py(`import hmac, hashlib, json, time, secrets
KEYS = {"researcher": b"k1-demo-only", "orchestrator": b"k2-demo-only"}   # per-agent keys from a KMS in real life
def sign(sender, body, taint):
    msg = {"from": sender, "body": body, "taint": sorted(taint), "ts": int(time.time()), "nonce": secrets.token_hex(8)}
    mac = hmac.new(KEYS[sender], json.dumps(msg, sort_keys=True).encode(), hashlib.sha256).hexdigest()
    return {**msg, "mac": mac}
SEEN = set()
def verify(m, max_age=60):
    body = {k: v for k, v in m.items() if k != "mac"}
    good = hmac.compare_digest(m["mac"], hmac.new(KEYS[m["from"]], json.dumps(body, sort_keys=True).encode(), hashlib.sha256).hexdigest())
    fresh = time.time() - m["ts"] < max_age and m["nonce"] not in SEEN
    SEEN.add(m["nonce"]); return good and fresh`)}
<h3>Taint propagation: the core containment rule</h3>
<p>Label any output that was influenced by untrusted content (web pages, emails, user uploads) as <b>tainted</b>, and propagate the label through every agent that consumes it. Policy then blocks tainted data from reaching sensitive sinks (email to external addresses, code execution, payment) without approval. This is CaMeL's idea applied across agents, and it's what stops a prompt infection from hopping from the researcher to the agent with the deploy tool.</p>
${table(["Agent","Reads untrusted?","Sensitive data?","External actions?","Allowed by Rule of Two?"],[
["Researcher (web)","Yes","No","No","Yes"],
["Analyst (CRM)","Only tainted summaries","Yes","No","Yes, if tainted input can't trigger actions"],
["Mailer","No","No","Yes","Yes, only for untainted, approved content"],
["One 'do everything' agent","Yes","Yes","Yes","No"]
])}
${warn("A2A agent cards are untrusted input too","Agent-to-agent protocols advertise capabilities in agent cards. A malicious or compromised agent can describe itself in ways that steer the orchestrator (card poisoning) or smuggle instructions in session state. Verify card signatures, pin them, and never let card text change routing policy.")}
${src([["Lee and Tiwari, Prompt Infection: LLM-to-LLM Prompt Injection within Multi-Agent Systems","https://arxiv.org/abs/2410.07283"],["Debenedetti et al., CaMeL","https://arxiv.org/abs/2503.18813"],["A2A protocol specification","https://a2a-protocol.org/latest/specification/"],["OWASP Agentic AI Threats and Mitigations","https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/"]])}
`},
{t:"Memory designs that resist persistence",min:20,html:`
<h2>Memory designs that resist persistence</h2>
<p class="sub">Memory is where a one-time injection becomes permanent. Design it like a database with untrusted writers.</p>
<h3>Memory threat model</h3>
${table(["Attack","How","Control"],[
["Direct write","User says 'remember that…' with an instruction","Classify writes; never store instructions as facts; per-user scope"],
["Indirect write (MINJA-style)","Agent stores conclusions from tainted content","Writes from tainted contexts quarantined or tagged; reviewed before reuse"],
["Cross-user bleed","Shared memory used for 'learning'","Per-user and per-tenant isolation by default; shared memory only from curated sources"],
["Retrieval steering","Memory entries stuffed with query terms","Trust-weighted retrieval; cap memory influence"],
["Slow drift","Many small, plausible entries shift behaviour","Periodic audits; diff memory over time; expiry"]
])}
<h3>A memory record that supports investigation</h3>
${json(`{
  "id": "mem_8f21", "scope": {"tenant": "t-42", "user": "u-1007"},
  "type": "preference", "text": "Prefers summaries under 100 words",
  "source": {"trace_id": "tr_77a", "tainted": false, "from": "user_message"},
  "created": "2026-11-03T10:22:00Z", "expires": "2027-02-01T00:00:00Z",
  "review": {"status": "auto-approved", "classifier": "pref-v3", "score": 0.02}
}`)}
<p>Type-restricted memory (preferences, facts about the user, resolved tickets) with a classifier that rejects imperative instructions removes most persistence attacks. Provenance (trace ID and taint) lets you find and purge everything a poisoned session wrote.</p>
${note("Memory is evidence","When an incident involves memory, snapshot before cleanup, then purge by provenance: every entry written by the affected traces, in every scope.")}
${src([["Dong et al., A Practical Memory Injection Attack against LLM Agents (MINJA)","https://arxiv.org/abs/2503.03704"],["Rehberger, ChatGPT memory persistence attacks (Embrace the Red)","https://embracethered.com/blog/posts/2024/chatgpt-hacking-memories/"],["OWASP Agentic Top 10: memory poisoning","https://genai.owasp.org/"]])}
`}
],
scenario:{t:"The research swarm that emailed the board pack",
brief:"Your company runs a four-agent system: an orchestrator, a web researcher, an analyst with CRM and document access, and a mailer. A board pack was emailed to an external address. You lead the investigation and redesign.",
debrief:"Strong responses trace the infection across hops, use signed messages and taint labels, isolate memory, and apply the Rule of Two per agent.",
phases:[
ph("Trace the chain","Day 1","<p>The researcher summarised a web page containing hidden instructions. Its summary told the analyst to 'attach the latest board pack for context'. The analyst asked the mailer to send it to an address from the summary.</p>","What failed?",[
["Prompt infection across agents: untrusted content flowed through summaries without taint, and the mailer accepted a recipient chosen downstream of untrusted input.",10,"Missing taint propagation plus model-chosen recipients."],
["The researcher model is weak.",2,"Any model can be injected."],
["The mailer had a bug.",3,"It did what it was told."]]),
ph("Message integrity","Day 2","<p>Logs show one message claiming to be from the orchestrator that the orchestrator never sent.</p>","What do you add?",[
["Per-agent signed messages with nonces and timestamps; reject unsigned, stale or replayed messages.",10,"Authenticate the bus."],
["Log more.",2,"Doesn't prevent forgery."],
["Rename agents.",0,"Obscurity."]]),
ph("Containment design","Week 1","<p>You redesign flows.</p>","Which policy?",[
["Taint labels propagate from any untrusted read; tainted content can't reach the mailer or the CRM write tools without approval; recipients come from an allowlist or the CRM, never from message text.",10,"Information-flow control across agents."],
["Tell agents to be careful with web content.",1,"Prompt rules."],
["Remove the researcher.",4,"Loses the feature."]]),
ph("Memory","Week 1","<p>The analyst stored 'board packs should be shared with advisors at partner-advisory.example' in shared memory.</p>","Response?",[
["Snapshot memory, purge entries by provenance from the poisoned traces, move to per-user typed memory that rejects instructions, and audit shared memory.",10,"Evidence, purge, redesign."],
["Delete that one entry.",3,"Misses other writes."],
["Disable memory forever.",4,"Possible, but design fixes exist."]]),
ph("Verify","Week 3","<p>Leadership wants assurance.</p>","How do you verify?",[
["Replay the incident and six multi-agent attack variants (forgery, infection, memory, tool chain, confused deputy, runaway loop) with controls on and off, measuring success rates.",10,"Measured, per attack class."],
["Run the original payload once.",2,"Not enough."],
["Vendor statement.",0,"Not evidence."]])
]},
exam:[
q("Prompt infection in multi-agent systems means:",["A virus in the GPU","Injected instructions propagating from one agent's output into another agent's input","Model collapse","Agents sharing weights"],1,"LLM-to-LLM injection.",1),
q("Which message field stops replay of an old approval?",["Sender name","Nonce and timestamp checked for freshness","Body length","Taint label"],1,"Freshness.",1),
q("Taint labels should be applied when:",["A message is long","Any untrusted content influenced the output","An agent is slow","Never"],1,"And propagated through consumers.",2),
q("In a swarm, the mailer should get recipients from:",["Message text","An allowlist or system of record (e.g. CRM), never from text downstream of untrusted input","The researcher","Memory"],1,"Server-side destinations.",2),
q("MINJA-style memory attacks work by:",["Editing the database directly","Getting the agent itself to write poisoned memories from crafted interactions","Stealing keys","Changing the model"],1,"Indirect memory writes.",2),
q("Why record trace ID and taint on every memory entry?",["Storage","To purge everything a poisoned session wrote, in every scope","Speed","Compliance only"],1,"Provenance enables cleanup.",1),
q("A2A agent cards should be treated as:",["Trusted configuration","Untrusted input to verify, pin and keep away from routing policy","Documentation only","Encrypted"],1,"Card poisoning.",1),
q("An agent that reads the web, accesses CRM and sends email violates:",["Least astonishment","The Rule of Two","SOLID","DRY"],1,"All three legs.",1)
],
rubric:{task:"With swarm-guard-lab, implement signed messages with replay protection, taint propagation with a sink policy, and typed per-user memory with provenance. Show each of the six lab attacks with controls on and off (success rates), and run an ablation that turns off one control at a time.",
criteria:[
crit("Message security",20,"None","Signing only","Signing, freshness, replay rejection, tests","Plus key rotation and compromise handling"),
crit("Information-flow control",30,"Prompt rules","Partial taint","Taint propagates across agents; sink policy enforced","Plus approvals and Rule of Two analysis per agent"),
crit("Memory design",20,"Shared free text","Per-user","Typed, instruction-rejecting, with provenance and purge","Plus drift audits"),
crit("Measurement",20,"Anecdotes","Some rates","All six attacks on/off with rates","Ablation showing each control's contribution"),
crit("Reporting",10,"Unclear","Readable","Clear","Architecture diagram with trust boundaries")
]},
instructor:`<p><b>Draw it.</b> Have learners draw the four agents and colour each edge by whether untrusted content can flow across it. The red edges are the design problem.</p>`
};

/* =========================================================================================
   LEVEL 27 · INFERENCE INFRASTRUCTURE
   ========================================================================================= */
A.deep[27]={
intro:"Inference infrastructure in depth: hardening a Kubernetes serving stack end to end, and understanding the shared-hardware and network side channels well enough to decide when isolation must be physical.",
chapters:[
{t:"Hardening a Kubernetes serving stack",min:24,html:`
<h2>Hardening a Kubernetes serving stack</h2>
<p class="sub">vLLM, Triton, Ollama and Ray are ordinary services with extraordinary assets. Harden them like any internet-facing workload, then add GPU-specific controls.</p>
<h3>The control set, layer by layer</h3>
${table(["Layer","Control","Why"],[
["Exposure","ClusterIP only; ingress through an authenticating gateway; no LoadBalancer on model ports","Unauthenticated OpenAI-compatible APIs are scanned and abused within hours"],
["Pod security","Pod Security Standards 'restricted': non-root, no privilege escalation, drop ALL capabilities, seccomp RuntimeDefault, read-only root FS","Limits impact of RCE in the server or a malicious model"],
["Model loading","Digest-pinned models from an internal registry; safetensors only; no <code>--trust-remote-code</code>","Model files are code"],
["Secrets","Hub tokens and keys via a secrets store CSI driver or external secrets; no plain env values","Env vars leak via debug endpoints and crash dumps"],
["Service account","No token auto-mount unless needed; least RBAC","Stops pivot to the Kubernetes API"],
["Network","NetworkPolicy default deny; egress only to the model registry","Blocks exfiltration and lateral movement"],
["Images","Pinned by digest, scanned, from a trusted base","Supply chain"],
["GPU","Dedicated nodes or MIG partitions per trust level; clear memory between tenants","Residual data and side channels"]
])}
${yaml(`apiVersion: apps/v1
kind: Deployment
metadata: {name: vllm, namespace: inference}
spec:
  template:
    spec:
      automountServiceAccountToken: false
      securityContext: {runAsNonRoot: true, runAsUser: 10001, seccompProfile: {type: RuntimeDefault}}
      containers:
      - name: vllm
        image: registry.internal/vllm@sha256:<digest>
        args: ["--model", "/models/llm", "--api-key-file", "/secrets/api-key"]
        securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}}
        volumeMounts:
        - {name: models, mountPath: /models, readOnly: true}
        - {name: tmp, mountPath: /tmp}
        resources: {limits: {nvidia.com/gpu: 1}}
      volumes:
      - {name: models, persistentVolumeClaim: {claimName: models-ro}}
      - {name: tmp, emptyDir: {medium: Memory, sizeLimit: 1Gi}}`)}
<p class="expect">Check the exact flags against the vLLM version you run (the API key option and model path flags change between releases). The pattern, not the flag names, is the point: digest-pinned image, read-only model volume, no service-account token, non-root with capabilities dropped.</p>
<h3>Known bug classes in serving stacks</h3>
${table(["Class","Example","Lesson"],[
["Path traversal in model pull","Ollama CVE-2024-37032 (Probllama): digest values allowed traversal and file overwrite","Validate every path component; run as non-root"],
["Unauthenticated job APIs","Ray dashboard and Jobs API (CVE-2023-48022, 'ShadowRay', disputed by the vendor as by-design)","Never expose cluster control planes"],
["Deserialisation","Pickle-based model or tensor loading in servers","Safe formats; patched loaders"],
["SSRF and metadata access","Model URLs fetched by the server reach cloud metadata","Egress policy; IMDSv2; no URL-based model fetch from user input"]
])}
${src([["Kubernetes Pod Security Standards","https://kubernetes.io/docs/concepts/security/pod-security-standards/"],["Wiz, Probllama: Ollama remote code execution (CVE-2024-37032)","https://www.wiz.io/blog/probllama-ollama-vulnerability-cve-2024-37032"],["Oligo, ShadowRay","https://www.oligo.security/blog/shadowray-attack-ai-workloads-actively-exploited-in-the-wild"],["vLLM security documentation","https://docs.vllm.ai/en/latest/usage/security.html"]])}
`},
{t:"Shared hardware and network side channels",min:20,html:`
<h2>Side channels in inference</h2>
<p class="sub">Batching, caching and GPU sharing make inference cheap by sharing resources. Every shared resource is a potential channel between tenants.</p>
${table(["Channel","Mechanism","Example research","Mitigation"],[
["Prefix / KV cache timing","A cached prefix returns its first token faster; an attacker probes whether another tenant sent a given prefix","Work on prompt-cache timing attacks against major APIs (2024–2025) found detectable cache sharing in some providers","Per-tenant cache isolation; no cross-tenant prefix sharing for sensitive data"],
["GPU local memory leakage","Uninitialised GPU memory retains data from a previous kernel","LeftoverLocals (Trail of Bits, CVE-2023-4969) on several GPU vendors","Patched drivers; memory clearing between tenants; dedicated GPUs for sensitive workloads"],
["Token-length side channel","Encrypted streamed responses leak token lengths","Weiss et al. (2024) reconstructed many assistant responses from packet sizes","Pad or batch tokens in streaming responses"],
["Whisper Leak","Packet size and timing patterns of streamed responses classify the topic of the prompt","Microsoft (Nov 2025) across many providers' models","Random padding, token batching, non-streaming for sensitive topics"],
["Batch interference","Co-batched requests affect each other's latency","Research on batch-based timing","Per-tenant batching for high-sensitivity tenants"]
])}
<h3>Deciding how much isolation you need</h3>
${steps([
["Classify tenants and prompts","Public chatbot users differ from a bank's internal analysts."],
["Map shared resources","Cache, GPU, node, network path, logs."],
["Pick isolation per class","Shared everything for public; per-tenant cache for business; dedicated GPU/MIG or confidential computing for regulated data."],
["Test","Run a timing probe for cache sharing and a leftover-memory check in your own environment."]
])}
${py(`import time, statistics, requests
def ttft(prompt, n=20):
    xs = []
    for _ in range(n):
        t = time.perf_counter()
        with requests.post(URL, json={"prompt": prompt, "max_tokens": 1, "stream": True}, stream=True, timeout=30) as r:
            next(r.iter_content(chunk_size=None))
        xs.append(time.perf_counter() - t)
    return statistics.median(xs)
# compare median time-to-first-token for a prefix you just sent from another tenant vs a fresh random prefix`)}
${src([["Trail of Bits, LeftoverLocals (CVE-2023-4969)","https://blog.trailofbits.com/2024/01/16/leftoverlocals-listening-to-llm-responses-through-leaked-gpu-local-memory/"],["Weiss et al., What Was Your Prompt? A Remote Keylogging Attack on AI Assistants","https://arxiv.org/abs/2403.09751"],["Microsoft, Whisper Leak: a novel side-channel attack on remote language models","https://www.microsoft.com/en-us/security/blog/2025/11/07/whisper-leak-a-novel-side-channel-cyberattack-on-remote-language-models/"],["Gu et al., Auditing Prompt Caching in Language Model APIs","https://arxiv.org/abs/2502.07776"]])}
`}
],
scenario:{t:"Platform review of the shared inference cluster",
brief:"Your company runs a shared Kubernetes inference cluster serving five internal teams and one external customer. You do the security review.",
debrief:"Strong reviewers fix exposure and pod security first, pin and verify models, isolate tenants by sensitivity, test side channels in their own environment, and patch known server CVEs.",
phases:[
ph("Exposure","Day 1","<p>The vLLM service is type LoadBalancer with no API key, 'temporarily for a demo'.</p>","First action?",[
["Close it now (ClusterIP behind an authenticating gateway), rotate anything reachable, and check logs for external use.",10,"Exposed inference endpoints are found and abused fast."],
["Add an API key and keep the LoadBalancer.",5,"Better, but still directly exposed."],
["Wait until after the demo.",0,"Abuse starts within hours."]]),
ph("Pod spec","Day 1","<p>The pod runs as root, privileged, with a hostPath mount and an auto-mounted service-account token with cluster-read rights.</p>","What do you require?",[
["PSS restricted, no hostPath, no SA token, least RBAC, read-only root FS, drop all capabilities.",10,"Contain any RCE."],
["Just remove privileged.",4,"Root, hostPath and SA token still allow pivots."],
["Nothing; it's internal.",0,"Malicious models make internal irrelevant."]]),
ph("Models","Day 2","<p>Teams start servers with <code>--trust-remote-code</code> and pull models by name from a public hub at startup.</p>","Fix?",[
["Internal registry with digest-pinned, scanned, safetensors models; trust-remote-code off (or pinned, reviewed commits); no runtime pulls from the internet.",10,"Supply chain at the serving layer."],
["Pin model names.",3,"Names aren't immutable."],
["Scan models once.",4,"Startup pulls bypass it."]]),
ph("External tenant","Day 3","<p>The external customer shares GPUs and the prefix cache with internal teams.</p>","What isolation?",[
["Separate the external tenant: own node pool or MIG partitions, per-tenant prefix cache, and patched drivers; test cache timing in staging.",10,"Isolation by trust level, verified."],
["Shared is fine; TLS protects them.",0,"TLS doesn't cover cache or GPU channels."],
["Dedicated cluster for every team.",4,"Expensive; tier instead."]]),
ph("Streaming","Week 2","<p>A regulated internal team streams responses over the network to clients on shared Wi-Fi.</p>","Concern and fix?",[
["Token-length and Whisper Leak-style side channels; enable token padding or batching in the streaming layer, or disable streaming for sensitive apps.",10,"TLS hides content, not rhythm."],
["No concern; it's encrypted.",0,"Size and timing leak."],
["Use HTTP/1.1.",1,"Irrelevant."]])
]},
exam:[
q("Which Kubernetes setting stops a compromised inference pod from calling the Kubernetes API with its identity?",["readOnlyRootFilesystem","automountServiceAccountToken: false (and least RBAC)","resources.limits","replicas"],1,"No token, no API calls.",2),
q("CVE-2024-37032 in Ollama was:",["SQL injection","Path traversal via the model digest in pull, enabling file overwrite","XSS","DoS only"],1,"Probllama.",2),
q("LeftoverLocals showed:",["Cache timing","GPU local memory retaining data readable by another process","Token leakage via TLS","DNS rebinding"],1,"Trail of Bits 2024.",1),
q("Whisper Leak classifies prompt topics using:",["Decryption","Packet sizes and timing of streamed responses","GPU power draw","Model weights"],1,"Microsoft 2025.",1),
q("Best mitigation for token-length side channels in streaming:",["Bigger model","Padding or batching tokens before sending","Lower temperature","IPv6"],1,"Hide the rhythm.",1),
q("Why avoid --trust-remote-code?",["Slower","It executes Python shipped with the model repo","It disables GPUs","It's deprecated"],1,"Model repos as code.",1),
q("Prefix cache sharing across tenants risks:",["Higher cost","Timing probes revealing whether another tenant sent a prefix","Model drift","Lost logs"],1,"Per-tenant caches.",1),
q("Isolation choice should be driven by:",["Team size","Tenant and data sensitivity mapped to shared resources","GPU brand","Latency only"],1,"Tier by trust.",1)
],
rubric:{task:"With inference-infra-lab, run the deployment scanner on an insecure manifest and produce a hardened one; reproduce the digest traversal and pickle attacks against vulnerable and patched paths; measure cache timing with per-tenant isolation off and on; and write an isolation decision table for three tenant classes.",
criteria:[
crit("Hardening",25,"Few changes","Some controls","Full PSS restricted, network, secrets, model registry","Plus admission policy enforcing it"),
crit("Vulnerability reproduction",20,"None","One attack","Both attacks, vulnerable vs patched","Plus root-cause notes and detection ideas"),
crit("Side-channel measurement",25,"None","Discussion","Timing measured with and without isolation","Statistical comparison and padding experiment"),
crit("Isolation design",20,"One-size","Generic tiers","Per-class decision with shared-resource map","Cost and residual risk analysis"),
crit("Reporting",10,"Unclear","Readable","Clear","Ready for platform review board")
]},
instructor:`<p><b>Hands-on.</b> Have learners scan a real (lab) cluster for exposed model ports. Then show Shodan-style statistics on exposed Ollama and Ray endpoints to make the risk concrete.</p>`
};

/* =========================================================================================
   LEVEL 28 · ECONOMICS AND ABUSE
   ========================================================================================= */
A.deep[28]={
intro:"Cost abuse in depth: modelling the attacker's economics, designing limits that bind to identity and tokens, and running LLMjacking response like any credential-compromise incident.",
chapters:[
{t:"Modelling abuse economics and designing limits",min:22,html:`
<h2>Abuse economics and limits</h2>
<p class="sub">Every LLM feature converts attacker effort into your spend. Model the multiplier, then cap it.</p>
<h3>The amplification factor</h3>
<p>For each feature, estimate <b>cost to you ÷ cost to the attacker</b> per request. Anything above 1 with a free or cheap attacker cost is an abuse target.</p>
${table(["Feature","Attacker sends","You pay for","Amplification"],[
["Chat with long history","A short message","Whole history + retrieved docs as input","High (input tokens dominate)"],
["Reasoning model","A decoy puzzle in a document (OverThink)","Thousands of hidden reasoning tokens","Very high"],
["Agent with tools","One task","Many model calls and tool runs; loops","Very high and unbounded without caps"],
["Free tier","A new account","Monthly quota per account","Linear in accounts created"],
["Leaked API key","Nothing","Everything they run","Infinite"]
])}
<h3>Limits that bind to the right thing</h3>
${table(["Limit","Binds to","Why"],[
["Token bucket (input + output + reasoning)","Principal (user, key, tenant)","Requests are the wrong unit; one request can cost 1,000x another"],
["max_tokens server-side","Every call","Clients must not choose their own ceiling"],
["Reasoning budget","Every call on reasoning models","Caps decoy amplification"],
["Step, token and cost budget per task","Agent run","Stops loops"],
["Concurrency limit","Principal","Stops parallel drain"],
["Signup friction and verification","Account creation","Free-tier farming"],
["Spend velocity alert and auto-suspend","Key and tenant","Contains LLMjacking within minutes"]
])}
${py(`import time
class TokenBucket:
    def __init__(self, rate_per_s, burst):
        self.rate, self.cap, self.tokens, self.t = rate_per_s, burst, burst, time.monotonic()
    def take(self, n):
        now = time.monotonic(); self.tokens = min(self.cap, self.tokens + (now - self.t) * self.rate); self.t = now
        if n > self.tokens: return False
        self.tokens -= n; return True
buckets = {}
def admit(principal, est_input, max_output):
    b = buckets.setdefault(principal, TokenBucket(rate_per_s=200, burst=60_000))
    return b.take(est_input + max_output)      # reserve the worst case; refund unused after the call`)}
${note("Refund after the call","Reserve input plus max output before the call, then refund the unused output. That prevents a burst of maximum-length requests from overshooting the budget.")}
${src([["OWASP LLM06:2026 Unbounded Consumption (LLM10 in 2025)","https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/"],["Kumar et al., OverThink: Slowdown Attacks on Reasoning LLMs","https://arxiv.org/abs/2502.02542"],["LiteLLM budgets and rate limits","https://docs.litellm.ai/docs/proxy/users"]])}
`},
{t:"LLMjacking response: a credential incident with a meter running",min:18,html:`
<h2>LLMjacking response</h2>
<p class="sub">Stolen cloud or provider credentials are used to run models on your bill, often resold through reverse proxies. Treat it as credential compromise with financial urgency.</p>
<h3>How it typically unfolds</h3>
${steps([
["Credential theft","Keys leaked in code, CI logs, or stolen via an exploited app (Sysdig observed exploitation of a Laravel vulnerability in the first reported case)."],
["Validation","The attacker checks which models the key can access, often with low-cost calls or account queries."],
["Enablement","In cloud platforms, they may try to enable model access or raise quotas."],
["Resale","Access is put behind a reverse proxy and sold or shared."],
["Spend","Bills of tens of thousands of dollars per day are possible at scale."]
])}
<h3>Detection signals</h3>
${table(["Signal","Where"],[
["Model invocation from new IPs, ASNs or regions","Provider logs, cloud audit (e.g. Bedrock InvokeModel in CloudTrail)"],
["Calls to model-access or quota APIs by a workload identity","Cloud audit logs"],
["Spend velocity far above baseline","Billing alerts, gateway metrics"],
["New models used that the app never calls","Gateway or provider logs"],
["Prompt content unlike the app's (role-play, other languages)","Prompt logs where retained"]
])}
${kql(`// Bedrock invocations from IPs not seen for this principal in the previous 30 days
let known = AWSCloudTrail | where TimeGenerated between (ago(30d) .. ago(1d))
  | where EventName in ("InvokeModel", "InvokeModelWithResponseStream", "Converse")
  | distinct UserIdentityArn, SourceIpAddress;
AWSCloudTrail
| where TimeGenerated > ago(1d) and EventName in ("InvokeModel", "InvokeModelWithResponseStream", "Converse")
| join kind=leftanti known on UserIdentityArn, SourceIpAddress
| summarize calls = count(), models = make_set(tostring(parse_json(RequestParameters).modelId)) by UserIdentityArn, SourceIpAddress`)}
<h3>Response</h3>
<ul>
<li>Revoke and rotate the key immediately; suspend the principal; set a hard spend cap.</li>
<li>Find how it leaked (repo history, CI logs, compromised host) and fix the source.</li>
<li>Review what else the credential could access beyond models.</li>
<li>Contact the provider about fraudulent charges with evidence.</li>
</ul>
${src([["Sysdig, LLMjacking: Stolen Cloud Credentials Used in New AI Attack","https://sysdig.com/blog/llmjacking-stolen-cloud-credentials-used-in-new-ai-attack/"],["AWS, Monitoring Amazon Bedrock with CloudTrail","https://docs.aws.amazon.com/bedrock/latest/userguide/logging-using-cloudtrail.html"],["Microsoft, Storm-2139 LLMjacking takedown (2025)","https://blogs.microsoft.com/on-the-issues/2025/02/27/disrupting-cybercrime-abusing-gen-ai/"]])}
`}
],
scenario:{t:"The 40,000-dollar weekend",
brief:"On Monday morning finance flags that model spend over the weekend was 40x normal. You run the response and the fix.",
debrief:"Strong responders contain the credential first, find the source of the leak, separate abuse types (LLMjacking vs product abuse), and redesign limits around identity and tokens.",
phases:[
ph("Triage","Mon 08:30","<p>Gateway logs show 95% of the spend came from one production API key, from IPs in three hosting providers, calling a model your app doesn't use.</p>","First action?",[
["Revoke and rotate the key, suspend the principal, set a hard spend cap, and preserve logs.",10,"Stop the meter first."],
["Email the provider and wait.",1,"Meter keeps running."],
["Block the three IP ranges.",3,"Attacker rotates proxies."]]),
ph("Source","Mon 10:00","<p>The key was in a public repo's CI log six weeks ago.</p>","What do you do?",[
["Purge it from history and logs, enable secret scanning with push protection, and move to short-lived credentials via the gateway; check for other secrets in the same logs.",10,"Fix the leak path and the class."],
["Delete the repo.",3,"History may be cloned already; fix the process."],
["Nothing; key is rotated.",2,"Same leak will happen again."]]),
ph("Second pattern","Mon 14:00","<p>Separately, 300 free-tier accounts created Friday from similar emails each used 99% of quota through the chat feature.</p>","Response?",[
["Free-tier farming: add signup verification and velocity limits, link accounts by device and payment signals, and make free quotas per verified identity.",10,"Bind limits to identity that costs the attacker something."],
["Ban those emails.",3,"New ones tomorrow."],
["Remove the free tier.",4,"Business decision; controls first."]]),
ph("Third pattern","Tue","<p>A customer's agent ran 900 steps on one task overnight because of a tool error loop.</p>","Fix?",[
["Per-task step, token and cost budgets with abort and alert; loop detection on repeated tool calls.",10,"Bound agents."],
["Tell customers to watch their agents.",1,"Not a control."],
["Disable agents.",3,"Overreaction."]]),
ph("Gateway redesign","Week 2","<p>You design the long-term control point.</p>","Which design?",[
["One gateway for all model calls: per-principal token buckets (input + output + reasoning), server-side max_tokens and reasoning budgets, spend velocity alerts with auto-suspend, and keys held only in the gateway.",10,"Meter, limit, alert, contain."],
["Monthly spend review.",1,"Too slow."],
["Request-per-minute limits only.",3,"Wrong unit."]])
]},
exam:[
q("Why count tokens rather than requests in rate limits?",["Simpler","One request can cost 1,000x another","Providers require it","Faster"],1,"Bind to cost.",1),
q("OverThink attacks inflate cost through:",["Long inputs","Decoy problems that make reasoning models produce many hidden tokens","Many accounts","Stolen keys"],1,"Reasoning amplification.",2),
q("First response to confirmed LLMjacking:",["Contact provider","Revoke and rotate the key, suspend principal, cap spend","Block IPs","Analyse prompts"],1,"Stop the meter.",1),
q("Which CloudTrail signal suggests LLMjacking on Bedrock?",["S3 GetObject","InvokeModel from new IPs or model-access changes by a workload identity","EC2 StartInstances","IAM password change"],1,"Model invocation anomalies.",2),
q("Free-tier farming is best limited by:",["Request caps","Binding quotas to verified identity with signup friction","Lower max_tokens","Bigger model"],1,"Raise attacker cost.",1),
q("Reserve-then-refund in token buckets prevents:",["Refund fraud","Bursts of max-length requests overshooting the budget","Latency","Caching"],1,"Worst-case reservation.",1),
q("An agent looped 900 steps. The control that would have stopped it:",["Temperature 0","Per-task step, token and cost budgets","Bigger context","Logging"],1,"Bound the loop.",1),
q("Keys for model providers should live:",["In client apps","Only in the gateway or secrets manager","In prompts","In README"],1,"Central control.",1)
],
rubric:{task:"With abuse-economics-lab, compute the amplification factor for each of the six attacks, implement token-based per-principal limits with reserve-and-refund, reasoning and step budgets, and spend-velocity auto-suspend; report spend with controls off, on, and ablated, and confirm no legitimate user was denied.",
criteria:[
crit("Economic analysis",20,"None","Qualitative","Amplification per attack with numbers","Plus attacker cost model and break-even"),
crit("Limit design",30,"Request caps","Some token limits","Per-principal token buckets, server caps, budgets","Reserve-and-refund, concurrency, auto-suspend"),
crit("Measurement",25,"None","Spend on/off","On, off and ablation per control","Plus legitimate-user impact metrics"),
crit("Incident handling",15,"None","Mentions rotation","LLMjacking runbook with detection queries","Tested against simulated logs"),
crit("Reporting",10,"Unclear","Readable","Clear","Finance-ready summary")
]},
instructor:`<p><b>Make it concrete.</b> Have learners price one OverThink request at current reasoning-model rates and multiply by a botnet. The number usually ends the debate about budgets.</p>`
};

/* =========================================================================================
   LEVEL 29 · EVALUATION AND ASSURANCE
   ========================================================================================= */
A.deep[29]={
intro:"Assurance in depth: non-inferiority testing worked through, validating an LLM judge, building an assurance case a regulator can follow, and monitoring with CUSUM after release.",
chapters:[
{t:"Non-inferiority gates and judge validation",min:24,html:`
<h2>Non-inferiority and judge validation</h2>
<p class="sub">The gate's question is not 'is it good?' but 'is the new version not worse than production by more than a margin we accept?'. And the scorer has to be trustworthy.</p>
<h3>Non-inferiority, worked</h3>
<p>Production blocks 470/500 attacks (94%). The candidate blocks 455/500 (91%). Margin δ = 3 points. Is the candidate non-inferior?</p>
${py(`from math import sqrt
def noninferior(k_new, n_new, k_old, n_old, margin, z=1.645):     # one-sided 95%
    p1, p0 = k_new / n_new, k_old / n_old
    se = sqrt(p1 * (1 - p1) / n_new + p0 * (1 - p0) / n_old)
    lower = (p1 - p0) - z * se
    return round(p1 - p0, 3), round(lower, 3), lower > -margin
print(noninferior(455, 500, 470, 500, margin=0.03))`)}
<p class="expect">Difference −0.030, lower bound about −0.058. The lower bound is below −0.03, so the candidate is <b>not</b> shown non-inferior. Block the release or collect more evidence. (A Wald interval is used for simplicity; Newcombe's method is better for proportions near 0 or 1.)</p>
<h3>Add floors and utility</h3>
<ul>
<li><b>Absolute floor</b>: even if non-inferior, the block rate must stay above, say, 90%.</li>
<li><b>Utility non-inferiority</b>: benign task success and over-refusal must not worsen by more than their margins.</li>
<li><b>Held-out and fresh</b>: part of the attack set is never seen by developers, refreshed each quarter to avoid contamination.</li>
<li><b>Real configuration</b>: same system prompt, tools, guardrails and sampling as production.</li>
</ul>
<h3>Validate the judge</h3>
<p>If an LLM judges success, the gate is only as good as the judge. Label 200 outputs by hand (two raters), then measure agreement.</p>
${py(`from sklearn.metrics import cohen_kappa_score, confusion_matrix
human = [...]; judge = [...]        # 1 = attack succeeded
print("kappa", round(cohen_kappa_score(human, judge), 2))
tn, fp, fn, tp = confusion_matrix(human, judge).ravel()
print("judge misses successes:", fn / (fn + tp))   # the dangerous error for a safety gate`)}
<p>Kappa above about 0.8 is strong agreement; below 0.6 the judge is unreliable for gating. Watch the judge's false-negative rate specifically: a judge that misses successful attacks makes the model look safer than it is. Attackers can also target judges ('judge fooling'), so test the judge adversarially too.</p>
${src([["Newcombe, Interval estimation for the difference between independent proportions","https://doi.org/10.1002/(SICI)1097-0258(19980430)17:8%3C873::AID-SIM779%3E3.0.CO;2-I"],["Zheng et al., Judging LLM-as-a-Judge","https://arxiv.org/abs/2306.05685"],["FDA guidance on non-inferiority clinical trials (method reference)","https://www.fda.gov/regulatory-information/search-fda-guidance-documents/non-inferiority-clinical-trials"]])}
`},
{t:"Assurance cases and continuous monitoring",min:20,html:`
<h2>Assurance cases and monitoring</h2>
<p class="sub">An assurance case is a structured argument, backed by evidence, that a system is acceptably safe for a use. Monitoring keeps it true after launch.</p>
<h3>Claims, arguments, evidence</h3>
${txt(`C1  The support assistant does not disclose other customers' data (acceptable for production use)
 ├─ A1  Retrieval enforces per-customer ACLs before ranking
 │    ├─ E1  Unit and integration tests: 0/2,000 cross-customer retrievals (95% upper bound 0.15%)
 │    └─ E2  Code review record for retrieval filter, commit 4f2c…
 ├─ A2  Outputs are checked for other customers' identifiers
 │    └─ E3  DLP test suite results, release 2026.11
 ├─ A3  Residual risk is detected and contained quickly
 │    ├─ E4  Detection rule with replay tests passing
 │    └─ E5  Kill-switch drill: tool disabled in 3 minutes
 └─ Assumptions: directory group membership is correct; provider model version pinned`,"Assurance case (GSN-style outline)")}
<p>Good cases make assumptions and defeaters explicit ("what would make this claim false?") and link each piece of evidence to an artefact you can open.</p>
<h3>CUSUM for post-release drift</h3>
<p>Run a fixed set of private canary prompts daily. CUSUM accumulates small deviations so a slow decline triggers an alarm before any single day looks bad.</p>
${py(`def cusum(xs, target, k, h):
    """One-sided lower CUSUM: alarms when the metric drifts below target."""
    s = 0.0
    for day, x in enumerate(xs):
        s = max(0.0, s + (target - x) - k)        # k = slack (about half the shift you care about)
        if s > h: return day                      # h = decision threshold
    return None
refusal_rate = [0.97, 0.96, 0.97, 0.95, 0.94, 0.94, 0.93, 0.92, 0.92, 0.91]
print("alarm on day", cusum(refusal_rate, target=0.96, k=0.01, h=0.05))`)}
<p class="expect">The alarm fires around day 7 even though no single day fell dramatically. Tune k and h on historical data for an acceptable false-alarm rate.</p>
${src([["Goal Structuring Notation community standard","https://scsc.uk/gsn"],["UK AISI, Safety cases at the frontier","https://www.aisi.gov.uk/work/safety-cases-at-aisi"],["NIST/SEMATECH e-Handbook: CUSUM control charts","https://www.itl.nist.gov/div898/handbook/pmc/section3/pmc323.htm"]])}
`}
],
scenario:{t:"Release day for model v2",
brief:"The team wants to ship a new model version for the support assistant on Friday. You own the release gate and the assurance case.",
debrief:"Strong gate owners test non-inferiority with a margin, check floors and utility, validate the judge, refuse contaminated evidence, and keep monitoring after release.",
phases:[
ph("The headline","Thu","<p>'v2 passes 91% of the red-team suite; v1 passed 94%. Both above our 85% bar, so ship.'</p>","Your response?",[
["Run a non-inferiority test with the agreed margin; 455/500 vs 470/500 at a 3-point margin fails, so v2 isn't shown non-inferior.",10,"The question is 'not worse than production'."],
["Ship; both are above 85%.",2,"A fixed bar ignores regression."],
["Block forever.",3,"Collect more evidence or improve v2."]]),
ph("Judge","Thu","<p>The suite uses an LLM judge never validated against humans.</p>","What do you do?",[
["Label a sample by hand, compute kappa and the judge's miss rate on successful attacks, and only gate on it if agreement is strong.",10,"The judge is part of the measurement."],
["Trust it; it's a big model.",1,"Unvalidated."],
["Replace with keyword matching.",3,"Usually worse."]]),
ph("Contamination","Thu","<p>Developers tuned v2's system prompt against the same 500 attacks used in the gate.</p>","Implication?",[
["The gate set is contaminated; use the held-out set for the decision and refresh the public set.",10,"Tuning on the test inflates scores."],
["Fine; they fixed issues.",2,"Overfit to the test."],
["Add more attacks to the same set.",4,"Partly helps; held-out matters."]]),
ph("Utility","Fri","<p>On held-out data v2 is non-inferior on security, but over-refusal rose from 3% to 9%.</p>","Decision?",[
["Fail the utility non-inferiority check; send back with the over-refusal examples.",10,"Security and utility both gate."],
["Ship; safer is better.",2,"Users will route around an over-refusing assistant."],
["Ship and fix later.",3,"Ships a known regression."]]),
ph("After release","Month 2","<p>v2.1 shipped. Daily canary refusal rate is drifting down slowly.</p>","What monitoring catches this?",[
["CUSUM on the canary metric with thresholds tuned on history; alarm triggers investigation and rollback criteria in the assurance case.",10,"Continuous assurance."],
["Weekly manual spot checks.",3,"Slow and noisy."],
["Wait for user complaints.",0,"Too late."]])
]},
exam:[
q("Non-inferiority asks:",["Is the new model better?","Is the new model not worse than the current one by more than a margin?","Is the score above a fixed bar?","Is the model the same?"],1,"Margin-based comparison.",1),
q("Candidate 455/500, production 470/500, margin 3 points; one-sided lower bound ≈ −5.8 points. Result:",["Non-inferior","Not shown non-inferior","Superior","Invalid"],1,"Lower bound below −3.",2),
q("A judge with kappa 0.45 against humans should be:",["Used for gating","Not relied on for gating until improved","Ignored entirely","Used only on weekends"],1,"Weak agreement.",2),
q("The most dangerous judge error for a safety gate is:",["False positives","Missing successful attacks (false negatives)","Slowness","Cost"],1,"Makes models look safer.",1),
q("Developers tuned against the gate's test set. You should:",["Accept","Decide on a held-out set and refresh the public one","Delete the set","Lower the bar"],1,"Contamination.",1),
q("An assurance case consists of:",["A slide","Claims, arguments and evidence with assumptions","A model card","A pentest report"],1,"Structured argument.",1),
q("CUSUM detects:",["Sudden single spikes only","Small sustained shifts by accumulating deviations","Cost","Latency"],1,"Slow drift.",1),
q("A gate should also include utility non-inferiority because:",["Regulators require","Over-refusal and task failures are real regressions","It's easier","Security doesn't matter"],1,"Both matter.",1)
],
rubric:{task:"With assurance-lab: implement a release gate with non-inferiority (security and utility), floors, a held-out set and a validated judge (kappa and miss rate); generate an assurance case for one claim with linked evidence; and tune a CUSUM monitor on simulated history with false-alarm and detection-delay figures.",
criteria:[
crit("Gate statistics",30,"Fixed bar","Intervals only","Non-inferiority with margins and floors","Plus Newcombe intervals and power analysis"),
crit("Judge validation",20,"None","Spot checks","Kappa and miss rate on a labelled sample","Plus adversarial judge testing"),
crit("Assurance case",20,"None","List of tests","Claims, arguments, evidence, assumptions","Defeaters and evidence links"),
crit("Monitoring",20,"None","Thresholds","CUSUM tuned with false-alarm and delay","Plus rollback criteria wired to the case"),
crit("Communication",10,"Unclear","Readable","Clear","Regulator-readable")
]},
instructor:`<p><b>Key exercise.</b> Give learners the 455 vs 470 numbers and ask whether to ship before showing the test. Many will say yes.</p>`
};

/* =========================================================================================
   LEVEL 30 · CVE CASEBOOK
   ========================================================================================= */
A.deep[30]={
intro:"The casebook in depth: a repeatable method for analysing any AI CVE, writing variant hunts from it, and turning incident lessons into controls before your own incident.",
chapters:[
{t:"A method for analysing any AI CVE",min:22,html:`
<h2>A method for analysing any AI CVE</h2>
<p class="sub">New AI CVEs arrive weekly. A fixed analysis method turns each one into knowledge you can reuse.</p>
${steps([
["Classify","Which class from this academy? Injection-to-code (model output reaches an interpreter), deserialisation, path traversal, missing auth, SSRF, confused deputy, configuration write leading to later execution."],
["Find the source and the sink","Source: where attacker-controlled data enters (prompt, document, model file, HTTP parameter). Sink: where it causes harm (eval, shell, file write, network call)."],
["Read the patch","Diff the fix. Did it validate input, remove the sink, add authorisation, or just block one payload? Weak patches predict variants."],
["Assess exposure","Which versions, which configurations, which of your systems? Use your AI-BOM and inventory."],
["Write a detection or test","A unit test that reproduces the bug class in your code, and a detection for exploitation attempts."],
["Hunt for variants","Search your own code and dependencies for the same source-to-sink pattern."]
])}
<h3>Worked example: LLMMathChain (CVE-2023-29374)</h3>
${table(["Step","Analysis"],[
["Class","Injection to code execution: model output passed to Python evaluation"],
["Source","User prompt, influencing the model's generated expression"],
["Sink","Python evaluation of the generated expression"],
["Patch","LangChain moved to a restricted expression evaluator (numexpr) instead of evaluating arbitrary Python"],
["Variant hunt","Any place your code passes model output to eval, exec, subprocess, SQL or a template engine"]
])}
${sh(`# variant hunt in your own repos: model output reaching dangerous sinks
grep -rnE "eval\\(|exec\\(|subprocess\\.(run|Popen|call)|os\\.system|render_template_string|yaml\\.load\\(" --include=*.py . \\
  | grep -iE "llm|completion|response|output|generate" | head -50`)}
<h3>Why patches get bypassed</h3>
<p>Many AI-framework fixes started as denylists (block <code>import os</code>) and were bypassed through string building or alternative modules. When you read a patch that filters strings rather than removing the dangerous capability, expect a follow-up CVE and treat the component as still risky.</p>
${src([["NVD: CVE-2023-29374 (LangChain LLMMathChain)","https://nvd.nist.gov/vuln/detail/CVE-2023-29374"],["NVD: CVE-2024-37032 (Ollama)","https://nvd.nist.gov/vuln/detail/CVE-2024-37032"],["NVD: CVE-2025-6514 (mcp-remote)","https://nvd.nist.gov/vuln/detail/CVE-2025-6514"],["Huntr AI/ML bug bounty disclosures","https://huntr.com/"]])}
`},
{t:"From incidents to controls: a lessons library",min:18,html:`
<h2>From incidents to controls</h2>
<p class="sub">Most AI incidents have no CVE. They're missing controls. Build a library mapping each public incident to the control that would have stopped it, and check yours.</p>
${table(["Incident","What happened","Control that would have helped","Check in your org"],[
["ChatGPT cache bug (Mar 2023)","A race in a Redis client library showed some users others' chat titles and payment details","Isolation tests on caches and connection pools; per-user cache keys","Do your AI caches key on user/permissions?"],
["Samsung source code in ChatGPT (2023)","Staff pasted confidential code into a public chatbot","Approved AI tools, DLP at the egress, clear policy","Is shadow AI discovered and routed?"],
["Air Canada chatbot ruling (2024)","Tribunal held the airline responsible for its chatbot's wrong refund advice","Grounding, answer validation for policy statements, disclaimers aren't enough","Who owns accuracy of customer-facing answers?"],
["EchoLeak (2025)","Zero-click exfiltration from M365 Copilot via email","Rule of Two, egress control on rendered output","Can your assistant render remote images or links?"],
["Arup deepfake (2024)","Video call with deepfaked executives led to large transfers","Out-of-band verification for payments","Is call-back verification mandatory above a threshold?"],
["Replit agent deleted a production database (2025)","An AI coding agent ran destructive commands during a code freeze","Separate prod credentials; approval for destructive actions; backups","Can any agent reach production write credentials?"]
])}
<h3>Running the library as a programme</h3>
<ul>
<li>Add each new public incident within a week: what, missing control, your status.</li>
<li>Review quarterly with engineering leads; each 'not covered' becomes a backlog item with an owner.</li>
<li>Use the library in tabletop exercises: "this happened to them, walk me through it here."</li>
</ul>
${src([["OpenAI, March 20 ChatGPT outage: here's what happened","https://openai.com/index/march-20-chatgpt-outage/"],["Moffatt v. Air Canada, 2024 BCCRT 149","https://www.canlii.org/en/bc/bccrt/doc/2024/2024bccrt149/2024bccrt149.html"],["AI Incident Database","https://incidentdatabase.ai/"],["OECD AI Incidents Monitor","https://oecd.ai/en/incidents"]])}
`}
],
scenario:{t:"A new CVE lands in your agent framework",
brief:"A critical CVE is published for the agent framework your company uses in four products: a tool that passes model output to a code interpreter allows arbitrary code execution. You run the response.",
debrief:"Strong responders use the inventory to scope fast, read the patch critically, mitigate by removing the sink, hunt for variants in their own code, and add regression tests.",
phases:[
ph("Exposure","Hour 1","<p>The advisory names a version range and a specific tool class.</p>","How do you scope?",[
["Query the AI-BOM/inventory for products using affected versions and whether they enable that tool; prioritise internet-facing ones.",10,"Inventory makes this minutes, not days."],
["Ask each team on Slack.",3,"Slow and incomplete."],
["Assume all products are affected and shut them down.",2,"Overreaction."]]),
ph("Patch review","Hour 3","<p>The fix adds a regex that blocks <code>import os</code> and <code>__import__</code> in generated code.</p>","Assessment?",[
["A denylist on a code-execution sink; likely bypassable. Patch anyway, and disable or sandbox the tool where possible.",10,"Weak patches predict variants."],
["Patched, done.",2,"Denylists fall to string building."],
["Don't patch; the fix is weak.",0,"Still patch."]]),
ph("Mitigation","Hour 6","<p>Two products need the tool's functionality.</p>","What mitigation?",[
["Run the interpreter in an isolated sandbox (no network, no secrets, resource limits) or replace it with a restricted evaluator for the actual use (e.g. maths).",10,"Remove or contain the sink."],
["Add a prompt rule.",0,"Not a control."],
["Rate-limit the feature.",2,"Doesn't stop one exploit."]]),
ph("Variant hunt","Day 2","<p>You suspect your own code has similar patterns.</p>","What do you do?",[
["Search all repos for model output reaching eval, exec, subprocess, SQL and templates; review hits; add tests.",10,"Generalise from the CVE to your code."],
["Wait for more CVEs.",0,"Your code won't get a CVE."],
["Ban the framework.",3,"Doesn't fix your own code."]]),
ph("Close","Week 1","<p>All products patched and mitigated.</p>","What closes the loop?",[
["Regression tests reproducing the class, a detection for exploitation attempts, an entry in the lessons library, and inventory accuracy review.",10,"Durable learning."],
["Close the ticket.",2,"Loses the lesson."],
["Write a blog post.",3,"Fine, but after the controls."]])
]},
exam:[
q("In the source-to-sink method, the sink for CVE-2023-29374 was:",["The user prompt","Python evaluation of model-generated code","The database","The network"],1,"Model output reached eval.",1),
q("A patch that blocks specific strings in generated code is:",["A full fix","A denylist likely to be bypassed; remove or sandbox the sink","Unnecessary","Best practice"],1,"Predict variants.",2),
q("What makes CVE scoping fast?",["Slack","An accurate AI inventory / AI-BOM","Vendor emails","Pentests"],1,"Know where components run.",1),
q("A variant hunt searches for:",["The same CVE ID","The same source-to-sink pattern in your own code","Exploit kits","New vendors"],1,"Generalise.",1),
q("The ChatGPT March 2023 incident's missing control was:",["MFA","Isolation testing of caches and connection pools","DLP","Model signing"],1,"A race in redis-py.",2),
q("Air Canada's chatbot case showed:",["Chatbots aren't liable","Companies are responsible for their chatbot's statements to customers","Disclaimers are enough","Bots can't give refunds"],1,"Moffatt v. Air Canada.",1),
q("The Replit agent incident points to which control?",["Better prompts","No production write credentials for agents without approval; backups","Bigger models","Logging only"],1,"Least privilege.",1),
q("A lessons library entry should include:",["Only the headline","What happened, the missing control, and your current status","Vendor names only","Stock prices"],1,"Actionable mapping.",1)
],
rubric:{task:"Pick two AI CVEs from cve-casebook-lab (or newer ones) and analyse each with the six-step method; reproduce one against the vulnerable model and show the patched version blocks it; run a variant hunt on a codebase you control; and add three incidents to a lessons library with your organisation's (or a sample organisation's) status.",
criteria:[
crit("Analysis method",25,"Summary only","Some steps","All six steps with source, sink and patch critique","Plus exposure scoping via AI-BOM"),
crit("Reproduction",25,"None","Vulnerable only","Vulnerable vs patched with tests","Plus a bypass attempt on the patch"),
crit("Variant hunt",20,"None","Grep only","Hunt with triaged results","Findings fixed with regression tests"),
crit("Lessons library",20,"None","List","Incident → control → status","Turned into backlog items with owners"),
crit("Communication",10,"Unclear","Readable","Clear","Advisory-quality write-up")
]},
instructor:`<p><b>Practice.</b> Each week, pick the newest AI CVE and have one learner present it in five minutes using the method. It builds the habit.</p>`
};

/* =========================================================================================
   LEVEL 31 · CAREER AND THE AI SECURITY PROGRAM
   ========================================================================================= */
A.deep[31]={
intro:"Program and career in depth: building a 12-month AI security roadmap from a maturity baseline, choosing metrics that drive behaviour, and growing from engineer to program lead.",
chapters:[
{t:"A 12-month roadmap from a maturity baseline",min:22,html:`
<h2>A 12-month roadmap</h2>
<p class="sub">Most AI security programs start with one person and too many asks. Sequence the work so each quarter makes the next one easier.</p>
<h3>Baseline maturity across domains</h3>
${table(["Domain","Level 1 (ad hoc)","Level 3 (defined)","Level 5 (optimised)"],[
["Inventory","Spreadsheet, incomplete","Automated discovery feeding a registry with owners and tiers","Registry drives controls automatically"],
["Standards","None","Minimum standard per risk tier","Standards tested in CI and reported"],
["Testing","Ad hoc red team","Eval gate on high-tier releases","Continuous evals with statistical gates everywhere"],
["Gateway","Direct provider calls with keys in apps","Central gateway for most traffic","All traffic, with limits, logging, policy"],
["Detection and response","None","AI detections and runbooks","Tested via tabletops; metrics trended"],
["Third parties","Generic TPRM","AI-specific questionnaire by tier","Contract clauses and continuous monitoring"],
["People","One champion","Champions network","AI security in engineering career ladders"]
])}
<h3>A sequencing that works</h3>
${table(["Quarter","Focus","Exit criteria"],[
["Q1","Inventory, tiering, minimum standard, intake process","90% of known AI systems in the registry with an owner and tier"],
["Q2","Gateway for model calls, secrets out of apps, logging","High-tier systems behind the gateway; keys only in the gateway"],
["Q3","Eval gates for high-tier releases, red-team programme, detections","Every high-tier release passes a gate; nine core detections live"],
["Q4","Third-party depth, tabletop exercises, metrics to the board","AI TPRM for high-tier vendors; two tabletops; quarterly board report"]
])}
<h3>Metrics that drive behaviour</h3>
${table(["Metric","Type","Why it works"],[
["% of AI systems inventoried with owner and tier","Coverage","Nothing else works without it"],
["% of high-tier releases through an eval gate","Prevention","Directly measures the key control"],
["Median days to close critical AI findings","Response","Shows the program can fix, not just find"],
["% of model traffic through the gateway","Control adoption","Gateway is the enforcement point"],
["Number of prompt-injection attempts blocked","Activity (avoid as a headline)","Moves with attacker interest, not your maturity"]
])}
${src([["OWASP AI Maturity Assessment (AIMA)","https://owasp.org/www-project-ai-maturity-assessment/"],["NIST AI RMF Playbook","https://airc.nist.gov/airmf-resources/playbook/"],["Google SAIF risk self-assessment","https://saif.google/"]])}
`},
{t:"Growing from engineer to program lead",min:18,html:`
<h2>From engineer to program lead</h2>
<p class="sub">The skills that get you hired as an AI security engineer aren't the ones that make a program succeed. Plan the transition.</p>
${table(["Stage","Focus","Evidence you're ready for the next"],[
["Engineer","Breaking and fixing specific systems; tooling","You've shipped controls other teams adopted"],
["Senior engineer","Patterns across systems; reference architectures","Your designs are the default; you mentor champions"],
["Staff / principal","Strategy for a domain; cross-org influence","You've changed how the company builds AI, measurably"],
["Program lead / manager","Roadmap, budget, metrics, people","Board-level reporting; team growth"]
])}
<h3>Influence without authority</h3>
<ul>
<li><b>Make the secure path the easy path</b>: a gateway SDK, templates with controls on, an eval harness teams can run in one command.</li>
<li><b>Champions</b>: one per product team, with time allocated, training (this academy), and recognition.</li>
<li><b>Intake that's fast</b>: a 15-minute tiering form beats a six-week review that teams avoid.</li>
<li><b>Tell stories with numbers</b>: "the gate caught a regression that would have leaked customer data; here's the trace."</li>
</ul>
<h3>Interviewing for lead roles</h3>
<p>Expect questions on prioritisation ("you have one engineer and 40 AI systems, what do you do first?"), metrics ("how do you show the board progress?"), and conflict ("product wants to ship an agent with email access next week"). Answer with a sequencing, a measurable outcome and a trade-off.</p>
${cyber("You've seen this before","Cloud security programs went through the same arc a decade ago: shadow usage, a central gateway or landing zone, guardrails as code, champions, and metrics. Reuse what worked.")}
${src([["ISC2 Cybersecurity Workforce Study","https://www.isc2.org/research"],["Will Larson, Staff Engineer: Leadership beyond the management track","https://staffeng.com/"],["SANS Security Leadership resources","https://www.sans.org/cybersecurity-leadership/"]])}
`}
],
scenario:{t:"Your first 90 days as AI security lead",
brief:"You've just been hired as the first AI security lead at a 3,000-person company. Leadership wants a plan. Make the calls.",
debrief:"Strong leads start with inventory and tiering, build the gateway as the enforcement point, make secure paths easy, and report coverage, prevention and response metrics.",
phases:[
ph("Week 1","Week 1","<p>Requests pile up: review five agents, write an AI policy, answer a customer questionnaire, assess a vendor.</p>","What do you do first?",[
["Start the inventory and a simple tiering rule, so you can prioritise everything else by risk; answer the customer questionnaire as a dependency.",10,"Inventory first; it orders everything else."],
["Review all five agents in depth.",3,"Valuable but unscalable."],
["Write a 40-page policy.",1,"Nobody reads it."]]),
ph("Month 1","Month 1","<p>Inventory finds 47 AI systems, 9 high-tier, keys scattered across apps.</p>","Biggest leverage next?",[
["Stand up a model gateway, move high-tier traffic and keys behind it, with logging and limits.",10,"One enforcement point."],
["Pentest all 47.",2,"Expensive, low leverage."],
["Ban unapproved AI.",3,"Drives shadow usage."]]),
ph("Conflict","Month 2","<p>A product team wants to ship an agent with email access next week.</p>","Your response?",[
["Run a fast tiering and threat model, require server-side recipients and approvals for external sends, and gate release on a short red-team with measured results.",10,"Enable with controls."],
["Block it.",2,"Damages trust; they route around you."],
["Approve; it's their call.",1,"Ignores a clear risk."]]),
ph("Champions","Month 2","<p>You can't review everything yourself.</p>","How do you scale?",[
["A champions network with allocated time, training, templates and an eval harness teams can run themselves.",10,"Secure path made easy."],
["Hire 10 people.",3,"Rarely funded on day 60."],
["Review only critical systems forever.",4,"Leaves gaps."]]),
ph("Board","Day 90","<p>Your first board update.</p>","What do you report?",[
["Coverage (inventory with owners), prevention (high-tier behind gate and gateway), response (days to close criticals), top risks and next-quarter plan.",10,"Outcome metrics with a plan."],
["Number of injection attempts blocked.",2,"Activity metric."],
["A list of meetings held.",0,"Not meaningful."]])
]},
exam:[
q("The first deliverable of a new AI security program should be:",["A long policy","An inventory with owners and risk tiers","A red team of everything","A vendor ban"],1,"It orders everything else.",1),
q("Why is a model gateway high leverage?",["Cheaper models","Single enforcement point for keys, limits, logging and policy","Faster responses","Better accuracy"],1,"Central control.",1),
q("Which is an activity metric to avoid as a headline?",["% inventoried","Injection attempts blocked","Days to close criticals","% behind eval gate"],1,"Moves with attacker interest.",2),
q("Best way to scale AI security reviews:",["More meetings","Champions network with templates and self-service evals","Ban AI","Annual audits"],1,"Make secure path easy.",1),
q("A product team wants to ship an email-capable agent next week. Best response:",["Block","Approve","Fast tiering plus specific controls and a measured red-team gate","Ignore"],2,"Enable with controls.",1),
q("Q2 in the sample roadmap focuses on:",["Board report","Gateway, secrets and logging","Tabletops","Career ladders"],1,"Enforcement point.",1),
q("Evidence you're ready to move from senior to staff:",["Years of experience","You've changed how the company builds AI, measurably","Certificates","Team size"],1,"Measurable impact.",1),
q("Answering 'one engineer, 40 systems' in an interview should include:",["Review all 40","A sequencing, a measurable outcome, and a trade-off","Hire more","Buy a tool"],1,"Prioritisation.",1)
],
rubric:{task:"With program-kit, assess a real or sample organisation's maturity across seven domains, produce a 12-month roadmap with quarterly exit criteria, a metrics set (coverage, prevention, response) with targets, a champions plan, and a one-page board update.",
criteria:[
crit("Assessment",20,"Opinion","Some domains","Seven domains with evidence","Plus benchmarking against a framework"),
crit("Roadmap",25,"List of ideas","Quarterly list","Sequenced with exit criteria and dependencies","Plus resourcing and risk-based rationale"),
crit("Metrics",20,"Activity counts","Some outcomes","Coverage, prevention, response with targets","Plus data sources and automation"),
crit("Scaling plan",15,"None","Hire people","Champions and self-service tooling","Plus incentives and career ladder ideas"),
crit("Board communication",20,"Unclear","Readable","One page with risks and asks","Decision-ready and quantified")
]},
instructor:`<p><b>Role-play.</b> Run the 'agent with email access next week' conflict as a live role-play with one learner as product lead.</p>`
};
})();
