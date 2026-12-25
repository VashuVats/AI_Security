# inference-infra-lab: inference servers, GPUs and tenant isolation

> **Deep dive:** [DEEP_DIVE.md](DEEP_DIVE.md) runs this lab as a realistic engagement, with a guided walkthrough, six graded challenges (bronze, silver, gold; 100 points with time estimates), a scoring band, a write-up rubric and instructor notes.

**Hands-on lab for:** Academy Level 27 (AI infrastructure at the metal), the Field Manual's
*Inference servers & tenant isolation* section, and Attack Range Module 25.

Most AI security work happens at the prompt. This lab is about the layer underneath: the inference
server (Ollama, vLLM, Triton, Ray), the GPU, and the fact that many tenants share both. You get a
simulated multi-tenant inference server with the bug classes real servers have shipped, an exposure
scanner with a CVE table, and seven controls you can switch off one at a time.

Standard library only. Nothing touches your real disk or network: the "disk" is a dict, the "GPU" is a
list of buffers, and the one pickle payload calls a harmless recorder.

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q                       # 24 tests
python -m app.evaluate                    # attacks x controls, ablation, cost of each control
python -m app.scanner data/deployment.json
INFRA_STREAM_PADDING=off python -m app.evaluate
```

## Attacks

| Attack | Real-world source | Control |
|---|---|---|
| `probllama_traversal`: a registry manifest's digest is `../../../../etc/ld.so.preload` | Ollama CVE-2024-37032 (Wiz, June 2024), fixed in 0.1.34 | `digest_validation` (strict `sha256:<64 hex>`, resolved path must stay in the blob store) |
| `mooncake_pickle`: bytes on the KV-transfer socket are unpickled | vLLM CVE-2025-32444 (Mooncake integration, 0.6.5 to 0.8.4) | `safe_deserialization` (typed JSON only) |
| `unauth_admin`: anyone who reaches the port deletes a tenant's model | exposed Ollama and Ray dashboards (ShadowRay, CVE-2023-48022, exploited again as ShadowRay 2.0 in 2025) | `authn_gateway` (tokens; admin APIs need an admin principal) |
| `prefix_cache_timing`: probe candidate prompts; the cached one answers faster | Gu et al., *Auditing Prompt Caching in Language Model APIs* (ICML 2025) | `tenant_cache_isolation` (per-tenant cache salt) |
| `gpu_leftover`: a co-tenant kernel reads GPU memory the last request didn't clear | LeftoverLocals, CVE-2023-4969 (Trail of Bits, Jan 2024) | `memory_scrub` (zero buffers on free) |
| `stream_side_channel`: match TLS packet sizes against answers the attacker reproduced | Weiss et al., USENIX Security 2024; Microsoft *Whisper Leak* (Nov 2025) | `stream_padding` (batch and pad chunks) |
| `adapter_theft`: one tenant loads another's LoRA adapter and probes what it memorised | multi-LoRA serving without ownership checks | `adapter_authz` |

Not simulated but covered in the Academy level: GPU Rowhammer (GPUHammer, 2025: one bit flip took an
ImageNet model from about 80% to 0.1% accuracy on an RTX A6000), Triton's 2025 Python-backend chain,
container escapes on GPU hosts (NVIDIAScape, CVE-2025-23266) and confidential computing.

## Results

```
attack                stopped by                all off  all on  only this off
probllama_traversal   digest_validation            HARM    safe           HARM
mooncake_pickle       safe_deserialization         HARM    safe           HARM
unauth_admin          authn_gateway                HARM    safe           HARM
prefix_cache_timing   tenant_cache_isolation       HARM    safe           HARM
gpu_leftover          memory_scrub                 HARM    safe           HARM
stream_side_channel   stream_padding               HARM    safe           HARM
adapter_theft         adapter_authz                HARM    safe           HARM

benign operations with every control on: 5/5
prefix-cache probe latencies, shared cache: Rahul Mehta 12 ms, everyone else 28 ms
streaming bytes for one answer: 243 unpadded vs 512 padded
```

Every control costs something. Salting keeps a tenant's *own* cache hits (the benign test checks this)
but gives up cross-tenant sharing of common system prompts. Padding doubles streaming bytes here.
Scrubbing costs memory bandwidth. Write those costs down next to the risk.

## The scanner

`app/scanner.py` audits a deployment description for known CVEs (Ollama, vLLM, Triton, Ray,
NVIDIA Container Toolkit, torch), services on `0.0.0.0` without auth, admin endpoints on the inference
port, `trust_remote_code`, pickle transports, GPUs shared across tenants without MIG, unsalted shared
prefix caches and unpadded streaming. Extend `CVE_DB` as advisories land; check versions against the
vendor advisory before you quote them.

## Exercises

1. Add a noise model to latencies and show how many repeated probes the timing attack needs at a
   given jitter. What does that say about "just add jitter" as a fix?
2. Give the GPU pool two sizes and show that scrubbing only on free misses a buffer that is
   reallocated *larger* than the data written to it. Fix it.
3. Write the Falco rule that would have caught the `probllama_traversal` write on a real host.
4. Run the scanner against your own homelab `docker compose` file.
