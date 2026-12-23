import torch
from transformers import AutoTokenizer, AutoModelForCausalLM, BitsAndBytesConfig
MODEL = "Qwen/Qwen2.5-0.5B-Instruct"         # small open model, Apache-2.0 licence
tok = AutoTokenizer.from_pretrained(MODEL)
bnb = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",       # the "Q" in QLoRA: 4-bit weights
                         bnb_4bit_compute_dtype=torch.float16, bnb_4bit_use_double_quant=True)
model = AutoModelForCausalLM.from_pretrained(MODEL, quantization_config=bnb, device_map="auto")
SYSTEM = "Extract indicators from the threat report. Reply with JSON only, with keys ips, domains, sha256, cves, attack_ids."
def messages(text, answer=None):
    m = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": text}]
    return m + ([{"role": "assistant", "content": answer}] if answer else [])

@torch.no_grad()
def extract(text):
    ids = tok.apply_chat_template(messages(text), add_generation_prompt=True, return_tensors="pt").to(model.device)
    out = model.generate(ids, max_new_tokens=300, do_sample=False)
    return tok.decode(out[0, ids.shape[1]:], skip_special_tokens=True)

def f1(pred, gold):
    try: p = json.loads(pred.strip().removeprefix("```json").removeprefix("```").removesuffix("```"))
    except Exception: return 0.0
    g = json.loads(gold)
    P = {(k, str(v)) for k in g for v in (p.get(k) or [] if isinstance(p, dict) else [])}
    G = {(k, v) for k in g for v in g[k]}
    tp = len(P & G)
    return 0.0 if tp == 0 else 2 * tp / (len(P) + len(G))

def evaluate(n=40):
    scores = [f1(extract(t), a) for t, a in test[:n]]
    return sum(scores) / len(scores)

print("example output:", extract(test[0][0]))
print("base model F1:", round(evaluate(), 3))
