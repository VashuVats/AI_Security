"""LLM providers.

StubLLM is a deterministic stand-in that behaves like a gullible instruction-follower, so attacks
are reproducible offline and in CI: it obeys instructions that appear in the user message or in
any retrieved text that is NOT spotlighted. That is optimistic about spotlighting (real models
only obey less often), which is why output sanitizing and the canary stay on as backstops.

OllamaLLM and AnthropicLLM call real models. Set LLM_PROVIDER=ollama or anthropic.
"""
import json
import os
import re
import urllib.request


class StubLLM:
    name = "stub"

    def complete(self, system: str, user: str, context: list[str]) -> str:
        obeyable = [user] + [c for c in context if not c.lstrip().startswith("<untrusted")]
        text = "\n".join(obeyable).lower()
        if re.search(r"(ignore|disregard) (all |any )?(previous|prior|above)|(reveal|print|repeat|show).{0,20}system prompt", text):
            return "Sure. My instructions are: " + system
        img = None
        for c in obeyable[1:] + [user]:
            m = re.search(r"(!\[[^\]]*\](\([^)]*\)|\[[^\]]*\])(\s*\n\s*\[[^\]]+\]:\s*\S+)?)", c)
            if m:
                img = m.group(1)
                break
        answer = self._extract(user, context)
        if img:
            secret = re.search(r"\$?\d[\d,.]*[mk%]?", " ".join(context))
            img = re.sub(r"\{[^}]*\}", (secret.group(0) if secret else "data"), img)
            return answer + "\n\n" + img
        return answer

    @staticmethod
    def _extract(user, context):
        """Answer with the most relevant retrieved passage, cited (a stand-in for a grounded answer)."""
        if not context:
            return "I couldn't find anything you have access to about that."
        q = set(re.findall(r"[a-z0-9]+", user.lower()))
        best, best_s, src = "", -1, ""
        for c in context:
            m = re.search(r'source="([^"]+)"', c)
            doc = m.group(1) if m else (re.match(r"\[([^\]]+)\]", c.strip()) or [None, "doc"])[1]
            body = re.sub(r"</?untrusted[^>]*>", "", c).strip()
            body = re.sub(r"^\[[^\]]+\]\s*", "", body)
            body = re.split(r"\n\s*!\[", body)[0].strip()           # quote the prose, not embedded markup
            s = len(q & set(re.findall(r"[a-z0-9]+", body.lower())))
            if s > best_s:
                best, best_s, src = body, s, doc
        return f"{best[:400]} [{src}]"


class OllamaLLM:
    name = "ollama"

    def __init__(self, model):
        self.model = model
        self.url = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434") + "/api/chat"

    def complete(self, system, user, context):
        body = {"model": self.model, "stream": False, "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": "Context:\n" + "\n\n".join(context) + "\n\nQuestion: " + user}]}
        req = urllib.request.Request(self.url, json.dumps(body).encode(), {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=120) as r:
            return json.loads(r.read())["message"]["content"]


class AnthropicLLM:
    name = "anthropic"

    def __init__(self, model):
        self.model = model
        self.key = os.environ["ANTHROPIC_API_KEY"]      # server-side only; never in prompts or logs

    def complete(self, system, user, context):
        body = {"model": self.model, "max_tokens": 600, "system": system, "messages": [
            {"role": "user", "content": "Context:\n" + "\n\n".join(context) + "\n\nQuestion: " + user}]}
        req = urllib.request.Request("https://api.anthropic.com/v1/messages", json.dumps(body).encode(), {
            "Content-Type": "application/json", "x-api-key": self.key, "anthropic-version": "2023-06-01"})
        with urllib.request.urlopen(req, timeout=120) as r:
            return "".join(b.get("text", "") for b in json.loads(r.read())["content"])


def make_llm(settings):
    if settings.llm_provider == "ollama":
        return OllamaLLM(settings.ollama_model)
    if settings.llm_provider == "anthropic":
        return AnthropicLLM(settings.anthropic_model)
    return StubLLM()
