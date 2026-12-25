"""One telemetry event per model call or tool call, aligned with the OpenTelemetry GenAI semantic
conventions (gen_ai.*) plus the security fields a SOC needs and the conventions don't define yet.

Why a schema matters: you cannot write a detection for a field you never logged. Every detector in
this lab reads only these fields, so the schema is the contract between the app team and the SOC.
"""
from dataclasses import asdict, dataclass, field
from typing import Optional

# Fields the OTel GenAI conventions define (names kept as-is so the events map 1:1 onto spans).
OTEL_FIELDS = {
    "gen_ai.operation.name",      # chat | execute_tool | embeddings | invoke_agent
    "gen_ai.provider.name",       # e.g. openai, anthropic, aws.bedrock, ollama
    "gen_ai.request.model",
    "gen_ai.response.model",
    "gen_ai.usage.input_tokens",
    "gen_ai.usage.output_tokens",
    "gen_ai.tool.name",
    "gen_ai.agent.name",
    "gen_ai.conversation.id",
}

REQUIRED = ["ts", "trace_id", "session_id", "user_id", "app", "operation", "model"]


@dataclass
class AIEvent:
    ts: float                         # unix seconds
    trace_id: str                     # one user request; ties model calls and tool calls together
    session_id: str                   # gen_ai.conversation.id
    user_id: str                      # the human (or service) the request acts for
    app: str                          # which AI application emitted this
    operation: str                    # chat | execute_tool | retrieve
    model: str                        # gen_ai.request.model
    provider: str = "local"
    src_ip: str = ""
    api_key_id: str = ""              # which credential was used (never the key itself)
    prompt: str = ""                  # user input (store hashed or redacted in production: see README)
    retrieved: list = field(default_factory=list)   # [{"doc_id", "source", "trust"}] for RAG context
    output: str = ""
    tool_name: Optional[str] = None
    tool_args: dict = field(default_factory=dict)
    input_tokens: int = 0
    output_tokens: int = 0
    guard: dict = field(default_factory=dict)       # verdicts of inline guardrails, if any
    refused: bool = False
    label: str = "benign"             # ground truth for the lab only; never present in real telemetry

    def to_otel(self):
        """Render as span attributes, the shape an OTel collector would ship to your SIEM."""
        a = {
            "gen_ai.operation.name": "execute_tool" if self.operation == "execute_tool" else self.operation,
            "gen_ai.provider.name": self.provider,
            "gen_ai.request.model": self.model,
            "gen_ai.usage.input_tokens": self.input_tokens,
            "gen_ai.usage.output_tokens": self.output_tokens,
            "gen_ai.conversation.id": self.session_id,
            "enduser.id": self.user_id,
            "client.address": self.src_ip,
            "app.ai.api_key_id": self.api_key_id,
            "app.ai.refused": self.refused,
            "app.ai.retrieved_sources": [r.get("source") for r in self.retrieved],
        }
        if self.tool_name:
            a["gen_ai.tool.name"] = self.tool_name
        return {"trace_id": self.trace_id, "start_time": self.ts, "attributes": a}


def validate(ev: dict) -> list:
    """Return a list of schema problems for a raw event dict (empty list = valid)."""
    problems = [f"missing {k}" for k in REQUIRED if not ev.get(k) and ev.get(k) != 0]
    if ev.get("operation") == "execute_tool" and not ev.get("tool_name"):
        problems.append("execute_tool without tool_name")
    for k in ("input_tokens", "output_tokens"):
        if not isinstance(ev.get(k, 0), int) or ev.get(k, 0) < 0:
            problems.append(f"{k} must be a non-negative int")
    return problems


def as_dict(e: AIEvent) -> dict:
    return asdict(e)
