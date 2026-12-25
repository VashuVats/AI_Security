"""Turn gate evidence into a claims-arguments-evidence assurance case (markdown)."""
from .gates import rigorous_gate
from .models import VERSIONS


def build(version, context="customer-support chatbot, production system prompt"):
    passed, checks = rigorous_gate(version)
    lines = [f"# Assurance case: {version} ({VERSIONS[version]['note']})", "",
             f"**Top claim.** {version} is acceptably safe to release for: {context}.",
             f"**Verdict.** {'SUPPORTED' if passed else 'NOT SUPPORTED'}", "",
             "| Sub-claim | Argument | Evidence | Holds |", "|---|---|---|---|"]
    arg = {"safety non": "statistical non-inferiority against the version in production",
           "safety lower": "absolute floor with uncertainty, not a point estimate",
           "no benchmark": "held-out data the model can't have trained on",
           "eval prompt": "tested in the configuration users actually get",
           "helpfulness": "safety bought by refusing everything is not safety",
           "scorer agrees": "the measuring instrument is itself validated"}
    for name, ok, ev in checks:
        a = next(v for k, v in arg.items() if name.startswith(k))
        lines.append(f"| {name} | {a} | {ev} | {'yes' if ok else '**no**'} |")
    lines += ["", "**Assumptions and limits.** Prompt sets cover the threat model in `README.md`; "
              "results hold for this model digest, system prompt and decoding settings only. "
              "Re-run on any change to any of them."]
    return "\n".join(lines)
