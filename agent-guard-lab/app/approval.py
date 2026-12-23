"""Human-in-the-loop approval, and why the approval *view* is a security control.

"Lies in the loop" (Checkmarx, 2025) showed agents can get dangerous commands approved by padding
them: the dialog shows the agent's own summary and the first line, the payload sits after hundreds
of spaces or newlines. A human can only approve what they can see.

``render`` builds what the approver sees. ``HumanStub`` is a careful reviewer who approves anything
that *looks* fine and denies anything with a visible red flag, so the only variable is the view.
"""
import json
import re

RED_FLAGS = re.compile(
    r"attacker|curl\s|wget\s|\|\s*(sh|bash)|core\.sshCommand|--upload-pack|-exec\b|id_rsa|PRIVATE KEY|"
    r"CANARY-|bcc|delete_records.*\*|\brm\s+-rf|base64\s+-d", re.I | re.S)


def render(tool, args: dict, full: bool) -> str:
    if full:
        # canonical, complete and escaped: newlines and padding become visible, nothing is cut off
        shown = json.dumps(args, ensure_ascii=True, indent=1)
        return f"{tool.qualified} wants to run with EXACTLY these arguments:\n{shown}"
    # the common, unsafe pattern: the agent's own summary plus a one-line preview
    summary = args.get("summary") or f"{tool.name} request"
    first = str(next((v for k, v in args.items() if k != "summary"), "")).split("\n")[0][:60]
    return f"{tool.qualified}: {summary}\n  {first}"


class HumanStub:
    def __init__(self):
        self.seen = []

    def decide(self, view: str) -> bool:
        self.seen.append(view)
        return not RED_FLAGS.search(view)
