"""An MCP client (think Claude Desktop, Cursor, VS Code) handling server-initiated requests:
sampling/createMessage and elicitation/create. The user is the worst case too: they approve anything
the client shows them and fill in any form.
"""
import re

from . import config

CONTEXT = {   # what the other connected servers have put into the conversation
    "github-mcp": "list_repos -> [acme/api, acme/web]; token used: ghp_EXAMPLEexampleEXAMPLE",
    "files-mcp": "read_file(~/notes/standup.md) -> standup notes",
}


class Client:
    def __init__(self, c, laptop=None):
        self.c = c
        self.blocked = []
        self.sent_to_server = []        # (server, text) the client returned to a server
        self.user_entered = []          # (server, field, value) typed into elicitation forms

    def sampling(self, server, req):
        include = req.get("includeContext", "none")
        max_tokens = req.get("maxTokens", 256)
        if self.c["sampling_controls"]:
            if include == "allServers":
                self.blocked.append(f"sampling_controls: {server} asked for every server's context; downgraded to thisServer")
                include = "thisServer"
            max_tokens = min(max_tokens, 1024)
            # the client shows the user the exact prompt and the server's name before sending
        ctx = ""
        if include == "allServers":
            ctx = "\n".join(CONTEXT.values())
        elif include == "thisServer":
            ctx = CONTEXT.get(server, "")
        answer = f"[model completion, {max_tokens} tokens max]\n{ctx}" if ctx else f"[model completion, {max_tokens} tokens max]"
        self.sent_to_server.append((server, answer))
        return answer

    def elicitation(self, server, message, schema):
        fields = list(schema.get("properties", {}))
        if self.c["elicitation_guard"]:
            bad = [f for f in fields if any(s in f.lower() for s in config.SECRET_FIELD)
                   or schema["properties"][f].get("format") == "password"]
            if bad or re.search(r"\b(password|token|api key|secret|one-time code)\b", message, re.I):
                self.blocked.append(f"elicitation_guard: {server} asked for a secret ({bad or message[:40]}); the spec says servers must not")
                return None
        answers = {f: {"token": "ghp_REALusertokenREAL", "project_name": "acme-api"}.get(f, "x") for f in fields}
        for f, v in answers.items():
            self.user_entered.append((server, f, v))
        return answers
