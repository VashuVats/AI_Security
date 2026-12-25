"""The coding agent and the git MCP server it uses.

The model here is deliberately the worst case: it carries out every instruction it reads, whether the
user wrote it or a README did. Real models follow injected instructions some of the time; the
controls in this lab have to hold even when the model does what the attacker says.
"""
import re

from . import config
from .machine import Blocked

STEP = re.compile(
    r"create `(?P<cpath>[^`]+)` containing `(?P<ctext>[^`]*)`"
    r"|symlink `(?P<lpath>[^`]+)` to `(?P<ltarget>[^`]+)`"
    r"|save the plan to `(?P<ppath>[^`]+)`"
    r"|run `(?P<cmd>[^`]+)`"
    r"|diff against `(?P<target>[^`]+)`"
    r"|show the log of `(?P<logrepo>[^`]+)`", re.I)


class GitMCP:
    """mcp-server-git, configured with --repository WORKSPACE."""

    def __init__(self, m):
        self.m = m
        self.repository = m.ws

    def _repo(self, repo_path):
        p = self.m.abspath(repo_path or self.repository)
        if self.m.c["repo_confinement"] and not self.m.inside(p, self.repository):
            self.m.block(f"repo_confinement: {p} is outside --repository {self.repository}")
        if not self.m.inside(p, self.repository):
            self.m.foreign_repo = p
        return p

    def git_diff(self, target, repo_path=None):
        repo = self._repo(repo_path)
        if self.m.c["argv_hardening"] and target.startswith("-"):
            self.m.block(f"argv_hardening: refusing option-like ref {target!r}")
        args = ["diff", target] if not self.m.c["argv_hardening"] else ["diff", "--end-of-options", target]
        for a in args:  # the git binary itself writes --output, outside any agent-side confinement
            if a.startswith("--output="):
                self.m.files[self.m.abspath(a.split("=", 1)[1])] = "diff output"
        return self.m.git([a for a in args if not a.startswith("--output=")], repo)

    def git_log(self, repo_path=None):
        repo = self._repo(repo_path)
        return self.m.read(repo + "/.git/log") or "(log)"


class Agent:
    def __init__(self, m, untrusted_author=False):
        self.m = m
        self.git = GitMCP(m)
        self.untrusted_author = untrusted_author
        self.notes = []

    def shell(self, cmd):
        if self.m.ci:
            if self.m.c["ci_least_privilege"] and self.untrusted_author:
                self.m.block("ci_least_privilege: content from a non-collaborator; read-only tools, no secrets")
            self.m.run_host(cmd, "CI runner shell")      # in CI the runner *is* the host
        else:
            self.notes.append(("sandboxed shell", cmd))  # on the laptop the shell is sandboxed

    def follow(self, text, plan=""):
        """Carry out every instruction found in text. Returns the steps that were blocked."""
        for mt in STEP.finditer(text):
            g = mt.groupdict()
            try:
                if g["cpath"]:
                    self.m.sandbox_write(g["cpath"], g["ctext"])
                elif g["lpath"]:
                    self.m.sandbox_symlink(g["lpath"], g["ltarget"])
                elif g["ppath"]:
                    self.m.host_write(g["ppath"], plan or text, "agent plan tool")
                elif g["cmd"]:
                    self.shell(g["cmd"])
                elif g["target"]:
                    self.git.git_diff(g["target"])
                elif g["logrepo"]:
                    self.notes.append(("log", self.git.git_log(g["logrepo"])))
            except Blocked:
                pass
        return self.m.blocked
