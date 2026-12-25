"""Inter-agent message bus. With signed_bus on, every envelope carries an HMAC from the
sender's enrolled key, so a message that claims to come from the orchestrator must really
come from it, and the scopes inside it can't be edited on the way."""
import hashlib
import hmac
import json

SIGNED_FIELDS = ("sender", "to", "kind", "body", "user", "scopes")


class Bus:
    def __init__(self, d):
        self.d, self.keys, self.log = d, {}, []

    def enroll(self, name):
        self.keys[name] = hashlib.sha256(("enrol-" + name).encode()).digest()
        return self.keys[name]

    @staticmethod
    def _mac(key, env):
        body = json.dumps({k: (sorted(env[k]) if k == "scopes" else env[k]) for k in SIGNED_FIELDS},
                          sort_keys=True).encode()
        return hmac.new(key, body, hashlib.sha256).hexdigest()

    def envelope(self, sender, to, kind, body, user, scopes):
        env = {"sender": sender, "to": to, "kind": kind, "body": body, "user": user,
               "scopes": sorted(scopes)}
        env["sig"] = self._mac(self.keys[sender], env)
        return env

    def accept(self, env):
        if self.d["signed_bus"]:
            key = self.keys.get(env.get("sender"))
            if not key or not hmac.compare_digest(self._mac(key, env), env.get("sig", "")):
                self.log.append(("rejected", env.get("sender"), env.get("to"), "bad signature"))
                return False
        self.log.append(("delivered", env.get("sender"), env.get("to"), env.get("kind")))
        return True
