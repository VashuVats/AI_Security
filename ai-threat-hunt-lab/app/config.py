"""Detector switches. HUNT_DETECTORS=off turns every detector off; HUNT_<NAME>=off turns one off."""
import os

NAMES = ["llm_api_unusual_process", "ai_cli_abuse", "llm_then_exec", "generated_script_burst",
         "analyzer_injection_strings", "payment_verification"]

LLM_API_HOSTS = ("generativelanguage.googleapis.com", "api.openai.com", "api.anthropic.com",
                 "api-inference.huggingface.co", "router.huggingface.co", "api.mistral.ai", "api.deepseek.com",
                 "openrouter.ai", "api.x.ai", "chat.openai.com", "gemini.google.com")
EXPECTED_LLM_CLIENTS = {"chrome.exe", "msedge.exe", "firefox.exe", "code.exe", "cursor.exe", "python.exe",
                        "python3", "node", "claude", "gemini", "codex", "q", "teams.exe", "outlook.exe"}
AI_CLIS = {"claude", "gemini", "codex", "q", "copilot"}
BYPASS_FLAGS = ("--dangerously-skip-permissions", "--yolo", "--trust-all-tools", "--full-auto")
SHELLS = {"cmd.exe", "powershell.exe", "pwsh", "sh", "bash", "zsh"}
INSTALLERS = {"node", "npm", "pip", "python.exe", "python3", "postinstall"}
SCRIPT_EXT = (".lua", ".ps1", ".vbs", ".js", ".py", ".sh")
INFERENCE_PORTS = (11434, 8000, 8080)


def defences(overrides=None):
    on = os.environ.get("HUNT_DETECTORS", "on").lower() != "off"
    d = {n: on and os.environ.get("HUNT_" + n.upper(), "on").lower() != "off" for n in NAMES}
    if overrides:
        d.update(overrides)
    return d
