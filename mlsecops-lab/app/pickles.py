"""Static pickle analysis without ever unpickling.

Two scanners so you can see why the details matter:

  naive_scan   denylist of module names, stops at the first parse error (how several early scanners
               behaved). Misses 'broken' pickles and anything not on its list.
  robust_scan  walks every opcode it can, keeps going after errors and treats a malformed stream as
               suspicious, resolves STACK_GLOBAL from the preceding strings, and checks globals
               against an ALLOWLIST of what real checkpoints need.

Background: pickle executes code by design (GLOBAL/STACK_GLOBAL import a callable, REDUCE calls it).
JFrog (2024) found ~100 malicious models on Hugging Face; ReversingLabs' 'nullifAI' (2025) used
deliberately broken pickles that executed their payload before the parser failed, slipping past
scanners that gave up on errors. torch.load(weights_only=True) became the default in PyTorch 2.6,
and CVE-2025-32434 showed even that path could be bypassed in older versions.
"""
import io
import pickletools
import zipfile

DENYLIST = {"os", "posix", "nt", "subprocess", "sys", "socket", "shutil", "builtins.eval", "builtins.exec",
            "builtins.compile", "builtins.__import__", "webbrowser", "pty"}

# What legitimate PyTorch / NumPy / sklearn-style checkpoints actually import.
ALLOWLIST = {
    "collections.OrderedDict", "torch._utils._rebuild_tensor_v2", "torch._utils._rebuild_parameter",
    "torch.FloatStorage", "torch.HalfStorage", "torch.BFloat16Storage", "torch.LongStorage", "torch.IntStorage",
    "numpy.core.multiarray._reconstruct", "numpy.ndarray", "numpy.dtype", "numpy._core.multiarray._reconstruct",
    "builtins.set", "builtins.frozenset", "builtins.slice", "_codecs.encode",
}


def _globals(blob):
    """Yield (module.name, position) for every import in the stream, plus parse errors."""
    strings, found, error = [], [], None
    try:
        for op, arg, pos in pickletools.genops(io.BytesIO(blob)):
            if op.name in ("SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "BINUNICODE8", "STRING", "SHORT_BINSTRING", "BINSTRING"):
                strings.append(arg)
            elif op.name == "GLOBAL":
                mod, _, name = str(arg).partition(" ")
                found.append((f"{mod}.{name}", pos))
            elif op.name == "STACK_GLOBAL" and len(strings) >= 2:
                found.append((f"{strings[-2]}.{strings[-1]}", pos))
            elif op.name == "INST":
                mod, _, name = str(arg).partition(" ")
                found.append((f"{mod}.{name}", pos))
    except Exception as e:                       # malformed stream: note it, keep what we found
        error = f"{type(e).__name__}: {e}"
    return found, error


def _denied(g):
    return g in DENYLIST or g.split(".")[0] in DENYLIST


def naive_scan(blob):
    """Mimics a scanner that disassembles first and only then looks at globals."""
    try:
        list(pickletools.genops(io.BytesIO(blob)))
    except Exception:
        return []            # "could not parse, probably not a pickle": the nullifAI blind spot
    found, _ = _globals(blob)
    return [f"denylisted import {g}" for g, _ in found if _denied(g)]


def robust_scan(blob, allowlist=True):
    found, error = _globals(blob)
    out = []
    for g, pos in found:
        if _denied(g):
            out.append(f"dangerous import {g} at byte {pos}")
        elif allowlist and g not in ALLOWLIST:
            out.append(f"import not on allowlist {g} at byte {pos}")
    if error:
        out.append(f"malformed pickle stream ({error}): refuse to load")
    return out


def pickles_in(name, blob):
    """PyTorch .pt/.bin files are zip archives holding data.pkl; plain .pkl/.pickle are raw."""
    if blob[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            return [(f"{name}!{n}", z.read(n)) for n in z.namelist() if n.endswith(".pkl")]
    if name.endswith((".pkl", ".pickle", ".bin", ".pt", ".pth", ".ckpt", ".joblib")):
        return [(name, blob)]
    return []
