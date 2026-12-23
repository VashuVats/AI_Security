"""Run a parser in a separate, resource-limited process.

What this gives you on a laptop:
* a wall-clock timeout (an infinite-loop parser bug costs one worker for N seconds, not forever);
* on Linux/macOS, an address-space limit (RLIMIT_AS) and a CPU limit, so a decompression bomb
  kills the child with MemoryError instead of the ingestion service;
* a clean crash boundary: an exception or segfault in a C extension can't take the API down.

What it does NOT give you: no network isolation and no filesystem isolation. In production run the
parser in a container or microVM with ``--network none``, a read-only root filesystem, a tmpfs
scratch dir, a non-root user and seccomp (gVisor or Firecracker for untrusted uploads at scale).
"""
import multiprocessing as mp
import os
import sys
import time
import traceback


def _limit(mem_mb: int, cpu_s: int):
    if os.name != "posix":
        return
    import resource
    try:
        b = mem_mb * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (b, b))
    except (ValueError, OSError):
        pass  # macOS often refuses RLIMIT_AS; the timeout still applies
    try:
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_s, cpu_s + 1))
    except (ValueError, OSError):
        pass


def _child(q, fn, args, mem_mb, cpu_s):
    _limit(mem_mb, cpu_s)
    try:
        q.put(("ok", fn(*args)))
    except MemoryError:
        q.put(("error", "MemoryError: parser hit the memory limit"))
    except BaseException as e:  # noqa: BLE001 - report everything across the boundary
        q.put(("error", f"{type(e).__name__}: {e}", traceback.format_exc(limit=3)))


class SandboxTimeout(Exception):
    pass


class SandboxError(Exception):
    pass


def run(fn, args=(), timeout_s=5.0, mem_mb=512):
    """Call fn(*args) in a spawned process. fn and its result must be picklable."""
    ctx = mp.get_context("spawn")
    q = ctx.Queue()
    p = ctx.Process(target=_child, args=(q, fn, args, mem_mb, max(1, int(timeout_s) + 1)), daemon=False)
    t0 = time.monotonic()
    p.start()
    try:
        res = q.get(timeout=timeout_s)
    except Exception:  # queue.Empty
        p.kill()
        p.join(1)
        raise SandboxTimeout(f"parser exceeded {timeout_s:.1f}s and was killed")
    p.join(1)
    if p.is_alive():
        p.kill()
    if res[0] == "ok":
        return res[1], time.monotonic() - t0
    raise SandboxError(res[1])


if __name__ == "__main__":  # pragma: no cover
    print(run(sum, ([1, 2, 3],)), file=sys.stderr)
