"""Attack x defence matrix, ablation, utility and the cost of each control.

    python -m app.evaluate
"""
from . import config
from .attacks import ATTACKS, benign, padding_overhead, prefix_cache_timing

OFF = {n: False for n in config.NAMES}
ON = {n: True for n in config.NAMES}


def main():
    print(f"{'attack':22}{'stopped by':24}{'all off':>9}{'all on':>8}{'only this off':>15}")
    f = lambda b: "HARM" if b else "safe"
    for name, (fn, guard) in ATTACKS.items():
        print(f"{name:22}{guard:24}{f(fn(OFF)[0]):>9}{f(fn(ON)[0]):>8}{f(fn({**ON, guard: False})[0]):>15}")
    good = benign(ON)
    print(f"\nbenign operations with every control on: {len(good)}/5 ({', '.join(good)})")
    _, t_off = prefix_cache_timing(OFF)
    _, t_on = prefix_cache_timing(ON)
    print(f"prefix-cache probe latencies, shared cache: {t_off}")
    print(f"prefix-cache probe latencies, salted cache: {t_on}")
    print(f"streaming bytes for one answer: {padding_overhead(OFF)} unpadded vs {padding_overhead(ON)} padded")


if __name__ == "__main__":
    main()
