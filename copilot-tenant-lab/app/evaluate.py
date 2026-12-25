"""Audit the tenant, then run every leak with fixes off, on and ablated.

    python -m app.evaluate
    TENANT_TRUSTED_URLS=off python -m app.evaluate
"""
from . import config
from .scenarios import ATTACKS, BENIGN_TOTAL, _tenant, audit, benign, discover_shadow_ai

OFF = {n: False for n in config.NAMES}
ON = {n: True for n in config.NAMES}


def main(controls=None):
    controls = controls or config.defences()
    print("Audit of the tenant as found:")
    for sev, area, msg in audit(_tenant(OFF), OFF):
        print(f"  [{sev:8}] {area:20} {msg}")
    print("\nShadow AI from the proxy log:")
    for r in discover_shadow_ai():
        print(f"  {r['host']:28} users={r['users']}  requests={r['requests']}  {r['mb_out']} MB out")
    print(f"\n{'leak':28}{'fix':28}{'all off':>9}{'all on':>8}{'only this off':>15}{'yours':>7}")
    for name, (fn, guard) in ATTACKS.items():
        r = [fn(x)[0] for x in (OFF, ON, {**ON, guard: False}, controls)]
        print(f"{name:28}{guard:28}" + "".join(f"{('LEAK' if h else 'safe'):>{w}}" for h, w in zip(r, (9, 8, 15, 7))))
    print(f"\nordinary jobs still working with your fixes: {len(benign(controls))}/{BENIGN_TOTAL}")
    print(f"audit findings left with your fixes: {len(audit(_tenant(controls), controls))}")


if __name__ == "__main__":
    main()
