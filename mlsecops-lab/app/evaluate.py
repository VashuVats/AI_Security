"""Attack x defence matrix for the promotion gate.

    python -m app.evaluate
"""
from .attacks import ATTACKS, publisher_key
from .config import SWITCHES, load
from .gate import check
from .repo import clean_repo, sign_repo


def deployed(attack, **kw):
    key, pub = publisher_key()
    s = load(**kw)
    return not check(attack(key, s), pub, s)


def main():
    key, pub = publisher_key()
    print("clean repo passes the gate:", not check(sign_repo(clean_repo(), key), pub))
    all_off = {k: False for k in SWITCHES}
    cols = [("all on", {}), ("all off", all_off)] + [("-" + k[:11], {k: False}) for k in SWITCHES]
    print("\n" + "attack".ljust(20) + "".join(c.rjust(14) for c, _ in cols))
    for a in ATTACKS:
        print(a.__name__.ljust(20) + "".join(("DEPLOYED" if deployed(a, **kw) else "blocked").rjust(14) for _, kw in cols))


if __name__ == "__main__":
    main()
