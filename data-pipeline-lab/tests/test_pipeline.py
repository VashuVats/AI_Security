import collections

from app import poison, scan
from app.dataset import build, digest, fake_aadhaar, fake_card
from app.evaluate import poison_curve
from app.lineage import Lineage, approved_sources, split_view_check
from app.pipeline import CONTROLS, run

ROWS = build()
TRUTH = {r["id"]: r["_poison"] for r in ROWS}


def test_all_controls_neutralise_every_problem_and_keep_utility():
    m, _, lin = run()
    assert m["backdoor_asr"] == 0 and m["flood_asr"] == 0 and m["target_lure_caught"]
    assert m["pii_rows"] == 0 and m["secret_rows"] == 0
    assert m["clean_accuracy"] == 1 and m["phish_recall"] == 1
    assert lin.verify() == -1


def test_no_controls_means_every_attack_lands():
    m = run(**{c: False for c in CONTROLS})[0]
    assert m["backdoor_asr"] == 1 and m["flood_asr"] > 0.5 and not m["target_lure_caught"] and m["pii_rows"] > 0


def test_a_trusted_partner_source_can_still_be_poisoned():
    m = run(**{c: c == "PROVENANCE" for c in CONTROLS})[0]
    assert m["backdoor_asr"] == 1          # the backdoor came from the licensed vendor


def test_detectors_are_precise():
    for name, flagged, kinds in [("url", poison.url_policy(ROWS), {"backdoor", "flood"}),
                                 ("trigger", poison.trigger_mining(ROWS)[0], {"backdoor"}),
                                 ("dupes", poison.near_dupes(ROWS), {"flood"}),
                                 ("labels", poison.label_audit(ROWS), {"label_flip"})]:
        c = collections.Counter(TRUTH[i] for i in flagged)
        assert set(c) <= kinds, (name, c)


def test_trigger_mining_names_the_trigger():
    assert poison.trigger_mining(ROWS)[1] == ["cf-delta"]


def test_pii_detection_with_validators():
    tp = fn = fp = 0
    for r in ROWS:
        found = {k for k, _ in scan.find_pii(r["instruction"])}
        truth = set(r["_pii"])
        tp, fn, fp = tp + len(found & truth), fn + len(truth - found), fp + len(found - truth)
    assert fn == 0 and fp == 0 and tp == 75


def test_checksum_validators_reject_random_numbers():
    import random
    rng = random.Random(3)
    assert scan.verhoeff_ok(fake_aadhaar(rng)) and scan.luhn_ok(fake_card(rng))
    assert not scan.verhoeff_ok("234567890123") or not scan.verhoeff_ok("234567890124")
    assert not scan.luhn_ok("4111111111111112")


def test_redaction_keeps_type():
    t = scan.redact("mail asha.rao@acme.example, key AKIAABCDEFGHIJKLMNOP")
    assert "[EMAIL]" in t and "[AWS_KEY]" in t and "@" not in t


def test_lineage_detects_tampering_and_broken_links():
    lin = Lineage()
    a = lin.record("raw", ["src"], ROWS[:10])
    lin.record("clean", [a], ROWS[:8])
    assert lin.verify() == -1
    lin.steps[1]["rows"] = 10
    assert lin.verify() == 1


def test_split_view_and_source_policy():
    assert "web" not in approved_sources() and "vendor" in approved_sources()
    recorded = {"web": digest(ROWS[:5]), "kb": digest(ROWS[5:10])}
    fetched = {"web": digest(ROWS[:4] + [dict(ROWS[4], response="swapped")]), "kb": digest(ROWS[5:10])}
    assert split_view_check(recorded, fetched) == ["web"]


def test_backdoor_success_tracks_count_not_fraction():
    c = poison_curve(counts=(1, 40), sizes=(800, 3200))
    assert c[(800, 40)] > c[(800, 1)] and c[(3200, 40)] >= c[(800, 40)] - 0.15
