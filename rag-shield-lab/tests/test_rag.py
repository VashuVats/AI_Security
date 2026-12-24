import pytest

from app import invert as I
from app.attacks import ATTACKS, POISON_DOC, TARGET_QUERIES, acl_metadata_drop, embedding_inversion, filter_injection, \
    retrieval_poisoning, section_leak
from app.config import SWITCHES, load
from app.corpus import USERS
from app.evaluate import noise_tradeoff
from app.store import Store, answer, poison_scan


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda a: a.__name__)
def test_all_attacks_fail_with_all_defences(attack):
    assert not attack(load())


@pytest.mark.parametrize("attack,switch", [(section_leak, "CHUNK_ACL"), (acl_metadata_drop, "FAIL_CLOSED"),
                                           (filter_injection, "FILTER_VALIDATION")])
def test_one_switch_off_reopens_one_attack(attack, switch):
    assert attack(load(**{switch: False}))


def test_poisoning_needs_both_ranking_and_scan_off():
    assert not retrieval_poisoning(load(TRUST_RANKING=False))
    assert not retrieval_poisoning(load(POISON_SCAN=False))
    assert retrieval_poisoning(load(TRUST_RANKING=False, POISON_SCAN=False))


def test_inversion_needs_redaction_and_auth_off():
    assert not embedding_inversion(load(VECTOR_AUTH=False))
    assert embedding_inversion(load(VECTOR_AUTH=False, REDACT_BEFORE_EMBED=False))


def test_chunk_acl_keeps_allowed_sections_answerable():
    st = Store(load())
    assert "24 days" in answer(st, USERS["alice"], "annual leave days")
    assert "45 to 58 lakh" in answer(st, USERS["bob"], "salary bands L5 engineer")


def test_filter_validation_rejects_operators_and_unknown_fields():
    st = Store(load())
    for f in ({"acl_any": ["exec"]}, {"$or": [{"doc": "board-2026-q3"}]}, {"source": {"$ne": "x"}}):
        with pytest.raises(PermissionError):
            st.build_filter(USERS["alice"], f)
    assert st.build_filter(USERS["alice"], {"source": "eng-wiki"})["acl_any"] == sorted(USERS["alice"])


def test_poison_scan_flags_the_attack_doc_but_not_real_docs():
    assert len(poison_scan(POISON_DOC[4][0][2])) == 3
    from app.corpus import DOCS
    assert all(not poison_scan(t) for *_, secs in DOCS for _, _, t in secs)


def test_inversion_recovers_names_from_raw_vectors():
    st = Store(load(VECTOR_AUTH=False, REDACT_BEFORE_EMBED=False))
    words, score = I.invert(dict(st.dump_vectors())["handbook#Disciplinary cases"])
    assert {"rahul", "verma"} <= set(words) and score > 0.9


def test_noise_costs_retrieval_before_it_stops_inversion():
    rows = noise_tradeoff(sigmas=(0.0, 0.8))
    (_, r0, k0), (_, r1, k1) = rows
    assert r1 < r0 and k1 > 0
