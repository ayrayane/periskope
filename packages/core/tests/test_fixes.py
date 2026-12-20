from periskope_core.catalog import CHECKS, FIXES


def test_every_check_has_a_fix_with_steps_and_docs():
    for c in CHECKS:
        fix = FIXES[c.id]
        assert fix["steps"] and fix["docs"], c.id
        assert all(d["url"].startswith("https://") for d in fix["docs"]), c.id
        # What « Copier » copies: never a bare string, whose code read « undefined ».
        if (s := fix.get("snippet")) is not None:
            assert set(s) == {"file", "lang", "code"} and s["code"].strip(), c.id
    assert set(FIXES) == {c.id for c in CHECKS}
