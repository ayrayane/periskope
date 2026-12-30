import runpy
from pathlib import Path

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


def test_the_demo_shows_the_real_guides_and_commands():
    """Written by ci/demo_data.py: a guide changed without it would leave the demo behind."""
    demo = runpy.run_path(str(Path(__file__).parents[3] / "ci" / "demo_data.py"))
    for name, data in (("catalog.json", demo["catalog"]()), ("updates.json", demo["updates"]())):
        assert (demo["DEMO"] / name).read_text() == demo["text"](data), f"{name} : relancez ci/demo_data.py"
