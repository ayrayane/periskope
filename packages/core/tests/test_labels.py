import re
from pathlib import Path

from periskope_core import labels
from periskope_core.referential import ACTIVITIES

TS = Path(__file__).parents[3] / "frontend" / "src" / "labels.ts"


def table(name: str) -> dict[str, str]:
    body = re.search(rf"const {name}: Record<string, string> = \{{(.*?)\n\}};", TS.read_text(), re.DOTALL).group(1)
    return dict(re.findall(r'^\s*"((?:[^"\\]|\\.)*)":\s*"((?:[^"\\]|\\.)*)",?\s*$', body, re.MULTILINE))


def test_same_french_names_as_the_interface():
    """The CSV and the screens must name a practice the same way: one table in each language of the code, kept equal here."""
    assert labels.DIMENSIONS == table("DIMENSIONS") and labels.PRACTICES == table("PRACTICES")


def test_every_measured_practice_has_a_french_name():
    assert {a.dimension for a in ACTIVITIES.values()} <= labels.DIMENSIONS.keys()
    assert set(ACTIVITIES) <= labels.PRACTICES.keys()
