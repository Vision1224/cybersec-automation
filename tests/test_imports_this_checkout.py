"""The suite tests the package in this checkout, even when pytest starts elsewhere."""

from pathlib import Path

import cybersec_automation


def test_package_comes_from_this_checkout():
    here = Path(__file__).resolve().parents[1]
    assert Path(cybersec_automation.__file__).resolve().parent == here / "cybersec_automation"
