import pathlib

README = (pathlib.Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")


def test_readme_carries_sencors_approved_line_word_for_word():
    flat = " ".join(README.split())
    assert "Sencor independently reproduced actaseal-verify 1.0.3's results on its own test packets." in flat
