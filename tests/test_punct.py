from src.textkit import strip_punct


def test_strip_punct():
    assert strip_punct("a,b.c!") == "abc"
