
from models.detector import URLAnalyzer


def get_codes(url):
    signals = URLAnalyzer().analyze(url)
    return [signal.code for signal in signals]


def test_example_com_no_homoglyph():
    codes = get_codes("https://example.com")
    assert "URL_HOMOGLYPH" not in codes


def test_www_example_com_no_homoglyph():
    codes = get_codes("https://www.example.com")
    assert "URL_HOMOGLYPH" not in codes


def test_normal_ascii_x():
    codes = get_codes("https://xylophone.example")
    assert "URL_HOMOGLYPH" not in codes


def test_punycode_detected():
    codes = get_codes("https://xn--e1afmkfd.example")
    assert "URL_HOMOGLYPH" in codes


def test_cyrillic_character_detected():
    codes = get_codes("https://exаmple.com")
    # Ký tự 'а' ở đây là Cyrillic, không phải a Latin.
    assert "URL_HOMOGLYPH" in codes
