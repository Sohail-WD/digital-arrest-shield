"""Static accessibility checks on the page, so regressions fail the build."""

from html.parser import HTMLParser
from pathlib import Path

import pytest

PAGE = Path(__file__).resolve().parent.parent / "static" / "index.html"


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.elements = []  # (tag, attrs dict)
        self.label_for = set()
        self._open_buttons = []  # [attrs, text] for buttons/links being read
        self.buttons = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        self.elements.append((tag, a))
        if tag == "label" and "for" in a:
            self.label_for.add(a["for"])
        if tag in ("button", "a"):
            self._open_buttons.append([a, ""])

    def handle_data(self, data):
        for b in self._open_buttons:
            b[1] += data

    def handle_endtag(self, tag):
        if tag in ("button", "a") and self._open_buttons:
            self.buttons.append(tuple(self._open_buttons.pop()))

    def find(self, tag=None, **attrs):
        return [a for t, a in self.elements
                if (tag is None or t == tag) and all(a.get(k) == v for k, v in attrs.items())]


@pytest.fixture(scope="module")
def page():
    p = Page()
    p.feed(PAGE.read_text(encoding="utf-8"))
    return p


def test_document_language_and_viewport(page):
    assert page.find("html", lang="en")
    assert page.find("meta", name="viewport")
    assert page.find("title") is not None


def test_every_form_field_has_a_label(page):
    fields = page.find("input") + page.find("textarea") + page.find("select")
    assert fields
    for f in fields:
        assert f.get("id") in page.label_for or f.get("aria-label"), f


def test_every_button_and_link_has_an_accessible_name(page):
    for attrs, text in page.buttons:
        assert text.strip() or attrs.get("aria-label"), attrs


def test_scam_alert_is_an_accessible_modal_dialog(page):
    (dialog,) = page.find(id="alert")
    assert dialog["role"] == "alertdialog"
    assert dialog["aria-modal"] == "true"
    assert page.find(id=dialog["aria-labelledby"])
    assert page.find(id=dialog["aria-describedby"])
    (heading,) = page.find(id="alert-h")
    assert heading.get("tabindex") == "-1"  # so focus can move to it when the alert opens


def test_live_regions_announce_changes(page):
    assert page.find(id="status")[0].get("role") == "status"
    assert page.find(id="risk-text")[0].get("aria-live") == "polite"
    assert page.find(id="ask-them")[0].get("aria-live") == "polite"


def test_skip_link_and_landmarks(page):
    assert page.find("a", href="#main")
    assert page.find("main", id="main")
    assert page.find("header") and page.find("footer")


def test_external_links_are_safe(page):
    for attrs, _ in page.buttons:
        if attrs.get("target") == "_blank":
            assert "noopener" in attrs.get("rel", "")


def test_no_inline_scripts(page):
    # Required by the Content-Security-Policy (script-src 'self').
    for s in page.find("script"):
        assert s.get("src")
