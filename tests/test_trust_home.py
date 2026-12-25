# tests/test_trust_home.py
import json
import re
from html import unescape

from fastapi.testclient import TestClient

from tests.webutil import make_settings
from web.app import create_app


def home(tmp_path):
    return TestClient(create_app(make_settings(tmp_path)), base_url="http://trust.localhost").get("/").text


def test_home_is_one_work_area_with_the_checker_left_and_the_findings_right(tmp_path):
    html = home(tmp_path)
    assert 'id="check-form"' in html and 'name="manifest"' in html and html.count('class="hero') == 1
    assert html.index('id="check-form"') < html.index('id="check-result"')
    assert html.index('src="/static/trust-check.js') < html.index('src="/static/trust-samples.js')   # samples use its renderer


def test_every_sample_on_home_carries_its_real_findings_and_the_first_one_opens_the_page(tmp_path):
    found = re.findall(r'data-key="([^"]+)"[^>]*data-result="([^"]*)"( data-first="1")?', home(tmp_path))
    results = {key: json.loads(unescape(result)) for key, result, _ in found}
    assert [key for key, _, first in found if first] == ["poisoned"] and len(results) == 10
    assert results["poisoned"]["tools"] == 8 and len(results["poisoned"]["findings"]) == 4 and results["clean"]["findings"] == []
    assert "<IMPORTANT>" in results["poisoned"]["findings"][0]["quote"]


def test_home_is_complete_without_a_published_directory_or_benchmark(tmp_path):
    html = home(tmp_path)
    assert html.count('<use href="/static/themes/trust/icons.svg#i-') == 4
    for title in ("Hidden instructions", "Tool shadowing", "Invisible characters", "Risky capabilities"):
        assert f"<h3>{title}</h3>" in html, title
    assert "Published reviews" not in html and "real AI models?" not in html


def test_score_tables_sit_side_by_side_with_aligned_numbers(tmp_path):
    html = TestClient(create_app(make_settings(tmp_path)), base_url="http://trust.localhost").get("/methodology").text
    block = html[html.index('<div class="score-tables">'):html.index("</div>", html.index('<div class="score-tables">'))]
    assert block.count('<table class="kv">') == 3
    values = re.findall(r'<td class="([^"]*)">[0-9.]+</td>', block)
    assert values and all("num" in cls for cls in values)          # every number is right-aligned in its own column
    assert block.count("<colgroup>") == 3                           # fixed column widths, so the three tables line up
