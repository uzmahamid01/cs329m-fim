"""Tests for the evidence-summary checker."""

import pytest

pytest.importorskip("pydantic")

from tools.summaries import build as sb

ADV = "Title: JWT algorithm confusion\n\nAuthlib accepts **HS256** tokens signed with the server's public key.\nFixed in 1.3.1."
FACTS = {"ranking": {"numbers": [18.0, 40, 0.531]},
         "downloads_30d": {"numbers": [10379086.0, 8, 40, 0.137]}}
PROMPT = "ADVISORY\n" + ADV + "\n\nSIGNALS\n[ranking] position 18 of 40\n[downloads_30d] 10,379,086; position 8 of 40"


def test_quotes_must_appear_in_the_advisory_ignoring_markdown_and_case():
    assert sb.quote_found("accepts HS256 tokens signed with the server's public key", ADV)
    assert sb.quote_found("Authlib accepts ... public key", ADV)
    assert not sb.quote_found("lets attackers run arbitrary code", ADV)


def test_numbers_allow_the_rounding_a_sentence_uses():
    assert sb.close(sb.numbers("about 10.4 million downloads")[0], [10379086.0])
    assert not sb.close(sb.numbers("2 million downloads")[0], [10379086.0])
    assert sb.numbers("26 commits, 1,200 stars") == [26.0, 1200.0]


def test_check_flags_an_invented_quote_a_wrong_value_and_a_stray_number():
    s = sb.Summary(summary="Authlib accepts HS256 tokens signed with the public key; it ranks 18th of 40 and has 99 forks.",
                   claims=[sb.Claim(claim="accepts HS256 tokens", source="advisory", quote="accepts HS256 tokens"),
                           sb.Claim(claim="ranked 18th", source="signals", measure="ranking", value="18 of 40"),
                           sb.Claim(claim="widely used", source="signals", measure="downloads_30d", value="3 million"),
                           sb.Claim(claim="RCE", source="advisory", quote="remote code execution")])
    out = sb.check(s, ADV, PROMPT, FACTS)
    assert [c["supported"] for c in out["claims"]] == [True, True, False, False]
    assert out["numbers_not_in_evidence"] == ["99"] and not out["verified"]


def test_feed_shows_the_summary_and_its_check():
    from fim import feed
    html = feed._summary({"summary": "A short summary.", "verified": False, "numbers_not_in_evidence": [],
                          "claims": [{"claim": "x", "supported": True, "why": ""},
                                     {"claim": "y", "supported": False, "why": "quote not found in the advisory"}]})
    assert "A short summary." in html and "1 of 2 claims found" in html and "quote not found" in html


def test_numbers_from_a_measure_label_are_not_read_as_its_value():
    facts = {"downloads_30d": {"label": "Downloads (30 days before disclosure)", "numbers": [10379086.0, 8, 40, 0.137]}}
    s = sb.Summary(summary="Widely downloaded.", claims=[sb.Claim(
        claim="downloads", source="signals", measure="downloads_30d",
        value="Downloads (30 days before disclosure): 10,379,086; position 8 of 40 (1 = most urgent on this signal)")])
    assert sb.check(s, ADV, PROMPT + " 10,379,086", facts)["claims"][0]["supported"]
