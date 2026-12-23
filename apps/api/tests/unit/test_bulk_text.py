"""POST /investigations/bulk/text parsing: server-side paste rules mirror
the console preview (split, trim, case-insensitive dedup, cap+truncated).
Route-level tests stay out on purpose: HTTP tests here would burn the
shared dev-user quota / anon rate bucket the rest of the suite relies on;
the delegation itself reuses the already-covered /bulk flow."""

from app.api.v1.routes.investigations import parse_bulk_text


def test_parse_bulk_text_splits_and_dedups() -> None:
    iocs, truncated = parse_bulk_text("1.2.3.4\nevil.example; good.example,\t8.8.8.8")
    assert iocs == ["1.2.3.4", "evil.example", "good.example", "8.8.8.8"]
    assert truncated is False


def test_parse_bulk_text_case_insensitive_dedup_first_seen() -> None:
    iocs, truncated = parse_bulk_text("EVIL.example\nevil.EXAMPLE\nEvil.Example")
    assert iocs == ["EVIL.example"]
    assert truncated is False


def test_parse_bulk_text_truncation_flag() -> None:
    many = "\n".join(f"host{i}.example" for i in range(30))
    iocs, truncated = parse_bulk_text(many)
    assert len(iocs) == 25
    assert truncated is True
    assert iocs[0] == "host0.example"


def test_parse_bulk_text_empty() -> None:
    assert parse_bulk_text(" \n\t , ; ") == ([], False)


{}
