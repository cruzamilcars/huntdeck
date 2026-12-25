import pytest

from app.domain.ioc.parser import parse_ioc
from app.domain.ioc.types import IocType


@pytest.mark.parametrize(
    ("value", "expected_type", "expected_normalized"),
    [
        ("8.8.8.8", IocType.IPV4, "8.8.8.8"),
        ("2001:4860:4860::8888", IocType.IPV6, "2001:4860:4860::8888"),
        ("Example.COM", IocType.DOMAIN, "example.com"),
        ("https://Example.com:443/a/b?x=1", IocType.URL, "https://example.com:443/a/b?x=1"),
        ("44d88612fea8a8f36de82e1278abb02f", IocType.MD5, "44d88612fea8a8f36de82e1278abb02f"),
        (
            "3395856ce81f2b7382dee72602f798b642f14140",
            IocType.SHA1,
            "3395856ce81f2b7382dee72602f798b642f14140",
        ),
        (
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            IocType.SHA256,
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
        ),
        ("Analyst@Example.com", IocType.EMAIL, "analyst@example.com"),
        ("+1 (415) 555-0101", IocType.PHONE, "+14155550101"),
        ("@DarkOwl", IocType.SOCIAL_HANDLE, "darkowl"),
        ("@user_name.1", IocType.SOCIAL_HANDLE, "user_name.1"),
        ("github.com/octocat", IocType.SOCIAL_HANDLE, "github.com/octocat"),
        ("https://Twitter.com/ElonMusk", IocType.SOCIAL_HANDLE, "twitter.com/elonmusk"),
        ("https://x.com/@handle", IocType.SOCIAL_HANDLE, "x.com/handle"),
        ("linkedin.com/in/ana-lopez", IocType.SOCIAL_HANDLE, "linkedin.com/in/ana-lopez"),
        ("t.me/malware_bot", IocType.SOCIAL_HANDLE, "t.me/malware_bot"),
        (
            "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045",
            IocType.ETHEREUM_ADDRESS,
            "0xd8da6bf26964af9d7eed9e03e53415d37aa96045",
        ),
        (
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
            IocType.BITCOIN_ADDRESS,
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
        ),
        (
            "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
            IocType.BITCOIN_ADDRESS,
            "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
        ),
        (
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            IocType.BITCOIN_ADDRESS,
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        ),
        (
            "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
            IocType.BITCOIN_ADDRESS,
            "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
        ),
        (
            "So11111111111111111111111111111111111111112",
            IocType.SOLANA_ADDRESS,
            "so11111111111111111111111111111111111111112",
        ),
        (
            "0x9C9891EC9E8B4D1F9C9891EC9E8B4D1F9C9891EC9E8B4D1F9C9891EC9E8B4D1F",
            IocType.TX_HASH,
            "0x9c9891ec9e8b4d1f9c9891ec9e8b4d1f9c9891ec9e8b4d1f9c9891ec9e8b4d1f",
        ),
        ("Vitalik.eth", IocType.ENS_NAME, "vitalik.eth"),
        ("CVE-2021-44228", IocType.CVE, "CVE-2021-44228"),
        ("cve-2024-12345", IocType.CVE, "CVE-2024-12345"),
        ("CVE-2024-1234567", IocType.CVE, "CVE-2024-1234567"),
    ],
)
def test_parse_supported_iocs(value: str, expected_type: IocType, expected_normalized: str) -> None:
    parsed = parse_ioc(value)

    assert parsed.type == expected_type
    assert parsed.normalized == expected_normalized


@pytest.mark.parametrize(
    "value",
    [
        "",
        "not an ioc",
        "999.999.999.999",
        "http://",
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5",
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb",
        "0x1234",
        "0x" + "1" * 65,
        "So11111111111111111111111",
        "CVE-24-1234",
        "CVE-2024-123",
        "CVE-2024-12345678",
    ],
)
def test_parse_unknown_iocs(value: str) -> None:
    assert parse_ioc(value).type == IocType.UNKNOWN


@pytest.mark.parametrize(
    ("value", "expected_type", "expected_normalized"),
    [
        ("hxxp://evil[.]com/malware", IocType.URL, "http://evil.com/malware"),
        ("hxxps://evil[.]com/login?u=1", IocType.URL, "https://evil.com/login?u=1"),
        ("HXXP://EVIL[.]COM/x", IocType.URL, "http://evil.com/x"),
        ("hxxp[://]evil[.]com/y", IocType.URL, "http://evil.com/y"),
        ("evil[.]com", IocType.DOMAIN, "evil.com"),
        ("evil(.)com", IocType.DOMAIN, "evil.com"),
        ("evil[dot]com", IocType.DOMAIN, "evil.com"),
        ("1[.]2[.]3[.]4", IocType.IPV4, "1.2.3.4"),
        ("user[@]example[.]com", IocType.EMAIL, "user@example.com"),
        ("user[at]example[.]com", IocType.EMAIL, "user@example.com"),
    ],
)
def test_parse_defanged_iocs_are_refanged(
    value: str, expected_type: IocType, expected_normalized: str
) -> None:
    parsed = parse_ioc(value)

    assert parsed.type == expected_type
    assert parsed.normalized == expected_normalized
    # The analyst's original paste is preserved for audit trail.
    assert parsed.raw == value.strip()


@pytest.mark.parametrize(
    "value",
    [
        "@",
        "@a" * 40,
        "x.com",
        "github.com",
        "https://github.com/org/repo",
        "evil.com@phishing",
        "not-a-platform.com/user",
    ],
)
def test_parse_social_handle_rejects_non_profiles(value: str) -> None:
    assert parse_ioc(value).type != IocType.SOCIAL_HANDLE
