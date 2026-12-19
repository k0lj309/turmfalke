from cti_workbench.ioc import defang, detect_type, extract, html_to_text, refang


def test_refang_and_defang_roundtrip():
    assert refang("hxxps://evil[.]com/a") == "https://evil.com/a"
    assert refang("1[.]2(.)3[dot]4") == "1.2.3.4"
    assert defang("https://evil.com/a.php") == "hxxps://evil[.]com/a.php"
    assert defang("8.8.8.8") == "8[.]8[.]8[.]8"
    assert refang(defang("https://login.evil.co.uk/x")) == "https://login.evil.co.uk/x"


def test_extract_loose():
    text = """C2 at 185.220.101[.]4 and hxxps://login-micros0ft[.]com/auth.
    Dropper payload.exe (sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08)
    exploits cve-2024-3400 via T1059.001; also 10.0.0.1 (private) and AS13335. mail admin@evil-corp.net"""
    out = extract(text)
    assert out["ipv4"] == ["185.220.101.4"]
    assert out["url"] == ["https://login-micros0ft.com/auth"]
    assert "login-micros0ft.com" in out["domain"]
    assert "payload.exe" not in out.get("domain", [])
    assert out["cve"] == ["CVE-2024-3400"]
    assert out["attack"] == ["T1059.001"]
    assert out["asn"] == ["AS13335"]
    assert out["sha256"][0].startswith("9f86d0")
    assert out["email"] == ["admin@evil-corp.net"]


def test_extract_strict_ignores_plain_domains():
    text = "Read more on bleepingcomputer.com. The C2 was evil-cdn[.]net and update.microsoft.com is fine."
    out = extract(text, strict=True, exclude_domains={"bleepingcomputer.com"})
    assert out["domain"] == ["evil-cdn.net"]


def test_detect_type():
    assert detect_type("CVE-2023-4966") == "cve"
    assert detect_type("8.8.8.8") == "ipv4"
    assert detect_type("evil[.]com") == "domain"
    assert detect_type("hxxp://evil[.]com/x") == "url"
    assert detect_type("d41d8cd98f00b204e9800998ecf8427e") == "md5"
    assert detect_type("hello") is None


def test_html_to_text_skips_scripts():
    html = "<html><script>var x='1.2.3.4'</script><p>Hello <b>world</b></p><p>Next</p></html>"
    t = html_to_text(html)
    assert "1.2.3.4" not in t and "Hello world" in t and "Next" in t


def test_strip_emoji_from_feed_text():
    from cti_workbench.fetcher import strip_emoji
    assert strip_emoji("\U0001F3F4\u200D\u2620\uFE0F Falcon has just published a new victim : Acme") == "Falcon has just published a new victim : Acme"
    assert strip_emoji("Patch now \U0001F6A8 CVE-2026-1 \u2013 ünïcode stays") == "Patch now CVE-2026-1 \u2013 ünïcode stays"
