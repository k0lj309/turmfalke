from cti_workbench.matching import KeywordList, compile_terms, find_matches, group_duplicates


def kl(terms, prio=2, id=1):
    return KeywordList(id, f"list{id}", "#fff", prio, terms).compile()


def test_whole_words_and_hyphen_space():
    p = compile_terms(["zero-day", "SAP", "lockbit*", "/apt\\d{2}/"])
    assert p.search("A zero day in Chrome")
    assert p.search("new ZERO-DAY")
    assert p.search("SAP NetWeaver flaw")
    assert not p.search("asap please")
    assert p.search("LockBit3.0 returns")
    assert p.search("apt28 again")


def test_find_matches_sorted_by_priority():
    lists = [kl(["ransomware"], prio=1, id=1), kl(["Fortinet"], prio=3, id=2)]
    hits = find_matches("Fortinet bug used by ransomware gang", lists)
    assert [h["list_id"] for h in hits] == [2, 1]
    assert hits[0]["words"] == ["Fortinet"]


def item(i, title, source, published="2026-12-18T10:00:00+00:00"):
    return {"id": str(i), "title": title, "link": f"https://x/{i}", "source": source, "published": published, "read": False}


def test_group_duplicates_by_cve_and_words():
    items = [
        item(1, "Palo Alto warns of PAN-OS zero-day CVE-2024-3400 exploited", "A"),
        item(2, "CVE-2024-3400: hackers hit firewalls", "B"),
        item(3, "Ivanti Connect Secure flaw exploited in attacks on governments", "A"),
        item(4, "Ivanti Connect Secure flaw exploited in attacks", "C"),
        item(5, "Totally unrelated story about printers", "B"),
        item(6, "Palo Alto PAN-OS zero-day exploited", "A"),  # same source as leader: not folded
    ]
    out = group_duplicates(items)
    ids = [o["id"] for o in out]
    assert ids == ["1", "2", "3", "5", "6"]
    assert [d["id"] for d in out[0]["dupes"]] == []
    assert [d["id"] for d in out[2]["dupes"]] == ["4"]
