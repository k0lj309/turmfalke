"""Indicator extraction from free text (articles or pasted blobs).

Two modes:
- strict (articles): domains and URLs are only taken when they were defanged
  (example[.]com, hxxp://...), because news pages mention many harmless domains.
- loose (lookup paste): every domain-looking string is taken, minus file names.
"""

from __future__ import annotations

import ipaddress
import html as _html
import re
from html.parser import HTMLParser

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
ATTACK_RE = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")
ASN_RE = re.compile(r"\bAS(\d{1,10})\b")
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
IPV6_RE = re.compile(r"(?<![:\w])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}(?![:\w])")
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`]+", re.IGNORECASE)
DOMAIN_RE = re.compile(
    r"\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23})\b", re.IGNORECASE
)
EMAIL_RE = re.compile(r"\b[\w.+-]+@((?:[a-z0-9-]+\.)+[a-z]{2,24})\b", re.IGNORECASE)

# Defanging patterns we undo. Order matters: brackets before plain words.
_REFANG = [
    (re.compile(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}"), "."),
    (re.compile(r"\[\s*dot\s*\]|\(\s*dot\s*\)", re.IGNORECASE), "."),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"\[\s*/\s*\]"), "/"),
    (re.compile(r"\[\s*@\s*\]|\[\s*at\s*\]", re.IGNORECASE), "@"),
    (re.compile(r"\bhxxp(s?)", re.IGNORECASE), r"http\1"),
    (re.compile(r"\bfxp\b", re.IGNORECASE), "ftp"),
    (re.compile(r"\bmeow(s?)://", re.IGNORECASE), r"http\1://"),
]
_DEFANG_HINT = re.compile(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\[\s*dot\s*\]|\bhxxps?\b|\[\s*:\s*\]", re.IGNORECASE)

# "TLDs" that are really file extensions or code, plus common noise.
_NOT_TLDS = {
    "exe", "dll", "sys", "bat", "cmd", "ps1", "psm1", "vbs", "js", "jse", "hta", "lnk", "msi",
    "zip", "rar", "7z", "gz", "tar", "iso", "img", "vhd", "vhdx", "cab", "jar", "apk", "dmg",
    "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pdf", "rtf", "txt", "csv",
    "log", "ini", "cfg", "conf", "json", "xml", "yaml", "yml", "html", "htm", "php", "asp",
    "aspx", "jsp", "py", "pyc", "rb", "go", "sh", "pl", "png", "jpg", "jpeg", "gif", "svg",
    "bmp", "ico", "webp", "mp4", "mp3", "dat", "bin", "tmp", "bak", "db", "sqlite", "lock",
    "md", "rs", "ts", "tsx", "jsx", "css", "scss", "map", "so", "dylib", "elf", "ko", "pem",
    "crt", "key", "pfx", "cer", "der", "eml", "msg", "one", "wsf", "scr", "pif", "cpl", "drv",
    "ocx", "lib", "obj", "class", "java", "cs", "cpp", "h", "hpp", "c", "vb", "pdb", "local",
    "internal", "lan", "corp", "home", "localdomain", "invalid", "example", "test",
}
_NOISE_DOMAINS = {
    "example.com", "example.org", "example.net", "localhost.localdomain",
    "schemas.microsoft.com", "www.w3.org", "w3.org", "purl.org", "schema.org",
}


def refang(text: str) -> str:
    for pattern, repl in _REFANG:
        text = pattern.sub(repl, text)
    return text


def defang(value: str) -> str:
    """hxxps://evil[.]com/x, evil[.]com, 1[.]2[.]3[.]4, user[@]evil[.]com"""
    v = re.sub(r"^http", "hxxp", value, flags=re.IGNORECASE)
    if "://" in v:
        scheme, rest = v.split("://", 1)
        host, sep, path = rest.partition("/")
        return f"{scheme}://{host.replace('.', '[.]')}{sep}{path}"
    if "@" in v:
        user, _, dom = v.partition("@")
        return f"{user}[@]{dom.replace('.', '[.]')}"
    return v.replace(".", "[.]")


def _valid_ipv4(s: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(s)
    except ValueError:
        return False
    return ip.is_global


def _valid_ipv6(s: str) -> bool:
    try:
        ip = ipaddress.IPv6Address(s)
    except ValueError:
        return False
    return ip.is_global


def _clean_url(u: str) -> str:
    return u.rstrip(".,;:!?)]}'\"")


def _good_domain(d: str) -> bool:
    d = d.lower().strip(".")
    tld = d.rsplit(".", 1)[-1]
    if tld in _NOT_TLDS or tld.isdigit() or d in _NOISE_DOMAINS:
        return False
    if len(d) > 253:
        return False
    return True


def extract(text: str, strict: bool = False, exclude_domains: set[str] | None = None) -> dict[str, list[str]]:
    """Return indicators by type, each list de-duplicated in order of appearance.

    strict=True keeps only domains/URLs that were defanged in the original text.
    exclude_domains drops those domains (e.g. the news site's own domain).
    """
    exclude = {d.lower() for d in (exclude_domains or set())}
    out: dict[str, list[str]] = {
        "cve": [], "ipv4": [], "ipv6": [], "domain": [], "url": [],
        "sha256": [], "sha1": [], "md5": [], "attack": [], "asn": [], "email": [],
    }
    seen: dict[str, set[str]] = {k: set() for k in out}

    def add(kind: str, value: str) -> None:
        key = value.lower()
        if key not in seen[kind]:
            seen[kind].add(key)
            out[kind].append(value)

    for m in CVE_RE.finditer(text):
        add("cve", m.group(0).upper())
    for m in ATTACK_RE.finditer(text):
        add("attack", m.group(0))
    for m in ASN_RE.finditer(text):
        add("asn", "AS" + m.group(1))
    for rx, kind in ((SHA256_RE, "sha256"), (SHA1_RE, "sha1"), (MD5_RE, "md5")):
        for m in rx.finditer(text):
            v = m.group(0)
            if len(set(v)) > 4:  # skip 000000... style placeholders
                add(kind, v.lower())

    # Work on refanged text for network indicators. In strict mode only keep the
    # ones whose source span contained a defang marker.
    if strict:
        candidates = []
        for token in re.split(r"[\s<>\"'`,;]+", text):
            if _DEFANG_HINT.search(token):
                candidates.append(refang(token))
        net_text = "\n".join(candidates)
    else:
        net_text = refang(text)

    for m in URL_RE.finditer(net_text):
        url = _clean_url(m.group(0))
        host = re.sub(r"^[a-z]+://", "", url, flags=re.IGNORECASE).split("/")[0].split(":")[0].lower()
        if host in exclude:
            continue
        add("url", url)
    for m in IPV4_RE.finditer(refang(text)):  # plain IPs are rarely harmless noise
        if _valid_ipv4(m.group(0)):
            add("ipv4", m.group(0))
    for m in IPV6_RE.finditer(net_text):
        if _valid_ipv6(m.group(0)):
            add("ipv6", m.group(0).lower())
    for m in EMAIL_RE.finditer(net_text):
        if _good_domain(m.group(1)):
            add("email", m.group(0).lower())
    for m in DOMAIN_RE.finditer(net_text):
        d = m.group(1).lower().strip(".")
        if d in exclude or any(d.endswith("." + e) for e in exclude):
            continue
        if _good_domain(d):
            add("domain", d)

    # Hashes are also hex domains' worst enemy: drop "domains" that are just hex junk.
    out["domain"] = [d for d in out["domain"] if not re.fullmatch(r"[a-f0-9.]+", d)]
    return {k: v for k, v in out.items() if v}


def detect_type(value: str) -> str | None:
    """Classify a single indicator (used by the lookup)."""
    v = refang(value.strip())
    if CVE_RE.fullmatch(v):
        return "cve"
    if ATTACK_RE.fullmatch(v):
        return "attack"
    if re.fullmatch(r"AS\d{1,10}", v, re.IGNORECASE):
        return "asn"
    if SHA256_RE.fullmatch(v):
        return "sha256"
    if SHA1_RE.fullmatch(v):
        return "sha1"
    if MD5_RE.fullmatch(v):
        return "md5"
    try:
        ip = ipaddress.ip_address(v)
        return "ipv4" if ip.version == 4 else "ipv6"
    except ValueError:
        pass
    if URL_RE.fullmatch(v):
        return "url"
    if EMAIL_RE.fullmatch(v):
        return "email"
    if DOMAIN_RE.fullmatch(v) and _good_domain(v):
        return "domain"
    return None


class _TextExtractor(HTMLParser):
    """Collect visible text from an HTML page. Skips scripts, styles, navigation, sidebars and
    boxes such as "related stories", comments or share buttons, and keeps the text inside
    <article> / <main> separately so the story can be told apart from the rest of the page."""

    _SKIP = {"script", "style", "noscript", "svg", "nav", "footer", "header", "form", "iframe", "aside", "template", "button"}
    _BLOCK = {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "pre", "td", "section", "article", "blockquote"}
    _VOID = {"br", "img", "hr", "input", "meta", "link", "source", "wbr", "area", "col", "embed", "param", "track"}
    _MAIN = {"article", "main"}
    # whole parts of class / id names ("related-posts", "sidebar", "share_buttons"), not substrings
    _NOISE = frozenset("""related sidebar widget widgets comment comments share sharing social newsletter subscribe
        popular trending promo promoted advert advertisement ads ad sponsored cookie cookies consent breadcrumb
        breadcrumbs recommended recommendations readmore more-stories author-bio""".split())

    def __init__(self, noise: bool = True) -> None:
        super().__init__(convert_charrefs=True)
        self._use_noise = noise
        self.parts: list[str] = []
        self.main_parts: list[str] = []
        self._stack: list[tuple[str, bool, bool]] = []  # (tag, skips, is main)
        self._skip = 0
        self._main = 0

    def handle_starttag(self, tag, attrs):
        if tag in self._VOID:
            if tag == "br" and not self._skip:
                self._add("\n")
            return
        a = dict(attrs)
        is_main = tag in self._MAIN or a.get("role") == "main"
        skips = tag in self._SKIP or (self._use_noise and not is_main and tag in ("div", "section", "ul", "ol", "p", "span") and self._noisy(a))
        self._stack.append((tag, skips, is_main))
        self._skip += skips
        self._main += is_main
        if tag in self._BLOCK and not self._skip:
            self._add("\n")

    def _noisy(self, a: dict) -> bool:
        marker = " ".join(v for k, v in a.items() if k in ("class", "id") and v).lower()
        return any(part in self._NOISE for part in re.split(r"[\s_-]+", marker)) or "more-stories" in marker or "author-bio" in marker

    def handle_endtag(self, tag):
        if not any(t == tag for t, _, _ in self._stack):
            return  # stray end tag
        while self._stack:  # close everything left open inside it (sloppy HTML)
            t, skips, is_main = self._stack.pop()
            self._skip -= skips
            self._main -= is_main
            if t == tag:
                break
        if tag in self._BLOCK and not self._skip:
            self._add("\n")

    def handle_data(self, data):
        if not self._skip:
            self._add(data)

    def _add(self, text: str) -> None:
        self.parts.append(text)
        if self._main:
            self.main_parts.append(text)


def _tidy(text: str) -> str:
    # some feeds double-encode entities ("&amp;#8230;"): decode the leftovers
    if "&" in text:
        text = _html.unescape(text)
    text = re.sub(r"[ \t\r\f\v]+", " ", text)
    text = re.sub(r"\n\s*\n+", "\n\n", text)
    return text.strip()


def html_to_text(html: str, main_only: bool = False) -> str:
    """Visible text of a page. main_only: just the story (<article> / <main>) when the page
    marks it and it has real content; otherwise the whole page minus navigation and sidebars."""
    def parse(noise: bool) -> _TextExtractor:
        parser = _TextExtractor(noise)
        try:
            parser.feed(html)
            parser.close()
        except Exception:  # malformed HTML: keep what we got
            pass
        return parser

    parser = parse(True)
    if main_only:
        main = _tidy("".join(parser.main_parts))
        if len(main) >= 400:
            return main
    text = _tidy("".join(parser.parts))
    if main_only and len(text) < 400:  # the page wraps its story in something that looked like a sidebar
        text = max(text, _tidy("".join(parse(False).parts)), key=len)
    return text
