"""Default feeds and keyword lists, seeded into a fresh database.

Everything here can be edited later in the Settings tab; this file only matters
the first time the app starts.
"""

# (name, url, category, enabled)
DEFAULT_FEEDS: list[tuple[str, str, str, bool]] = [
    # News
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/", "News", True),
    ("The Record", "https://therecord.media/feed", "News", True),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews", "News", True),
    ("SecurityWeek", "https://www.securityweek.com/feed/", "News", True),
    ("Krebs on Security", "https://krebsonsecurity.com/feed/", "News", True),
    ("Dark Reading", "https://www.darkreading.com/rss.xml", "News", True),
    ("Help Net Security", "https://www.helpnetsecurity.com/feed/", "News", True),
    ("Security Affairs", "https://securityaffairs.com/feed", "News", True),
    ("Cybersecurity Dive", "https://www.cybersecuritydive.com/feeds/news/", "News", True),
    ("heise Security", "https://www.heise.de/security/rss/news-atom.xml", "News", True),
    # Government / CERT
    ("CISA Advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml", "Gov/CERT", True),
    ("CISA News", "https://www.cisa.gov/news.xml", "Gov/CERT", True),
    ("NCSC UK", "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml", "Gov/CERT", True),
    ("CERT-Bund WID", "https://wid.cert-bund.de/content/public/securityAdvisory/rss", "Gov/CERT", True),
    ("CERT.at", "https://www.cert.at/cert-at.de.all.rss_2.0.xml", "Gov/CERT", True),
    ("SANS ISC", "https://isc.sans.edu/rssfeed_full.xml", "Gov/CERT", True),
    # Vendor research
    ("Google Threat Intelligence", "https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v", "Research", True),
    ("Cisco Talos", "https://blog.talosintelligence.com/rss/", "Research", True),
    ("Unit 42", "https://unit42.paloaltonetworks.com/feed/", "Research", True),
    ("Microsoft Security", "https://www.microsoft.com/en-us/security/blog/feed/", "Research", True),
    ("ESET WeLiveSecurity", "https://www.welivesecurity.com/en/rss/feed/", "Research", True),
    ("Kaspersky Securelist", "https://securelist.com/feed/", "Research", True),
    ("SentinelLabs", "https://www.sentinelone.com/labs/feed/", "Research", True),
    ("Proofpoint Threat Insight", "https://www.proofpoint.com/us/threat-insight-blog.xml", "Research", True),
    ("Check Point Research", "https://research.checkpoint.com/feed/", "Research", True),
    ("The DFIR Report", "https://thedfirreport.com/feed/", "Research", True),
    ("Red Canary", "https://redcanary.com/blog/feed/", "Research", True),
    ("Huntress", "https://www.huntress.com/blog/rss.xml", "Research", True),
    ("Volexity", "https://www.volexity.com/feed/", "Research", True),
    ("Zscaler ThreatLabz", "https://www.zscaler.com/blogs/feeds/security-research", "Research", True),
    ("Sekoia", "https://blog.sekoia.io/feed/", "Research", True),
    ("CrowdStrike", "https://www.crowdstrike.com/en-us/blog/feed", "Research", True),
    ("Elastic Security Labs", "https://www.elastic.co/security-labs/rss/feed.xml", "Research", False),
    # Ransomware leak-site victims (noisy, but useful with keyword lists)
    ("ransomware.live victims", "https://www.ransomware.live/rss.xml", "Ransomware", True),
]

HIGH, MEDIUM, LOW = 3, 2, 1

# (name, color, priority, terms)
# Terms are case-insensitive whole words/phrases. A trailing * matches a prefix
# (e.g. "lockbit*" matches LockBit3.0). Terms wrapped in /slashes/ are regexes.
DEFAULT_KEYWORD_LISTS: list[tuple[str, str, int, list[str]]] = [
    (
        "Actively exploited",
        "#d22a2f",
        HIGH,
        [
            "zero-day", "0-day", "zeroday", "actively exploited", "exploited in the wild",
            "in the wild", "emergency patch", "out-of-band", "known exploited", "KEV",
            "proof-of-concept", "PoC exploit", "mass exploitation",
        ],
    ),
    (
        "My tech stack (edit me)",
        "#f25607",
        HIGH,
        [
            "Fortinet", "FortiGate", "FortiOS", "Palo Alto", "PAN-OS", "GlobalProtect",
            "Ivanti", "Citrix", "NetScaler", "Exchange Server", "SharePoint", "VMware",
            "ESXi", "Cisco ASA", "SAP", "Veeam", "Microsoft 365", "Entra ID",
        ],
    ),
    (
        "Germany / DACH",
        "#ffc81f",
        MEDIUM,
        [
            "Germany", "German", "Deutschland", "DACH", "Austria", "Switzerland",
            "BSI", "BfV", "Bundeswehr", "Bundestag", "Berlin", "Munich", "Frankfurt",
        ],
    ),
    (
        "Ransomware",
        "#850aff",
        MEDIUM,
        [
            "ransomware", "lockbit*", "akira", "qilin", "black basta", "blackbasta", "play ransomware",
            "cl0p", "clop", "rhysida", "medusa", "8base", "ransomhub", "safepay", "dragonforce",
            "interlock", "lynx", "scattered spider", "data leak site", "double extortion",
        ],
    ),
    (
        "State-sponsored actors",
        "#3d8bfd",
        MEDIUM,
        [
            "APT28", "APT29", "Sandworm", "Fancy Bear", "Cozy Bear", "Midnight Blizzard",
            "Forest Blizzard", "Lazarus", "Kimsuky", "Volt Typhoon", "Salt Typhoon",
            "APT41", "APT40", "Mustang Panda", "Charming Kitten", "MuddyWater", "Turla",
            "Gamaredon", "UNC*", "nation-state", "state-sponsored", "espionage",
        ],
    ),
    (
        "Initial access & credentials",
        "#14b8a6",
        LOW,
        [
            "infostealer", "stealer", "lumma*", "redline", "vidar", "raccoon stealer",
            "credential stuffing", "initial access broker", "phishing kit", "adversary-in-the-middle",
            "AitM", "MFA bypass", "session hijacking", "typosquat*", "malvertising", "ClickFix",
        ],
    ),
    (
        "My sector (edit me)",
        "#84b83a",
        LOW,
        ["manufacturing", "automotive", "supply chain", "critical infrastructure"],
    ),
]
