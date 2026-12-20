"""Curated threat actors, malware, ransomware groups and vendors, with aliases.

Used for the Trends tab and the entity pages. Aliases are matched like keyword
terms (case-insensitive, whole words; "lockbit*" is a prefix). Keep aliases
specific: a word that is common in plain English ("Play", "Havoc", "Snake")
must be written with context ("Play ransomware").

Fields: name, aliases, origin (country code or "crime"), MITRE ATT&CK ID (only
where certain), and for ransomware the group names used by ransomware.live.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .matching import term_to_regex


@dataclass
class Entity:
    id: str
    name: str
    type: str  # actor | malware | ransomware | product
    aliases: list[str]
    origin: str = ""
    mitre: str = ""
    rl_groups: list[str] = field(default_factory=list)  # ransomware.live group names
    skip_sources: list[str] = field(default_factory=list)  # don't count a vendor's own blog
    match_name: bool = True  # False when the bare name is an everyday word ("Play")
    exact_case: frozenset[str] = frozenset()  # aliases that only count in exactly this spelling

    @property
    def terms(self) -> list[str]:
        return [self.name, *self.aliases] if self.match_name else list(self.aliases)


# (name, aliases, origin, mitre)
# Aliases come from the vendors' public naming: Microsoft (Blizzard/Typhoon/Sandstorm/Sleet,
# old element names), CrowdStrike (Bear/Panda/Kitten/Chollima), Mandiant (APT/UNC), Unit 42
# (Ursa/Taurus/Serpens/Pisces), Proofpoint (TA), Symantec, Secureworks,
# Check Point, Trend Micro, Dragos, CERT-UA (UAC).
# "=NAME": only this exact spelling counts. Used for names that are also ordinary words
# (ZINC, MERCURY, IRIDIUM the satellite company, ...). CHROMIUM (Charcoal Typhoon) is left out: Chrome.
ACTORS = [
    # ---- Russia ----
    ("APT28", ["Fancy Bear", "Sofacy", "Forest Blizzard", "=STRONTIUM", "Sednit", "Pawn Storm", "Tsar Team", "BlueDelta",
               "UAC-0028", "UAC-0001", "TA422", "ITG05", "Fighting Ursa", "GruesomeLarch", "Unit 26165"], "RU", "G0007"),
    ("APT29", ["Cozy Bear", "Midnight Blizzard", "NOBELIUM", "The Dukes", "UNC2452", "CozyDuke", "Cloaked Ursa", "BlueBravo",
               "Dark Halo", "StellarParticle"], "RU", "G0016"),
    ("Sandworm", ["Sandworm Team", "Seashell Blizzard", "Voodoo Bear", "APT44", "=IRIDIUM", "=ELECTRUM", "Telebots",
                  "Iron Viking", "UAC-0002", "FROZENBARENTS", "Unit 74455"], "RU", "G0034"),
    ("Turla", ["Venomous Bear", "Secret Blizzard", "=KRYPTON", "Waterbug", "Uroburos", "Iron Hunter", "Pensive Ursa"], "RU", "G0010"),
    ("Gamaredon", ["Primitive Bear", "Aqua Blizzard", "Shuckworm", "UAC-0010", "Trident Ursa", "=ACTINIUM", "BlueAlpha",
                   "Iron Tilden"], "RU", "G0047"),
    ("Star Blizzard", ["COLDRIVER", "Cold River", "Callisto Group", "=SEABORGIUM", "BlueCharlie", "TA446", "UNC4057"], "RU", "G1033"),
    ("Ember Bear", ["Cadet Blizzard", "DEV-0586", "UNC2589", "UAC-0056", "Lorec53", "Bleeding Bear", "Saint Bear", "Unit 29155"], "RU", "G1003"),
    ("Energetic Bear", ["=Dragonfly", "Berserk Bear", "Crouching Yeti", "Ghost Blizzard", "DYMALLOY", "Iron Liberty",
                        "TEMP.Isotope", "TG-4192"], "RU", "G0035"),
    ("Void Blizzard", ["Laundry Bear"], "RU", ""),
    ("NoName057(16)", ["NoName057", "NoName05716"], "RU", ""),
    ("KillNet", ["Killnet"], "RU", ""),
    # ---- China ----
    ("APT41", ["Wicked Panda", "Brass Typhoon", "=BARIUM", "Winnti Group", "Winnti", "Earth Baku", "BRONZE ATLAS", "RedGolf"], "CN", "G0096"),
    ("Volt Typhoon", ["Vanguard Panda", "BRONZE SILHOUETTE", "Insidious Taurus", "DEV-0391", "UNC3236", "VOLTZITE"], "CN", "G1017"),
    ("Salt Typhoon", ["GhostEmperor", "Earth Estries", "FamousSparrow", "UNC2286", "RedMike", "Operator Panda"], "CN", ""),
    ("Flax Typhoon", ["Ethereal Panda", "RedJuliett", "Storm-0919", "Integrity Technology Group"], "CN", ""),
    ("Silk Typhoon", ["HAFNIUM", "Murky Panda"], "CN", "G0125"),
    ("Linen Typhoon", ["APT27", "Emissary Panda", "LuckyMouse", "Iron Tiger", "BRONZE UNION", "Threat Group-3390", "TG-3390",
                       "Budworm", "Iron Taurus"], "CN", "G0027"),
    ("Charcoal Typhoon", ["Aquatic Panda", "ControlX", "RedHotel", "BRONZE UNIVERSITY"], "CN", ""),
    ("Granite Typhoon", ["=GALLIUM", "Alloy Taurus"], "CN", "G0093"),
    ("Mustang Panda", ["TA416", "RedDelta", "BRONZE PRESIDENT", "Earth Preta", "Twill Typhoon", "Stately Taurus",
                       "Camaro Dragon", "HoneyMyte"], "CN", "G0129"),
    ("Evasive Panda", ["StormBamboo", "Storm Bamboo", "DaggerFly", "BRONZE HIGHLAND"], "CN", ""),
    ("APT40", ["Leviathan", "Gingham Typhoon", "TEMP.Periscope", "TEMP.Jumper", "Kryptonite Panda", "BRONZE MOHAWK",
               "=GADOLINIUM"], "CN", "G0065"),
    ("APT10", ["menuPass", "Stone Panda", "=Cicada", "=POTASSIUM", "Red Apollo", "BRONZE RIVERSIDE", "Earth Kasha"], "CN", "G0045"),
    ("APT31", ["Zirconium", "Judgment Panda", "Violet Typhoon", "BRONZE VINEWOOD", "TA412"], "CN", ""),
    ("Ke3chang", ["APT15", "Vixen Panda", "Nylon Typhoon", "=NICKEL", "Playful Taurus"], "CN", "G0004"),
    ("APT1", ["Comment Crew", "Comment Panda", "Unit 61398"], "CN", "G0006"),
    ("APT3", ["Gothic Panda"], "CN", "G0022"),
    ("Lotus Blossom", ["Billbug", "Spring Dragon", "Thrip", "Lotus Panda"], "CN", "G0030"),
    ("Naikon", ["Override Panda"], "CN", "G0019"),
    ("Tick", ["BRONZE BUTLER", "REDBALDKNIGHT", "Stalker Panda"], "CN", "G0060"),
    ("i-Soon", ["=i-Soon", "=I-Soon", "=iSoon", "=I-SOON", "Anxun"], "CN", ""),
    ("Vapor Panda", [], "CN", ""),  # CrowdStrike, Dec 2026 (ARTEX campaign); add aliases once others name it
    ("UNC3886", [], "CN", ""),
    ("UNC5221", [], "CN", ""),
    ("UNC4841", [], "CN", ""),
    ("Storm-0558", [], "CN", ""),
    # ---- North Korea ----
    ("Lazarus Group", ["Lazarus", "HIDDEN COBRA", "Diamond Sleet", "Labyrinth Chollima", "=ZINC", "Guardians of Peace",
                       "NICKEL ACADEMY", "TEMP.Hermit"], "KP", "G0032"),
    ("APT38", ["BlueNoroff", "Sapphire Sleet", "Stardust Chollima", "=COPERNICIUM", "TA444", "BeagleBoyz", "Alluring Pisces"], "KP", "G0082"),
    ("TraderTraitor", ["Jade Sleet", "UNC4899", "Slow Pisces"], "KP", ""),
    ("Kimsuky", ["Velvet Chollima", "Emerald Sleet", "THALLIUM", "APT43", "Black Banshee", "TA427", "=Springtail",
                 "Sparkling Pisces"], "KP", "G0094"),
    ("APT37", ["ScarCruft", "InkySquid", "Ricochet Chollima", "Group123", "Red Eyes"], "KP", "G0067"),
    ("Andariel", ["Onyx Sleet", "Silent Chollima", "Stonefly", "=PLUTONIUM", "APT45", "Jumpy Pisces"], "KP", "G0138"),
    ("Famous Chollima", ["Contagious Interview", "Wagemole", "PurpleBravo", "Jasper Sleet", "UNC5267", "DeceptiveDevelopment"], "KP", ""),
    ("Moonstone Sleet", ["Storm-1789"], "KP", ""),
    ("Citrine Sleet", ["UNC4736"], "KP", ""),
    ("Konni", ["Opal Sleet", "=OSMIUM"], "KP", ""),
    # ---- Iran ----
    ("APT33", ["Peach Sandstorm", "Elfin", "HOLMIUM", "Refined Kitten", "MAGNALLIUM", "Curious Serpens"], "IR", "G0064"),
    ("OilRig", ["APT34", "Helix Kitten", "Hazel Sandstorm", "EUROPIUM", "Crambus", "COBALT GYPSY", "Earth Simnavaz"], "IR", "G0049"),
    ("Charming Kitten", ["APT35", "Mint Sandstorm", "PHOSPHORUS", "Magic Hound", "TA453", "APT42", "=Newscaster",
                         "COBALT ILLUSION", "ITG18", "Yellow Garuda", "Educated Manticore", "GreenCharlie"], "IR", "G0059"),
    ("MuddyWater", ["Mango Sandstorm", "Static Kitten", "Seedworm", "TEMP.Zagros", "=MERCURY", "Boggy Serpens", "Earth Vetala",
                    "TA450", "COBALT ULSTER"], "IR", "G0069"),
    ("Fox Kitten", ["Pioneer Kitten", "UNC757", "Parisite", "Lemon Sandstorm", "=RUBIDIUM", "Br0k3r"], "IR", "G0117"),
    ("Agrius", ["Pink Sandstorm", "=AMERICIUM", "BlackShadow", "Agonizing Serpens"], "IR", ""),
    ("Imperial Kitten", ["Tortoiseshell", "Crimson Sandstorm", "=CURIUM", "TA456", "Yellow Liderc"], "IR", ""),
    ("Cotton Sandstorm", ["Emennet Pasargad", "Aria Sepehr Ayandehsazan", "Haywire Kitten", "=NEPTUNIUM"], "IR", ""),
    ("Void Manticore", ["Banished Kitten", "Storm-0842", "Homeland Justice", "Handala Hack", "Handala Hack Team"], "IR", ""),
    ("APT39", ["Chafer", "Remix Kitten", "ITG07"], "IR", "G0087"),
    ("CyberAv3ngers", ["Cyber Av3ngers", "Cyber Avengers", "Storm-0784"], "IR", ""),
    # ---- others ----
    ("APT32", ["OceanLotus", "Canvas Cyclone", "BISMUTH"], "VN", "G0050"),
    ("Transparent Tribe", ["APT36", "Mythic Leopard"], "PK", ""),
    ("SideWinder", ["Rattlesnake"], "IN", ""),
    ("Ghostwriter", ["UNC1151"], "BY", ""),
    ("Equation Group", [], "US", "G0020"),
    ("Scattered Spider", ["Octo Tempest", "UNC3944", "0ktapus", "Muddled Libra"], "crime", "G1015"),
    ("ShinyHunters", ["UNC6040"], "crime", ""),
    ("LAPSUS$", ["Strawberry Tempest", "DEV-0537"], "crime", "G1004"),
    ("FIN7", ["Carbon Spider", "Sangria Tempest", "ELBRUS"], "crime", "G0046"),
    ("TA505", ["Lace Tempest"], "crime", "G0092"),
    ("Wizard Spider", ["UNC1878", "Grim Spider"], "crime", "G0102"),
]

# (name, aliases)
MALWARE = [
    ("Cobalt Strike", ["CobaltStrike"]),
    ("Sliver", ["Sliver C2", "Sliver implant"]),
    ("Brute Ratel", ["BRc4"]),
    ("Havoc C2", ["Havoc framework"]),
    ("Mimikatz", []),
    ("Lumma Stealer", ["LummaC2", "Lumma"]),
    ("RedLine Stealer", ["RedLine"]),
    ("Vidar", ["Vidar Stealer"]),
    ("StealC", []),
    ("Rhadamanthys", []),
    ("Atomic Stealer", ["AMOS", "Atomic macOS Stealer"]),
    ("Agent Tesla", ["AgentTesla"]),
    ("FormBook", ["XLoader"]),
    ("Remcos", ["Remcos RAT"]),
    ("AsyncRAT", []),
    ("XWorm", []),
    ("njRAT", []),
    ("Quasar RAT", ["QuasarRAT"]),
    ("NetSupport RAT", ["NetSupport Manager RAT"]),
    ("DarkGate", []),
    ("Latrodectus", []),
    ("Pikabot", []),
    ("IcedID", ["BokBot"]),
    ("QakBot", ["Qbot", "Qakbot"]),
    ("Emotet", []),
    ("TrickBot", []),
    ("Bumblebee loader", ["Bumblebee malware"]),
    ("SocGholish", ["FakeUpdates"]),
    ("GootLoader", []),
    ("SmokeLoader", []),
    ("Raspberry Robin", []),
    ("PlugX", ["Korplug"]),
    ("ShadowPad", []),
    ("Gh0st RAT", ["Gh0stRAT", "GhostRAT"]),
    ("BRICKSTORM", []),
    ("BPFDoor", []),
    ("Mirai", []),
    ("Anatsa", ["TeaBot"]),
    ("SpyNote", []),
    ("Pegasus spyware", ["NSO Group"]),
    ("Predator spyware", ["Intellexa"]),
    ("ClickFix", []),
]

# (name, aliases, ransomware.live group names)
RANSOMWARE = [
    ("LockBit", ["lockbit*"], ["lockbit", "lockbit2", "lockbit3", "lockbit5"]),
    ("Akira", ["Akira ransomware"], ["akira"]),
    ("Qilin", ["Agenda ransomware"], ["qilin"]),
    ("Black Basta", ["BlackBasta"], ["blackbasta"]),
    ("Play", ["Play ransomware", "Playcrypt"], ["play"]),
    ("Cl0p", ["Clop", "Clop ransomware"], ["clop", "cl0p"]),
    ("RansomHub", [], ["ransomhub"]),
    ("ALPHV", ["BlackCat", "ALPHV/BlackCat"], ["alphv", "blackcat"]),
    ("Medusa", ["Medusa ransomware"], ["medusa"]),
    ("MedusaLocker", [], ["medusalocker"]),
    ("Rhysida", [], ["rhysida"]),
    ("8Base", [], ["8base"]),
    ("BianLian", [], ["bianlian"]),
    ("Hunters International", [], ["hunters"]),
    ("INC Ransom", ["INC ransomware"], ["incransom"]),
    ("Lynx", ["Lynx ransomware"], ["lynx"]),
    ("SafePay", [], ["safepay"]),
    ("DragonForce", [], ["dragonforce"]),
    ("Interlock", ["Interlock ransomware"], ["interlock"]),
    ("Fog", ["Fog ransomware"], ["fog"]),
    ("Cactus", ["Cactus ransomware"], ["cactus"]),
    ("BlackSuit", ["Black Suit"], ["blacksuit"]),
    ("Royal", ["Royal ransomware"], ["royal"]),
    ("Conti", ["Conti ransomware"], ["conti"]),
    ("Everest", ["Everest ransomware", "Everest gang"], ["everest"]),
    ("Embargo", ["Embargo ransomware"], ["embargo"]),
    ("Nitrogen", ["Nitrogen ransomware"], ["nitrogen"]),
    ("BrainCipher", ["Brain Cipher"], ["braincipher"]),
    ("The Gentlemen", ["Gentlemen ransomware"], ["thegentlemen"]),
    ("Warlock", ["Warlock ransomware", "Storm-2603"], ["warlock"]),
]

# (name, aliases, skip_sources)
PRODUCTS = [
    ("Microsoft", ["Windows", "Microsoft 365", "Exchange Server", "SharePoint", "Entra ID", "Azure"], ["Microsoft Security"]),
    ("Apple", ["iOS", "macOS", "Safari", "WebKit"], []),
    ("Google Chrome", ["Chrome", "Chromium"], ["Google Threat Intelligence"]),
    ("Android", [], []),
    ("Linux kernel", ["Linux"], []),
    ("Cisco", ["Cisco ASA", "Cisco IOS", "Firepower"], ["Cisco Talos"]),
    ("Fortinet", ["FortiGate", "FortiOS", "FortiWeb", "FortiManager", "FortiClient", "FortiSIEM", "FortiProxy"], []),
    ("Ivanti", ["Connect Secure", "Pulse Secure", "Ivanti EPMM"], []),
    ("Palo Alto Networks", ["PAN-OS", "GlobalProtect"], ["Unit 42"]),
    ("Citrix", ["NetScaler"], []),
    ("VMware", ["ESXi", "vCenter", "vSphere"], []),
    ("SonicWall", [], []),
    ("Juniper", ["Junos"], []),
    ("F5", ["BIG-IP"], []),
    ("Check Point", [], ["Check Point Research"]),
    ("Zyxel", [], []),
    ("Atlassian", ["Confluence", "Jira"], []),
    ("SAP", ["NetWeaver"], []),
    ("Oracle", ["Oracle E-Business Suite", "WebLogic"], []),
    ("Veeam", [], []),
    ("MOVEit", ["Progress Software"], []),
    ("GitLab", [], []),
    ("Jenkins", [], []),
    ("WordPress", [], []),
    ("Salesforce", [], []),
    ("Okta", [], []),
    ("CrowdStrike", ["Falcon sensor"], ["CrowdStrike"]),
    ("Adobe", ["Acrobat", "ColdFusion"], []),
    ("Mozilla Firefox", ["Firefox"], []),
    ("QNAP", [], []),
    ("SolarWinds", [], []),
    ("ConnectWise", ["ScreenConnect"], []),
    ("SimpleHelp", [], []),
    ("Commvault", [], []),
]

# Names that are everyday words: only their aliases ("Play ransomware") match.
AMBIGUOUS = {"Play", "Medusa", "Royal", "Conti", "Fog", "Lynx", "Cactus", "Everest", "Embargo", "Nitrogen", "Interlock", "Warlock",
             "Tick", "i-Soon"}

TYPE_LABELS = {"actor": "Threat actors", "malware": "Malware & tools", "ransomware": "Ransomware groups", "product": "Vendors & products"}


def slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def _norm(s: str) -> str:
    return re.sub(r"[\s\-]+", " ", s.lower()).strip()


def build() -> list[Entity]:
    out: list[Entity] = []
    for name, aliases, origin, mitre in ACTORS:
        clean = [a.removeprefix("=") for a in aliases]
        exact = frozenset(a[1:] for a in aliases if a.startswith("="))
        out.append(Entity(slug(name), name, "actor", clean, origin, mitre, match_name=name not in AMBIGUOUS, exact_case=exact))
    for name, aliases in MALWARE:
        out.append(Entity(slug(name), name, "malware", aliases))
    for name, aliases, rl in RANSOMWARE:
        out.append(Entity(slug(name), name, "ransomware", aliases, "crime", "", rl, match_name=name not in AMBIGUOUS))
    for name, aliases, skip in PRODUCTS:
        out.append(Entity(slug(name), name, "product", aliases, skip_sources=skip))
    return out


_CAPS_AFTER = re.compile(r"[ \t]+[A-Z][A-Z0-9&.\-]+\b")
_CAPS_BEFORE = re.compile(r"\b[A-Z][A-Z0-9&.\-]+[ \t]+$")


class EntityMatcher:
    """One regex over every alias; maps each hit back to its entity."""

    def __init__(self, entities: list[Entity]):
        self.entities = {e.id: e for e in entities}
        self.exact: dict[str, str] = {}
        self.prefixes: list[tuple[str, str]] = []
        self.case: dict[str, set[str]] = {}  # normalized term -> the exact spellings that count
        parts = []
        for e in entities:
            for t in e.terms:
                rx = term_to_regex(t)
                if not rx:
                    continue
                parts.append(rx)
                if t.endswith("*"):
                    self.prefixes.append((_norm(t.rstrip("*")), e.id))
                else:
                    self.exact[_norm(t)] = e.id
                if t in e.exact_case:
                    self.case.setdefault(_norm(t), set()).add(t)
        parts.sort(key=len, reverse=True)  # longest alternatives first
        # one shared word-start check instead of one per alias (same matches, much faster)
        ws = r"(?<![\w])"
        plain = [p[len(ws):] for p in parts if p.startswith(ws)]
        other = [p for p in parts if not p.startswith(ws)]
        alts = ([f"{ws}(?:{'|'.join(plain)})"] if plain else []) + [f"(?:{p})" for p in other]
        self.pattern = re.compile("|".join(alts), re.IGNORECASE)

    def find(self, text: str, source: str = "") -> set[str]:
        return {eid for eid, _ in self.matches(text, source)}

    def matches(self, text: str, source: str = ""):
        """Yield accepted catalog IDs with their original text matches."""
        src = source.lower()
        for m in self.pattern.finditer(text):
            key = _norm(m.group(0))
            spellings = self.case.get(key)
            if spellings:
                if m.group(0) not in spellings:
                    continue  # "zinc" / "Iridium" in ordinary text, not ZINC / IRIDIUM the actor
                if m.group(0).isupper() and (_CAPS_AFTER.match(text, m.end()) or _CAPS_BEFORE.search(text, 0, m.start())):
                    continue  # part of an all-caps company name: "MERCURY DRUG CORP", "CURIUM PHARMA"
            eid = self.exact.get(key)
            if eid is None:
                eid = next((i for p, i in self.prefixes if key.startswith(p)), None)
            if eid is None:
                continue
            e = self.entities[eid]
            if e.skip_sources and any(s.lower() in src for s in e.skip_sources):
                continue
            yield eid, m


ENTITIES = build()
MATCHER = EntityMatcher(ENTITIES)
BY_ID = {e.id: e for e in ENTITIES}


def rl_group_to_entity() -> dict[str, str]:
    """ransomware.live group name (lowercase) -> entity id."""
    return {g.lower(): e.id for e in ENTITIES for g in e.rl_groups}
