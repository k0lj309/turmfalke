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

    @property
    def terms(self) -> list[str]:
        return [self.name, *self.aliases] if self.match_name else list(self.aliases)


# (name, aliases, origin, mitre)
ACTORS = [
    ("APT28", ["Fancy Bear", "Sofacy", "Forest Blizzard", "STRONTIUM", "Sednit", "Pawn Storm"], "RU", "G0007"),
    ("APT29", ["Cozy Bear", "Midnight Blizzard", "NOBELIUM", "The Dukes", "UNC2452"], "RU", "G0016"),
    ("Sandworm", ["Sandworm Team", "Seashell Blizzard", "Voodoo Bear", "APT44", "IRIDIUM"], "RU", "G0034"),
    ("Turla", ["Venomous Bear", "Secret Blizzard", "KRYPTON"], "RU", "G0010"),
    ("Gamaredon", ["Primitive Bear", "Aqua Blizzard", "Shuckworm", "UAC-0010"], "RU", "G0047"),
    ("Star Blizzard", ["COLDRIVER", "Callisto Group", "SEABORGIUM"], "RU", "G1033"),
    ("Ember Bear", ["Cadet Blizzard", "DEV-0586"], "RU", "G1003"),
    ("Void Blizzard", ["Laundry Bear"], "RU", ""),
    ("APT41", ["Wicked Panda", "Brass Typhoon", "BARIUM", "Winnti Group"], "CN", "G0096"),
    ("Volt Typhoon", ["Vanguard Panda", "BRONZE SILHOUETTE", "Insidious Taurus"], "CN", "G1017"),
    ("Salt Typhoon", ["GhostEmperor", "Earth Estries", "FamousSparrow"], "CN", ""),
    ("Flax Typhoon", ["Ethereal Panda"], "CN", ""),
    ("Silk Typhoon", ["HAFNIUM"], "CN", "G0125"),
    ("Mustang Panda", ["TA416", "RedDelta", "BRONZE PRESIDENT", "Earth Preta", "Twill Typhoon"], "CN", "G0129"),
    ("Evasive Panda", ["StormBamboo", "Storm Bamboo", "DaggerFly", "BRONZE HIGHLAND"], "CN", ""),
    ("APT40", ["Leviathan", "Gingham Typhoon", "TEMP.Periscope", "Kryptonite Panda"], "CN", "G0065"),
    ("APT10", ["menuPass", "Stone Panda", "Cicada"], "CN", "G0045"),
    ("APT31", ["Zirconium", "Judgment Panda", "Violet Typhoon"], "CN", ""),
    ("Ke3chang", ["APT15", "Vixen Panda", "Nylon Typhoon"], "CN", "G0004"),
    ("UNC3886", [], "CN", ""),
    ("UNC5221", [], "CN", ""),
    ("Storm-0558", [], "CN", ""),
    ("Lazarus Group", ["Lazarus", "HIDDEN COBRA", "Diamond Sleet", "Labyrinth Chollima"], "KP", "G0032"),
    ("APT38", ["BlueNoroff", "Sapphire Sleet", "Stardust Chollima"], "KP", "G0082"),
    ("Kimsuky", ["Velvet Chollima", "Emerald Sleet", "THALLIUM", "APT43"], "KP", "G0094"),
    ("APT37", ["ScarCruft", "InkySquid", "Ricochet Chollima"], "KP", "G0067"),
    ("Andariel", ["Onyx Sleet", "Silent Chollima", "Stonefly"], "KP", "G0138"),
    ("APT33", ["Peach Sandstorm", "Elfin", "HOLMIUM", "Refined Kitten"], "IR", "G0064"),
    ("OilRig", ["APT34", "Helix Kitten", "Hazel Sandstorm", "EUROPIUM"], "IR", "G0049"),
    ("Charming Kitten", ["APT35", "Mint Sandstorm", "PHOSPHORUS", "Magic Hound", "TA453", "APT42"], "IR", "G0059"),
    ("MuddyWater", ["Mango Sandstorm", "Static Kitten", "Seedworm", "TEMP.Zagros"], "IR", "G0069"),
    ("CyberAv3ngers", [], "IR", ""),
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

# Group names that are everyday words: only their aliases ("Play ransomware") match.
AMBIGUOUS = {"Play", "Medusa", "Royal", "Conti", "Fog", "Lynx", "Cactus", "Everest", "Embargo", "Nitrogen", "Interlock", "Warlock"}

TYPE_LABELS = {"actor": "Threat actors", "malware": "Malware & tools", "ransomware": "Ransomware groups", "product": "Vendors & products"}


def slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def _norm(s: str) -> str:
    return re.sub(r"[\s\-]+", " ", s.lower()).strip()


def build() -> list[Entity]:
    out: list[Entity] = []
    for name, aliases, origin, mitre in ACTORS:
        out.append(Entity(slug(name), name, "actor", aliases, origin, mitre))
    for name, aliases in MALWARE:
        out.append(Entity(slug(name), name, "malware", aliases))
    for name, aliases, rl in RANSOMWARE:
        out.append(Entity(slug(name), name, "ransomware", aliases, "crime", "", rl, match_name=name not in AMBIGUOUS))
    for name, aliases, skip in PRODUCTS:
        out.append(Entity(slug(name), name, "product", aliases, skip_sources=skip))
    return out


class EntityMatcher:
    """One regex over every alias; maps each hit back to its entity."""

    def __init__(self, entities: list[Entity]):
        self.entities = {e.id: e for e in entities}
        self.exact: dict[str, str] = {}
        self.prefixes: list[tuple[str, str]] = []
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
        parts.sort(key=len, reverse=True)  # longest alternatives first
        # one shared word-start check instead of one per alias (same matches, much faster)
        ws = r"(?<![\w])"
        plain = [p[len(ws):] for p in parts if p.startswith(ws)]
        other = [p for p in parts if not p.startswith(ws)]
        alts = ([f"{ws}(?:{'|'.join(plain)})"] if plain else []) + [f"(?:{p})" for p in other]
        self.pattern = re.compile("|".join(alts), re.IGNORECASE)

    def find(self, text: str, source: str = "") -> set[str]:
        found: set[str] = set()
        src = source.lower()
        for m in self.pattern.finditer(text):
            key = _norm(m.group(0))
            eid = self.exact.get(key)
            if eid is None:
                eid = next((i for p, i in self.prefixes if key.startswith(p)), None)
            if eid is None:
                continue
            e = self.entities[eid]
            if e.skip_sources and any(s.lower() in src for s in e.skip_sources):
                continue
            found.add(eid)
        return found


ENTITIES = build()
MATCHER = EntityMatcher(ENTITIES)
BY_ID = {e.id: e for e in ENTITIES}


def rl_group_to_entity() -> dict[str, str]:
    """ransomware.live group name (lowercase) -> entity id."""
    return {g.lower(): e.id for e in ENTITIES for g in e.rl_groups}
