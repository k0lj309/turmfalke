// Lookup links per indicator type, and the tool directory.
// {v} = the value, {e} = URL-encoded value. Edit freely.

export const LOOKUPS = {
  ipv4: [
    ["VirusTotal", "https://www.virustotal.com/gui/ip-address/{v}"],
    ["AbuseIPDB", "https://www.abuseipdb.com/check/{v}"],
    ["GreyNoise", "https://viz.greynoise.io/ip/{v}"],
    ["Shodan", "https://www.shodan.io/host/{v}"],
    ["Censys", "https://search.censys.io/hosts/{v}"],
    ["urlscan", "https://urlscan.io/search/#ip:%22{v}%22"],
    ["ThreatFox", "https://threatfox.abuse.ch/browse.php?search=ioc%3A{v}"],
    ["OTX", "https://otx.alienvault.com/indicator/ip/{v}"],
    ["IPinfo", "https://ipinfo.io/{v}"],
    ["Spur", "https://spur.us/context/{v}"],
    ["Pulsedive", "https://pulsedive.com/indicator/?ioc={e}"],
  ],
  ipv6: [
    ["VirusTotal", "https://www.virustotal.com/gui/ip-address/{v}"],
    ["AbuseIPDB", "https://www.abuseipdb.com/check/{v}"],
    ["Shodan", "https://www.shodan.io/host/{v}"],
    ["IPinfo", "https://ipinfo.io/{v}"],
  ],
  domain: [
    ["VirusTotal", "https://www.virustotal.com/gui/domain/{v}"],
    ["urlscan", "https://urlscan.io/search/#domain:{v}"],
    ["crt.sh", "https://crt.sh/?q={e}"],
    ["URLhaus", "https://urlhaus.abuse.ch/browse.php?search={e}"],
    ["ThreatFox", "https://threatfox.abuse.ch/browse.php?search=ioc%3A{v}"],
    ["OTX", "https://otx.alienvault.com/indicator/domain/{v}"],
    ["SecurityTrails", "https://securitytrails.com/domain/{v}/dns"],
    ["Shodan", "https://www.shodan.io/search?query=hostname%3A{e}"],
    ["Whois", "https://who.is/whois/{v}"],
    ["DNS (Google)", "https://dns.google/query?name={e}"],
    ["Pulsedive", "https://pulsedive.com/indicator/?ioc={e}"],
  ],
  url: [
    ["VirusTotal", "https://www.virustotal.com/gui/search/{e}"],
    ["urlscan (scan)", "https://urlscan.io/#{e}"],
    ["URLhaus", "https://urlhaus.abuse.ch/browse.php?search={e}"],
    ["Google Safe Browsing", "https://transparencyreport.google.com/safe-browsing/search?url={e}"],
    ["Wayback", "https://web.archive.org/web/*/{v}"],
  ],
  md5: [
    ["VirusTotal", "https://www.virustotal.com/gui/file/{v}"],
    ["MalwareBazaar", "https://bazaar.abuse.ch/browse.php?search=md5%3A{v}"],
    ["Hybrid Analysis", "https://www.hybrid-analysis.com/search?query={v}"],
    ["Triage", "https://tria.ge/s?q={v}"],
    ["OTX", "https://otx.alienvault.com/indicator/file/{v}"],
  ],
  sha1: [
    ["VirusTotal", "https://www.virustotal.com/gui/file/{v}"],
    ["MalwareBazaar", "https://bazaar.abuse.ch/browse.php?search=sha1%3A{v}"],
    ["Hybrid Analysis", "https://www.hybrid-analysis.com/search?query={v}"],
    ["Triage", "https://tria.ge/s?q={v}"],
    ["OTX", "https://otx.alienvault.com/indicator/file/{v}"],
  ],
  sha256: [
    ["VirusTotal", "https://www.virustotal.com/gui/file/{v}"],
    ["MalwareBazaar", "https://bazaar.abuse.ch/sample/{v}/"],
    ["Hybrid Analysis", "https://www.hybrid-analysis.com/sample/{v}"],
    ["Triage", "https://tria.ge/s?q={v}"],
    ["ThreatFox", "https://threatfox.abuse.ch/browse.php?search=ioc%3A{v}"],
    ["OTX", "https://otx.alienvault.com/indicator/file/{v}"],
    ["ANY.RUN", "https://app.any.run/submissions/#filehash:{v}"],
  ],
  cve: [
    ["NVD", "https://nvd.nist.gov/vuln/detail/{v}"],
    ["CVE.org", "https://www.cve.org/CVERecord?id={v}"],
    ["CISA KEV", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={v}"],
    ["GitHub Advisories", "https://github.com/advisories?query={v}"],
    ["PoC on GitHub", "https://github.com/search?q={v}&type=repositories"],
    ["Vulners", "https://vulners.com/cve/{v}"],
    ["CVEdetails", "https://www.cvedetails.com/cve/{v}/"],
  ],
  attack: [
    ["MITRE ATT&CK", "https://attack.mitre.org/techniques/{path}/"],
    ["Atomic tests", "https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/{v}/{v}.md"],
  ],
  asn: [
    ["bgp.he.net", "https://bgp.he.net/{v}"],
    ["IPinfo", "https://ipinfo.io/{v}"],
    ["Shodan", "https://www.shodan.io/search?query=asn%3A{v}"],
  ],
  email: [
    ["Have I Been Pwned", "https://haveibeenpwned.com/account/{e}"],
    ["Hunter (domain)", "https://hunter.io/search/{domain}"],
  ],
};

export const TYPE_LABELS = {
  cve: "CVEs", ipv4: "IPv4", ipv6: "IPv6", domain: "Domains", url: "URLs",
  sha256: "SHA-256", sha1: "SHA-1", md5: "MD5", attack: "ATT&CK techniques",
  asn: "ASNs", email: "Emails",
};

// Set from the Admin page settings: hidden services and the user's own lookups.
export const lookupConfig = { disabled: new Set(), custom: [] };

function fill(tpl, type, value) {
  const path = type === "attack" ? value.replace(".", "/") : "";
  const domain = type === "email" ? value.split("@")[1] : "";
  return tpl.replaceAll("{v}", value).replaceAll("{e}", encodeURIComponent(value))
    .replaceAll("{path}", path).replaceAll("{domain}", domain);
}

export function lookupLinks(type, value) {
  const builtin = (LOOKUPS[type] || []).filter(([name]) => !lookupConfig.disabled.has(name));
  const custom = lookupConfig.custom.filter((c) => c.types.includes(type)).map((c) => [c.name, c.url]);
  return [...custom, ...builtin].map(([name, tpl]) => [name, fill(tpl, type, value)]);
}

// All built-in services with the indicator types they support (for the Admin page).
export function builtinServices() {
  const map = new Map();
  for (const [type, defs] of Object.entries(LOOKUPS)) {
    for (const [name] of defs) {
      if (!map.has(name)) map.set(name, []);
      map.get(name).push(type);
    }
  }
  return [...map.entries()].map(([name, types]) => ({ name, types })).sort((a, b) => a.name.localeCompare(b.name));
}

// cost: free | freemium | paid
export const TOOLS = [
  // Enrichment & reputation
  { c: "Enrichment", n: "VirusTotal", u: "https://www.virustotal.com", d: "Files, URLs, domains, IPs: AV verdicts, relations graph, passive DNS.", cost: "freemium" },
  { c: "Enrichment", n: "AbuseIPDB", u: "https://www.abuseipdb.com", d: "Crowd-sourced IP abuse reports and confidence score.", cost: "freemium" },
  { c: "Enrichment", n: "GreyNoise", u: "https://viz.greynoise.io", d: "Is this IP mass-scanning the internet (noise) or targeted?", cost: "freemium" },
  { c: "Enrichment", n: "AlienVault OTX", u: "https://otx.alienvault.com", d: "Community pulses with IOCs, linked to reports.", cost: "free" },
  { c: "Enrichment", n: "Pulsedive", u: "https://pulsedive.com", d: "IOC enrichment, risk scoring and threat pages.", cost: "freemium" },
  { c: "Enrichment", n: "Spur", u: "https://spur.us", d: "VPN, proxy and residential-proxy detection for IPs.", cost: "freemium" },
  { c: "Enrichment", n: "IPinfo", u: "https://ipinfo.io", d: "IP geolocation, ASN, hosting/company info.", cost: "freemium" },
  // abuse.ch
  { c: "Malware & IOCs", n: "MalwareBazaar", u: "https://bazaar.abuse.ch", d: "Malware sample sharing with tags and YARA hits.", cost: "free" },
  { c: "Malware & IOCs", n: "ThreatFox", u: "https://threatfox.abuse.ch", d: "IOCs (C2s, payload URLs) tagged by malware family.", cost: "free" },
  { c: "Malware & IOCs", n: "URLhaus", u: "https://urlhaus.abuse.ch", d: "Malware distribution URLs.", cost: "free" },
  { c: "Malware & IOCs", n: "Feodo Tracker", u: "https://feodotracker.abuse.ch", d: "Botnet C2 servers (Dridex, Emotet, QakBot heritage).", cost: "free" },
  { c: "Malware & IOCs", n: "Malpedia", u: "https://malpedia.caad.fkie.fraunhofer.de", d: "Malware family encyclopedia with references and YARA.", cost: "free" },
  { c: "Malware & IOCs", n: "Hybrid Analysis", u: "https://www.hybrid-analysis.com", d: "Free sandbox with public reports.", cost: "freemium" },
  { c: "Malware & IOCs", n: "Triage", u: "https://tria.ge", d: "Fast sandbox with malware config extraction.", cost: "freemium" },
  { c: "Malware & IOCs", n: "ANY.RUN", u: "https://app.any.run", d: "Interactive sandbox, public submissions searchable.", cost: "freemium" },
  { c: "Malware & IOCs", n: "UnpacMe", u: "https://www.unpac.me", d: "Automated malware unpacking.", cost: "freemium" },
  // Infrastructure
  { c: "Infrastructure", n: "Shodan", u: "https://www.shodan.io", d: "Internet-wide scan data: ports, banners, certs.", cost: "freemium" },
  { c: "Infrastructure", n: "Censys", u: "https://search.censys.io", d: "Hosts and certificates; great for pivoting on certs.", cost: "freemium" },
  { c: "Infrastructure", n: "FOFA", u: "https://en.fofa.info", d: "Scan engine strong on Asia-hosted infrastructure.", cost: "freemium" },
  { c: "Infrastructure", n: "crt.sh", u: "https://crt.sh", d: "Certificate transparency search: find new subdomains/lookalikes.", cost: "free" },
  { c: "Infrastructure", n: "SecurityTrails", u: "https://securitytrails.com", d: "Historical DNS and WHOIS.", cost: "freemium" },
  { c: "Infrastructure", n: "Validin", u: "https://app.validin.com", d: "Passive DNS, host responses and pivoting.", cost: "freemium" },
  { c: "Infrastructure", n: "DNSDumpster", u: "https://dnsdumpster.com", d: "Quick DNS recon and subdomain map.", cost: "free" },
  { c: "Infrastructure", n: "bgp.he.net", u: "https://bgp.he.net", d: "ASNs, prefixes, peering.", cost: "free" },
  // Phishing & brand
  { c: "Phishing & brand", n: "urlscan.io", u: "https://urlscan.io", d: "Scan a URL safely: screenshot, requests, verdicts. Searchable history.", cost: "freemium" },
  { c: "Phishing & brand", n: "dnstwist (web)", u: "https://dnstwist.it", d: "Generate and resolve typosquat/lookalike domains.", cost: "free" },
  { c: "Phishing & brand", n: "PhishTank", u: "https://phishtank.org", d: "Community phishing URL database.", cost: "free" },
  { c: "Phishing & brand", n: "OpenPhish", u: "https://openphish.com", d: "Phishing URL feed.", cost: "freemium" },
  { c: "Phishing & brand", n: "MXToolbox", u: "https://mxtoolbox.com/SuperTool.aspx", d: "MX, SPF, DMARC, blacklist checks; email header analyzer.", cost: "free" },
  { c: "Phishing & brand", n: "Google Safe Browsing", u: "https://transparencyreport.google.com/safe-browsing/search", d: "Is a site flagged by Google?", cost: "free" },
  // Vulnerabilities
  { c: "Vulnerabilities", n: "CISA KEV", u: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", d: "CVEs confirmed exploited in the wild.", cost: "free" },
  { c: "Vulnerabilities", n: "EPSS", u: "https://www.first.org/epss/", d: "Probability a CVE gets exploited in the next 30 days.", cost: "free" },
  { c: "Vulnerabilities", n: "NVD", u: "https://nvd.nist.gov/vuln/search", d: "CVE details, CVSS, CPEs.", cost: "free" },
  { c: "Vulnerabilities", n: "CVEdetails", u: "https://www.cvedetails.com", d: "CVE browsing by vendor/product.", cost: "freemium" },
  { c: "Vulnerabilities", n: "Vulners", u: "https://vulners.com", d: "Vulnerability search incl. exploits and bulletins.", cost: "freemium" },
  { c: "Vulnerabilities", n: "CERT-Bund WID", u: "https://wid.cert-bund.de/portal/wid/kurzinformationen", d: "German CERT advisories (in German).", cost: "free" },
  // Actors & frameworks
  { c: "Actors & frameworks", n: "MITRE ATT&CK", u: "https://attack.mitre.org", d: "Tactics, techniques, groups, software.", cost: "free" },
  { c: "Actors & frameworks", n: "ATT&CK Navigator", u: "https://mitre-attack.github.io/attack-navigator/", d: "Build and compare technique heatmaps.", cost: "free" },
  { c: "Actors & frameworks", n: "ETDA Threat Group Cards", u: "https://apt.etda.or.th/cgi-bin/aptgroups.cgi", d: "Actor aliases across vendors, with operations.", cost: "free" },
  { c: "Actors & frameworks", n: "MISP Galaxy", u: "https://www.misp-galaxy.org", d: "Actor, malware and tool clusters with synonyms.", cost: "free" },
  { c: "Actors & frameworks", n: "APTnotes", u: "https://github.com/aptnotes/data", d: "Archive of public APT reports.", cost: "free" },
  { c: "Actors & frameworks", n: "ransomware.live", u: "https://www.ransomware.live", d: "Ransomware leak-site victims, groups, stats.", cost: "free" },
  { c: "Actors & frameworks", n: "Ransomlook", u: "https://www.ransomlook.io", d: "Leak-site monitoring and group profiles.", cost: "free" },
  // Analysis utilities
  { c: "Utilities", n: "CyberChef", u: "https://gchq.github.io/CyberChef/", d: "Decode, deobfuscate, convert anything.", cost: "free" },
  { c: "Utilities", n: "Sigma rules", u: "https://github.com/SigmaHQ/sigma", d: "Generic detection rules; convert to your SIEM.", cost: "free" },
  { c: "Utilities", n: "Uncoder", u: "https://uncoder.io", d: "Translate Sigma/queries between SIEM languages.", cost: "freemium" },
  { c: "Utilities", n: "YARA docs", u: "https://yara.readthedocs.io", d: "Rule writing reference.", cost: "free" },
  { c: "Utilities", n: "Epoch Converter", u: "https://www.epochconverter.com", d: "Timestamp conversion.", cost: "free" },
  { c: "Utilities", n: "Wayback Machine", u: "https://web.archive.org", d: "See past versions of a site (or archive one before it vanishes).", cost: "free" },
  { c: "Utilities", n: "archive.today", u: "https://archive.ph", d: "Snapshot a page as evidence.", cost: "free" },
  // Platforms to grow into
  { c: "Platforms", n: "MISP", u: "https://www.misp-project.org", d: "Self-hosted IOC/intel sharing platform.", cost: "free" },
  { c: "Platforms", n: "OpenCTI", u: "https://filigran.io/solutions/open-cti/", d: "Knowledge graph for actors, campaigns, IOCs (STIX 2.1).", cost: "free" },
  { c: "Platforms", n: "Obsidian", u: "https://obsidian.md", d: "Local notes with links: good personal actor/campaign wiki.", cost: "free" },
  // OPSEC
  { c: "OPSEC", n: "Hunchly", u: "https://www.hunch.ly", d: "Auto-captures every page you visit during an investigation.", cost: "paid" },
  { c: "OPSEC", n: "Browserling", u: "https://www.browserling.com", d: "Open suspicious links in a remote browser.", cost: "freemium" },
];
