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
