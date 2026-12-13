#!/usr/bin/env python3
"""Generate offline replay fixtures (mock provider recordings).
Bodies are synthetic but shape-faithful to each provider's baseline parser."""
import json, pathlib, sys
OUT = pathlib.Path(__file__).parent / "fixtures"
# Fixtures are frozen (fixture-freeze gate): regenerating overwrites
# them in place. Refuse unless --force is explicit, so a stray run
# cannot silently rewrite the frozen baseline.
if "--force" not in sys.argv[1:] and any(OUT.glob("*.json")):
    sys.exit("fixtures already exist and are frozen; pass --force to regenerate")

def routes_v4(ip="8.8.8.8"):
    return [
        {"match": "scamalytics.com", "body": "<html><body>Fraud Score: 12</body></html>"},
        {"match": "stopforumspam", "body": {"success": 1, "ip": {"appears": 0, "frequency": 0, "confidence": 0.0, "lastseen": ""}}},
        {"match": "urlscan.io", "body": {"total": 0, "results": []}},
        {"match": "prefix-overview", "body": {"data": {"asns": [{"asn": 15169}], "announced": True}}},
        {"match": "routing-history", "body": {"data": {"by_origin": [{"prefixes": [{"timelines": [{"starttime": "2010-01-01T00:00:00", "full_peers_seeing": 42}]}]}]}}},
        {"match": "ipwho.is", "body": {"success": True, "ip": ip, "country": "United States", "country_code": "US", "region": "California", "city": "Mountain View", "latitude": 37.386, "longitude": -122.0838, "timezone": {"id": "America/Los_Angeles"}, "connection": {"asn": 15169, "isp": "Google LLC", "org": "Google LLC"}, "security": {"proxy": False, "hosting": True, "vpn": False, "tor": False}}},
        {"match": "ipinfo.io", "body": {"ip": ip, "org": "AS15169 Google LLC", "country": "US", "region": "California", "city": "Mountain View"}},
        {"match": "isc.sans.edu", "body": {"ip": {"count": 3, "maxdate": "2026-01-01"}}},
        {"match": "greynoise", "body": {"ip": ip, "noise": False, "riot": True, "classification": "benign"}},
        {"match": "proxycheck.io", "body": {"status": "ok", ip: {"detections": {"proxy": False, "vpn": False, "tor": False, "hosting": True, "scraper": False, "compromised": False, "anonymous": False, "risk": 10, "confidence": 90}, "network": {"type": "Hosting", "asn": "AS15169", "provider": "Google LLC", "range": "8.8.8.0/24"}, "location": {"city_name": "Mountain View", "country_code": "US"}, "detection_history": None, "attack_history": None}}},
        {"match": "api.db-ip.com", "body": {"countryName": "United States", "countryCode": "US", "stateProv": "California", "city": "Mountain View"}},
        {"match": "freeipapi.com", "body": {"countryName": "United States", "countryCode": "US", "cityName": "Mountain View", "asn": "AS15169", "isProxy": False}},
        {"match": "internetdb.shodan.io", "body": {"ports": [53, 443], "vulns": [], "tags": [], "hostnames": ["dns.google"], "cpes": []}},
        {"match": "feodotracker", "body": [{"ip_address": "1.2.3.4"}]},
        {"match": "emergingthreats", "body": "# comment\n1.2.3.5\n"},
        {"match": "torbulkexitlist", "body": "1.2.3.6\n"},
        {"match": "ipwhois.app", "body": {"success": True, "isp": "Google LLC", "org": "Google LLC", "asn": "AS15169", "country": "United States", "country_code": "US", "region": "California", "city": "Mountain View", "latitude": 37.386, "longitude": -122.0838, "timezone": "America/Los_Angeles"}},
        {"match": "api.ipapi.is", "body": {"location": {"country": "United States", "country_code": "US"}, "region": "California", "city": "Mountain View", "lat": 37.386, "lon": -122.0838, "timezone": "America/Los_Angeles", "asn": {"asn": 15169, "org": "Google LLC"}, "company": {"name": "Google LLC"}}},
        {"match": "ip.guide", "body": {"network": {"cidr": "8.8.8.0/24", "autonomous_system": {"asn": 15169, "organization": "Google LLC", "name": "GOOGLE"}}, "location": {"country": "United States", "city": "Mountain View", "latitude": 37.386, "longitude": -122.0838, "timezone": "America/Los_Angeles"}}},
        {"match": "geojs", "body": {"country": "United States", "country_code": "US", "region": "California", "city": "Mountain View", "latitude": "37.386", "longitude": "-122.0838", "timezone": "America/Los_Angeles", "asn": 15169, "organization_name": "Google LLC", "organization": "AS15169 Google LLC"}},
        {"match": "spamhaus.org/drop/drop.txt", "body": "; comment\n1.2.3.0/24 ; SBL123\n"},
        {"match": "iplocate.io", "body": {"country": "United States", "country_code": "US", "subdivision": "California", "city": "Mountain View", "latitude": 37.386, "longitude": -122.0838, "time_zone": "America/Los_Angeles", "asn": {"asn": "AS15169", "type": "hosting", "name": "Google LLC", "route": "8.8.8.0/24"}, "privacy": {"is_proxy": False, "is_vpn": False, "is_tor": False, "is_hosting": True, "is_abuser": False, "is_icloud_relay": False}, "hosting": {"provider": "Google", "network": "8.8.8.0/24"}, "is_anycast": True, "is_satellite": False}},
        {"match": "ipquery.io", "body": {"location": {"country": "United States", "country_code": "US", "state": "California", "city": "Mountain View", "latitude": 37.386, "longitude": -122.0838, "timezone": "America/Los_Angeles"}, "isp": {"asn": "AS15169", "isp": "Google LLC", "org": "Google LLC"}, "risk": {"is_proxy": False, "is_vpn": False, "is_tor": False, "is_datacenter": True, "is_mobile": False, "risk_score": 5}}},
        {"match": "ipapi.co", "body": {"country_name": "United States", "country_code": "US", "region": "California", "city": "Mountain View", "latitude": 37.386, "longitude": -122.0838, "timezone": "America/Los_Angeles", "asn": "AS15169", "org": "Google LLC"}},
        {"match": "api.2ip.io", "body": {"country": "United States", "code": "US", "region": "California", "city": "Mountain View", "lat": 37.386, "lon": -122.0838, "timezone": "America/Los_Angeles", "asn": {"id": 15169, "name": "Google LLC", "hosting": True}}},
        {"match": "otx.alienvault", "body": {"reputation": 0, "pulse_info": {"count": 0}, "country_name": "United States", "city": "Mountain View", "asn": "AS15169", "validation": [{"message": "provider=Google"}]}},
        {"match": "blocklist.de", "body": "attacks: 0<br>reports: 0"},
        {"match": "rdap.arin.net", "body": {"name": "GOOGLE", "country": "US", "startAddress": "8.8.8.0", "endAddress": "8.8.8.255", "cidr0_cidrs": [{"v4prefix": "8.8.8.0", "length": 24}], "entities": [{"roles": ["registrant"], "handle": "GOOGLE"}]}},
        {"match": "ipsum.txt", "body": "# ipsum\n1.2.3.7\t3\n"},
        {"match": "lists_vpn", "body": "1.2.3.0/24\n"},
        {"match": "hackertarget.com/geoip", "body": "Country: United States\nState: California\nCity: Mountain View\nLatitude: 37.386\nLongitude: -122.0838\n"},
        {"match": "hackertarget.com/aslookup", "body": '"8.8.8.8","AS15169","8.8.8.0/24","Google LLC"\n'},
        {"match": "country.is", "body": {"country": "US"}},
        {"match": "nominatim", "body": {"address": {"country": "United States", "country_code": "us"}}},
    ]

def write(name, ip, routes, ptr):
    doc = {"case": name, "ip": ip, "routes": routes, "ptr": ptr}
    (OUT / f"{name}.json").write_text(json.dumps(doc, ensure_ascii=False, indent=1), encoding="utf-8")
    print(name, len(routes), "routes")

write("v4-full", "8.8.8.8", routes_v4(), {"ok": True, "ptr": "dns.google", "fcrdns": True})

# v6: same shapes, ip substituted where keyed; threat v6 variants
ip6 = "2606:4700:4700::1111"
r6 = routes_v4(ip6)
for r in r6:
    if r["match"] == "spamhaus.org/drop/drop.txt":
        r["match"] = "dropv6.txt"; r["body"] = "2001:db8::/32 ; SBL1\n"
    if r["match"] == "lists_vpn":
        r["body"] = "2001:db8::/32\n"
    if r["match"] == "rdap.arin.net":
        r["body"] = {"name": "CLOUDFLARENET", "country": "US", "startAddress": "2606:4700:4700::", "endAddress": "2606:4700:4700:ffff:ffff:ffff:ffff:ffff", "cidr0_cidrs": [{"v6prefix": "2606:4700:4700::", "length": 48}], "entities": [{"roles": ["registrant"], "handle": "CLOUDFLARENET"}]}
write("v6-full", ip6, r6, {"ok": True, "ptr": "one.one.one.one", "fcrdns": True})

# partial: failures mixed
rp = routes_v4()
fail = {
    "scamalytics.com": (403, "blocked"), "greynoise": (404, "not found"),
    "internetdb.shodan.io": (404, "not found"), "proxycheck.io": (429, "rate limited"),
    "ipapi.co": (429, "rate limited"), "otx.alienvault": (500, "server error"),
    "feodotracker": (503, "down"), "urlscan.io": (200, {"message": "bad query"}),
    "ipwhois.app": (200, {"success": False}), "country.is": (200, {"country": ""}),
}
for r in rp:
    if r["match"] in fail:
        st, body = fail[r["match"]]
        r["status"] = st; r["body"] = body
write("v4-partial", "8.8.8.8", rp, {"ok": True, "ptr": None, "fcrdns": False})

# all-fail
rf = [{"match": r["match"], "status": 500, "body": "server error"} for r in routes_v4()]
write("v4-allfail", "8.8.8.8", rf, {"ok": False, "err": "PTR query timeout"})


# --- 46 programmatic variants -> 50 passive scenarios total ---
import copy
base_routes = routes_v4()
matches = [r["match"] for r in base_routes]
for i in range(46):
    routes = copy.deepcopy(base_routes)
    mode = i % 5
    # rotate a window of 3 routes to fail / malform / tweak
    for j in range(3):
        r = routes[(i * 3 + j) % len(routes)]
        if mode == 0:
            r["status"] = [403, 404, 429, 500, 503][(i + j) % 5]
            r["body"] = "error"
        elif mode == 1:
            r["body"] = {"unexpected": True}
        elif mode == 2:
            r["body"] = "not json at all"
        elif mode == 3:
            if isinstance(r["body"], dict):
                r["body"] = {k: None for k in r["body"]}
        else:
            r["status"] = 200
            if r["match"] == "blocklist.de":
                r["body"] = f"attacks: {i}<br>reports: {j}"
            elif r["match"] == "scamalytics.com":
                r["body"] = f"<html><body>Fraud Score: {i}</body></html>"
    ptr = [
        {"ok": True, "ptr": "dns.google", "fcrdns": True},
        {"ok": True, "ptr": None, "fcrdns": False},
        {"ok": False, "err": "PTR query timeout"},
        {"ok": True, "ptr": "host.example.invalid", "fcrdns": False},
    ][i % 4]
    write(f"v4-var{i+1:02d}", "8.8.8.8", routes, ptr)

# --- v6 supplement scenarios (Neon round 3): partial/allfail/variants ---
import copy as _copy
for _name, _mode in [("v6-partial", 0), ("v6-allfail", 1), ("v6-var01", 2), ("v6-var02", 3), ("v6-var03", 4)]:
    _routes = _copy.deepcopy(r6)
    if _mode == 1:
        _routes = [{"match": r["match"], "status": 500, "body": "server error"} for r in _routes]
        write(_name, ip6, _routes, {"ok": False, "err": "PTR query timeout"})
    elif _mode == 0:
        for r in _routes:
            if r["match"] in fail:
                st, body = fail[r["match"]]
                r["status"] = st; r["body"] = body
        write(_name, ip6, _routes, {"ok": True, "ptr": None, "fcrdns": False})
    else:
        for j in range(3):
            r = _routes[(_mode * 3 + j) % len(_routes)]
            if _mode == 2:
                r["body"] = {"unexpected": True}
            elif _mode == 3:
                r["body"] = "not json at all"
            elif isinstance(r["body"], dict):
                r["body"] = {k: None for k in r["body"]}
        write(_name, ip6, _routes, {"ok": True, "ptr": "one.one.one.one", "fcrdns": True})
