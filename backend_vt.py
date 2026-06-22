from fastapi import FastAPI, Query
from fastapi.middleware.cors import CORSMiddleware
import httpx
import ssl
import certifi
import asyncio
import base64
from datetime import datetime
 
app = FastAPI()
 
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)
 
# ── API KEYS ──
VIRUSTOTAL_API_KEY  = "feaa341becafde9059ea920c0839694272997c447556b0cb1417e224588755c1"
VIRUSTOTAL_URL_API  = "https://www.virustotal.com/api/v3/urls"
 
IPQS_API_KEY        = "YrbVfb0Xme9BL4huJrGqXIzH4I4uRnUm"
IPQS_API_URL        = "https://www.ipqualityscore.com/api/json/url/{key}/{url}"
 
 
# ════════════════════════════════════════
# HELPERS
# ════════════════════════════════════════
def format_tls_date(date_str):
    if date_str:
        try:
            return datetime.fromisoformat(date_str.replace("Z", "+00:00")).strftime("%B %d, %Y at %H:%M:%S UTC")
        except:
            return date_str
    return "Unknown"
 
def make_client():
    ssl_context = ssl.create_default_context(cafile=certifi.where())
    transport   = httpx.AsyncHTTPTransport(verify=ssl_context)
    return httpx.AsyncClient(transport=transport, timeout=60.0)


# ════════════════════════════════════════
# SSL ENRICHMENT HELPER
# Grabs real TLS data for a domain and
# returns a dict to merge into scan results
# ════════════════════════════════════════
def _get_ssl_info(hostname: str) -> dict:
    """Synchronous SSL grab — call via run_in_executor or directly."""
    import ssl as ssl_lib
    import socket
    from datetime import timezone

    result = {
        "TLS Issuer": "N/A",
        "TLS Valid From": "N/A",
        "TLS Valid To": "N/A",
        "TLS Grade": "N/A",
        "TLS Days Remaining": None,
        "TLS Expired": False,
        "TLS Self Signed": False,
        "TLS Weak Protocol": False,
        "TLS SAN Domains": [],
        "TLS Risk Flags": [],
    }

    try:
        ctx = ssl_lib.create_default_context()
        conn = ctx.wrap_socket(
            socket.create_connection((hostname, 443), timeout=10),
            server_hostname=hostname,
        )
        cert   = conn.getpeercert()
        proto  = conn.version()
        cipher = conn.cipher()
        conn.close()

        issuer  = dict(x[0] for x in cert.get("issuer",  []))
        subject = dict(x[0] for x in cert.get("subject", []))

        not_before = cert.get("notBefore", "")
        not_after  = cert.get("notAfter",  "")

        result["TLS Issuer"]     = issuer.get("organizationName", issuer.get("commonName", "N/A"))
        result["TLS Valid From"] = not_before
        result["TLS Valid To"]   = not_after

        if not_after:
            exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            now_dt = datetime.now(timezone.utc)
            days   = (exp_dt - now_dt).days
            result["TLS Days Remaining"] = days
            result["TLS Expired"]        = days < 0
            if days < 0:
                result["TLS Risk Flags"].append("🚨 Certificate EXPIRED")
            elif days < 30:
                result["TLS Risk Flags"].append(f"⚠ Expires in {days} days")

        if issuer.get("organizationName") == subject.get("organizationName"):
            result["TLS Self Signed"] = True
            result["TLS Risk Flags"].append("⚠ Self-signed certificate")

        if proto in ["TLSv1", "TLSv1.1", "SSLv3", "SSLv2"]:
            result["TLS Weak Protocol"] = True
            result["TLS Risk Flags"].append(f"🚨 Weak protocol: {proto}")

        san = cert.get("subjectAltName", [])
        result["TLS SAN Domains"] = [v for t, v in san if t == "DNS"]

    except Exception as e:
        result["TLS Risk Flags"].append(f"SSL fetch failed: {str(e)[:80]}")

    return result


# ════════════════════════════════════════
# WHOIS ENRICHMENT HELPER
# ════════════════════════════════════════
async def _get_whois_info(domain: str, client: httpx.AsyncClient) -> dict:
    result = {
        "WHOIS Registrar": "Unknown",
        "WHOIS Created":   "Unknown",
        "WHOIS Expires":   "Unknown",
        "WHOIS Updated":   "Unknown",
        "WHOIS Age Days":  None,
        "WHOIS Nameservers": [],
        "WHOIS Status":    [],
        "WHOIS Risk Flags": [],
    }
    try:
        resp = await client.get(
            f"https://rdap.verisign.com/com/v1/domain/{domain}",
            timeout=10.0,
        )
        if resp.status_code != 200:
            # Try the IANA RDAP bootstrap
            resp = await client.get(
                f"https://rdap.org/domain/{domain}",
                timeout=10.0,
            )
        if resp.status_code != 200:
            return result

        rdap = resp.json()

        for event in rdap.get("events", []):
            action = event.get("eventAction", "")
            date   = event.get("eventDate",   "")
            if "registration" in action:
                result["WHOIS Created"] = date
                try:
                    dt  = datetime.fromisoformat(date.replace("Z", "+00:00"))
                    age = (datetime.now(dt.tzinfo) - dt).days
                    result["WHOIS Age Days"] = age
                    if age < 30:
                        result["WHOIS Risk Flags"].append("⚠ Domain registered < 30 days ago")
                    elif age < 90:
                        result["WHOIS Risk Flags"].append("⚠ Domain < 90 days old")
                except:
                    pass
            elif "expiration" in action:
                result["WHOIS Expires"] = date
            elif "last changed" in action:
                result["WHOIS Updated"] = date

        for entity in rdap.get("entities", []):
            if "registrar" in entity.get("roles", []):
                vcard = entity.get("vcardArray", [])
                if vcard and len(vcard) > 1:
                    for item in vcard[1]:
                        if item[0] == "fn":
                            result["WHOIS Registrar"] = item[3]

        result["WHOIS Status"]      = rdap.get("status", [])
        result["WHOIS Nameservers"] = [ns.get("ldhName", "") for ns in rdap.get("nameservers", [])]

        suspicious_tlds = [".xyz",".top",".click",".loan",".work",".gq",".ml",".ga",".cf",".tk"]
        if any(domain.endswith(t) for t in suspicious_tlds):
            result["WHOIS Risk Flags"].append("⚠ High-risk TLD")

    except Exception as e:
        result["WHOIS Risk Flags"].append(f"WHOIS fetch failed: {str(e)[:80]}")

    return result


# ════════════════════════════════════════
# ENGINE 1 — VirusTotal
# ════════════════════════════════════════
async def scan_virustotal(domain: str):
    try:
        async with make_client() as client:
            url_id  = base64.urlsafe_b64encode(domain.encode()).decode().strip("=")
            headers = {"x-apikey": VIRUSTOTAL_API_KEY}

            submit      = await client.post(VIRUSTOTAL_URL_API, headers=headers, data={"url": domain})
            submit_data = submit.json()

            analysis_id = submit_data.get("data", {}).get("id") or f"u-{url_id}-{{}}"
            analysis_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"

            for _ in range(8):
                await asyncio.sleep(5)
                analysis_resp = await client.get(analysis_url, headers=headers)
                if analysis_resp.status_code == 200:
                    adata  = analysis_resp.json()
                    stats  = adata.get("data", {}).get("attributes", {}).get("stats", {})
                    status = adata.get("data", {}).get("attributes", {}).get("status", "")
                    if status == "completed":
                        malicious  = stats.get("malicious",  0)
                        suspicious = stats.get("suspicious", 0)
                        harmless   = stats.get("harmless",   0)
                        undetected = stats.get("undetected", 0)
                        total      = malicious + suspicious + harmless + undetected
                        safe_score = max(0, 100 - int((malicious / max(total, 1)) * 100))

                        url_resp  = await client.get(
                            f"https://www.virustotal.com/api/v3/urls/{url_id}", headers=headers
                        )
                        url_attrs = {}
                        if url_resp.status_code == 200:
                            url_attrs = url_resp.json().get("data", {}).get("attributes", {})

                        categories = url_attrs.get("categories", {})
                        cat_str    = ", ".join(set(categories.values())) if categories else "None detected"
                        tags       = url_attrs.get("tags", [])
                        tag_str    = ", ".join(tags) if tags else "None detected"

                        # ── Pull real domain from URL ──────────────────────
                        from urllib.parse import urlparse
                        parsed_domain = urlparse(domain).netloc or domain

                        # ── Enrich: SSL ────────────────────────────────────
                        loop     = asyncio.get_event_loop()
                        ssl_info = await loop.run_in_executor(None, _get_ssl_info, parsed_domain)

                        # ── Enrich: WHOIS ──────────────────────────────────
                        whois_info = await _get_whois_info(parsed_domain, client)

                        # ── Build last-https-certificate TLS issuer fallback
                        cert_attrs = url_attrs.get("last_https_certificate", {})
                        cert_issuer = (
                            cert_attrs.get("issuer", {}).get("O")
                            or cert_attrs.get("issuer", {}).get("CN")
                            or ssl_info["TLS Issuer"]
                        )
                        cert_not_before = (
                            cert_attrs.get("validity", {}).get("not_before")
                            or ssl_info["TLS Valid From"]
                        )
                        cert_not_after = (
                            cert_attrs.get("validity", {}).get("not_after")
                            or ssl_info["TLS Valid To"]
                        )

                        return {
                            "source": "VirusTotal",
                            "Input URL":        domain,
                            "Resolved URL":     url_attrs.get("url", domain),
                            "IP Address":       url_attrs.get("last_serving_ip_address", "N/A"),
                            "City":             "N/A",
                            "Country":          url_attrs.get("country", "N/A"),
                            "ASN":              str(url_attrs.get("asn", "N/A")),
                            "ASN Name":         url_attrs.get("as_owner", "N/A"),
                            "Domain":           parsed_domain,
                            "Server":           url_attrs.get("last_http_response_headers", {}).get("server", "N/A"),
                            "TLS Issuer":       cert_issuer,
                            "TLS Valid From":   cert_not_before,
                            "TLS Valid To":     cert_not_after,
                            "TLS Days Remaining": ssl_info["TLS Days Remaining"],
                            "TLS Risk Flags":   ssl_info["TLS Risk Flags"],
                            "Screenshot":       None,
                            "Verdict (Readable)": {
                                "Score (0-100 Safety Rating)": f"{safe_score} / 100",
                                "Malicious":    malicious > 0,
                                "Has Verdicts": malicious > 0 or suspicious > 0,
                                "Categories":   cat_str,
                                "Brands":       "None detected",
                                "Tags":         tag_str,
                            },
                            "Unique Countries": 1,
                            "Processed At":     datetime.utcnow().isoformat() + "Z",
                            "VT Stats": {
                                "Malicious":  malicious,
                                "Suspicious": suspicious,
                                "Harmless":   harmless,
                                "Undetected": undetected,
                                "Total":      total,
                            },
                            # ── WHOIS enrichment ──
                            "WHOIS Registrar":   whois_info["WHOIS Registrar"],
                            "WHOIS Created":     whois_info["WHOIS Created"],
                            "WHOIS Expires":     whois_info["WHOIS Expires"],
                            "WHOIS Updated":     whois_info["WHOIS Updated"],
                            "WHOIS Age Days":    whois_info["WHOIS Age Days"],
                            "WHOIS Nameservers": whois_info["WHOIS Nameservers"],
                            "WHOIS Status":      whois_info["WHOIS Status"],
                            "WHOIS Risk Flags":  whois_info["WHOIS Risk Flags"],
                        }
        return None
    except Exception as e:
        print(f"[VirusTotal ERROR] {e}")
        return None
 
 
# ════════════════════════════════════════
# ENGINE 2 — IPQualityScore
# ════════════════════════════════════════
async def scan_ipqs(domain: str):
    try:
        import urllib.parse
        encoded_url = urllib.parse.quote(domain, safe="")
        api_url     = IPQS_API_URL.format(key=IPQS_API_KEY, url=encoded_url)
 
        async with make_client() as client:
            resp = await client.get(api_url)
            if resp.status_code != 200:
                return None
 
            data = resp.json()
            if not data.get("success"):
                return None
 
            risk_score   = data.get("risk_score", 0)
            safe_score   = max(0, 100 - risk_score)
            is_malicious = (
                data.get("malware", False) or
                data.get("phishing", False) or
                risk_score >= 85
            )
            is_suspicious = risk_score >= 50 and not is_malicious
 
            tags = []
            if data.get("phishing"):   tags.append("phishing")
            if data.get("malware"):    tags.append("malware")
            if data.get("suspicious"): tags.append("suspicious")
            if data.get("spamming"):   tags.append("spam")
            if data.get("adult"):      tags.append("adult-content")
 
            cats = []
            if data.get("phishing"):  cats.append("Phishing")
            if data.get("malware"):   cats.append("Malware")
            if data.get("parking"):   cats.append("Domain Parking")
            if data.get("adult"):     cats.append("Adult")

            from urllib.parse import urlparse
            parsed_domain = data.get("domain") or urlparse(domain).netloc or domain

            # ── Enrich: SSL ────────────────────────────────────────────────
            loop     = asyncio.get_event_loop()
            ssl_info = await loop.run_in_executor(None, _get_ssl_info, parsed_domain)

            # ── Enrich: WHOIS ──────────────────────────────────────────────
            whois_info = await _get_whois_info(parsed_domain, client)

            return {
                "source": "IPQualityScore",
                "Input URL":        domain,
                "Resolved URL":     data.get("final_url", domain),
                "IP Address":       data.get("ip_address", "N/A"),
                "City":             data.get("city", "N/A"),
                "Country":          data.get("country_code", "N/A"),
                "ASN":              str(data.get("ASN", "N/A")),
                "ASN Name":         data.get("ISP", "N/A"),
                "Domain":           parsed_domain,
                "Server":           data.get("server", "N/A"),
                "TLS Issuer":       ssl_info["TLS Issuer"],
                "TLS Valid From":   ssl_info["TLS Valid From"],
                "TLS Valid To":     ssl_info["TLS Valid To"],
                "TLS Days Remaining": ssl_info["TLS Days Remaining"],
                "TLS Risk Flags":   ssl_info["TLS Risk Flags"],
                "Screenshot":       None,
                "Verdict (Readable)": {
                    "Score (0-100 Safety Rating)": f"{safe_score} / 100",
                    "Malicious":    is_malicious,
                    "Has Verdicts": is_malicious or is_suspicious,
                    "Categories":   ", ".join(cats) if cats else "None detected",
                    "Brands":       "None detected",
                    "Tags":         ", ".join(tags) if tags else "None detected",
                },
                "Unique Countries": 1,
                "Processed At":     datetime.utcnow().isoformat() + "Z",
                "IPQS Details": {
                    "Risk Score":      risk_score,
                    "Phishing":        data.get("phishing",  False),
                    "Malware":         data.get("malware",   False),
                    "Suspicious":      data.get("suspicious",False),
                    "Spamming":        data.get("spamming",  False),
                    "Domain Age Days": data.get("domain_age", {}).get("days", "N/A"),
                    "DNS Valid":       data.get("dns_valid", False),
                    "HTTPS":           data.get("https",     False),
                    "Redirected":      data.get("redirected",False),
                },
                # ── WHOIS enrichment ──
                "WHOIS Registrar":   whois_info["WHOIS Registrar"],
                "WHOIS Created":     whois_info["WHOIS Created"],
                "WHOIS Expires":     whois_info["WHOIS Expires"],
                "WHOIS Updated":     whois_info["WHOIS Updated"],
                "WHOIS Age Days":    whois_info["WHOIS Age Days"],
                "WHOIS Nameservers": whois_info["WHOIS Nameservers"],
                "WHOIS Status":      whois_info["WHOIS Status"],
                "WHOIS Risk Flags":  whois_info["WHOIS Risk Flags"],
            }
    except Exception as e:
        print(f"[IPQS ERROR] {e}")
        return None
 
 
# ════════════════════════════════════════
# MAIN ENDPOINT — VirusTotal first, IPQS fallback
# ════════════════════════════════════════
@app.get("/scan")
async def scan_url(domain: str = Query(...)):
    print(f"\n[SCAN] Target: {domain}")
 
    print("[1/2] Trying VirusTotal...")
    result = await scan_virustotal(domain)
    if result:
        print("[1/2] VirusTotal SUCCESS")
        return result
 
    print("[2/2] VirusTotal failed. Trying IPQualityScore...")
    result = await scan_ipqs(domain)
    if result:
        print("[2/2] IPQualityScore SUCCESS")
        return result
 
    print("[!] All engines failed.")
    return {"error": "All scan engines failed or timed out. Please try again in a moment."}
 
 
# ════════════════════════════════════════
# WHOIS / DOMAIN AGE
# ════════════════════════════════════════
@app.get("/whois")
async def whois_lookup(domain: str = Query(...)):
    try:
        if domain.startswith("http"):
            from urllib.parse import urlparse
            domain = urlparse(domain).netloc
 
        async with make_client() as client:
            result = {
                "domain": domain,
                "registrar": "Unknown",
                "created": "Unknown",
                "expires": "Unknown",
                "updated": "Unknown",
                "age_days": None,
                "status": [],
                "nameservers": [],
                "registrant_country": "Unknown",
                "is_new_domain": False,
                "risk_flags": []
            }

            rdap_resp = await client.get(f"https://rdap.verisign.com/com/v1/domain/{domain}")
            if rdap_resp.status_code != 200:
                rdap_resp = await client.get(f"https://rdap.org/domain/{domain}")
 
            if rdap_resp.status_code == 200:
                rdap = rdap_resp.json()
 
                for event in rdap.get("events", []):
                    action = event.get("eventAction", "")
                    date   = event.get("eventDate", "")
                    if "registration" in action:
                        result["created"] = date
                        try:
                            created_dt = datetime.fromisoformat(date.replace("Z","+00:00"))
                            age = (datetime.now(created_dt.tzinfo) - created_dt).days
                            result["age_days"] = age
                            result["is_new_domain"] = age < 30
                            if age < 30:
                                result["risk_flags"].append("⚠ Domain registered less than 30 days ago")
                            elif age < 90:
                                result["risk_flags"].append("⚠ Domain less than 90 days old")
                        except:
                            pass
                    elif "expiration" in action:
                        result["expires"] = date
                    elif "last changed" in action:
                        result["updated"] = date
 
                for entity in rdap.get("entities", []):
                    roles = entity.get("roles", [])
                    if "registrar" in roles:
                        vcard = entity.get("vcardArray", [])
                        if vcard and len(vcard) > 1:
                            for item in vcard[1]:
                                if item[0] == "fn":
                                    result["registrar"] = item[3]
 
                result["status"]      = rdap.get("status", [])
                result["nameservers"] = [ns.get("ldhName","") for ns in rdap.get("nameservers", [])]
 
                if any("privacy" in str(s).lower() for s in result["status"]):
                    result["risk_flags"].append("ℹ WHOIS privacy protection enabled")
 
                suspicious_tlds = [".xyz",".top",".click",".loan",".work",".gq",".ml",".ga",".cf",".tk"]
                if any(domain.endswith(t) for t in suspicious_tlds):
                    result["risk_flags"].append("⚠ High-risk TLD detected")
 
            return result
    except Exception as e:
        return {"error": str(e)}
 
 
# ════════════════════════════════════════
# SSL DEEP INSPECTOR
# ════════════════════════════════════════
@app.get("/ssl")
async def ssl_inspect(domain: str = Query(...)):
    import ssl as ssl_lib
    import socket
    from datetime import timezone
 
    try:
        if domain.startswith("http"):
            from urllib.parse import urlparse
            domain = urlparse(domain).netloc
 
        hostname = domain.split(":")[0]
        port = 443
 
        context = ssl_lib.create_default_context()
        result = {
            "domain": hostname,
            "valid": False,
            "issuer": {},
            "subject": {},
            "version": "Unknown",
            "expires": "Unknown",
            "issued": "Unknown",
            "days_remaining": None,
            "expired": False,
            "self_signed": False,
            "weak_protocol": False,
            "risk_flags": [],
            "san_domains": [],
            "grade": "F"
        }
 
        try:
            conn = context.wrap_socket(
                socket.create_connection((hostname, port), timeout=10),
                server_hostname=hostname
            )
            cert   = conn.getpeercert()
            cipher = conn.cipher()
            protocol = conn.version()
            conn.close()
 
            result["valid"]   = True
            result["version"] = protocol
 
            issuer  = dict(x[0] for x in cert.get("issuer",  []))
            subject = dict(x[0] for x in cert.get("subject", []))
            result["issuer"]  = issuer
            result["subject"] = subject
 
            not_after  = cert.get("notAfter",  "")
            not_before = cert.get("notBefore", "")
            result["issued"]  = not_before
            result["expires"] = not_after
 
            if not_after:
                exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                now_dt = datetime.now(timezone.utc)
                days   = (exp_dt - now_dt).days
                result["days_remaining"] = days
                result["expired"]        = days < 0
                if days < 0:
                    result["risk_flags"].append("🚨 Certificate has EXPIRED")
                elif days < 14:
                    result["risk_flags"].append(f"⚠ Certificate expires in {days} days")
                elif days < 30:
                    result["risk_flags"].append(f"ℹ Certificate expires in {days} days")
 
            if issuer.get("organizationName") == subject.get("organizationName"):
                result["self_signed"] = True
                result["risk_flags"].append("⚠ Self-signed certificate detected")
 
            if protocol in ["TLSv1", "TLSv1.1", "SSLv3", "SSLv2"]:
                result["weak_protocol"] = True
                result["risk_flags"].append(f"🚨 Weak protocol: {protocol}")
 
            san = cert.get("subjectAltName", [])
            result["san_domains"] = [v for t,v in san if t == "DNS"]
 
            result["cipher"] = {
                "name":     cipher[0] if cipher else "Unknown",
                "protocol": cipher[1] if cipher else "Unknown",
                "bits":     cipher[2] if cipher else 0
            }
 
            if result["expired"] or result["self_signed"]:
                result["grade"] = "F"
            elif result["weak_protocol"]:
                result["grade"] = "C"
            elif days and days > 30 and not result["risk_flags"]:
                result["grade"] = "A+"
            elif not result["risk_flags"]:
                result["grade"] = "A"
            else:
                result["grade"] = "B"
 
        except ssl_lib.SSLError as e:
            result["risk_flags"].append(f"🚨 SSL Error: {str(e)}")
        except socket.timeout:
            result["risk_flags"].append("⚠ Connection timed out")
 
        return result
    except Exception as e:
        return {"error": str(e)}
 
 
# ════════════════════════════════════════
# THREAT FEED (Live IOCs)
# ════════════════════════════════════════
@app.get("/threatfeed")
async def threat_feed():
    try:
        async with make_client() as client:
            resp   = await client.get("https://openphish.com/feed.txt", timeout=10.0)
            lines  = resp.text.strip().split("\n")
            threats = []
            for url in lines[:20]:
                url = url.strip()
                if url:
                    threats.append({
                        "url":        url,
                        "threat":     "phishing",
                        "tags":       ["phishing"],
                        "country":    "Unknown",
                        "date_added": datetime.utcnow().isoformat() + "Z",
                        "status":     "online",
                        "reporter":   "OpenPhish",
                    })
            return {
                "source":    "OpenPhish",
                "count":     len(threats),
                "threats":   threats,
                "timestamp": datetime.utcnow().isoformat() + "Z"
            }
    except Exception as e:
        return {"error": str(e)}
 
 
# ════════════════════════════════════════
# HEALTH CHECK
# ════════════════════════════════════════
@app.get("/health")
async def health():
    return {"status": "online", "engines": ["VirusTotal", "IPQualityScore"]}


from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
import os

app.mount("/static", StaticFiles(directory="."), name="static")

@app.get("/report", response_class=HTMLResponse)
async def report(url: str = Query(...)):
    html_path = os.path.join(os.path.dirname(__file__), "index.html")
    with open(html_path, "r", encoding="utf-8") as f:
        content = f.read()
    return HTMLResponse(content=content)