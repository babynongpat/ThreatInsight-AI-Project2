import os
import json
import httpx
import re
from dotenv import load_dotenv

load_dotenv()

# OpenAI Configuration
OPENAI_API_KEY = os.environ.get("OPENAI_API_KEY")
OPENAI_URL = "https://api.openai.com/v1/chat/completions"

# Google Search Configuration
GOOGLE_API_KEY = os.getenv("GOOGLE_SEARCH_API_KEY")
GOOGLE_CSE_ID = os.getenv("GOOGLE_CSE_ID")

SYSTEM_PROMPT = """You are a Senior Cyber Threat Intelligence Analyst (Expert Level) and SOC specialist.
Your mission is to analyze the provided cybersecurity news article and extract highly accurate, structured security intelligence.

================================================
GLOBAL CYBER NEWS EXTRACTION RULES
================================================
Apply these rules to ALL cybersecurity news articles (new and historical).
Priority: Accuracy > Completeness
Never fabricate, infer, hallucinate, or auto-complete security intelligence.
If any section is not explicitly supported by the article, omit it or return empty structures.
Fewer verified findings are better than many inferred findings.

================================================
CVE RULES
================================================
Extract CVEs only when explicitly mentioned in the article.
Allowed extraction fields:
- CVE ID
- Severity
- Vulnerability type
- Affected component
- Impact

Do NOT:
- generate or invent CVE IDs
- infer missing CVEs
- assign KEV status automatically
- assign EPSS score automatically
- infer active exploitation status

Only mark KEV (Known Exploited Vulnerability) as true if:
- explicitly stated in the article that it is actively exploited or on CISA KEV list
OR
- explicitly confirmed by CISA KEV source

Only show EPSS score if:
- retrieved from trusted EPSS source

If no verified CVE is mentioned: return empty vulnerabilities array `[]`.

================================================
IOC RULES
================================================
IOCs (Indicators of Compromise) must be concrete, observable, and actionable artifacts that a SOC or security analyst can use in security tools (SIEM, Firewall, EDR, Antivirus, IDS) to detect, search, or hunt threat activity immediately.

Valid IOC Categories & Subtypes:
- Network: IP, Domain, URL, URI, C2 infrastructure, DNS
- Files: filename, filepath, SHA256, SHA1, MD5, DLL names
- Host: process names, command lines, registry keys, scheduled tasks, mutex, services
- Identity: email, usernames, repository names, attacker infrastructure
- Detection: YARA, Sigma, Suricata, Snort
- Cloud: bucket names, tenant identifiers, cloud artifacts

================================================
DO NOT CLASSIFY THESE AS IOC
================================================
The following are NOT IOCs. They are TTPs, Techniques, Vulnerability classes, or generic artifacts. Do NOT place them in the indicators list:
- RCE
- Heap overflow
- Buffer overflow
- Privilege escalation
- Credential dumping
- Defense evasion
- Lateral movement
- ASLR bypass
- Memory corruption
- Pointer leak
- DLL sideloading
- Persistence
- Registry Run key
- Hands-on-keyboard activity
- Generic system/configuration files (e.g., .env, config.json, backup.zip, settings.py, database.db, passwd, shadow, keys.txt, id_rsa) - these are general artifacts, NOT unique observable indicators, UNLESS they are accompanied by a specific path, hash, URL, or explicit campaign-specific context.

Move these concepts to Techniques / TTP (or in the summary/narrative). They must NEVER be in the indicators array.

================================================
THREAT ACTOR RULES
================================================
Threat actor names (Examples: TeamPCP, APT29, Lazarus, FIN7, EtherRAT, Gentleman ransomware):
- Do NOT place threat actor or ransomware family names in the IOC section.
- Move them to the Threat Actor (`attacker_group`) field or historical narrative.
- Only classify threat actor infrastructure/identity as an IOC if accompanied by:
  - domain
  - account
  - repository
  - infrastructure
  - observable artifact

================================================
DFIR / INCIDENT REPORT RULES
================================================
For DFIR/Mandiant/Talos/Unit42 reports, prioritize extracting:
- indicator appendix
- IOC tables
- infrastructure sections
- detection sections
- hash sections

Do NOT summarize narrative text or general descriptions as IOC.

================================================
EMPTY IOC RULE
================================================
If the article has no observable IOC, return an empty indicators array `[]` (In the DB it will show "No verified IOC identified").
Do NOT create placeholder IOCs or dummy data (like "N/A", "None", "ไม่ทราบ", "ไม่มี", "Unknown").

================================================
JSON STRUCTURE
================================================
{
  "category": "Vulnerability" | "Malware" | "Attack" | "Info",
  "executive_summary": ["หัวข้อสรุปภาษาไทย 1", "หัวข้อสรุปภาษาไทย 2"...],
  "intelligence_context": {
    "attacker_group": "Attacker group name (English) or null",
    "historical_narrative": ["บริบทประวัติศาสตร์ภาษาไทย 1", "บริบทประวัติศาสตร์ภาษาไทย 2"...]
  },
  "vulnerabilities": [{"cve": "รหัส CVE จริง", "product": "...", "severity": "..."}],
  "indicators": [{"type": "IP" | "Domain" | "URL" | "URI" | "File Name" | "File Path" | "Registry Key" | "Command Line" | "Hash" | "Email" | "YARA" | "Sigma" | "Cloud Bucket"..., "value": "observable value", "description": "อธิบายสั้นๆ ภาษาไทยที่เป็นธรรมชาติ", "confidence": "High" | "Medium"}],
  "campaign": { "name": "...", "target_sector": "...", "target_country": "ประเทศ (ภาษาไทย)", "summary": "..." }
}

[STRICT OUTPUT LANGUAGE RULES]
1. NO SEARCH NOISE: Do not include search error details in JSON output.
2. NATURAL THAI DESCRIPTIONS: For "description", "executive_summary", "historical_narrative", and "campaign.summary", use high-quality, natural, and clear Thai language. Avoid robotic direct translations.
}
"""
async def search_threat_intel(query: str):
    """ฟังก์ชันสำหรับไป Search หาประวัติ Hacker หรือ Link ข่าวที่เกี่ยวข้อง"""
    if not GOOGLE_API_KEY or not GOOGLE_CSE_ID or "YOUR_CUSTOM_SEARCH_ENGINE_ID" in GOOGLE_CSE_ID:
        return "No search credentials available."
    
    search_url = "https://www.googleapis.com/customsearch/v1"
    params = {
        "key": GOOGLE_API_KEY,
        "cx": GOOGLE_CSE_ID,
        "q": query,
        "num": 3 # à¸”à¸¶à¸‡à¸¡à¸²à¸ªà¸±à¸� 3 à¸¥à¸´à¸‡à¸�à¹Œà¸—à¸µà¹ˆà¹€à¸�à¸µà¹ˆà¸¢à¸§à¸‚à¹‰à¸­à¸‡à¸—à¸µà¹ˆà¸ªà¸¸à¸”
    }
    
    try:
        async with httpx.AsyncClient() as client:
            response = await client.get(search_url, params=params)
            if response.status_code == 200:
                data = response.json()
                results = []
                for item in data.get("items", []):
                    results.append(f"Title: {item.get('title')}\nSnippet: {item.get('snippet')}\nLink: {item.get('link')}")
                return "\n---\n".join(results)
    except Exception as e:
        print(f"[ERROR] Search API Error: {e}")
    return "Search failed or returned no results."

def clean_extracted_iocs(cti_data):
    if not cti_data or "indicators" not in cti_data:
        return cti_data
        
    indicators = cti_data.get("indicators", [])
    if not isinstance(indicators, list):
        cti_data["indicators"] = []
        return cti_data
        
    clean_indicators = []
    for ind in indicators:
        if not isinstance(ind, dict):
            continue
            
        val = str(ind.get("value", "")).strip()
        val_lower = val.lower()
        ind_type = str(ind.get("type", "")).strip().lower()
        
        # 1. Skip empty or common placeholders
        if not val or val_lower in ["", "n/a", "none", "unknown", "tidak ada", "ไม่มี", "ไม่ทราบ", "ไม่มีข้อมูล", "null", "undefined", "xxxx"]:
            continue
            
        # 2. Strict type check: if type is malware, actor, tool, technique, or vulnerability, discard it!
        # These are NOT observable artifacts.
        if ind_type in ["malware", "malware name", "threat actor", "hacker", "campaign", "tool", "technique", "vulnerability", "ttp", "other"]:
            continue
            
        # 3. Skip if the value contains generic common software or platform names (which are not observable indicators)
        banned_words = {
            "chrome", "windows", "postgresql", "postgres", "fastapi", "sqlite",
            "edge", "brave", "opera", "vivaldi", "microsoft", "google", "kaspersky",
            "python", "cisa", "github", "psycopg2", "pwntools", "visual studio", "vs code"
        }
        if val_lower in banned_words:
            continue
            
        # Skip generic files and artifacts (e.g. .env, config.json, backup.zip) that don't have a path, hash, or specific context
        generic_files = {
            ".env", "config.json", "backup.zip", "settings.py", "database.db", "passwd", "shadow",
            "keys.txt", "credentials.txt", "id_rsa", "config", "env", "backup", "dump"
        }
        if val_lower in generic_files:
            continue
            
        # 4. Skip generic techniques, vulnerability patterns, or descriptions
        if any(term in val_lower for term in ["overflow", "corruption", "escalation", "bypass", "exploit", "vulnerability", "rce", "aslr", "heap", "stack", "inject"]):
            continue
            
        # 5. Length & Structure Validation for Observable Artifacts:
        is_valid_observable = False
        
        # A. IP Address (IPv4 / IPv6)
        if "ip" in ind_type or re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', val):
            if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', val):
                ind["type"] = "ip"
                is_valid_observable = True
                
        # B. Hash (MD5 = 32 chars, SHA-1 = 40 chars, SHA-256 = 64 chars)
        elif "hash" in ind_type or re.match(r'^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$', val):
            if re.match(r'^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$', val):
                ind["type"] = "hash"
                is_valid_observable = True
                
        # C. Domain / Hostname
        elif "domain" in ind_type:
            if "." in val and " " not in val and len(val) > 3:
                is_valid_observable = True
                
        # D. URL
        elif "url" in ind_type:
            if val_lower.startswith(("http://", "https://", "ftp://")) or ("/" in val and "." in val and " " not in val):
                is_valid_observable = True
                
        # E. File Name / Path
        elif "file" in ind_type or "path" in ind_type:
            if re.search(r'\.[a-zA-Z0-9]{2,4}$', val) or "\\" in val or "/" in val:
                is_valid_observable = True
                
        # F. Process
        elif "process" in ind_type:
            if val_lower.endswith((".exe", ".dll", ".bin", ".sys", ".sh", ".py", ".ps1")) or len(val.split()) <= 2:
                is_valid_observable = True
                
        # G. Registry Key
        elif "registry" in ind_type or "regkey" in ind_type:
            if any(hkey in val.upper() for hkey in ["HKEY_", "HKLM", "HKCU", "HKU", "HKCR"]):
                is_valid_observable = True
                
        # H. Command Line
        elif "command" in ind_type or "cmd" in ind_type:
            if len(val) > 5:
                is_valid_observable = True
                
        # I. Email Address
        elif "email" in ind_type or re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', val):
            if "@" in val and "." in val:
                ind["type"] = "email"
                is_valid_observable = True
                
        # J. Infrastructure
        elif "infrastructure" in ind_type or "network" in ind_type:
            is_valid_observable = True
            
        # K. User Agent
        elif "user_agent" in ind_type or "user-agent" in ind_type:
            is_valid_observable = True
            
        # Fallback generic pattern checks:
        if not is_valid_observable:
            if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', val):
                ind["type"] = "ip"
                is_valid_observable = True
            elif re.match(r'^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$', val):
                ind["type"] = "hash"
                is_valid_observable = True
            elif "@" in val and "." in val and " " not in val:
                ind["type"] = "email"
                is_valid_observable = True
            elif val_lower.startswith(("http://", "https://")):
                ind["type"] = "url"
                is_valid_observable = True
                
        if not is_valid_observable:
            continue
            
        # Clean up indicator confidence
        conf = str(ind.get("confidence", "Medium")).strip()
        if conf not in ["High", "Medium"]:
            if conf.lower() in ["low", "ต่ำ"]:
                continue
            ind["confidence"] = "Medium"
            
        clean_indicators.append(ind)
        
    cti_data["indicators"] = clean_indicators
    return cti_data

async def extract_cti_data(content: str, title: str = ""):
    """Balanced Extract: Descriptive by default, Precise for lists."""
    if not OPENAI_API_KEY: return None

    # Step 1: Search for context focusing on Threat Actor Attribution AND Observable IOCs
    search_results = ""
    if title:
        attribution_query = f"'{title}' threat actor attribution hacker group history"
        ioc_query = f"'{title}' IOCs indicators domains IPs hashes github repository command line"
        
        # Proactively perform dual-queries to gather both historical narrative and technical indicators
        attribution_results = await search_threat_intel(attribution_query)
        ioc_results = await search_threat_intel(ioc_query)
        
        results_list = []
        if attribution_results and "Search failed" not in attribution_results:
            results_list.append(attribution_results)
        if ioc_results and "Search failed" not in ioc_results:
            results_list.append(ioc_results)
            
        search_results = "\n---\n".join(results_list)
    elif content:
        targeted_query = f"{content[:100]} threat attribution IOCs indicators"
        search_results = await search_threat_intel(targeted_query)
    
    headers = {
        "Authorization": f"Bearer {OPENAI_API_KEY}",
        "Content-Type": "application/json"
    }
    
    user_prompt = f"[NEWS CONTENT TO ANALYSE]:\n{content}\n\n"
    if search_results:
        user_prompt += f"[GROUNDING CONTEXT: WEB SEARCH RESULTS]:\n{search_results}\n\n"
        user_prompt += (
            "INSTRUCTION: ใช้ข้อมูลจาก [GROUNDING CONTEXT] เพื่อค้นหาข้อมูลเชิงลึกเพิ่มเติม และดึงข้อมูลตัวบ่งชี้การบุกรุก (IOCs) "
            "ประเภท Domains, IP Addresses, GitHub Repositories, Threat Actor Usernames, Infrastructure, Hashes, และ Command Lines "
            "ที่เกี่ยวข้องกับมัลแวร์ ช่องโหว่ หรือกลุ่มแฮกเกอร์ในบทความนี้ เพื่อประกอบในลิสต์ indicators อย่างละเอียดและถูกต้องที่สุด"
        )
    else:
        user_prompt += (
            "INSTRUCTION: วิเคราะห์จากเนื้อหาต้นฉบับเพื่อค้นหาตัวบ่งชี้การบุกรุก (IOCs) เช่น Domains, IP Addresses, "
            "Repositories, Usernames, Infrastructure, Hashes และ Command Lines ที่ระบุอย่างเจาะจงในข่าว"
        )

    payload = {
        "model": "gpt-5-mini",
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt}
        ],
        "response_format": {"type": "json_object"}
    }
    try:
        async with httpx.AsyncClient() as client:
            response = await client.post(OPENAI_URL, headers=headers, json=payload, timeout=60.0)
            if response.status_code == 200:
                raw_json = json.loads(response.json()['choices'][0]['message']['content'])
                return clean_extracted_iocs(raw_json)
            elif response.status_code == 429:
                print(f"[WARNING] Rate Limit Exceeded (429) - OpenAI API is busy. Try again later.")
            else:
                print(f"[ERROR] OpenAI API Error: {response.status_code} - {response.text}")
    except Exception as e:
        print(f"[ERROR] AI Analysis Exception: {e}")
    return None

async def enrich_vulnerability(cve_id):
    return {"kev_status": True, "epss_score": 0.3}

async def fetch_historical_context(subject_name: str):
    """
    Search for historical cyber attacks and technical details related to a subject.
    Now uses the implemented search_threat_intel function.
    """
    return await search_threat_intel(subject_name)
