import asyncio
import json
import sys
from processor import extract_cti_data

# Reconfigure stdout to use UTF-8 on Windows terminal
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')

# Sample VoidStealer raw text
VOIDSTEALER_TEXT = """
A newly discovered malware called VoidStealer has emerged as a serious threat to Chrome users on Windows, using a clever technique to bypass one of the browser’s most important security features. 
The malware targets Chrome’s App-Bound Encryption, a protection layer Google introduced specifically to keep stored passwords and session cookies out of reach from attackers. What makes VoidStealer stand out is the way it gets around this defense without needing elevated system privileges at all.
Chrome’s App-Bound Encryption, introduced in July 2024 with Chrome version 127, was designed to tie the browser’s encryption key to Chrome itself. 
A separate service running with high-level privileges was supposed to block any outside program from requesting that key. The idea was sound: if a stealer cannot get the key, it simply cannot read the data. For a while, it worked reasonably well.
Analysts at Kaspersky identified and analyzed VoidStealer, noting that the malware surfaced in March 2026 and operates under a malware-as-a-service (MaaS) model. 
This means its developers rent out the ready-made tool to other attackers, making it accessible to a much wider range of cybercriminals. 
Kaspersky said in a report shared with Cyber Security News (CSN) that VoidStealer’s bypass method is both novel and highly effective against current browser defenses.
The malware does not try to steal the encryption key directly. Instead, it waits for Chrome to decrypt its own data during normal operation, then intercepts the master key while it briefly sits in the computer’s memory as readable text. 
The approach bypasses the encryption not by breaking it, but by going around it entirely without triggering any visible alarms.
Once the key is captured, VoidStealer can access saved passwords, session cookies, and other sensitive browser data. 
Session cookies are especially dangerous in the wrong hands because they allow an attacker to log into a victim’s accounts without needing a password at all. This can quickly lead to account hijacking, financial theft, and identity fraud.
VoidStealer Bypasses Chrome’s App-Bound Encryption
VoidStealer uses a debugging technique to carry out its attack on the browser. It attaches itself to the Chrome process as a debugger, a tool that developers normally use to inspect and control a running program. 
By doing this, the malware can monitor Chrome’s internal operations and pause execution at a precise point.
The malware sets a breakpoint at the exact line of code where Chrome decrypts its stored data. When Chrome reaches that point and the master key appears in memory as readable text, the browser effectively freezes for a split second. 
VoidStealer reads the key directly from memory before Chrome continues running, and the user sees nothing unusual.
This technique also works on other browsers built on the Chromium engine, including Microsoft Edge, Brave, Opera, and Vivaldi. 
Any browser relying on Chrome’s App-Bound Encryption is potentially at risk, which significantly broadens the scope of this threat well beyond Chrome users alone.
Malware-as-a-Service Widens the Reach
The MaaS model behind VoidStealer makes it far more dangerous than a typical targeted attack tool. Criminals who lack the technical skills to write their own malware can simply rent access to VoidStealer and deploy it against unsuspecting users. 
This lowers the barrier for launching attacks and increases the number of potential victims dramatically. This situation highlights a wider problem in browser security. 
Stealer developers are finding new workarounds faster than browser vendors can roll out patches, and everyday users are the ones who end up paying the price.
To stay safer, users should avoid storing passwords and payment card details directly in the browser and use a dedicated password manager instead. 
Downloading software only from trusted.
"""

# Sample PostgreSQL raw text
POSTGRESQL_TEXT = """
A proof-of-concept (PoC) exploit has been publicly released for CVE-2026-2005, a critical remote code execution (RCE) vulnerability affecting PostgreSQL’s pgcrypto extension.
The flaw, rooted in legacy code dating back nearly two decades, highlights the long-standing risks associated with memory handling issues in widely deployed database systems.
The vulnerability exists in the PGP session key parsing logic within the pgcrypto module, where a heap-based buffer overflow can be triggered using a specially crafted PGP message.
Successful exploitation enables arbitrary memory read and write operations, ultimately allowing attackers to escalate privileges to PostgreSQL superuser and execute operating system commands.
20-Year PostgreSQL RCE Exploit
The exploit targets PostgreSQL instances compiled from a specific vulnerable commit, leveraging predictable memory offsets to bypass protections such as Address Space Layout Randomization (ASLR).
According to the technical details, the attack begins by corrupting heap memory structures, leading to a controlled pointer leak when PostgreSQL attempts to free manipulated memory chunks.
This leak provides attackers with insight into heap layout, which is then used to perform arbitrary memory reads and identify executable memory regions.
Security researcher Varik Matevosyan (var77) published the PoC on GitHub, demonstrating a full exploitation chain from memory corruption to command execution.
The exploit proceeds by scanning leaked memory for potential code pointers and calculating the base address of the PostgreSQL binary using symbol offset matching.
Once the base address is validated, the attacker gains the ability to overwrite critical internal variables, including the CurrentUserId field.
By modifying this value to match PostgreSQL’s bootstrap superuser identifier, the exploit effectively escalates privileges within the database environment.
This allows the attacker to abuse features such as “COPY FROM PROGRAM” to execute arbitrary commands on the host system under the PostgreSQL service account.
The PoC requires a controlled environment where the PostgreSQL binary matches the vulnerable build, as variations in compilation may affect memory offsets and prevent successful exploitation.
The exploit also depends on Python-based tooling, including psycopg2 and pwntools, to interact with the database and deliver the payload.
Security researchers warn that while exploitation may require specific conditions, the release of a working PoC significantly lowers the barrier for threat actors to weaponize the vulnerability.
Systems exposing PostgreSQL services, particularly those with pgcrypto enabled, could be at risk if unpatched.
Organizations are strongly advised to review PostgreSQL deployments, disable unnecessary extensions, and apply relevant security updates as they become available.
Monitoring database logs for anomalous PGP operations and unexpected error messages may also help detect exploitation attempts.
The disclosure of CVE-2026-2005 serves as a reminder that even mature and widely trusted software can harbor critical vulnerabilities for years, emphasizing the importance of continuous security auditing and timely patch management.
Follow us on Google News, LinkedIn, and X to Get More Instant Updates.
The post PoC Exploit Released for 20-Year Old PostgreSQL RCE Vulnerability appeared first on Cyber Security News.
"""

# Sample news content with REAL, OBSERVABLE IOCs
REAL_IOC_TEXT = """
Security researchers at ThreatInsight have uncovered a new phishing campaign active in May 2026. The threat actor is distributing malicious attachments that download an information stealer payload.
The initial vector is a phishing email sent from support@trusteddomain-update.com.
During dynamic analysis, the malware was observed connecting to the C2 server at IP address 185.220.101.5 over port 443, and downloading secondary files from http://secure-update-portal.net/bin/payload.exe.
The main payload is a Windows executable with the file name update_installer.exe.
The threat intelligence community has verified the following observable indicators:
- File hash (SHA-256): e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
- File hash (MD5): 9e107d9d372bb6826bd81d3542a419d6
- Registry Key created: HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\SystemUpdater
This campaign targets financial sectors in Southeast Asia.
"""

async def test():
    print("--- TESTING VOIDSTEALER PARSING ---")
    res1 = await extract_cti_data(VOIDSTEALER_TEXT, "New VoidStealer Malware Bypasses Chrome’s App-Bound Encryption to Steal Passwords and Cookies")
    print(json.dumps(res1, indent=2, ensure_ascii=False))
    
    print("\n--- TESTING POSTGRESQL PARSING ---")
    res2 = await extract_cti_data(POSTGRESQL_TEXT, "PoC Exploit Released for 20-Year Old PostgreSQL RCE Vulnerability")
    print(json.dumps(res2, indent=2, ensure_ascii=False))
    
    print("\n--- TESTING ARTICLE WITH REAL OBSERVABLE IOCS ---")
    res3 = await extract_cti_data(REAL_IOC_TEXT, "New Phishing Campaign Spreading InfoStealer Payload in May 2026")
    print(json.dumps(res3, indent=2, ensure_ascii=False))

if __name__ == "__main__":
    asyncio.run(test())
