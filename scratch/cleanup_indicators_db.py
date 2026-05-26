import sqlite3

def clean_indicators():
    conn = sqlite3.connect('threat_insight.db')
    cur = conn.cursor()
    
    cur.execute("SELECT id, report_id, type, value, description FROM indicators;")
    all_iocs = cur.fetchall()
    
    print(f"Total indicators in database before cleaning: {len(all_iocs)}")
    
    # Types that are NOT observable artifacts
    NON_OBSERVABLE_TYPES = [
        "malware", "malware name", "threat actor", "hacker", "campaign",
        "tool", "technique", "vulnerability", "ttp", "other", "report"
    ]
    
    # Generic names or tools
    EXCLUDED_WORDS = [
        "chrome", "windows", "postgresql", "postgres", "fastapi", "sqlite",
        "edge", "brave", "opera", "vivaldi", "microsoft", "google", "kaspersky",
        "python", "n/a", "none", "unknown", "cisa", "github", "psycopg2", "pwntools",
        "teampcp", "voidstealer", "mimikatz", "cobalt strike", "overflow", "buffer"
    ]
    
    deleted_count = 0
    for ioc in all_iocs:
        ioc_id = ioc[0]
        ioc_type = str(ioc[2]).lower().strip()
        value = str(ioc[3]).lower().strip()
        
        should_delete = False
        
        # Rule 1: Check if the type is explicitly non-observable
        if any(t in ioc_type for t in NON_OBSERVABLE_TYPES):
            should_delete = True
            
        # Rule 2: Check if value contains excluded generic keywords/actors/malware
        elif any(w in value for w in EXCLUDED_WORDS):
            should_delete = True
            
        # Rule 3: Check if it's too long or has no observable structure
        elif len(value.split()) > 3:
            should_delete = True
            
        if should_delete:
            cur.execute("DELETE FROM indicators WHERE id = ?;", (ioc_id,))
            print(f"Deleted non-observable indicator ID {ioc_id}: [{ioc[2]}] '{ioc[3]}'")
            deleted_count += 1
            
    conn.commit()
    
    cur.execute("SELECT id, report_id, type, value, description FROM indicators;")
    remaining_iocs = cur.fetchall()
    print(f"\nTotal indicators after strict cleaning: {len(remaining_iocs)}")
    for ioc in remaining_iocs:
        print(f"Remaining ID {ioc[0]}: [{ioc[2]}] '{ioc[3]}'")
        
    conn.close()

if __name__ == '__main__':
    clean_indicators()
