import sqlite3

def main():
    conn = sqlite3.connect('threat_insight.db')
    cur = conn.cursor()
    cur.execute("SELECT id, title, content_raw FROM news_reports;")
    reports = cur.fetchall()
    
    with open("scratch/articles_dump.txt", "w", encoding="utf-8") as f:
        for r in reports:
            f.write(f"=== REPORT ID {r[0]}: {r[1]} ===\n")
            f.write(r[2])
            f.write("\n" + "="*40 + "\n\n")
            
    print("Successfully dumped all reports to scratch/articles_dump.txt")
    conn.close()

if __name__ == '__main__':
    main()
