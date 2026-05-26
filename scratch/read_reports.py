import sqlite3

def main():
    conn = sqlite3.connect('threat_insight.db')
    cur = conn.cursor()
    cur.execute("SELECT id, title, content_raw FROM news_reports;")
    reports = cur.fetchall()
    for r in reports:
        print(f"=== REPORT ID {r[0]}: {r[1]} ===")
        print(r[2][:1000])
        print("="*40)
    conn.close()

if __name__ == '__main__':
    main()
