import sqlite3

def main():
    conn = sqlite3.connect('threat_insight.db')
    cur = conn.cursor()
    
    # Check tables
    cur.execute("SELECT name FROM sqlite_master WHERE type='table';")
    tables = cur.fetchall()
    print("Tables:", tables)
    
    # Get all reports
    cur.execute("SELECT id, title, source, published_time, length(content_raw) FROM news_reports;")
    reports = cur.fetchall()
    print("\nReports:")
    for r in reports:
        print(f"ID: {r[0]}, Title: {r[1]}, Source: {r[2]}, Time: {r[3]}, Content Length: {r[4]}")
        
    conn.close()

if __name__ == '__main__':
    main()
