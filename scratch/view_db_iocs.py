import sqlite3

def main():
    conn = sqlite3.connect('threat_insight.db')
    cur = conn.cursor()
    cur.execute("SELECT id, report_id, type, value, description FROM indicators;")
    iocs = cur.fetchall()
    print("Current Indicators in Database:")
    for i in iocs:
        print(f"ID: {i[0]}, Report ID: {i[1]}, Type: {i[2]}, Value: {i[3]}, Desc: {i[4]}")
    conn.close()

if __name__ == '__main__':
    main()
