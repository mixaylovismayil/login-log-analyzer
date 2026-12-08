"""
Login Log Analyzer - detects suspicious login activity.
Stores events in a database (SQLite by default, Oracle SQL with --db oracle)
and reports: brute-force attempts, off-hours logins, multi-IP logins.

Usage:
  python log_analyzer.py --generate          # create sample auth.log
  python log_analyzer.py                     # analyze with SQLite
  python log_analyzer.py --db oracle         # analyze with Oracle (env: ORA_USER, ORA_PASS, ORA_DSN)
Log line format: 2026-12-01 03:14:22,192.168.1.5,user1,FAIL
"""
import argparse, csv, os, random, sqlite3
from collections import defaultdict
from datetime import datetime, timedelta

LOG_FILE = "auth.log"
BRUTE_THRESHOLD = 5          # failed attempts ...
BRUTE_WINDOW = timedelta(minutes=5)  # ... within this window
OFF_HOURS = (0, 5)           # 00:00 - 05:59 counts as unusual
MULTI_IP_THRESHOLD = 3       # distinct IPs per user per day


# ---------- sample data ----------
def generate_logs(path=LOG_FILE):
    random.seed(42)
    users = ["aysel", "murad", "leyla", "kamran", "nigar"]
    start = datetime(2026, 12, 1, 8, 0, 0)
    rows = []
    # normal traffic
    for _ in range(300):
        t = start + timedelta(minutes=random.randint(0, 60 * 14))
        u = random.choice(users)
        rows.append((t, f"10.0.0.{users.index(u) + 10}", u, random.choice(["OK"] * 9 + ["FAIL"])))
    # brute-force attack
    t = datetime(2026, 12, 1, 13, 20, 0)
    for i in range(12):
        rows.append((t + timedelta(seconds=10 * i), "185.220.101.7", "admin", "FAIL"))
    # off-hours login
    rows.append((datetime(2026, 12, 2, 3, 14, 22), "10.0.0.11", "murad", "OK"))
    # one user from many IPs
    for i, ip in enumerate(["91.10.4.2", "45.33.2.9", "77.88.1.5"]):
        rows.append((datetime(2026, 12, 1, 15, 0, 0) + timedelta(minutes=7 * i), ip, "leyla", "OK"))
    rows.sort()
    with open(path, "w") as f:
        for t, ip, u, s in rows:
            f.write(f"{t:%Y-%m-%d %H:%M:%S},{ip},{u},{s}\n")
    print(f"Sample log written: {path} ({len(rows)} lines)")


# ---------- database ----------
def connect(kind):
    if kind == "oracle":
        import oracledb
        conn = oracledb.connect(user=os.environ["ORA_USER"],
                                password=os.environ["ORA_PASS"],
                                dsn=os.environ["ORA_DSN"])
        return conn, ":{}"
    return sqlite3.connect(":memory:"), "?"


def ph(style, n):  # placeholder list for the DB driver
    return ", ".join(style.format(i + 1) if style != "?" else "?" for i in range(n))


def setup(conn):
    cur = conn.cursor()
    try:
        cur.execute("DROP TABLE login_events")
    except Exception:
        pass
    cur.execute("""
        CREATE TABLE login_events (
            event_time  VARCHAR2(19),
            event_date  VARCHAR2(10),
            hour_of_day NUMBER(2),
            ip          VARCHAR2(45),
            username    VARCHAR2(50),
            status      VARCHAR2(4)
        )""")
    conn.commit()


def load(conn, style, path):
    cur = conn.cursor()
    sql = f"INSERT INTO login_events VALUES ({ph(style, 6)})"
    n = 0
    with open(path) as f:
        for line in f:
            ts, ip, user, status = line.strip().split(",")
            dt = datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")
            cur.execute(sql, (ts, ts[:10], dt.hour, ip, user, status))
            n += 1
    conn.commit()
    return n


# ---------- detection ----------
def brute_force(conn):
    """Many FAILs from the same IP inside a short window (sliding window)."""
    cur = conn.cursor()
    cur.execute("SELECT ip, event_time FROM login_events WHERE status='FAIL' ORDER BY ip, event_time")
    by_ip = defaultdict(list)
    for ip, ts in cur.fetchall():
        by_ip[ip].append(datetime.strptime(ts, "%Y-%m-%d %H:%M:%S"))
    found = []
    for ip, times in by_ip.items():
        lo, best, best_start = 0, 0, None
        for hi in range(len(times)):
            while times[hi] - times[lo] > BRUTE_WINDOW:
                lo += 1
            if hi - lo + 1 > best:
                best, best_start = hi - lo + 1, times[lo]
        if best >= BRUTE_THRESHOLD:
            found.append(("BRUTE_FORCE", ip, f"{best} failed logins within 5 min, starting {best_start}"))
    return found


def off_hours(conn):
    cur = conn.cursor()
    cur.execute("""SELECT username, ip, event_time FROM login_events
                   WHERE status='OK' AND hour_of_day BETWEEN 0 AND 5
                   ORDER BY event_time""")
    return [("OFF_HOURS", f"{u} @ {ip}", f"successful login at {t}") for u, ip, t in cur.fetchall()]


def multi_ip(conn):
    cur = conn.cursor()
    cur.execute("""SELECT username, event_date, COUNT(DISTINCT ip) AS ips
                   FROM login_events WHERE status='OK'
                   GROUP BY username, event_date
                   HAVING COUNT(DISTINCT ip) >= 3
                   ORDER BY ips DESC""")
    return [("MULTI_IP", u, f"{n} different IPs on {d}") for u, d, n in cur.fetchall()]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--db", choices=["sqlite", "oracle"], default="sqlite")
    ap.add_argument("--log", default=LOG_FILE)
    a = ap.parse_args()
    if a.generate:
        generate_logs(a.log)
        return
    conn, style = connect(a.db)
    setup(conn)
    print(f"Loaded {load(conn, style, a.log)} events into {a.db}")
    alerts = brute_force(conn) + off_hours(conn) + multi_ip(conn)
    print(f"\n{len(alerts)} alert(s):")
    for kind, who, detail in alerts:
        print(f"  [{kind:11}] {who:25} {detail}")
    with open("report.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["type", "subject", "detail"])
        w.writerows(alerts)
    print("\nReport saved: report.csv")


if __name__ == "__main__":
    main()
