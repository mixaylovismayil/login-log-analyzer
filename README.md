# Login Log Analyzer

Python tool that loads login logs into a database (SQLite, or Oracle SQL via `oracledb`) and detects suspicious activity.

**Detections**
- Brute-force: 5+ failed logins from one IP within 5 minutes (sliding window)
- Off-hours: successful logins between 00:00 and 05:59
- Multi-IP: one user logging in from 3+ distinct IPs on the same day (SQL `GROUP BY ... HAVING`)

**Run**
```
python log_analyzer.py --generate     # sample auth.log
python log_analyzer.py                # SQLite
pip install oracledb
set ORA_USER=... ORA_PASS=... ORA_DSN=localhost/XEPDB1
python log_analyzer.py --db oracle    # Oracle
```
Output: console alerts + `report.csv`.
