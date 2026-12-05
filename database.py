import sqlite3, hashlib
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "system.db"

def hp(p):
    return hashlib.sha256(p.encode()).hexdigest()

def setup_database():
    c = sqlite3.connect(DB_PATH)
    x = c.cursor()
    x.execute("""CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT,
        role TEXT DEFAULT 'admin',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    x.execute("""CREATE TABLE IF NOT EXISTS clients(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        client_name TEXT UNIQUE NOT NULL,
        ip_address TEXT DEFAULT '-',
        status TEXT DEFAULT 'OFFLINE',
        cpu REAL DEFAULT 0, ram REAL DEFAULT 0, disk REAL DEFAULT 0,
        net_sent REAL DEFAULT 0, net_recv REAL DEFAULT 0,
        last_seen TEXT DEFAULT CURRENT_TIMESTAMP,
        failed_login_count INTEGER DEFAULT 0,
        blocked INTEGER DEFAULT 0,
        authenticated INTEGER DEFAULT 0,
        blocked_at TEXT,
        block_reason TEXT DEFAULT '',
        login_username TEXT,
        login_password_hash TEXT)""")
    x.execute("""CREATE TABLE IF NOT EXISTS permissions(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT, client_name TEXT, permission TEXT,
        file_path TEXT DEFAULT '*', created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    x.execute("""CREATE TABLE IF NOT EXISTS audit_logs(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT, client_name TEXT DEFAULT '-',
        activity TEXT, timestamp TEXT DEFAULT CURRENT_TIMESTAMP)""")
    x.execute("""CREATE TABLE IF NOT EXISTS security_logs(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT, client_name TEXT DEFAULT '-',
        activity TEXT, severity TEXT DEFAULT 'MEDIUM',
        timestamp TEXT DEFAULT CURRENT_TIMESTAMP)""")
    x.execute("""CREATE TABLE IF NOT EXISTS client_events(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        client_name TEXT NOT NULL,
        event_type TEXT NOT NULL,
        details TEXT,
        file_path TEXT DEFAULT '',
        permission TEXT DEFAULT '',
        timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
        source_event_id INTEGER DEFAULT 0)""")
    x.execute("""CREATE TABLE IF NOT EXISTS file_event_dedup(
        client_name TEXT NOT NULL, source_event_id INTEGER NOT NULL,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(client_name, source_event_id))""")
    x.execute("""CREATE TABLE IF NOT EXISTS alert_throttle(
        client_name TEXT NOT NULL, file_path TEXT NOT NULL, requested TEXT NOT NULL,
        last_alert_at TEXT NOT NULL,
        UNIQUE(client_name, file_path, requested))""")
    x.execute("""CREATE TABLE IF NOT EXISTS client_screens(
        client_name TEXT PRIMARY KEY,
        image_path TEXT,
        updated_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    x.execute("""CREATE TABLE IF NOT EXISTS protected_files(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        client_name TEXT NOT NULL,
        file_path TEXT NOT NULL,
        enabled INTEGER DEFAULT 1,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(client_name,file_path))""")

    # Safe migrations for databases created by earlier project versions.
    cols = [r[1] for r in x.execute("PRAGMA table_info(users)")]
    if "password_hash" not in cols: x.execute("ALTER TABLE users ADD COLUMN password_hash TEXT")
    if "role" not in cols: x.execute('ALTER TABLE users ADD COLUMN role TEXT DEFAULT "admin"')

    pcols = [r[1] for r in x.execute("PRAGMA table_info(permissions)")]
    if "file_path" not in pcols: x.execute("ALTER TABLE permissions ADD COLUMN file_path TEXT DEFAULT '*'")

    ccols = [r[1] for r in x.execute("PRAGMA table_info(clients)")]
    migrations = [
        ("failed_login_count", "INTEGER DEFAULT 0"),
        ("blocked", "INTEGER DEFAULT 0"),
        ("authenticated", "INTEGER DEFAULT 0"),
        ("blocked_at", "TEXT"),
        ("block_reason", "TEXT DEFAULT ''"),
        ("login_username", "TEXT"),
        ("login_password_hash", "TEXT"),
    ]
    for col, typ in migrations:
        if col not in ccols: x.execute(f"ALTER TABLE clients ADD COLUMN {col} {typ}")

    ecols = [r[1] for r in x.execute("PRAGMA table_info(client_events)")]
    if "source_event_id" not in ecols: x.execute("ALTER TABLE client_events ADD COLUMN source_event_id INTEGER DEFAULT 0")

    acols = [r[1] for r in x.execute("PRAGMA table_info(audit_logs)")]
    if "client_name" not in acols: x.execute("ALTER TABLE audit_logs ADD COLUMN client_name TEXT DEFAULT '-'")
    scols = [r[1] for r in x.execute("PRAGMA table_info(security_logs)")]
    if "client_name" not in scols: x.execute("ALTER TABLE security_logs ADD COLUMN client_name TEXT DEFAULT '-'")

    # Manager is the only dashboard account. Client accounts are stored on
    # the client record and are validated by the monitoring server.
    x.execute("DELETE FROM users WHERE username='admin'")
    row = x.execute("SELECT id FROM users WHERE username='manager'").fetchone()
    if not row:
        x.execute("INSERT INTO users(username,password_hash,role) VALUES(?,?,?)",
                  ("manager", hp("Manager@123"), "manager"))

    # Ten independent employee/client credentials. The dashboard never uses
    # these credentials; they authenticate the corresponding client agent.
    for i in range(1, 11):
        name = f"CLIENT-{i:02d}"
        username = f"employee{i:02d}"
        password = f"Employee{i:02d}@123"
        x.execute("""INSERT OR IGNORE INTO clients(client_name,status,ip_address,failed_login_count,blocked,authenticated,login_username,login_password_hash)
                     VALUES(?, 'OFFLINE', '-', 0, 0, 0, ?, ?)""", (name, username, hp(password)))
        x.execute("""UPDATE clients SET login_username=?, login_password_hash=? WHERE client_name=? AND (login_username IS NULL OR login_username='')""", (username, hp(password), name))
        # Reset stale authentication/lock state on database setup.
        x.execute("UPDATE clients SET authenticated=0, blocked=0, failed_login_count=0, blocked_at=NULL, block_reason='' WHERE client_name=?", (name,))
        # Three-file demonstration policy: WRITE grants both READ and WRITE.
        # Each client has an independent policy for each sample file.
        permission_matrix = {
            "CLIENT-01": {"Employee_Access.xlsx": "WRITE", "Employee_Notes.docx": "READ", "Monthly_Security_Report.pdf": "READ"},
            "CLIENT-02": {"Employee_Access.xlsx": "READ", "Employee_Notes.docx": "WRITE", "Monthly_Security_Report.pdf": "READ"},
            "CLIENT-03": {"Employee_Access.xlsx": "READ", "Employee_Notes.docx": "READ", "Monthly_Security_Report.pdf": "WRITE"},
            "CLIENT-04": {"Employee_Access.xlsx": "WRITE", "Employee_Notes.docx": "READ", "Monthly_Security_Report.pdf": "READ"},
            "CLIENT-05": {"Employee_Access.xlsx": "READ", "Employee_Notes.docx": "WRITE", "Monthly_Security_Report.pdf": "READ"},
            "CLIENT-06": {"Employee_Access.xlsx": "READ", "Employee_Notes.docx": "READ", "Monthly_Security_Report.pdf": "WRITE"},
            "CLIENT-07": {"Employee_Access.xlsx": "WRITE", "Employee_Notes.docx": "WRITE", "Monthly_Security_Report.pdf": "READ"},
            "CLIENT-08": {"Employee_Access.xlsx": "READ", "Employee_Notes.docx": "READ", "Monthly_Security_Report.pdf": "WRITE"},
            "CLIENT-09": {"Employee_Access.xlsx": "WRITE", "Employee_Notes.docx": "READ", "Monthly_Security_Report.pdf": "READ"},
            "CLIENT-10": {"Employee_Access.xlsx": "READ", "Employee_Notes.docx": "WRITE", "Monthly_Security_Report.pdf": "READ"},
        }
        x.execute("DELETE FROM permissions WHERE client_name=?", (name,))
        for file_name, permission in permission_matrix[name].items():
            x.execute("""INSERT INTO permissions(username,client_name,permission,file_path)
                         VALUES(?,?,?,?)""", (username, name, permission, file_name))

    # Remove legacy Windows logon noise from the file-activity panel.
    x.execute("DELETE FROM client_events WHERE event_type IN ('LOGIN_SUCCESS','LOGIN_FAILED','WINDOWS_LOGIN_SUCCESS','WINDOWS_LOGIN_FAILED')")
    c.commit()
    c.close()
    print("Database setup completed:", DB_PATH)

if __name__ == "__main__":
    setup_database()
