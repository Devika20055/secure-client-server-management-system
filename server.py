import socket, threading, json, sqlite3, time, os
from pathlib import Path
from datetime import datetime

BASE = Path(__file__).resolve().parent
DB = BASE / "system.db"
SCREEN = BASE / "screens"
SCREEN.mkdir(exist_ok=True)



def db():
    c = sqlite3.connect(DB, timeout=10)
    c.row_factory = sqlite3.Row
    return c


def now():
    return datetime.now().isoformat(timespec="seconds")


def client_blocked(c, name):
    row = c.execute("SELECT blocked FROM clients WHERE client_name=?", (name,)).fetchone()
    return bool(row and row["blocked"])


def log_security(c, name, activity, severity="HIGH"):
    c.execute("""INSERT INTO security_logs(username,client_name,activity,severity,timestamp)
                 VALUES(?,?,?,?,?)""", ("client-agent", name, activity, severity, now()))


def permission_rules(c, name, path):
    """Return permissions for a specific protected file. Unknown paths are ignored."""
    target = Path(str(path or "")).name.lower()
    if not target or target in {"securefiles", "."}:
        return []
    rows = c.execute("SELECT file_path, permission FROM permissions WHERE client_name=?", (name,)).fetchall()
    return [r for r in rows if Path(str(r["file_path"] or "")).name.lower() == target]


def permission_allowed(c, name, path, requested):
    requested = str(requested or "").upper()
    if requested not in {"READ", "WRITE"}:
        return True
    rows = permission_rules(c, name, path)
    return any(str(r["permission"]).upper() == requested for r in rows)


def throttle_file_alert(c, name, path, requested, seconds=10):
    """Create a security alert at most once per client/file/action in a short window."""
    key_path = Path(str(path or "")).name.lower()
    now_ts = now()
    row = c.execute("SELECT last_alert_at FROM alert_throttle WHERE client_name=? AND file_path=? AND requested=?",
                    (name, key_path, requested)).fetchone()
    if row and row["last_alert_at"]:
        try:
            old = datetime.fromisoformat(row["last_alert_at"])
            if (datetime.fromisoformat(now_ts) - old).total_seconds() < seconds:
                return False
        except Exception:
            pass
    c.execute("""INSERT INTO alert_throttle(client_name,file_path,requested,last_alert_at)
                 VALUES(?,?,?,?)
                 ON CONFLICT(client_name,file_path,requested)
                 DO UPDATE SET last_alert_at=excluded.last_alert_at""",
              (name, key_path, requested, now_ts))
    return True

def save_heartbeat(d, addr):
    name = str(d.get("client", "UNKNOWN"))[:80]
    c = db()
    row = c.execute("SELECT blocked,authenticated FROM clients WHERE client_name=?", (name,)).fetchone()
    if not row:
        c.close()
        return {"authenticated": False, "auth_required": True, "blocked": False, "status": "OFFLINE"}
    if row["blocked"] or not row["authenticated"]:
        result = {
            "authenticated": bool(row["authenticated"]),
            "auth_required": not bool(row["authenticated"]),
            "blocked": bool(row["blocked"]),
            "status": "BLOCKED" if row["blocked"] else "AUTH_REQUIRED",
        }
        c.close()
        return result
    c.execute("""UPDATE clients SET ip_address=?, status='ONLINE', cpu=?, ram=?, disk=?,
                 net_sent=?, net_recv=?, last_seen=? WHERE client_name=?""",
              (addr[0], d.get("cpu",0), d.get("ram",0), d.get("disk",0),
               d.get("net_sent",0), d.get("net_recv",0), now(), name))
    c.commit(); c.close()
    return {"authenticated": True, "auth_required": False, "blocked": False, "status": "ONLINE"}


def authenticate_client(c, name, username, password):
    row = c.execute("SELECT failed_login_count,blocked,login_username,login_password_hash FROM clients WHERE client_name=?", (name,)).fetchone()
    if not row:
        return {"ok": False, "error": "Unknown client ID"}
    supplied_user = str(username or "").strip()
    password_ok = bool(row["login_username"] and row["login_password_hash"] and supplied_user == row["login_username"] and __import__('hashlib').sha256(str(password or "").encode()).hexdigest() == row["login_password_hash"])
    if password_ok:
        c.execute("""UPDATE clients SET failed_login_count=0, blocked=0,
                     authenticated=1, status='ONLINE', blocked_at=NULL, block_reason=''
                     WHERE client_name=?""", (name,))
        c.execute("""INSERT INTO client_events(client_name,event_type,details,file_path,permission,timestamp)
                     VALUES(?,?,?,?,?,?)""", (name, "AUTH_SUCCESS", f"Client authenticated as {supplied_user}", "", "", now()))
        c.execute("""INSERT INTO audit_logs(username,client_name,activity,timestamp)
                     VALUES(?,?,?,?)""", (supplied_user, name, "CLIENT AUTHENTICATION SUCCESS", now()))
        return {"ok": True, "authenticated": True, "blocked": False, "failed": 0, "status": "ONLINE"}

    count = int(row["failed_login_count"] or 0) + 1
    blocked = count >= 3
    c.execute("""UPDATE clients SET failed_login_count=?, blocked=?, authenticated=0,
                 status=?, blocked_at=CASE WHEN ? THEN ? ELSE blocked_at END,
                 block_reason=CASE WHEN ? THEN '3 wrong username/password attempts' ELSE block_reason END
                 WHERE client_name=?""",
              (count, int(blocked), "BLOCKED" if blocked else "AUTH_REQUIRED",
               int(blocked), now() if blocked else None, int(blocked), name))
    c.execute("""INSERT INTO client_events(client_name,event_type,details,file_path,permission,timestamp,source_event_id)
                 VALUES(?,?,?,?,?,?,?)""",
              (name, "AUTH_FAILED", f"Wrong username/password ({count}/3)", "", "", now()))
    severity = "HIGH" if blocked else "MEDIUM"
    log_security(c, name, f"WRONG USERNAME/PASSWORD: attempt {count}/3" + (" - CLIENT BLOCKED" if blocked else ""), severity)
    c.execute("""INSERT INTO audit_logs(username,client_name,activity,timestamp)
                 VALUES(?,?,?,?)""", ("server-auth", name, f"CLIENT AUTH FAILED {count}/3 for {supplied_user or 'unknown'}", now()))
    return {"ok": False, "authenticated": False, "blocked": blocked, "failed": count,
            "status": "BLOCKED" if blocked else "AUTH_REQUIRED", "error": "Invalid client username or password"}


def save_event(d, addr):
    name = str(d.get("client","UNKNOWN"))[:80]
    event_type = str(d.get("event_type","ACTIVITY"))[:80].upper()
    details = str(d.get("details",""))[:1000]
    path = str(d.get("file_path",""))[:500]
    perm = str(d.get("permission","")).upper()[:80]
    severity = str(d.get("severity","INFO")).upper()[:20]
    source_event_id = int(d.get("source_event_id") or 0)
    event_timestamp = str(d.get("event_timestamp") or now())[:40]

    c = db()
    row = c.execute("SELECT blocked,authenticated FROM clients WHERE client_name=?", (name,)).fetchone()
    if not row or not row["authenticated"]:
        c.close()
        return {"authenticated": False, "auth_required": True, "blocked": bool(row and row["blocked"]),
                "status": "BLOCKED" if row and row["blocked"] else "AUTH_REQUIRED"}
    blocked = bool(row["blocked"])

    # Ignore exact duplicate Windows events if the client retries a packet.
    if source_event_id:
        try:
            c.execute("INSERT INTO file_event_dedup(client_name,source_event_id) VALUES(?,?)", (name, source_event_id))
        except sqlite3.IntegrityError:
            c.close()
            return {"authenticated": True, "auth_required": False, "blocked": blocked,
                    "status": "BLOCKED" if blocked else "ONLINE", "duplicate": True}

    # Windows logon events are deliberately not shown as file activity and
    # do not participate in the shared-password 3-attempt lockout.
    if event_type in {"LOGIN_FAILED", "LOGIN_SUCCESS", "WINDOWS_LOGIN_FAILED", "WINDOWS_LOGIN_SUCCESS"}:
        c.close()
        return {"authenticated": True, "auth_required": False, "blocked": False, "status": "ONLINE"}

    requested = perm if perm in {"READ", "WRITE"} else (
        "WRITE" if event_type in {"FILE_WRITE", "FILE_MODIFIED", "FILE_DELETED"} else
        "READ" if event_type in {"FILE_OPENED", "FILE_READ"} else ""
    )
    if event_type.startswith("FILE_") and requested:
        rules = permission_rules(c, name, path)
        # Folder/unknown-object accesses are monitoring noise, not permission violations.
        if not rules:
            c.commit(); c.close()
            return {"authenticated": True, "auth_required": False, "blocked": blocked, "status": "BLOCKED" if blocked else "ONLINE", "ignored": True}
        # WRITE permission means READ + WRITE. READ permission means READ only.
        allowed = (not blocked) and any(
            str(r["permission"]).upper() == requested
            or (requested == "READ" and str(r["permission"]).upper() == "WRITE")
            for r in rules
        )
        if not allowed:
            event_type = "FILE_ACCESS_BLOCKED"
            perm = f"{requested} DENIED"
            details = f"{details} | Access blocked by security policy"
            severity = "HIGH"
            if requested == "WRITE" and throttle_file_alert(c, name, path, requested):
                log_security(c, name, f"FILE ACCESS BLOCKED: {Path(path).name} (WRITE)", "HIGH")
        else:
            perm = f"{requested} ALLOWED"

    # Collapse repeated READ notifications generated while one application opens
    # or previews the same file. Keep the first event as the visible FILE_OPENED row.
    # Exact Windows EventRecordID duplicates are already handled above.
    if event_type in {"FILE_OPENED", "FILE_READ"} and requested == "READ":
        previous = c.execute(
            """SELECT timestamp FROM client_events
               WHERE client_name=? AND lower(file_path)=lower(?)
                 AND event_type IN ('FILE_OPENED','FILE_READ')
                 AND permission LIKE 'READ%'
               ORDER BY id DESC LIMIT 1""",
            (name, path)
        ).fetchone()
        if previous:
            try:
                current_dt = datetime.fromisoformat(event_timestamp.replace("Z", "+00:00"))
                previous_dt = datetime.fromisoformat(str(previous["timestamp"]).replace("Z", "+00:00"))
                delta = (current_dt - previous_dt).total_seconds()
                if 0 <= delta <= 4:
                    c.commit()
                    c.close()
                    return {"authenticated": True, "auth_required": False,
                            "blocked": blocked, "status": "BLOCKED" if blocked else "ONLINE",
                            "duplicate_activity": True}
            except (TypeError, ValueError):
                # If timestamps cannot be compared, preserve the event rather than
                # risk suppressing a genuine file access.
                pass

    # File Permission & Activity stores the actual Windows event time.
    c.execute("""INSERT INTO client_events(client_name,event_type,details,file_path,permission,timestamp,source_event_id)
                 VALUES(?,?,?,?,?,?,?)""", (name,event_type,details,path,perm,event_timestamp,source_event_id))
    c.execute("""INSERT INTO audit_logs(username,client_name,activity,timestamp)
                 VALUES(?,?,?,?)""", ("client-agent", name, f"{event_type}: {details}", event_timestamp))
    c.execute("UPDATE clients SET ip_address=?, last_seen=? WHERE client_name=?", (addr[0], now(), name))
    c.commit(); c.close()
    return {"authenticated": True, "auth_required": False, "blocked": blocked,
            "status": "BLOCKED" if blocked else "ONLINE"}


def handle_line(d, addr):
    kind = d.get("kind")
    if kind == "disconnect":
        name = str(d.get("client", "UNKNOWN"))[:80]
        c = db()
        c.execute("""UPDATE clients SET status=CASE WHEN blocked=1 THEN 'BLOCKED' ELSE 'OFFLINE' END,
                     authenticated=0, cpu=0, ram=0, disk=0, net_sent=0, net_recv=0
                     WHERE client_name=?""", (name,))
        c.commit()
        c.close()
        return {"ok": True, "authenticated": False, "status": "OFFLINE"}
    if kind == "auth":
        name = str(d.get("client", "UNKNOWN"))[:80]
        c = db()
        result = authenticate_client(c, name, d.get("username", ""), d.get("password", ""))
        c.commit(); c.close()
        return result
    if kind == "event":
        return save_event(d, addr)
    return save_heartbeat(d, addr)


def monitor_conn(conn, addr):
    try:
        buf = b""
        while True:
            q = conn.recv(16384)
            if not q: break
            buf += q
            while b"\n" in buf:
                raw, buf = buf.split(b"\n", 1)
                if raw.strip():
                    try:
                        result = handle_line(json.loads(raw), addr)
                        conn.sendall((json.dumps(result or {"ok": True}) + "\n").encode())
                    except Exception as e:
                        conn.sendall((json.dumps({"ok": False, "error": str(e)}) + "\n").encode())
                        print("Bad monitor packet:", e)
    finally:
        conn.close()


def monitor():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 5020)); s.listen(50)
    print("Monitoring server: 5020")
    print("Per-client credentials enabled: CLIENT-01 through CLIENT-10")
    while True:
        c,a = s.accept(); threading.Thread(target=monitor_conn,args=(c,a),daemon=True).start()


def screen_conn(c, addr):
    try:
        header=b""
        while b"\n" not in header:
            part=c.recv(64)
            if not part: return
            header += part
        hs, data = header.split(b"\n",1)
        first=hs.decode().split("|",1); name=first[0]; size=int(first[1])
        cdb=db(); row=cdb.execute("SELECT blocked,authenticated FROM clients WHERE client_name=?",(name,)).fetchone(); cdb.close()
        if not row or row["blocked"] or not row["authenticated"]: return
        while len(data)<size:
            part=c.recv(min(65536,size-len(data)))
            if not part: break
            data += part
        if len(data)>=size:
            safe="".join(ch for ch in name if ch.isalnum() or ch in "-_")[:80] or "UNKNOWN"
            path=SCREEN/f"{safe}.png"; path.write_bytes(data[:size])
            cdb=db(); cdb.execute("""INSERT INTO client_screens(client_name,image_path,updated_at)
                           VALUES(?,?,?) ON CONFLICT(client_name) DO UPDATE SET
                           image_path=excluded.image_path,updated_at=excluded.updated_at""", (safe,str(path),now()))
            cdb.commit(); cdb.close()
    except Exception as e: print("Screen error:",e)
    finally: c.close()


def screen_server():
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("0.0.0.0",5019)); s.listen(30)
    print("Screen server: 5019")
    while True:
        c,a=s.accept(); threading.Thread(target=screen_conn,args=(c,a),daemon=True).start()


def offline():
    while True:
        try:
            c=db(); c.execute("""UPDATE clients SET status='OFFLINE'
                         WHERE blocked=0 AND authenticated=1 AND julianday(last_seen) < julianday('now','-10 seconds')"""); c.commit(); c.close()
        except Exception as e: print("Offline checker:",e)
        time.sleep(3)


def reset_stale_sessions():
    """A new server process starts with no active client logins from an old run."""
    c = db()
    c.execute("""UPDATE clients SET
                 status=CASE WHEN blocked=1 THEN 'BLOCKED' ELSE 'OFFLINE' END,
                 authenticated=0, cpu=0, ram=0, disk=0, net_sent=0, net_recv=0
                 WHERE client_name LIKE 'CLIENT-%'""")
    # Old screen snapshots must not be mistaken for live screens after restart.
    c.execute("DELETE FROM client_screens")
    c.commit()
    c.close()
    for old_image in SCREEN.glob("CLIENT-*.png"):
        try:
            old_image.unlink()
        except OSError:
            pass
    print("Old client sessions cleared; all clients require a fresh login.")


if __name__=="__main__":
    reset_stale_sessions()
    print("Secure Client Server started")
    threading.Thread(target=monitor,daemon=True).start()
    threading.Thread(target=screen_server,daemon=True).start()
    threading.Thread(target=offline,daemon=True).start()
    while True: time.sleep(3600)
