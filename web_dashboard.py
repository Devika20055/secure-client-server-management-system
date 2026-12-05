from flask import Flask, render_template_string, request, redirect, session, send_from_directory, url_for
import sqlite3
import hashlib
from pathlib import Path
import time
import os
import secrets

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "system.db"
SCREEN_DIR = BASE_DIR / "screens"
SCREEN_DIR.mkdir(exist_ok=True)


def db():
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    return c


def hp(p):
    return hashlib.sha256(p.encode()).hexdigest()


def logged():
    return "username" in session


def clients():
    c = db(); rows = c.execute("SELECT client_name,ip_address,status,cpu,ram,disk,net_sent,net_recv,last_seen FROM clients ORDER BY client_name").fetchall(); c.close(); return rows


def gauge(value, label, color="cyan"):
    try:
        v=max(0,min(float(value or 0),100))
    except Exception:
        v=0
    return f'<div class="gaugebox"><div class="gauge {color}" style="--value:{v}%;"><div class="gaugeinner"><strong>{v:.1f}%</strong><span>{label}</span></div></div></div>'


def shell(title, body, active="Overview", refresh=False):
    nav = [
        ("Overview", "/dashboard", "⌂"),
        ("Live Monitoring", "/live-monitoring", "◉"),
        ("Live Stream", "/live-stream", "▣"),
        ("Security Center", "/security", "◆"),
        ("Authentication", "/authentication", "◎"),
        ("Resource Monitor", "/resources", "◌"),
        ("Permissions", "/permissions", "⌑"),
        ("Activity Logs", "/activity", "≡"),
    ]
    items = "".join(f'<a class="navitem {"active" if n==active else ""}" href="{u}"><b>{i}</b><span>{n}</span></a>' for n,u,i in nav)
    refresh_js = '<script>setTimeout(()=>location.reload(),5000)</script>' if refresh else ''
    return render_template_string(SHELL, title=title, active=active, items=items, body=body, username=session.get("username","admin"), refresh_js=refresh_js)

SHELL = r'''
<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{title}}</title>
<style>
:root{--bg:#020307;--panel:#050912;--panel2:#08101d;--line:#16243a;--txt:#edf7ff;--mut:#71859e;--cyan:#20d7ff;--blue:#416cff;--violet:#8b4dff;--green:#32e39a;--yellow:#f2c95c;--red:#ff4f72}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at 72% -10%,#101d38 0,#03060c 34%,#010205 75%);color:var(--txt);font-family:Inter,Segoe UI,Arial,sans-serif}.app{display:flex;min-height:100vh}.side{position:fixed;left:0;top:0;bottom:0;width:270px;background:rgba(2,6,12,.985);border-right:1px solid var(--line);padding:24px 16px;z-index:10}.brand{padding:4px 10px 24px;border-bottom:1px solid var(--line);margin-bottom:18px}.brand strong{display:block;font-size:20px;letter-spacing:2px}.brand small{color:var(--mut);font-size:9px;letter-spacing:2px}.brandicon{color:var(--cyan);font-size:25px}.navitem{display:flex;gap:13px;align-items:center;text-decoration:none;color:#9eb1c9;padding:13px 14px;border-radius:12px;margin:5px 0}.navitem:hover{background:#101f36;color:white}.navitem.active{background:linear-gradient(90deg,#113a57,#20204e);color:white;box-shadow:inset 3px 0 var(--cyan)}.navitem b{width:22px;text-align:center;color:var(--cyan)}.user{position:absolute;bottom:18px;left:16px;right:16px;border-top:1px solid var(--line);padding:15px 10px;color:var(--mut);font-size:12px}.side:after{content:"";position:absolute;left:12px;right:12px;bottom:72px;height:150px;border-radius:18px;background:linear-gradient(to top,rgba(2,6,12,.98),rgba(2,6,12,.15)),url("/assets/robot_panel.png") center 38%/cover no-repeat;opacity:.32;pointer-events:none;border:1px solid #15263d;box-shadow:0 0 30px #000 inset}.user{z-index:2}.main{margin-left:270px;width:calc(100% - 270px);padding:28px 34px 45px}.top{display:flex;justify-content:space-between;align-items:center;margin-bottom:24px}.eyebrow{color:var(--cyan);font-size:11px;letter-spacing:2px;text-transform:uppercase}.title{font-size:31px;margin:5px 0;font-weight:750}.sub{color:var(--mut);font-size:13px}.pill{border:1px solid var(--line);background:#050b14;padding:9px 13px;border-radius:20px;color:#b7c9df;font-size:12px}.grid{display:grid;gap:18px}.kpis{grid-template-columns:repeat(4,1fr)}.two{grid-template-columns:1.4fr 1fr}.three{grid-template-columns:repeat(3,1fr)}.card{background:linear-gradient(145deg,rgba(8,15,26,.98),rgba(3,7,13,.99));border:1px solid var(--line);border-radius:18px;padding:20px;box-shadow:0 18px 50px #0003}.kpi .label{color:var(--mut);font-size:12px}.kpi .num{font-size:32px;font-weight:800;margin-top:9px}.accent{color:var(--cyan)}.green{color:var(--green)}.yellow{color:var(--yellow)}.red{color:var(--red)}.violet{color:var(--violet)}.bar{height:10px;background:#0b1523;border-radius:10px;overflow:hidden;margin:8px 0 16px}.fill{height:100%;border-radius:10px;background:linear-gradient(90deg,var(--cyan),var(--blue),var(--violet))}.row{display:flex;justify-content:space-between;gap:14px}.mut{color:var(--mut)}table{width:100%;border-collapse:collapse;font-size:12px}th,td{text-align:left;padding:13px 10px;border-bottom:1px solid #1b2d46}th{color:#7f97b4;font-size:10px;text-transform:uppercase;letter-spacing:1px}.status{display:inline-flex;padding:5px 9px;border-radius:12px;background:#0d2b27;color:var(--green);font-size:10px}.status.off{background:#2b1620;color:var(--red)}.clientcard{display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;padding:16px;border:1px solid var(--line);border-radius:15px;background:#050a13}.metric{min-width:150px}.metric b{font-size:12px}.metric small{float:right;color:#a9bdd4}.screenwrap{background:#02050a;border:1px solid #27415f;border-radius:18px;min-height:600px;display:flex;align-items:center;justify-content:center;overflow:hidden;position:relative}.screenwrap img{max-width:100%;max-height:700px;width:auto;height:auto;display:block}.empty{text-align:center;color:var(--mut);padding:80px}.fullscreen{position:absolute;right:16px;top:16px;background:#0d1d33;color:white;border:1px solid #365271;border-radius:10px;padding:10px 13px;cursor:pointer}.alert{border-left:4px solid var(--red);background:#160e17;border-radius:12px;padding:18px;margin:10px 0}.authbox{padding:25px;background:#050a13;border:1px solid var(--line);border-radius:15px}.loginbody{min-height:100vh;display:grid;place-items:center;background:radial-gradient(circle at 30% 10%,#17356b,#050914 45%)}.login{width:min(460px,92vw);background:#050a13eF;border:1px solid #294363;border-radius:24px;padding:36px;box-shadow:0 30px 100px #0008}.login h1{margin:4px 0 10px}.input{width:100%;padding:14px;border-radius:10px;border:1px solid #294363;background:#02060c;color:white;margin:8px 0 15px}.btn{width:100%;padding:14px;border:0;border-radius:11px;background:linear-gradient(90deg,var(--cyan),var(--blue),var(--violet));color:white;font-weight:800;cursor:pointer}.notice{padding:12px;border-radius:10px;background:#321725;color:#ff9bb0;margin-bottom:16px}.bigtitle{font-size:25px;margin:0 0 6px}.listbox{display:grid;gap:10px}.tag{display:inline-block;padding:5px 9px;border-radius:9px;background:#12243d;color:#9ec7ff;font-size:10px}
.gaugebox{display:flex;justify-content:center;align-items:center}.gauge{--value:0%;width:138px;height:138px;border-radius:50%;background:conic-gradient(from -90deg,var(--cyan) 0 var(--value),#172840 var(--value) 100%);display:grid;place-items:center;box-shadow:0 0 32px #28d9ff22}.gauge.green{background:conic-gradient(from -90deg,var(--green) 0 var(--value),#172840 var(--value) 100%)}.gauge.yellow{background:conic-gradient(from -90deg,var(--yellow) 0 var(--value),#172840 var(--value) 100%)}.gauge.red{background:conic-gradient(from -90deg,var(--red) 0 var(--value),#172840 var(--value) 100%)}.gauge.violet{background:conic-gradient(from -90deg,var(--violet) 0 var(--value),#172840 var(--value) 100%)}.gaugeinner{width:106px;height:106px;border-radius:50%;background:#02060c;display:grid;place-content:center;text-align:center}.gaugeinner strong{font-size:21px}.gaugeinner span{font-size:9px;color:var(--mut);letter-spacing:1.2px;text-transform:uppercase;margin-top:3px}.metricgrid{display:grid;grid-template-columns:repeat(3,1fr);gap:16px;margin-top:18px}.hero{padding:26px;border-radius:22px;background:linear-gradient(135deg,#0d2038,#15133a 55%,#101a2e);border:1px solid #2a4769;position:relative;overflow:hidden}.hero:before{content:"";position:absolute;width:300px;height:300px;border-radius:50%;right:-100px;top:-160px;background:#28d9ff18}.hero h2{font-size:30px;margin:0 0 8px}.hero p{color:var(--mut);max-width:720px;line-height:1.7}.actionrow{display:flex;gap:10px;flex-wrap:wrap}.action{display:inline-flex;text-decoration:none;color:white;padding:10px 14px;border-radius:11px;background:#10233d;border:1px solid #2a4664;font-size:12px}.action:hover{background:#173454;border-color:var(--cyan)}.kpi{position:relative;overflow:hidden}.kpi:after{content:"";position:absolute;width:140px;height:140px;border-radius:50%;right:-70px;top:-70px;background:radial-gradient(circle,#28d9ff20,transparent 68%)}
@media(max-width:1000px){.side{width:78px}.brand strong,.brand small,.navitem span,.user span{display:none}.main{margin-left:78px;width:calc(100% - 78px)}.kpis,.three{grid-template-columns:1fr 1fr}.two{grid-template-columns:1fr}}
</style></head><body><div class="app"><aside class="side"><div class="brand"><div class="brandicon">✦</div><strong>COMMAND<br>CENTER</strong><small>SECURE DESKTOP</small></div><nav>{{items|safe}}</nav><div class="user">SIGNED IN<br><b>{{username}}</b> · <a href="/logout" style="color:#8fa6c0">Logout</a></div></aside><main class="main">{{body|safe}}</main></div>{{refresh_js|safe}}</body></html>
'''

LOGIN = r'''<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Secure Command Center</title><style>
:root{--cyan:#20d7ff;--blue:#416cff;--violet:#8b4dff;--mut:#71859e;--line:#17263d}*{box-sizing:border-box}body{margin:0;min-height:100vh;background:#010205;color:#eef7ff;font-family:Segoe UI,Arial,sans-serif}.login-shell{min-height:100vh;display:grid;grid-template-columns:1.15fr .85fr;background:radial-gradient(circle at 20% 50%,#07162a 0,#010205 55%)}.visual{position:relative;min-height:100vh;overflow:hidden;background:#02060d url('/assets/robot_panel.png') center/cover no-repeat}.visual:after{content:"";position:absolute;inset:0;background:linear-gradient(90deg,rgba(1,4,8,.15),rgba(1,4,8,.72) 78%,#010205 100%)}.visual-content{position:absolute;z-index:2;left:7%;bottom:8%;max-width:570px}.visual-content .ey{color:var(--cyan);letter-spacing:3px;font-size:11px}.visual-content h2{font-size:46px;line-height:1.05;margin:10px 0;background:linear-gradient(90deg,#fff,var(--cyan),#9b73ff);-webkit-background-clip:text;color:transparent}.visual-content p{color:#9bb0c8;line-height:1.7;max-width:510px}.chips{display:flex;gap:8px;flex-wrap:wrap;margin-top:18px}.chip{border:1px solid #173653;background:#04101dca;padding:8px 11px;border-radius:10px;color:#a9d7ef;font-size:10px}.login-side{display:flex;align-items:center;justify-content:center;padding:50px;background:radial-gradient(circle at 30% 20%,#0b1630,#010205 60%)}.box{width:min(470px,92vw);padding:38px;background:linear-gradient(145deg,#07101cfa,#03070df8);border:1px solid #1a3450;border-radius:28px;box-shadow:0 30px 100px #000b}.logo{font-size:34px;color:var(--cyan);text-shadow:0 0 22px #20d7ff66}.ey{font-size:10px;letter-spacing:2.5px;color:var(--cyan)}.box h1{font-size:35px;margin:8px 0}.sub{color:var(--mut);margin:0 0 26px;line-height:1.6}.inp{width:100%;padding:15px;margin:8px 0 16px;background:#02060c;border:1px solid #1a3450;border-radius:12px;color:white;outline:none}.inp:focus{border-color:var(--cyan);box-shadow:0 0 0 3px #20d7ff12}.btn{width:100%;padding:15px;border:0;border-radius:12px;background:linear-gradient(100deg,#10bde7,#416cff,#8b4dff);color:#fff;font-weight:800;letter-spacing:.5px;box-shadow:0 12px 30px #416cff33;cursor:pointer}.secure-note{margin-top:20px;padding:12px;border:1px solid #152d46;border-radius:12px;color:#71859e;font-size:11px}.secure-note b{color:#20d7ff}@media(max-width:900px){.login-shell{grid-template-columns:1fr}.visual{min-height:300px}.visual-content{bottom:8%;left:6%}.visual-content h2{font-size:32px}.login-side{padding:25px}.box{width:min(500px,94vw)}}
</style></head><body><div class="login-shell"><section class="visual"><div class="visual-content"><div class="ey">SECURE CLIENT-SERVER MANAGEMENT</div><h2>Smarter Monitoring.<br>Deeper Security.</h2><p></p><div class="chips"><span class="chip">◉ LIVE MONITORING</span><span class="chip">▣ LIVE STREAM</span><span class="chip">◆ SECURITY</span><span class="chip">◎ AUTHENTICATION</span></div></div></section><section class="login-side"><div class="box"><div class="logo">✦</div><div class="ey">SECURE COMMAND CENTER</div><h1>Welcome Back</h1><p class="sub">Sign in to enter your protected network desktop.</p><form method="post"><label>Username</label><input class="inp" name="username" autocomplete="username" required><label>Password</label><input class="inp" name="password" type="password" autocomplete="current-password" required><button class="btn">ENTER SECURE DESKTOP</button></form><div class="secure-note"><b>● MANAGER ACCESS ONLY</b><br>Use the manager account to open the server dashboard. Client employee credentials are separate.</div></div></section></div></body></html>'''




def page(title, active, content, refresh=False):
    return shell(title, f'''<div class="top"><div><div class="eyebrow">SECURE DESKTOP / {active.upper()}</div><div class="title">{title}</div><div class="sub">Real-time workspace - updates automatically while this page is open.</div></div><div class="pill">● SYSTEM ONLINE</div></div>{content}''', active, refresh)

@app.route("/", methods=["GET","POST"])
def login():
    if logged(): return redirect("/dashboard")
    if request.method=="POST":
        u=request.form.get("username","").strip(); p=request.form.get("password","")
        c=db(); row=c.execute("SELECT username,password_hash FROM users WHERE username=?",(u,)).fetchone()
        if row and row["password_hash"] == hp(p):
            c.execute("INSERT INTO audit_logs(username,client_name,activity) VALUES(?,?,?)",(u,"-","LOGIN SUCCESS")); c.commit(); c.close(); session["username"]=u; return redirect("/dashboard")
        c.execute("INSERT INTO audit_logs(username,client_name,activity) VALUES(?,?,?)",(u,"-","LOGIN FAILED")); c.commit(); c.close(); error='<div class="err">Invalid username or password.</div>'
    return render_template_string(LOGIN)

@app.route("/dashboard")
def dashboard():
    if not logged(): return redirect("/")
    cs=clients(); online=sum(x["status"]=="ONLINE" for x in cs); blocked=sum(x["status"]=="BLOCKED" for x in cs); total=len(cs); avgcpu=sum((x["cpu"] or 0) for x in cs)/total if total else 0
    cards=f'''<div class="grid kpis"><div class="card kpi"><div class="label">CLIENT SLOTS</div><div class="num accent">10</div><div class="mut">{online} online now</div></div><div class="card kpi"><div class="label">CONNECTED NOW</div><div class="num green">{online}</div><div class="mut">Live agents</div></div><div class="card kpi"><div class="label">AVG CPU</div><div class="num violet">{avgcpu:.1f}%</div><div class="mut">Live fleet reading</div></div><div class="card kpi"><div class="label">BLOCKED CLIENTS</div><div class="num red">{blocked}</div><div class="mut">3 failed logins lock a client</div></div></div>'''
    rows="".join(f'''<tr><td><b>{x["client_name"]}</b></td><td>{x["ip_address"]}</td><td><span class="status {"" if x["status"]=="ONLINE" else "off"}">{x["status"]}</span></td><td>{x["cpu"] or 0:.1f}%</td><td>{x["ram"] or 0:.1f}%</td><td>{x["disk"] or 0:.1f}%</td><td><a class="action" href="/client/{x["client_name"]}">OPEN CLIENT</a></td></tr>''' for x in cs)
    content=cards+f'''<div class="card" style="margin-top:18px"><div class="bigtitle">Client Fleet - 01 to 10</div><p class="mut">Click any client to open live details, security history, file permissions and live screen.</p><table><tr><th>Client</th><th>IP</th><th>Status</th><th>CPU</th><th>RAM</th><th>Disk</th><th>Details</th></tr>{rows}</table></div>'''
    return page("Overview","Overview",content,True)

def gauge_live(value,label,element_id,color):
    try: v=max(0,min(float(value or 0),100))
    except: v=0
    return f'''<div class="gaugebox"><div class="gauge {color}" style="--value:{v}%"><div class="gaugeinner"><strong id="{element_id}">{v:.1f}%</strong><span>{label}</span></div></div></div>'''

@app.route("/client/<name>")
def client_detail(name):
    if not logged(): return redirect("/")
    c=db()
    cl=c.execute("SELECT * FROM clients WHERE client_name=?",(name,)).fetchone()
    events=c.execute("""SELECT event_type,details,file_path,permission,timestamp
                        FROM client_events WHERE client_name=? AND event_type LIKE 'FILE_%' ORDER BY id DESC LIMIT 30""",(name,)).fetchall()
    perms=c.execute("""SELECT client_name,username,permission,file_path,created_at
                       FROM permissions WHERE client_name=? ORDER BY id DESC""",(name,)).fetchall()
    alerts=c.execute("""SELECT activity,severity,timestamp
                        FROM security_logs WHERE client_name=? ORDER BY id DESC LIMIT 15""",(name,)).fetchall()
    auth_attempts=c.execute("""SELECT event_type,details,timestamp
                              FROM client_events WHERE client_name=?
                              AND event_type IN ('AUTH_FAILED','AUTH_SUCCESS')
                              ORDER BY id DESC LIMIT 30""",(name,)).fetchall()
    c.close()
    if not cl: return "Client not found",404

    cpu=float(cl["cpu"] or 0); ram=float(cl["ram"] or 0); disk=float(cl["disk"] or 0)
    evrows="".join(
        f'<tr><td>{e["timestamp"]}</td><td><span class="tag">{e["event_type"]}</span></td>'
        f'<td>{e["details"]}</td><td>{Path(e["file_path"]).name if e["file_path"] else "-"}</td><td>{e["permission"] or "-"}</td></tr>'
        for e in events
    ) or '<tr><td colspan="5">No client events yet.</td></tr>'
    prows="".join(
        f'<tr><td>{p["client_name"]}</td><td>{Path(p["file_path"]).name if p["file_path"] != "*" else "*"}</td>'
        f'<td><span class="tag">{p["permission"]}</span></td><td>{p["created_at"]}</td></tr>'
        for p in perms
    ) or '<tr><td colspan="4">No permissions configured.</td></tr>'
    arows="".join(
        f'<tr><td>{a["timestamp"]}</td><td><span class="tag">{a["severity"]}</span></td>'
        f'<td class="red">{a["activity"]}</td></tr>' for a in alerts
    ) or '<tr><td colspan="3">No security alerts.</td></tr>'
    authrows="".join(
        f'<tr><td>{a["timestamp"]}</td><td><span class="tag">{a["event_type"]}</span></td>'
        f'<td>{a["details"] or "-"}</td></tr>' for a in auth_attempts
    ) or '<tr><td colspan="3">No authentication attempts recorded.</td></tr>'

    path=SCREEN_DIR/f"{name}.png"; exists=path.exists()
    img=(f'<img src="/screen/{name}?t={int(time.time())}" onclick="fs(this)">'
         f'<button class="fullscreen" onclick="fs(document.querySelector(\'.screenwrap img\'))">FULL SCREEN</button>'
         if exists else '<div class="empty"><h2>No live screen received</h2><p>Start this client with <b>--screen</b>.</p></div>')

    lock = bool(cl["blocked"])
    status_class = "" if cl["status"]=="ONLINE" else "off"
    lock_banner = (
        f'<div class="alert"><b class="red">CLIENT BLOCKED</b>'
        f'<div style="margin-top:8px">Reason: {cl["block_reason"] or "Security policy"} · '
        f'Blocked at: {cl["blocked_at"] or "-"}</div></div>'
        if lock else ""
    )
    content=f"""<div class="hero"><div class="row"><div><h2>{name}</h2>
    <p>{cl["ip_address"]} · Last seen: {cl["last_seen"]}</p></div>
    <span class="status {status_class}">{cl["status"]}</span></div></div>
    {lock_banner}
    <div class="card" style="margin-top:18px"><div class="row"><div><div class="bigtitle">Employee Authentication</div><div class="mut">This client has its own username/password. The manager dashboard does not display the password.</div></div><span class="tag">PER-CLIENT CREDENTIAL</span></div></div>
    <div class="metricgrid">
      {gauge_live(cpu,"CPU","live-cpu","green" if cpu<60 else "yellow" if cpu<85 else "red")}
      {gauge_live(ram,"RAM","live-ram","green" if ram<60 else "yellow" if ram<85 else "red")}
      {gauge_live(disk,"DISK","live-disk","green" if disk<70 else "yellow" if disk<90 else "red")}
    </div>
    <div class="grid three" style="margin-top:18px">
      <div class="card"><div class="mut">LOGIN FAILURES</div><div class="num red">{cl["failed_login_count"] or 0}/3</div></div>
      <div class="card"><div class="mut">SECURITY STATE</div><div class="num {"red" if lock else "green"}">{"BLOCKED" if lock else "ACTIVE"}</div></div>
      <div class="card"><div class="mut">AUDIT MODE</div><div class="num accent">REAL-TIME</div></div>
    </div>
    <div class="card" style="margin-top:18px"><div class="row"><div><div class="bigtitle">Live Screen - {name}</div>
    <div class="mut">Blocked clients no longer receive screen updates.</div></div><span class="tag">REAL TIME</span></div>
    <div class="screenwrap" style="margin-top:18px">{img}</div></div>
    <div class="grid two" style="margin-top:18px"><div class="card"><div class="bigtitle">File Permission & Activity</div>
    <table><tr><th>Time</th><th>Event</th><th>Details</th><th>File</th><th>Permission</th></tr>{evrows}</table></div>
    <div class="card"><div class="bigtitle">Assigned Permissions</div><table><tr><th>Client</th><th>File</th><th>Permission</th><th>Created</th></tr>{prows}</table></div></div>
    <div class="card" style="margin-top:18px"><div class="bigtitle">Authentication Attempts</div>
    <p class="mut">Successful and failed client login attempts, including the attempt number and timestamp.</p>
    <table><tr><th>Time</th><th>Event</th><th>Details</th></tr>{authrows}</table></div>
    <div class="card" style="margin-top:18px"><div class="bigtitle">Security Alerts</div>
    <table><tr><th>Time</th><th>Severity</th><th>Alert</th></tr>{arows}</table></div>
    <script>function fs(e){{if(e&&e.requestFullscreen)e.requestFullscreen()}}</script>"""
    return page(f"{name} Details",f"Client {name}",content,True)

@app.route("/api/client/<name>")
def api_client(name):
    if not logged(): return {"error":"unauthorized"},401
    c=db()
    r=c.execute("""SELECT client_name,status,cpu,ram,disk,last_seen,failed_login_count,
                          blocked,blocked_at,block_reason
                   FROM clients WHERE client_name=?""",(name,)).fetchone()
    if not r:
        c.close(); return {"error":"not found"},404
    events=c.execute("""SELECT event_type,details,file_path,permission,timestamp
                        FROM client_events WHERE client_name=? AND event_type LIKE 'FILE_%' ORDER BY id DESC LIMIT 30""",(name,)).fetchall()
    alerts=c.execute("""SELECT activity,severity,timestamp
                        FROM security_logs WHERE client_name=? ORDER BY id DESC LIMIT 15""",(name,)).fetchall()
    c.close()
    out=dict(r)
    out["events"]=[dict(x) for x in events]
    out["alerts"]=[dict(x) for x in alerts]
    return out

@app.route("/live-monitoring")
def live_monitoring():
    if not logged(): return redirect("/")
    blocks=[]
    for x in clients():
        cpu=float(x["cpu"] or 0); ram=float(x["ram"] or 0); disk=float(x["disk"] or 0)
        blocks.append(f'''<div class="card" style="margin-bottom:18px"><div class="row"><div><div class="bigtitle">{x["client_name"]}</div><div class="mut">{x["ip_address"]} · {x["last_seen"]}</div></div><span class="status {"" if x["status"]=="ONLINE" else "off"}">{x["status"]}</span></div><div class="metricgrid">{gauge(cpu,"CPU","green" if cpu<60 else "yellow" if cpu<85 else "red")}{gauge(ram,"RAM","green" if ram<60 else "yellow" if ram<85 else "red")}{gauge(disk,"DISK","green" if disk<70 else "yellow" if disk<90 else "red")}</div><div class="row" style="margin-top:14px"><span class="mut">TX {float(x["net_sent"] or 0):.2f} MB</span><a class="action" href="/client/{x["client_name"]}">OPEN LIVE CLIENT</a><span class="mut">RX {float(x["net_recv"] or 0):.2f} MB</span></div></div>''')
    return page("Live Monitoring","Live Monitoring","".join(blocks),True)

@app.route("/live-stream")
def live_stream():
    if not logged(): return redirect("/")
    cards=[]
    for x in clients():
        name=x["client_name"]; exists=(SCREEN_DIR/f"{name}.png").exists(); img=f'<img id="s_{name}" src="/screen/{name}?t={int(time.time())}" onclick="fs(this)">' if exists else '<div class="empty">No live screen. Start the client with --screen.</div>'
        cards.append(f'<div class="card"><div class="row"><div><div class="bigtitle">{name}</div><div class="mut">{x["status"]} · click to open client details</div></div><a class="action" href="/client/{name}">CLIENT DETAILS</a></div><div class="screenwrap" style="margin-top:15px;min-height:300px">{img}</div></div>')
    js='''<script>function fs(e){if(e.requestFullscreen)e.requestFullscreen()}setInterval(()=>{document.querySelectorAll("img[id^=s_]").forEach(i=>i.src=i.src.split("?")[0]+"?t="+Date.now())},2000)</script>'''
    return page("Live Screen Monitoring","Live Stream",'<div class="grid two">'+''.join(cards)+'</div>'+js)

@app.route("/security")
def security():
    if not logged(): return redirect("/")
    c=db(); rows=c.execute("SELECT client_name,activity,severity,timestamp FROM security_logs ORDER BY id DESC LIMIT 100").fetchall(); c.close()
    alerts="".join(f'<div class="alert"><div class="row"><b class="red">{r["client_name"]} · {r["severity"]}</b><span class="mut">{r["timestamp"]}</span></div><div style="margin-top:8px">{r["activity"]}</div></div>' for r in rows) or '<div class="empty">No security alerts recorded.</div>'
    return page("Security & Alerts","Security Center",f'<div class="card"><div class="bigtitle">Real-Time Security Alert Center</div><p class="mut">Client login failures, permission denials and security events appear here as soon as the server receives them.</p>{alerts}</div>',True)

@app.route("/authentication")
def authentication():
    if not logged(): return redirect("/")
    c=db(); rows=c.execute("""SELECT username,client_name,activity,timestamp FROM audit_logs
        WHERE lower(activity) LIKE '%login%' OR lower(activity) LIKE '%logout%'
           OR lower(activity) LIKE '%auth failed%' OR lower(activity) LIKE '%authentication%'
        ORDER BY id DESC LIMIT 150""").fetchall(); c.close()
    body="".join(f'<tr><td>{r["timestamp"]}</td><td>{r["username"]}</td><td>{r["client_name"]}</td><td>{r["activity"]}</td></tr>' for r in rows)
    return page("Authentication","Authentication",f'<div class="card"><div class="bigtitle">Authentication Activity</div><table><tr><th>Time</th><th>User</th><th>Client</th><th>Event</th></tr>{body or "<tr><td colspan=4>No activity.</td></tr>"}</table></div>',True)

@app.route("/resources")
def resources():
    if not logged(): return redirect("/")
    blocks="".join(f'''<div class="card"><div class="row"><div><h2 style="margin:0">{x["client_name"]}</h2><div class="mut">{x["ip_address"]}</div></div><span class="status {"" if x["status"]=="ONLINE" else "off"}">{x["status"]}</span></div><p>CPU <b>{x["cpu"] or 0:.1f}%</b></p><div class="bar"><div class="fill" style="width:{min(float(x["cpu"] or 0),100)}%"></div></div><p>RAM <b>{x["ram"] or 0:.1f}%</b></p><div class="bar"><div class="fill" style="width:{min(float(x["ram"] or 0),100)}%"></div></div><p>Disk <b>{x["disk"] or 0:.1f}%</b></p><div class="bar"><div class="fill" style="width:{min(float(x["disk"] or 0),100)}%"></div></div></div>''' for x in clients())
    return page("Resource Monitor","Resource Monitor",f'<div class="grid three">{blocks}</div>',True)

@app.route("/permissions")
def permissions():
    if not logged(): return redirect("/")
    c=db(); rows=c.execute("SELECT username,client_name,file_path,permission,created_at FROM permissions ORDER BY client_name,id").fetchall(); c.close()
    body="".join(f'<tr><td>{r["client_name"]}</td><td><a class="action" href="/client/{r["client_name"]}">{r["client_name"]}</a></td><td>{r["file_path"]}</td><td><span class="tag">{r["permission"]}</span></td><td>{r["created_at"]}</td></tr>' for r in rows)
    return page("Permissions","Permissions",f'<div class="card"><div class="bigtitle">File & Client Permissions</div><table><tr><th>Policy</th><th>Client</th><th>File</th><th>Permission</th><th>Created</th></tr>{body}</table></div>',True)

@app.route("/activity")
def activity():
    if not logged(): return redirect("/")
    c=db(); rows=c.execute("""SELECT client_name,event_type,details,file_path,permission,timestamp
                             FROM client_events WHERE event_type LIKE 'FILE_%' ORDER BY id DESC LIMIT 200""").fetchall(); c.close()
    body="".join(f'<tr><td>{r["timestamp"]}</td><td>{r["client_name"]}</td><td><span class="tag">{r["event_type"]}</span></td><td>{Path(r["file_path"]).name if r["file_path"] else "-"}</td><td>{r["permission"] or "-"}</td><td>{r["details"] or "-"}</td></tr>' for r in rows)
    return page("File Permission & Activity","File Permission & Activity",f'<div class="card"><div class="bigtitle">Actual Windows File Activity</div><p class="mut">Only real protected-file READ/OPEN and WRITE/EDIT/DELETE events from Windows Event 4663 are shown here.</p><table><tr><th>Time</th><th>Client</th><th>Event</th><th>File</th><th>Result</th><th>Details</th></tr>{body or "<tr><td colspan=6>No file activity yet.</td></tr>"}</table></div>',True)

@app.route("/screen/<name>")
def screen(name):
    if not logged(): return redirect("/")
    path=SCREEN_DIR/f"{name}.png"
    if not path.exists(): return ("",404)
    return send_from_directory(SCREEN_DIR,f"{name}.png",max_age=0)

@app.route("/assets/<path:filename>")
def assets(filename): return send_from_directory(BASE_DIR/"assets",filename)

@app.route("/logout")
def logout():
    if logged():
        c=db(); c.execute("INSERT INTO audit_logs(username,client_name,activity) VALUES(?,?,?)",(session["username"],"-","LOGOUT")); c.commit(); c.close()
    session.clear(); return redirect("/")

def security_count():
    c=db(); n=c.execute("SELECT COUNT(*) FROM security_logs").fetchone()[0]; c.close(); return n

if __name__=="__main__":
    print("Secure Command Center: http://127.0.0.1:5000")
    app.run(host="127.0.0.1",port=5000,debug=False)
