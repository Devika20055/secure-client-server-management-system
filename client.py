import socket, json, time, argparse, threading, getpass, atexit, signal
from monitor import get_system_info
from screen_client import send_screen
from windows_security_monitor import monitor as security_monitor, security_monitor_available


def send_packet(server_ip, data):
    s=socket.socket(); s.settimeout(8)
    try:
        s.connect((server_ip,5020)); s.sendall((json.dumps(data)+"\n").encode())
        buf=b""
        while b"\n" not in buf:
            q=s.recv(4096)
            if not q: break
            buf += q
        if buf:
            try: return json.loads(buf.split(b"\n",1)[0])
            except Exception: return {}
        return {}
    finally: s.close()

blocked_local=False
authenticated=False


def _gui_credentials(client):
    """Show a small Windows-friendly login dialog with a password show/hide eye button.

    Returns (username, password), or (None, None) if the dialog is cancelled.
    Tkinter is part of the normal Python Windows installation, so no extra
    dependency is required. If a GUI cannot be created, authenticate() falls
    back to the normal hidden console password prompt.
    """
    try:
        import tkinter as tk
        from tkinter import ttk
    except Exception:
        return None, None

    result = {"username": None, "password": None, "cancelled": True}
    root = tk.Tk()
    root.title(f"Client Authentication - {client}")
    root.resizable(False, False)
    root.configure(padx=22, pady=18)

    try:
        root.attributes("-topmost", True)
    except Exception:
        pass

    ttk.Label(root, text=f"{client} Authentication", font=("Segoe UI", 14, "bold")).grid(
        row=0, column=0, columnspan=2, sticky="w", pady=(0, 6)
    )
    ttk.Label(root, text="Enter the employee/client credentials.").grid(
        row=1, column=0, columnspan=2, sticky="w", pady=(0, 14)
    )

    ttk.Label(root, text="Username").grid(row=2, column=0, sticky="w", pady=4)
    username_var = tk.StringVar()
    username_entry = ttk.Entry(root, textvariable=username_var, width=32)
    username_entry.grid(row=3, column=0, columnspan=2, sticky="ew", pady=(0, 8))

    ttk.Label(root, text="Password").grid(row=4, column=0, sticky="w", pady=4)
    password_var = tk.StringVar()
    password_entry = ttk.Entry(root, textvariable=password_var, show="*", width=27)
    password_entry.grid(row=5, column=0, sticky="ew", pady=(0, 8))

    # Eye button: password is hidden by default; click to show/hide it.
    visible = {"value": False}
    def toggle_password():
        visible["value"] = not visible["value"]
        password_entry.configure(show="" if visible["value"] else "*")
        eye_button.configure(text="🙈" if visible["value"] else "👁")

    eye_button = ttk.Button(root, text="👁", width=4, command=toggle_password)
    eye_button.grid(row=5, column=1, padx=(6, 0), pady=(0, 8))

    def submit(event=None):
        result["username"] = username_var.get().strip()
        result["password"] = password_var.get()
        result["cancelled"] = False
        root.destroy()

    def cancel(event=None):
        root.destroy()

    button_frame = ttk.Frame(root)
    button_frame.grid(row=6, column=0, columnspan=2, sticky="e", pady=(8, 0))
    ttk.Button(button_frame, text="Cancel", command=cancel).pack(side="right", padx=(6, 0))
    ttk.Button(button_frame, text="Login", command=submit).pack(side="right")

    root.columnconfigure(0, weight=1)
    username_entry.focus_set()
    root.bind("<Return>", submit)
    root.bind("<Escape>", cancel)
    root.protocol("WM_DELETE_WINDOW", cancel)
    root.mainloop()

    if result["cancelled"]:
        return None, None
    return result["username"], result["password"]


def authenticate(server_ip, client):
    global blocked_local, authenticated
    print(f"\n=== CLIENT AUTHENTICATION: {client} ===")
    print("A login window will open. Password is hidden by default; click the eye icon to show/hide it.")
    while True:
        try:
            username, password = _gui_credentials(client)
            # A cancelled/closed login window means the user wants to exit.
            # Only fall back to console when Tkinter itself is unavailable.
            try:
                import tkinter  # noqa: F401
                gui_available = True
            except Exception:
                gui_available = False
            if username is None and gui_available:
                print("Login cancelled. Client is closing.")
                return False
            if username is None and not gui_available:
                print("GUI login is unavailable; using secure console login.")
                username = input("Username: ").strip()
                password = getpass.getpass("Password: ")
        except (EOFError, KeyboardInterrupt):
            print("Authentication cancelled.")
            return False

        result=send_packet(server_ip,{"kind":"auth","client":client,"username":username,"password":password})
        authenticated=bool(result.get("authenticated",False))
        blocked_local=bool(result.get("blocked",False))
        if authenticated:
            print(f"[AUTH] {client} authenticated successfully.")
            return True
        failed=result.get("failed",0)
        if blocked_local:
            print(f"[SECURITY] {client} BLOCKED after {failed}/3 wrong username/password attempts.")
            print("Correct assigned credentials are required to re-authenticate and unlock this client.")
        else:
            print(f"[SECURITY] Wrong username/password. Failed attempts: {failed}/3")


def report_event(server_ip, client, event_type, details, file_path="", permission="", severity="INFO", source_event_id=0, event_timestamp=""):
    global blocked_local, authenticated
    try:
        result = send_packet(server_ip,{
            "kind":"event","client":client,"event_type":event_type,
            "details":details,"file_path":file_path,
            "permission":permission,"severity":severity,
            "source_event_id":source_event_id,
            "event_timestamp":event_timestamp})
        authenticated=bool(result.get("authenticated",authenticated))
        blocked_local=bool(result.get("blocked", blocked_local))
        if blocked_local: print(f"[SECURITY] {client} is BLOCKED by server policy")
        return result
    except Exception as e:
        print("Event send error:",e); return {}


def demo_events(server_ip, client):
    sequence=[
        ("FILE_OPENED","Demo file read","C:\\SecureFiles\\report.txt","READ","INFO"),
        ("FILE_WRITE","Demo file write","C:\\SecureFiles\\report.txt","WRITE","INFO"),
    ]
    i=0
    while True:
        if authenticated and not blocked_local:
            report_event(server_ip,client,*sequence[i%len(sequence)])
            i+=1
        time.sleep(15)

p=argparse.ArgumentParser()
p.add_argument("client_id",nargs="?",help="Client ID, e.g. CLIENT-06")
p.add_argument("--name",default=None,help="Client ID, e.g. CLIENT-06")
p.add_argument("--server",default="127.0.0.1")
p.add_argument("--screen",action="store_true")
p.add_argument("--screen-interval",type=float,default=2.0)
p.add_argument("--demo-events",action="store_true")
p.add_argument("--no-security-monitor",action="store_true")
a=p.parse_args(); a.name=a.name or a.client_id or "CLIENT-01"
if a.name.upper() not in {f"CLIENT-{i:02d}" for i in range(1,11)}: p.error("client ID must be CLIENT-01 through CLIENT-10")

stop_security=threading.Event()
client_running=True
disconnect_sent=False

def send_disconnect():
    """Tell the server this client process has closed; safe to call once."""
    global disconnect_sent, authenticated
    if disconnect_sent:
        return
    disconnect_sent = True
    stop_security.set()
    try:
        send_packet(a.server, {"kind":"disconnect", "client":a.name})
    except Exception:
        pass
    authenticated=False

def handle_shutdown(signum=None, frame=None):
    send_disconnect()
    raise SystemExit(0)

atexit.register(send_disconnect)
try:
    signal.signal(signal.SIGINT, handle_shutdown)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, handle_shutdown)
except Exception:
    pass

try:
    if not authenticate(a.server,a.name):
        raise SystemExit(1)

    if a.demo_events:
        threading.Thread(target=demo_events,args=(a.server,a.name),daemon=True).start()
    if security_monitor_available() and not a.no_security_monitor:
        threading.Thread(target=security_monitor,args=(a.server,a.name,report_event,stop_security),daemon=True).start()

    next_screen=0
    while True:
        try:
            if not authenticated or blocked_local:
                if not authenticate(a.server,a.name):
                    break
            info=get_system_info()
            result=send_packet(a.server,{"kind":"heartbeat","client":a.name,**info})
            if result.get("auth_required") or result.get("blocked"):
                authenticated=False
                blocked_local=bool(result.get("blocked"))
                continue
            blocked_local=False
            authenticated=True
            print(a.name, info)
            if a.screen and time.time()>=next_screen:
                try:
                    size=send_screen(a.server,a.name)
                    print("Screen sent:",size,"bytes")
                except Exception as e:
                    print("Screen error:",e)
                next_screen=time.time()+max(0.5,a.screen_interval)
        except KeyboardInterrupt:
            break
        except Exception as e:
            print("Connection Error:",e)
        time.sleep(2)
except SystemExit:
    raise
except KeyboardInterrupt:
    print("\nClient stopped by user.")
finally:
    send_disconnect()
    print(f"[CLIENT] {a.name} is closing; server session set to OFFLINE.")
