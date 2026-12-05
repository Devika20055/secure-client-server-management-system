"""Windows Security Event 4663 monitor.

Reports real file-object access to the server. Directory/metadata noise is
ignored so the dashboard only receives actual protected-file READ/WRITE events.
"""
import os
import subprocess
import time
import xml.etree.ElementTree as ET
import re
from pathlib import Path

EVENT_QUERY = '*[System[(EventID=4663)]]'


def _wevt(query=EVENT_QUERY, count=80):
    if os.name != "nt":
        return []
    try:
        p = subprocess.run(
            ["wevtutil", "qe", "Security", "/q:" + query, "/f:xml",
             "/c:" + str(count), "/rd:true"],
            capture_output=True, text=True, timeout=8,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
        )
        if p.returncode != 0:
            err = (p.stderr or "").strip()
            if err:
                print("Windows Security query error:", err)
            return []
        return re.findall(r"<Event\b.*?</Event>", p.stdout or "", flags=re.DOTALL)
    except Exception as exc:
        print("Windows Security monitor error:", exc)
        return []


def _parse(raw):
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return None
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    sys = root.find("e:System", ns)
    if sys is None:
        return None
    eid = sys.find("e:EventID", ns)
    rid = sys.find("e:EventRecordID", ns)
    if eid is None or rid is None:
        return None
    data = {}
    for d in root.findall(".//e:EventData/e:Data", ns):
        data[d.attrib.get("Name", "")] = d.text or ""
    tc = sys.find("e:TimeCreated", ns)
    event_time = (tc.attrib.get("SystemTime", "") if tc is not None else "")
    return {"id": int(rid.text or 0), "event_id": int(eid.text or 0), "data": data, "event_time": event_time}


def _latest_ids():
    ids = {}
    for raw in _wevt(count=30):
        e = _parse(raw)
        if e:
            ids[e["id"]] = e
    return ids


def _access_kind(mask, accesses=""):
    """Use Event 4663 Accesses text first; composite READ masks can contain 0x10000."""
    text = str(accesses or "").lower()
    write_words = ("writedata", "write data", "appenddata", "append data", "delete",
                   "addfile", "add file", "addsubdirectory", "createpipeinstance")
    read_words = ("readdata", "read data", "listdirectory", "list directory")
    if any(w in text for w in write_words): return "WRITE"
    if any(w in text for w in read_words): return "READ"
    try: m = int(str(mask or "0"), 0)
    except Exception: return None
    if m & 0x2 or m & 0x4: return "WRITE"
    if m & 0x1: return "READ"
    if m & 0x10000: return "WRITE"
    return None

def _real_file(path):
    if not path:
        return False
    # Ignore alternate data streams and Windows directory/object noise.
    if ":" in path[2:]:
        return False
    try:
        return Path(path).is_file()
    except Exception:
        return False


def iter_security_events(last_id):
    parsed = []
    for raw in _wevt(count=100):
        e = _parse(raw)
        if e and e["id"] > last_id:
            parsed.append(e)
    return sorted(parsed, key=lambda x: x["id"])


def monitor(server_ip, client_name, report_event, stop_event, interval=3.0):
    if os.name != "nt":
        print("Windows Security monitor disabled: this feature requires Windows.")
        return
    initial = _latest_ids()
    last_id = max(initial.keys(), default=0)
    print("Windows Security monitor active; latest event id:", last_id)
    while not stop_event.is_set():
        for e in iter_security_events(last_id):
            last_id = max(last_id, e["id"])
            if e["event_id"] != 4663:
                continue
            d = e["data"]
            path = d.get("ObjectName", "")
            if not _real_file(path):
                continue
            kind = _access_kind(d.get("AccessMask", ""), d.get("Accesses", ""))
            if not kind:
                continue
            event = "FILE_WRITE" if kind == "WRITE" else "FILE_OPENED"
            try:
                result = report_event(
                    server_ip, client_name, event,
                    f"Windows object access detected ({kind})",
                    file_path=path, permission=kind, severity="INFO",
                    source_event_id=e["id"], event_timestamp=e.get("event_time") or ""
                )
                if result and result.get("ignored"):
                    print(f"[FILE MONITOR] Ignored unassigned file: {Path(path).name}")
                elif result and result.get("auth_required"):
                    print("[FILE MONITOR] Event not saved: client is not authenticated.")
            except Exception as exc:
                # One malformed event or send failure must not terminate monitoring.
                print("[FILE MONITOR] Could not report event:", exc)
        stop_event.wait(interval)


def security_monitor_available():
    return os.name == "nt"
