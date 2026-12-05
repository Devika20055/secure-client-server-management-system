import psutil

def get_system_info():
    n = psutil.net_io_counters()
    return {
        "cpu": round(psutil.cpu_percent(interval=0.2), 1),
        "ram": round(psutil.virtual_memory().percent, 1),
        "disk": round(psutil.disk_usage("/").percent, 1),
        "net_sent": round(n.bytes_sent / 1048576, 2),
        "net_recv": round(n.bytes_recv / 1048576, 2),
    }
