import socket, io, time
from PIL import ImageGrab

def send_screen(server_ip, client_name):
    b=io.BytesIO()
    ImageGrab.grab().save(b, format="PNG")
    data=b.getvalue()
    s=socket.socket()
    s.settimeout(8)
    s.connect((server_ip,5019))
    header=f"{client_name}|{len(data)}\n".encode()
    s.sendall(header); s.sendall(data); s.close()
    return len(data)
