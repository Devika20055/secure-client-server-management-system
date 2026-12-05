import sqlite3
from pathlib import Path
p=Path(__file__).resolve().parent.parent/'server'/'system.db'; c=sqlite3.connect(p); c.execute("DELETE FROM clients WHERE client_name NOT IN ('CLIENT-01','CLIENT-02','CLIENT-03','CLIENT-04','CLIENT-05','CLIENT-06','CLIENT-07','CLIENT-08','CLIENT-09','CLIENT-10')"); c.commit(); c.close(); print('Old client records removed')
