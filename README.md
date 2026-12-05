
PUBLIC REPOSITORY / DEMO SECURITY NOTICE
----------------------------------------
This project contains demonstration-only seeded manager/client credentials.
They are visible in the source code and must never be reused for real accounts.
Change the demo credentials before exposing the dashboard or server to any network.
Do not place real employee records, private files, passwords, API keys, or production data here.
The bundled SecureFiles documents are sample demonstration data only.
For the Flask dashboard, set FLASK_SECRET_KEY to a long random value before running
web_dashboard.py. If it is not set, a temporary random key is generated at startup.

SECURE CLIENT FILE PERMISSION DEMO – 10 CLIENTS / 3 SAMPLE FILES
=================================================================

SAMPLE FILES (client/SecureFiles)
---------------------------------
1. Employee_Access.xlsx
   Contains sample employee IDs, departments, access training status.
2. Employee_Notes.docx
   Contains read/write guidelines and a Microsoft security reference link.
3. Monthly_Security_Report.pdf
   Contains sample client/file access report data.

PER-CLIENT POLICY
-----------------
The database seeds an individual policy for each of CLIENT-01 ... CLIENT-10.
READ = viewing/read permission only.
WRITE = read + write permission.
The Permissions page lists the assigned rules. File Activity records detected
Windows Security 4663 file read/write events. A write attempt without WRITE
policy is classified as FILE_ACCESS_BLOCKED and creates a security alert.

MANAGER DASHBOARD
-----------------
Username: manager
Password: Manager@123

CLIENT CREDENTIALS
------------------
CLIENT-01 employee01 / Employee01@123
CLIENT-02 employee02 / Employee02@123
CLIENT-03 employee03 / Employee03@123
CLIENT-04 employee04 / Employee04@123
CLIENT-05 employee05 / Employee05@123
CLIENT-06 employee06 / Employee06@123
CLIENT-07 employee07 / Employee07@123
CLIENT-08 employee08 / Employee08@123
CLIENT-09 employee09 / Employee09@123
CLIENT-10 employee10 / Employee10@123

RUN ORDER
---------
Terminal 1:
  cd server
  python database.py
Terminal 2:
  cd server
  python server.py
Terminal 3:
  cd server
  python web_dashboard.py
Open http://127.0.0.1:5000 and sign in as manager.

Terminal 4 (example CLIENT-06; run from an elevated PowerShell if using
Windows Security Event 4663 monitoring):
  cd client
  python client.py CLIENT-06 --server 127.0.0.1 --screen
Enter employee06 / Employee06@123.

ENABLE WINDOWS AUDITING (first time, elevated PowerShell):
  cd client
  Set-ExecutionPolicy -Scope Process Bypass
  .\enable_file_auditing.ps1
Restart the client agent after the script completes.

TEST THE THREE FILES
--------------------
Open a new PowerShell window in the client folder:
  Start-Process .\SecureFiles\Employee_Access.xlsx
  Start-Process .\SecureFiles\Employee_Notes.docx
  Start-Process .\SecureFiles\Monthly_Security_Report.pdf

For a read test, open the file and view it. To test a write, edit and save
a sample copy only. Then check Manager Dashboard -> Activity Logs / File
Permission & Activity and Security Center. Use different CLIENT IDs and
their assigned credentials to test the individual policies.

IMPORTANT SECURITY LIMITATION
-----------------------------
This version records Windows file access events and evaluates them against
the server's per-client READ/WRITE policy. Windows Event 4663 is an audit
record generated after an access; this Python monitor does not itself
intercept/block the Windows application before it writes. Therefore a
READ-only policy violation can be detected and alerted, but true OS-level
prevention of edits/deletes requires separate Windows accounts/NTFS ACLs per
client or a privileged file-system enforcement service. Do not treat a
dashboard "DENIED" event alone as proof that Windows prevented the change.
Rename/delete-specific enforcement/auditing also needs additional Windows
audit rules and event parsing.

The permission matrix is initialized by running python database.py. Running
that setup resets the seeded demo permissions to the matrix in server/database.py.
