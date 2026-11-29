# 1. Splunk Cloud Setup and Log Collection

## 1.1 Access Splunk Cloud and install the Universal Forwarder

1. Login to Splunk Cloud for free access to the Splunk dashboard (trial is available for 14 days only).
2. Install Splunk Universal Forwarder for Windows.
3. Keep the username as `admin`, click **Next**, and then click **Finish**.
4. Locate the password:
   - Press `Windows + R`.
   - Type `%TEMP%\splunk.log` and press Enter.
   - Press `Ctrl + F` and search for `PASSWORD`.
   - Find the password entry corresponding to the latest installation.
5. Open Command Prompt as Administrator and run:

```cmd
"C:\Program Files\SplunkUniversalForwarder\bin\splunk.exe" install app "%USERPROFILE%\Downloads\splunkclouduf.spl"
```

6. Enter the username (`admin`) and password.
7. Restart the Splunk service:

```cmd
splunk.exe restart
```

## 1.2 Create the Windows index

In Splunk Cloud, go to **Settings → Indexes → New Index** and configure:

| Setting | Value |
|---|---|
| Name | `windows` |
| Index data type | Events |
| Max raw data size | 1000 MB |
| Searchable retention | 30 days |

Click **Save**.

![Screenshot 1](Screenshots/1.png)

## 1.3 Configure Windows Security event collection

![Screenshot 2](Screenshots/2.png)

To locate the installation directory, run this command in PowerShell:

```powershell
(Get-CimInstance Win32_Service -Filter "Name='SplunkForwarder'").PathName
```

Open the local `inputs.conf` file in Notepad (PowerShell as Administrator):

```powershell
notepad "C:\Program Files\SplunkUniversalForwarder\etc\system\local\inputs.conf"
```

Add the following configuration:

```ini
[WinEventLog://Security]
disabled = 0
index = windows
renderXml = 1
```

What this does:

- `WinEventLog://Security` — collects Windows Security events.
- `disabled = 0` — enables collection.
- `index = windows` — sends events to the `windows` index.
- `renderXml = 1` — collects events in XML format.

Save the file and restart the forwarder:

```powershell
Restart-Service SplunkForwarder
Get-Service SplunkForwarder
```

![Screenshot 3](Screenshots/3.png)

## 1.4 Verify log ingestion

![Screenshot 4](Screenshots/4.png)

Open **Splunk Cloud → Search & Reporting** and run:

```spl
index=windows
| stats count by host, source, sourcetype
```

The search successfully retrieved Windows Security events from the `windows` index.

- **Host:** Windows machine forwarding the logs.
- **Source:** `WinEventLog:Security` — Windows Security event log.
- **Sourcetype:** `XmlWinEventLog:Security` — XML-formatted Windows Security events.
- **Count:** Total number of matching events.

The `stats count by host, source, sourcetype` command groups events by these fields and displays their total count.

![Screenshot 5](Screenshots/5.png)
