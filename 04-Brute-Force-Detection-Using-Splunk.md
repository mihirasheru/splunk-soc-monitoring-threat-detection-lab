# 4. Brute-Force Detection Using Splunk

**Objective:** Identify repeated failed authentication attempts against a Windows account within a defined time window.

## 4.1 Generate failed authentication events

On Kali, run the following command and enter an incorrect password. Repeat the same process to generate five failed authentication attempts:

```bash
xfreerdp /v:<windows_ip> /u:<windows_username>
```

## 4.2 Verify the events in Splunk

In Splunk Search & Reporting, run:

```spl
index=windows "4625"
| rex field=_raw "Name='TargetUserName'>(?<TargetUserName>[^<]+)"
| rex field=_raw "Name='WorkstationName'>(?<WorkstationName>[^<]+)"
| search WorkstationName="kali"
| stats count by TargetUserName WorkstationName
```

The result included eight events because previous failed login attempts were also present in the search results.

![Screenshot 14](Screenshots/14.png)

## 4.3 Create brute-force detection logic

Enter this query in Splunk:

```spl
index=windows "4625" earliest=-15m latest=now
| rex field=_raw "Name='TargetUserName'>(?<TargetUserName>[^<]+)"
| rex field=_raw "Name='WorkstationName'>(?<WorkstationName>[^<]+)"
| search WorkstationName="kali"
| stats count as failures by WorkstationName TargetUserName
| where failures >= 5
| sort - failures
```

### Detection logic

- Searches for failed logon events (Event ID 4625) within the last 15 minutes.
- Extracts the target username and originating workstation.
- Counts failed attempts for each workstation and username combination.
- Identifies activity when five or more failures occur.

### Observed result

Splunk detected six failed authentication attempts (threshold was 5 attempts) from the Kali workstation against the Windows account within 15 minutes.

**MITRE ATT&CK mapping:** `T1110 – Brute Force`

![Screenshot 15](Screenshots/15.png)
