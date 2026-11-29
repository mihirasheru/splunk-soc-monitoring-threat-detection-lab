# 2. Windows Event Investigation

## 2.1 View individual Windows events

In Splunk Cloud, keep the search mode as **Verbose** and run:

```spl
index=windows
| head 20
```

Click the **Events** tab to view individual Windows Security events instead of an aggregated statistics row.

![Screenshot 6](Screenshots/6.png)

## 2.2 Expand an event

In the **Events** tab:

1. Click the small arrow beside any event.
2. Expand its event details.
3. Review the following fields:

| Field | What it tells us |
|---|---|
| `EventCode` | Windows event ID |
| `Account_Name` | Account involved |
| `TargetUserName` | Target username |
| `Source_Network_Address` | Source IP address |
| `Logon_Type` | Type of login |

## 2.3 Inspect a successful login — Event ID 4624

Search for successful logon events:

```spl
index=windows "4624"
```

Open a matching event, expand its raw event details, and look for:

| Field | What it tells us |
|---|---|
| `TargetUserName` | Account that logged in |
| `LogonType` | Type of login |
| `IpAddress` | Source IP address |
| `TargetDomainName` | Account's domain |

The exact field names may vary.

![Screenshot 7](Screenshots/7.png)

### Investigation result

The inspected event was Event ID `4624`, with target user `SYSTEM`, Logon Type `5` (Service Logon), process `services.exe`, and authentication process `Advapi`.

**Analysis:** This event represents a successful service logon by the SYSTEM account. It is a legitimate Windows authentication event and does not represent an interactive user login.

**Observation:** Windows Security events contain different logon types. Further investigation is required to distinguish interactive logins, service logons, and remote logons.

## 2.4 Event ID 4625 — Failed Logon Detection

Run:

```spl
index=windows "4625"
| rex field=_raw "Name='TargetUserName'>(?<TargetUserName>[^<]+)"
| rex field=_raw "Name='IpAddress'>(?<SourceIP>[^<]+)"
| rex field=_raw "Name='LogonType'>(?<LogonType>[^<]+)"
| stats count by TargetUserName SourceIP LogonType
| sort - count
```

### Command explanation

- `index=windows "4625"` — searches the Windows index for Event ID 4625, which represents a failed logon attempt.
- `rex field=_raw` — extracts information from event data using regular expressions.
- `_raw` contains the complete original event received by Splunk. It is used because the required XML fields are not automatically extracted as searchable fields.
- The `TargetUserName` expression finds the target username in the XML and stores it in `TargetUserName`.
- The `IpAddress` expression extracts the recorded source IP address into `SourceIP`.
- The `LogonType` expression extracts the logon type into `LogonType`.
- `stats count by TargetUserName SourceIP LogonType` — groups events by username, source IP, and logon type, then counts each group.
- `sort - count` — sorts the results by event count in descending order.

### Observed result

- Three failed login events were detected.
- Source IP: `127.0.0.1` — the local computer.
- Logon Type: `2` — Interactive logon.
- Target username: `-` — the username was not available in the extracted results.

**Result:** Successfully searched, extracted, and grouped Windows failed-login events using Splunk SPL. This provides a foundation for identifying repeated authentication failures and building brute-force detection logic.


