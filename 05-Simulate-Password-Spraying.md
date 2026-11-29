# 5. Simulate Password Spraying

Unlike brute force, password spraying tests a common password against multiple usernames. The lab focuses on detecting failed attempts—not successful logins.

![Screenshot 16](Screenshots/16.png)

## 5.1 Prepare test usernames

The detection scenario uses:

- At least five distinct usernames.
- Multiple failed logins on different accounts.
- Attempts within 15 minutes.
- Events grouped by the same source IP.

This becomes the detection rule.

## 5.2 Create temporary test accounts

Run this PowerShell command on the Windows lab machine as Administrator:

```powershell
$users = "test01","test02","test03","test04","test05"

foreach ($user in $users) {
    New-LocalUser -Name $user -Password (Read-Host "Enter lab password" -AsSecureString) -Description "Temporary password spraying lab account"
}
```

### Command explanation

- `$users` — stores the five test usernames in an array.
- `foreach ($user in $users)` — iterates through each username in the array.
- `New-LocalUser` — creates a new local Windows user account.
- `-Name $user` — assigns the current username to the account.
- `Read-Host` — prompts the user to enter a password.
- `-AsSecureString` — accepts the password securely without displaying it as normal text.
- `-Password` — assigns the entered password to the account.
- `-Description` — adds a description identifying the account as part of the lab.

Now the test accounts have been created. Password-spray simulation should be performed only against these temporary accounts in the isolated lab.

![Screenshot 17](Screenshots/17.png)

## 5.3 Verify RDP connectivity

On Kali Linux, check whether the Windows target's RDP port is reachable:

```bash
nc -vz <windows_ip> 3389
```

This is only a verification step to check RDP access to Windows.

![Screenshot 18](Screenshots/18.png)

## 5.4 Simulate password spraying from Kali Linux

Open the Kali terminal.

### 1. Create a username list

```bash
printf '%s\n' test01 test02 test03 test04 test05 > users.txt
```

This creates a file named `users.txt` containing the five Windows test accounts.

### 2. Generate failed authentication attempts

For the isolated lab, use the same intentionally incorrect lab password against the temporary accounts. Do not use real or reused passwords.

```bash
hydra -L users.txt -p '<intentionally_wrong_lab_password>' -t 1 -V <windows_ip> rdp
```

- `-L users.txt` — reads usernames from the file.
- `-p` — specifies the common password to test.
- `-t 1` — uses one parallel task.
- `-V` — displays each login attempt.
- `<windows_ip>` — specifies the Windows target's IP address.
- `rdp` — identifies the RDP service.

**Important:** This is for an isolated lab and targets only the five temporary accounts. The password should be intentionally incorrect and must not be used as an actual account password.

![Screenshot 19](Screenshots/19.png)

Check whether Hydra is installed:

```bash
hydra -h
```

### 3. Generate a successful login

From Kali Linux, run:

```bash
xfreerdp /v:<windows_ip> /u:test01
```

Enter the correct password for the lab account `test01`.

![Screenshot 20](Screenshots/20.png)

## 5.5 Verify Windows events in Splunk

Run this query in Splunk:

```spl
index=windows ("4624" OR "4625")
| rex field=_raw "<EventID[^>]*>(?<EventID>\d+)</EventID>"
| rex field=_raw "Name='TargetUserName'>(?<TargetUserName>[^<]+)"
| rex field=_raw "Name='WorkstationName'>(?<WorkstationName>[^<]+)"
| rex field=_raw "Name='IpAddress'>(?<SourceIP>[^<]+)"
| rex field=_raw "Name='LogonType'>(?<LogonType>[^<]+)"
| search WorkstationName="kali"
| where like(TargetUserName,"test%")
| table _time EventID SourceIP TargetUserName WorkstationName LogonType
| sort _time
```

### Observed result

Five different accounts experienced failed login attempts from the same Kali source, followed by a successful login to `test01`, indicating a potential password-spraying attack and subsequent account access.

![Screenshot 21](Screenshots/21.png)
