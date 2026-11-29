# 3. Brute-Force Investigation

## 3.1 Planned lab setup

```text
Kali Linux (attacker) → Windows (target) → Windows Security Event 4625 → Splunk Cloud
```

The lab simulates RDP brute force because it generates remote authentication attempts that can be investigated using Logon Type `10`. Before using Kali, verify that Windows Remote Desktop is enabled and reachable.

On Windows:

1. Open **Settings**.
2. Go to **System → Remote Desktop**.
3. Check whether Remote Desktop is enabled.

![Screenshot 8](Screenshots/8.png)

## 3.2 Identify the Windows IP address

On Windows, open Command Prompt and run:

```cmd
ipconfig
```

Record the Windows target's IPv4 address for your lab.

![Screenshot 9](Screenshots/9.png)

## 3.3 Verify RDP connectivity from Kali

On Kali Linux, run:

```bash
nc -vz <windows_ip> 3389
```

Command explanation:

- `nc` — Netcat, a network connectivity utility.
- `-v` — displays detailed connection information.
- `-z` — checks whether a port is open without sending application data.
- `<windows_ip>` — IP address of the Windows target.
- `3389` — default RDP port.

**Interpretation:** A successful connection check indicates that the RDP service on the Windows target is reachable from Kali Linux.

![Screenshot 10](Screenshots/10.png)

## 3.4 Identify Kali's IP address and route

Identify the Kali IP address using:

```bash
ifconfig
```

Then verify the route to the Windows target:

```bash
ip route get <windows_ip>
```

Review the destination, gateway, network interface, and source IP selected by Kali.

![Screenshot 11](Screenshots/11.png)

## 3.5 Generate a failed RDP authentication event

On Kali Linux, run:

```bash
xfreerdp /v:<windows_ip> /u:<windows_username>
```

- `xfreerdp` — launches the FreeRDP client.
- `/v:<windows_ip>` — specifies the Windows target IP.
- `/u:<windows_username>` — specifies the Windows username.

When prompted, enter an intentionally incorrect password to generate a failed authentication event. Use only a lab account and an isolated, authorized target.

![Screenshot 12](Screenshots/12.png)

## 3.6 Detect failed authentication in Splunk

Navigate to **Splunk Cloud → Search & Reporting** and execute:

```spl
index=windows "4625"
| rex field=_raw "Name='WorkstationName'>(?<WorkstationName>[^<]+)"
| rex field=_raw "Name='LogonType'>(?<LogonType>[^<]+)"
| search WorkstationName="kali"
| table _time WorkstationName LogonType host
| sort - _time
```

### Query explanation

- `index=windows "4625"` — searches Windows Security logs for failed logon events.
- `rex` — extracts the workstation name and logon type from the raw XML event.
- `search WorkstationName="kali"` — filters events originating from the Kali workstation.
- `table` — displays the relevant fields.
- `sort - _time` — displays the newest events first.

### Observed result

- Failed authentication event detected.
- Target account: `PC`
- Workstation: `kali`
- Logon Type: `3`

Successfully detected and investigated a failed authentication event generated from Kali Linux.

![Screenshot 13](Screenshots/13.png)
