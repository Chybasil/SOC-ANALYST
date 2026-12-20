# Week_11 - SOC CAPSTONE

### SOC analyst on shift at a 200-person company (fictional). At 23:40 on Friday picked up the events below from one finance workstation, FIN-WS-07

CONTEXT
```
- FIN-WS-07 belongs to j.patel, a finance analyst. She normally logs in 08:00 to 18:00 from the offic network (10.0.x.x)
- The HR calendar shows j.patel on annual leave all this week
- An old firewall rule allows Remote Desktop (RDP) to FIN-WS-07 from the internet
- There is no account lockout policy
EVENTS (Fri 18 Dec, UK time)
22:41:03 to 22:47:55 Event 4625 (failed logon) x37, user j.patel, source 203.0.113.45, logon type 10 (RDP)
22:48:12 Event 4624 (successful logon), user j patel, source 203.0.113.45, logon type 10 (RDP)
22:51:40 Event 4720 (user account created): "svc-backup2, created by j.patel
22:52:05 Event 4732 (added to local Administrators): svc-backup2, by j.patel
22:55:31 Event 4698 (scheduled task created): "WindowsUpdateCheck, runs
C: \Users\Public\upd.ps1 every 30 minutes
22:56:02 Outbound connection from FIN-WS-07 to cdn-sync.example (198.51.100.23), port 443
23:26:04 Outbound connection from FIN-WS-07 to cdn-sync.example (198.51.100.23), port 443
```

### Deliverable 1 - Incident Report on FIN-WS-07

Date: 18 December 2026
Verdict: Confirmed account compromise and post-exploitation on FIN-WS-07
Severity: High (a finance workstation logged in with admin privileges and active outbound C2 traffic)
Status: Active, needs immediate containment 

### Deliverable 2 - Timeline

- While j.patel was on annual leave, an external IP (203.0.113.45) executed a rapid RDP brute-force attack against her account, 37 failed logins
- At 22:48, the attack succeeded and an RDP session was established
- Within minutes, the attacker created a new local account “svc-backup2”, and added it to the local Administrators group, and set up a scheduled task that runs a PowerShell script from a public folder every 30 minutes
- Immediately, the host began making repeated outbound HTTPS connections to cdn-sync.example (198.51.100.23)

### Deliverable 3 - What we know

- j.patel is on leave and should not be logging in.
- The source IP is external and normally logs in on 10.0.x.x, and the logon type is RDP
- Successful authentication was followed by the creation of a privileged local account and a scheduled task
- A firewall rule explicitly permits inbound RDP from the internet
- No account lockout policy exists
- Outbound connections to the same external host occurred twice after the task was created

### Assumptions

- The attacker used password spraying or brute force (supported by the volume of 4625 events and the lack of lockout)
- The scheduled task and PowerShell script represent malicious persistence or C2. The outbound connections are related to command-and-control or data staging

### Deliverable 4

| S/N |	What we do not yet | How to find out |
|-----|-----|-----|
| 1 | The exact content of C:\Users\Public\upd.ps1 | isolate the host and investigate the file |
| 2 | Whether any data was accessed or exfiltrated |	review file-access logs, browser history, and the volume of data sent to 198.51.100.23 |
| 3 | Lateral movement |	Check new accounts creations and any script creation |
		
### Deliverable 5 - Containment steps (in order)

- Block source IP 203.0.113.45 and disable the inbound RDP firewall rule
- Isolate FIN-WS-07 from the network (or at minimum remove internet and domain connectivity) – this prevents continued C2 and lateral movement
- Disable j.patel’s account and delete the newly created “svc-backup2” account and revoke all sessions
- Delete the scheduled task, upd.ps1
- Preserve evidence by capturing volatile data before any further remediation

This order stops active external access, credential and persistence removal, and finally evidence preservation.

### Deliverable 6 - Who to tell and when

- Immediately report incident response lead and the line manager of j.patel to confirm leave status

### Deliverable 7

### Root cause
- An outdated firewall rule exposed RDP to the internet, and the complete absence of an account lockout policy allowed brute-forced attack against a privileged finance workstation

### Fixes
- Remove all inbound RDP from the internet; require VPN and MFA (or just-in-time privileged access) for remote desktop
- Enforce a domain-wide account lockout policy. For instances, 10 failures, 2-3 min lockout and enable MFA on all interactive accounts

### Deliverable 8 - One detection rule

- Alert on ≥10 failed RDP logons (Event 4625, Logon Type 10) for the same account from a non-corporate IP within a 10-minute window
- Alert on any successful RDP logon (Event 4624, Type 10) from outside the expected office IP ranges and outside the user’s normal working hours or while the user is marked on leave
