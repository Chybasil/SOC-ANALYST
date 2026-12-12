# SOC - Week_10_Challenge

## Skill tested: Recognising an attack in progress from its early steps, and making a containment decision at night, on your own, before it’s too late

### Message from the on-call alert system:

“HIGH: possible ransomware activity on NW-FS-02. Mass file renames detected”
You're the on-call analyst. 𝐈𝐭'𝐬 𝟎𝟐:𝟐𝟎 𝐆𝐌𝐓 𝐨𝐧 𝐓𝐮𝐞𝐬𝐝𝐚𝐲 𝟖 𝐃𝐞𝐜𝐞𝐦𝐛𝐞𝐫. You open the console and pull everything from the last 90 minutes. All times are GMT

### What we know

- `NW-FS-02` is the file server for the Billing and HR shares
- `NW-IT-07` is the IT team's admin server (a "jump box"). Admins connect to it to manage other servers
- Staff connect remotely through the VPN. Most groups need MFA on the VPN, but an old group, 𝐈𝐓-𝐥𝐞𝐠𝐚𝐜𝐲, was left on password-only "until the new VPN is ready". a.price is in it
- 𝐚.𝐩𝐫𝐢𝐜𝐞 is an IT administrator. The HR calendar shows him on annual leave from today. His manager's out-of-office says he's "flying to Singapore overnight"
- The Christmas 𝐜𝐡𝐚𝐧𝐠𝐞 𝐟𝐫𝐞𝐞𝐳𝐞 started on 1 December for routine changes. No admin work is scheduled tonight
- The backup console is a web page on the internal network. Admins sign in to it with their normal accounts


### What happened in the last 90 minutes

| # | Time | Source | What the log shows |
| --- | --- | --- | --- |
| 1 | 01:00 | Backup console | Nightly backup of NW-FS-02 completed successfully |
| 2 | 01:12 | VPN logs | a.price signs in to the VPN from `203.0.113.91`, a hosting provider in a country Northwind has no staff in. Password only |
| 3 | 01:19 | Sign-in logs | a.price opens a remote desktop session on `NW-IT-07` |
| 4 | 01:24 | EDR on NW-IT-07 | `AdvancedIPScanner.exe` (a free network scanner) runs and scans the whole server network |
| 5 | 01:30-02:00 | Monitoring | `NW-DB-01` at 95% CPU. The month-end billing report job is scheduled for the first Monday night of each month |
| 6 | 01:31 | EDR on NW-IT-07 | `rclone.exe` (a tool for copying files to cloud storage) runs, reading `\\NW-FS-02\HR` |
| 7 | 01:31-02:09 | Proxy | `NW-IT-07` uploads 𝟒.𝟐 𝐆𝐁 to `files.storage-share.example`, a consumer cloud storage site |
| 8 | 01:50 | EDR console | 𝐄𝐃𝐑 𝐬𝐞𝐧𝐬𝐨𝐫 𝐨𝐧 𝐍𝐖-𝐈𝐓-𝟎𝟕: 𝐨𝐟𝐟𝐥𝐢𝐧𝐞. No further events from that machine |
| 9 | 01:58 | EDR on NW-FS-02 | `vssadmin delete shadows /all /quiet` runs, started remotely by a.price. EDR raises a 𝑀𝑒𝑑𝑖𝑢𝑚 alert. Not blocked |
| 10 | 02:03 | Backup console | a.price signs in, deletes the backup job 𝐹𝑆-02-𝑛𝑖𝑔ℎ𝑡𝑙𝑦 and sets retention to 0 days |
| 11 | 02:05 | Windows Update | 30 laptops download this month's security updates (security patches are exempt from the freeze) |
| 12 | 02:11-now | EDR on NW-FS-02 | Files in `\\Billing` being renamed to `.lck`, about 𝟒𝟎𝟎 𝐚 𝐦𝐢𝐧𝐮𝐭𝐞, written over the network 𝐟𝐫𝐨𝐦 𝐍𝐖-𝐈𝐓-𝟎𝟕. A new file, `RESTORE-FILES.txt`, appears in every folder. 3,900 files so far |


## Deliverables:

### 1. Verdict:
- The VPN log shows a.price account login from unknown place, this indicated account take over either brute-force attack because it is password only authentication and has no MFA
- And evidence from row 5 indicated the first Monday night of each month schedule job file backup was copied, row 6, and a.price account was used to log in to file server NW-FS-01\HR
- Classify this as a major security incident involving account compromise, lateral movement, data exfiltration and ransomware activity

### 2. The story:

- a.price account with password only authentication was used to sign in to NW-IT-07, the IT team's admin server through remote desktop access, row 2. EDR detected the file copied on NW-IT-07 from `\\NW-FS-02\HR`, row 6. And it used a proxy server to upload the copied file 4.2 GB to external storage which EDR did not record any event, rows 7 & 8. And ran a powershell command ‘vssadmin delete shadows /all /quiet’ to delete all volumes shadow copies on the system without prompts or confirmation message, row 9. Then deletes the FS-02-Nightly backup job and set retention to 0 day so that the system does not retain any backup then locked all files in the `\\Billing’ folder so no one can interact or modify those files.
- Two rows that have nothing to do with this are rows 1, and 11 and not associated because they are row 1 was normal backup and row 11 was normal windows update.

### 3. The containment in order in next 15 minutes:

- Disable the admin account, a.price, revoke all active authentication sessions, VPN sessions, reset password, force MFA and investigate further account take over. This is because a.price is the initial point of access and isolating end points is the first action even if the manager is around. Therefore, 
- Isolate `NW-IT-07 and preserve security logs for forensic evidence and investigate other suspicious processes, remote access sessions and scheduled tasks
- Also isolate NW-FS-02 and preserve all file server audit logs
- Then notify the incident lead

### 4. Evidence and Mistakes:
- Preserve VPN logs, EDR logs on NW-IT-07, NW-FS-02, and proxy logs before lost

### Two things not to do are;

- Shutting down NW-IT-07 could result to lose of volatile evidence. For instance, running processes, sessions and other information held in memory. Using network controls to isolate while preserving its current state would help
- Again, do not restore backups or start cleaning infected server because it may as well restore compromised file which attacker still have

### 5. The phone call report to the incident lead:

- Unauthorised copying and external transfer of backup files through a proxy from a.price account logged in from unknown IP and unfamiliar place
- Execution of the Windows command vssadmin delete shadow /all /quiet on NW-FS-02
- Deletion of backup jobs
- Modification of backup retention policies to 0 days
- Unauthorised modification of files, including changes to the `\\Billing’ folder files extension to .lck 

#

### Bonus:

-	The attacker went for backups before encryption to make recovery difficult

#

## Northwind Health, its staff, clinics, vendors, domains, IP addresses and vulnerability IDs are fictional and used for training only
