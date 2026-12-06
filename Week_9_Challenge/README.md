# Week_9_Challenge: Acting on threat intelligence separating real hits from noise, finding what an indicator search misses, and hunting for behaviour instead of hashes

## Ticket: 
-	A threat-intel advisory about a phishing campaign targeting US healthcare that drops an information-stealing malware which indicators against our last 14 days of logs got nine hits

## NB: All examples used above are fictional

## The advisory's indicators

| Type | Indicator | Advisory's note |
| --- | --- | --- |
| Domain | `northwlnd-portal.example` | Phishing page imitating the Northwind portal (an "l" where the "i" should be) |
| Domain | `cdn-update-sync.example` | Command-and-control (C2) server |
| IP | `203.0.113.50` | Command-and-control server |
| IP | `192.0.2.80` | Seen in the campaign, 𝐛𝐮𝐭 𝐢𝐭'𝐬 𝐚 𝐬𝐡𝐚𝐫𝐞𝐝 𝐜𝐨𝐧𝐭𝐞𝐧𝐭-𝐝𝐞𝐥𝐢𝐯𝐞𝐫𝐲 𝐚𝐝𝐝𝐫𝐞𝐬𝐬 𝐭𝐡𝐚𝐭 𝐡𝐨𝐬𝐭𝐬 𝐭𝐡𝐨𝐮𝐬𝐚𝐧𝐝𝐬 𝐨𝐟 𝐨𝐫𝐝𝐢𝐧𝐚𝐫𝐲 𝐰𝐞𝐛𝐬𝐢𝐭𝐞𝐬. 𝐋𝐨𝐰 𝐜𝐨𝐧𝐟𝐢𝐝𝐞𝐧𝐜𝐞. |
| File (SHA-256) | `9f2c…a71e` (`Invoice𝑉𝑖𝑒𝑤𝑒𝑟.𝑒𝑥𝑒`) | 𝑇ℎ𝑒 𝑚𝑎𝑙𝑤𝑎𝑟𝑒 𝑑𝑟𝑜𝑝𝑝𝑒𝑟 |

### 𝑇ℎ𝑒 𝑎𝑑𝑣𝑖𝑠𝑜𝑟𝑦 𝑎𝑙𝑠𝑜 𝑠𝑎𝑦𝑠 𝑡ℎ𝑒 𝑚𝑎𝑙𝑤𝑎𝑟𝑒 "𝑐ℎ𝑒𝑐𝑘𝑠 𝑖𝑛 𝑤𝑖𝑡ℎ 𝑖𝑡𝑠 𝐶2 𝑠𝑒𝑟𝑣𝑒𝑟 𝑜𝑣𝑒𝑟 𝐻𝑇𝑇𝑃𝑆 𝐞𝐯𝐞𝐫𝐲 𝟑𝟎𝟎 𝐬𝐞𝐜𝐨𝐧𝐝𝐬"

### Knowledge base

- `𝑁𝑊-𝑇𝐼𝑃-01` 𝑖𝑠 𝑁𝑜𝑟𝑡ℎ𝑤𝑖𝑛𝑑'𝑠 𝑡ℎ𝑟𝑒𝑎𝑡-𝑖𝑛𝑡𝑒𝑙 𝑝𝑙𝑎𝑡𝑓𝑜𝑟𝑚. 𝐼𝑡 𝑎𝑢𝑡𝑜𝑚𝑎𝑡𝑖𝑐𝑎𝑙𝑙𝑦 𝑙𝑜𝑜𝑘𝑠 𝑢𝑝 𝑒𝑣𝑒𝑟𝑦 𝑛𝑒𝑤 𝑖𝑛𝑑𝑖𝑐𝑎𝑡𝑜𝑟 𝑖𝑡 𝑟𝑒𝑐𝑒𝑖𝑣𝑒𝑠, 𝑠𝑜 𝑖𝑡 𝑐𝑎𝑛 𝑒𝑛𝑟𝑖𝑐ℎ 𝑖𝑡.
- `𝑁𝑊-𝑆𝐵𝑋-01` 𝑖𝑠 𝑡ℎ𝑒 𝑒𝑚𝑎𝑖𝑙 𝑠𝑎𝑛𝑑𝑏𝑜𝑥. 𝐼𝑡 𝑜𝑝𝑒𝑛𝑠 𝑠𝑢𝑠𝑝𝑖𝑐𝑖𝑜𝑢𝑠 𝑎𝑡𝑡𝑎𝑐ℎ𝑚𝑒𝑛𝑡𝑠 𝑖𝑛 𝑎 𝑠𝑎𝑓𝑒 𝑒𝑛𝑣𝑖𝑟𝑜𝑛𝑚𝑒𝑛𝑡 𝑎𝑛𝑑 𝑔𝑖𝑣𝑒𝑠 𝑎 𝑣𝑒𝑟𝑑𝑖𝑐𝑡.
- 𝐸𝑣𝑒𝑟𝑦 𝑁𝑜𝑟𝑡ℎ𝑤𝑖𝑛𝑑 𝑙𝑎𝑝𝑡𝑜𝑝 ℎ𝑎𝑠 𝐸𝐷𝑅, 𝑎𝑛𝑑 𝑠𝑒𝑛𝑑𝑠 𝑎𝑙𝑙 𝑤𝑒𝑏 𝑡𝑟𝑎𝑓𝑓𝑖𝑐 𝑡ℎ𝑟𝑜𝑢𝑔ℎ 𝑡ℎ𝑒 𝑐𝑙𝑜𝑢𝑑 𝑝𝑟𝑜𝑥𝑦, 𝑎𝑡 ℎ𝑜𝑚𝑒 𝑜𝑟 𝑖𝑛 𝑡ℎ𝑒 𝑜𝑓𝑓𝑖𝑐𝑒.
- 𝑇ℎ𝑒 𝐵𝑖𝑙𝑙𝑖𝑛𝑔 𝑡𝑒𝑎𝑚 𝑢𝑠𝑒𝑠 𝑡ℎ𝑒 𝑁𝑜𝑟𝑡ℎ𝑤𝑖𝑛𝑑 𝑝𝑜𝑟𝑡𝑎𝑙, 𝑤ℎ𝑖𝑐ℎ 𝑠ℎ𝑜𝑤𝑠 𝑝𝑎𝑡𝑖𝑒𝑛𝑡 𝑏𝑖𝑙𝑙𝑖𝑛𝑔 𝑟𝑒𝑐𝑜𝑟𝑑𝑠.
- 𝑘.𝑜𝑠𝑒𝑖 𝑛𝑜𝑟𝑚𝑎𝑙𝑙𝑦 𝑠𝑖𝑔𝑛𝑠 𝑖𝑛 𝑓𝑟𝑜𝑚 𝑂ℎ𝑖𝑜.

### The nine hits

| # | 𝐿𝑜𝑔 𝑠𝑜𝑢𝑟𝑐𝑒 | 𝐻𝑜𝑠𝑡 𝑜𝑟 𝑢𝑠𝑒𝑟 | 𝐼𝑛𝑑𝑖𝑐𝑎𝑡𝑜𝑟 𝑚𝑎𝑡𝑐ℎ𝑒𝑑 | 𝑊ℎ𝑎𝑡 𝑡ℎ𝑒 𝑙𝑜𝑔 𝑠ℎ𝑜𝑤𝑠 |
| --- | --- | --- | --- | --- |
| 1 | 𝐷𝑁𝑆 | `𝑁𝑊-𝑇𝐼𝑃-01` | `𝑐𝑑𝑛-𝑢𝑝𝑑𝑎𝑡𝑒-𝑠𝑦𝑛𝑐.𝑒𝑥𝑎𝑚𝑝𝑙𝑒` | 1 𝑙𝑜𝑜𝑘𝑢𝑝, 𝑡𝑜𝑑𝑎𝑦 09:02. 𝑇ℎ𝑒 𝑎𝑑𝑣𝑖𝑠𝑜𝑟𝑦 𝑎𝑟𝑟𝑖𝑣𝑒𝑑 𝑎𝑡 08:55 |
| 2 | 𝐷𝑁𝑆 | `𝑁𝑊-𝑇𝐼𝑃-01` | `𝑛𝑜𝑟𝑡ℎ𝑤𝑙𝑛𝑑-𝑝𝑜𝑟𝑡𝑎𝑙.𝑒𝑥𝑎𝑚𝑝𝑙𝑒` | 1 𝑙𝑜𝑜𝑘𝑢𝑝, 𝑡𝑜𝑑𝑎𝑦 09:02 |
| 3 | 𝑃𝑟𝑜𝑥𝑦 | 61 𝑑𝑖𝑓𝑓𝑒𝑟𝑒𝑛𝑡 𝑙𝑎𝑝𝑡𝑜𝑝𝑠 | `192.0.2.80` | 4,812 𝑐𝑜𝑛𝑛𝑒𝑐𝑡𝑖𝑜𝑛𝑠 𝑜𝑣𝑒𝑟 14 𝑑𝑎𝑦𝑠, 𝑡𝑜 𝑛𝑒𝑤𝑠 𝑠𝑖𝑡𝑒𝑠, 𝑎 𝑓𝑜𝑛𝑡 𝑙𝑖𝑏𝑟𝑎𝑟𝑦 𝑎𝑛𝑑 𝑜𝑡ℎ𝑒𝑟 𝑒𝑣𝑒𝑟𝑦𝑑𝑎𝑦 𝑤𝑒𝑏𝑠𝑖𝑡𝑒𝑠. 𝑁𝑜𝑛𝑒 𝑜𝑓 𝑡ℎ𝑒 𝑟𝑒𝑞𝑢𝑒𝑠𝑡𝑠 𝑛𝑎𝑚𝑒 𝑎𝑛 𝑖𝑛𝑑𝑖𝑐𝑎𝑡𝑜𝑟 𝑑𝑜𝑚𝑎𝑖𝑛 |
| 4 | 𝐸𝑚𝑎𝑖𝑙 𝑔𝑎𝑡𝑒𝑤𝑎𝑦 | 14 𝑚𝑎𝑖𝑙𝑏𝑜𝑥𝑒𝑠, 𝑚𝑜𝑠𝑡𝑙𝑦 𝐵𝑖𝑙𝑙𝑖𝑛𝑔 | `𝑛𝑜𝑟𝑡ℎ𝑤𝑙𝑛𝑑-𝑝𝑜𝑟𝑡𝑎𝑙.𝑒𝑥𝑎𝑚𝑝𝑙𝑒` 𝑖𝑛 𝑎 𝑙𝑖𝑛𝑘 | 𝐷𝑒𝑙𝑖𝑣𝑒𝑟𝑒𝑑 𝑊𝑒𝑑 25 𝑁𝑜𝑣, 16:10-16:14. 𝑆𝑢𝑏𝑗𝑒𝑐𝑡: "𝐴𝑐𝑡𝑖𝑜𝑛 𝑟𝑒𝑞𝑢𝑖𝑟𝑒𝑑: 𝑟𝑒-𝑣𝑒𝑟𝑖𝑓𝑦 𝑦𝑜𝑢𝑟 𝑁𝑜𝑟𝑡ℎ𝑤𝑖𝑛𝑑 𝑝𝑜𝑟𝑡𝑎𝑙 𝑎𝑐𝑐𝑒𝑠𝑠". 13 𝑎𝑟𝑒 𝑠𝑡𝑖𝑙𝑙 𝑖𝑛 𝑖𝑛𝑏𝑜𝑥𝑒𝑠, 1 𝑤𝑎𝑠 𝑑𝑒𝑙𝑒𝑡𝑒𝑑 |
| 5 | 𝑃𝑟𝑜𝑥𝑦 | `𝑁𝑊-𝐿𝑇-0318`, 𝑢𝑠𝑒𝑟 𝑘.𝑜𝑠𝑒𝑖 (𝐵𝑖𝑙𝑙𝑖𝑛𝑔) | `𝑛𝑜𝑟𝑡ℎ𝑤𝑙𝑛𝑑-𝑝𝑜𝑟𝑡𝑎𝑙.𝑒𝑥𝑎𝑚𝑝𝑙𝑒` | 𝑊𝑒𝑑 25 𝑁𝑜𝑣 16:21 𝐺𝐸𝑇 /𝑙𝑜𝑔𝑖𝑛 (𝑝𝑎𝑔𝑒 𝑙𝑜𝑎𝑑𝑒𝑑). 16:22 𝑃𝑂𝑆𝑇 /𝑙𝑜𝑔𝑖𝑛 (𝑓𝑜𝑟𝑚 𝑠𝑢𝑏𝑚𝑖𝑡𝑡𝑒𝑑), 𝑡ℎ𝑒𝑛 𝑎 𝑟𝑒𝑑𝑖𝑟𝑒𝑐𝑡 𝑡𝑜 𝑡ℎ𝑒 𝑟𝑒𝑎𝑙 𝑁𝑜𝑟𝑡ℎ𝑤𝑖𝑛𝑑 𝑝𝑜𝑟𝑡𝑎𝑙 |
| 6 | 𝑆𝑖𝑔𝑛-𝑖𝑛 𝑙𝑜𝑔𝑠 | 𝑘.𝑜𝑠𝑒𝑖 | (𝑛𝑜𝑛𝑒, 𝑓𝑜𝑢𝑛𝑑 𝑏𝑦 𝑐ℎ𝑒𝑐𝑘𝑖𝑛𝑔 ℎ𝑖𝑡 5) | 𝑊𝑒𝑑 25 𝑁𝑜𝑣 16:40: 𝑠𝑢𝑐𝑐𝑒𝑠𝑠𝑓𝑢𝑙 𝑠𝑖𝑔𝑛-𝑖𝑛 𝑡𝑜 𝑡ℎ𝑒 𝑁𝑜𝑟𝑡ℎ𝑤𝑖𝑛𝑑 𝑝𝑜𝑟𝑡𝑎𝑙 𝑓𝑟𝑜𝑚 `198.51.100.14`, 𝑎 𝑐𝑜𝑚𝑚𝑒𝑟𝑐𝑖𝑎𝑙 𝑉𝑃𝑁 𝑠𝑒𝑟𝑣𝑖𝑐𝑒. 𝑀𝐹𝐴 𝑠𝑎𝑡𝑖𝑠𝑓𝑖𝑒𝑑 𝑏𝑦 𝑎 𝑝ℎ𝑜𝑛𝑒 𝑝𝑢𝑠ℎ 𝑠ℎ𝑒 𝑎𝑝𝑝𝑟𝑜𝑣𝑒𝑑 |
| 7 | 𝐸𝐷𝑅 | `𝑁𝑊-𝐿𝑇-0522`, 𝑢𝑠𝑒𝑟 𝑑.𝑟𝑒𝑦𝑒𝑠 | 𝑆𝐻𝐴-256 𝑜𝑓 `𝐼𝑛𝑣𝑜𝑖𝑐𝑒Viewer.exe` | Thu 26 Nov 11:05: file saved to Downloads. EDR quarantined it before it ran |
| 8 | DNS and proxy | `NW-LT-0440`, user m.santos | `cdn-update-sync.example`, resolving to `203.0.113.50` | Every 300 seconds since Fri 27 Nov 14:12, and still going (813 connections so far). EDR has raised no alerts on this laptop |
| 9 | Email sandbox | `NW-SBX-01` | `cdn-update-sync.example` and `203.0.113.50` | Fri 27 Nov 14:05: opened an attachment from an email to m.santos. Verdict: malicious. Connections to both indicators seen |

### Deliverable 1 - Triaging all nine hits:

| # | Source Hits | Triage Indication | Evidence |
|---|---|---|---|
| 1 | DNS | False Positive | DNS lookup from NW-TIP-01 notifying advisory detection at 08:55 |
| 2 | DNS | False Positive | It was a DNS lookup |
| 3 | Proxy | False Positive | 192.0.2.80 is a shared content delivery address and EDR is not configured to catch |
| 4 | Email gateway | Real | Action required, 14 phishing emails with fake link imitating Northwind portal |
| 5 | Proxy | Real | Action required because the session cookies of user k.osei (Billing) has been stolen by clicking the fake link |
| 6 | Sign-in logs | Real | Action required because the session ID has been used to log in with VPN and MFA approved |
| 7 | EDR | Blocked | File hash has been blocked by EDR |
| 8 | DNS and Proxy | Real | 813 connections and no alert was recorded shows that the C2 has been used on NW-LT-0440 |
| 9 | Email sandbox | Real | Evidence shows the malicious attachment, and the connection was from NW-LT-0440 |


### Deliverable 2 - Containment Ranking:

Rank 1:
-	Hit 9, Email sandbox from host NW-SBX-01 confirmed the malware attachment from the connection between cdn-update-sync-example and 203.0.113.50 originating from hit 8 that also connects to the account, m.santos
-	First line of action is isolate NW-LT-0440, preserving DNS logs and correlate the proxy connection through EDR and investigate

Rank 2:
-	Hit 5, the GET/POST request login page shows the account has been hijacked by the attacker and credentials has been submitted through the fake link
-	First containment is revoking all active session tokens, reset credentials and enforce phishing- resistant MFA, example passkey

Rank 3:
-	Hit 4, the phishing email. First line of action is raising the awareness and search for additional emails 

### Deliverable 3 - Two controls that were missing from the table are:
-	Email Security – Evidence shows in hit 4 where the email security failed from preventing the attachment landing in 14 mailboxes
-	EDR (Endpoint Detection and Response) which failed to detect lateral movement and NDR (Network Detection and Response) which failed to detect command-and-control (C2) on hits 8 and 9

### Why a search for the advisory’s file hash alone would never have found hit 8:

Reason – EDR searches for file hash only not network communication and it would have detected it with DNS monitoring, proxy logs, NDR and behavioural analysis to identify periodic C2 communications

### Deliverable 4 - The hunt:
-	The hunt would be checking the processes that run every 300 seconds, unknown DNS and proxies, and network connections
-	Expected false positive are – windows updates, antivirus/defenders, monitoring agents, scheduled tasks and cloud services
-	Reducing false positives includes – ensure normal network behaviour by dismissing unnecessary processes and correlating network connections with EDR

### Deliverable 5 - Managers Update:
-	This investigation explains a phishing campaign affecting 14 mailboxes and one user account was potentially compromised
-	An attack was confirmed on NW-LT-0440 system with C2 communication seen every 300 seconds
-	EDR quarantined the malicious file before running but failed to alert it on hit 8 C2 activity
-	Immediate action requires endpoint isolation, email quarantine, session revocation and blocking confirmed malicious indicators
-	We recommend strengthening email security, EDR/NDR behavioural detection and enforce phishing-resistant MFA
-	And we should create awareness to examine URL links and make sure characters of an URL are correct

### Bonus: 
-	What happened was the attacker used a phishing portal link to capture authentication information and triggered an MFA authentication request which he re-used to access authenticated account
-	This attack is called Adversary-in-the-Middle (AiTM)
-	Enforcing phishing-resistant MFA using passkeys (WebAuthn) or FIDO2 security key and certificate-based authentication would stop it
