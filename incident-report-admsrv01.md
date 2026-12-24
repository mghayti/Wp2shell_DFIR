# Incident Response Report — WordPress Pre-Auth RCE to Full Server Compromise

> **Classification:** CONFIDENTIAL — Internal Use Only  
> **Report ID:** IR-2026-0731-001  
> **Date of Incident:** July 31, 2026  
> **Date of Report:** August 2, 2026  
> **Analyst:** Mohamed Ghayati — Cybersecurity Engineer  
> **Organization:** Alliance Systems — Internal Security Team

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Incident Overview](#2-incident-overview)
3. [Scope & Evidence Sources](#3-scope--evidence-sources)
4. [Kill Chain Analysis](#4-kill-chain-analysis)
   - 4.1 [Reconnaissance](#41-reconnaissance)
   - 4.2 [Weaponization](#42-weaponization)
   - 4.3 [Delivery](#43-delivery)
   - 4.4 [Exploitation](#44-exploitation)
   - 4.5 [Installation](#45-installation)
   - 4.6 [Command & Control](#46-command--control-c2)
   - 4.7 [Actions on Objectives](#47-actions-on-objectives)
5. [Attack Timeline](#5-attack-timeline)
6. [Indicators of Compromise (IOCs)](#6-indicators-of-compromise-iocs)
7. [MITRE ATT&CK Mapping](#7-mitre-attck-mapping)
8. [Impact Assessment](#8-impact-assessment)
9. [Root Cause Analysis](#9-root-cause-analysis)
10. [Detection Rules](#10-detection-rules)
11. [SQL Injection Payload Analysis](#11-sql-injection-payload-analysis)
12. [Network Diagram](#12-network-diagram)
13. [Recommendations](#13-recommendations)
14. [Evidence Appendix](#14-evidence-appendix)

---

## 1. Executive Summary

On July 31, 2026, the internal Linux server `admsrv01` hosting a WordPress instance was compromised by an external threat actor operating from IP `192.168.72.131` (identified as a Kali Linux machine, user `root`). The attacker exploited a pre-authentication Remote Code Execution (RCE) chain in WordPress — CVE-2026-63030 (REST API batch route confusion) combined with CVE-2026-60137 (SQL injection via `author__not_in` in `WP_Query`) — to gain initial access without valid credentials.

The intrusion lasted approximately **24 minutes** (09:09–09:34 UTC) and followed the classic kill chain: enumeration, exploitation, privilege escalation through password reuse, database exfiltration, and SSH key-based persistence. The attacker successfully dumped all MySQL databases and established persistent access via an authorized SSH key.

**Severity: Critical** — Full server compromise with data exfiltration confirmed.

---

## 2. Incident Overview

| Field | Detail |
|-------|--------|
| **Hostname** | `admsrv01` |
| **Role** | Internal WordPress server (recently deployed) |
| **OS** | Linux (kernel details obtained by attacker via `uname -a`) |
| **Web Stack** | Apache 2.x + WordPress + MySQL 8.0.46 |
| **Attacker IP** | `192.168.72.131` |
| **Attacker Machine** | Kali Linux (`root@kali`) |
| **Legitimate Admin IP** | `192.168.72.88` |
| **Detection** | Post-incident triage using UAC (Unix-like Artifacts Collector) |
| **Evidence Format** | UAC triage image — filesystem snapshot + bodyfile |

---

## 3. Scope & Evidence Sources

The investigation was conducted on artifacts collected by the **UAC (Unix-like Artifacts Collector)** tool. The triage image provides a filesystem snapshot of the compromised server.

![UAC triage output — directory structure showing bodyfile, hash_executables, live_response, system folders](screenshots/01-uac-triage-structure.png)

### Evidence Analyzed

| Source | Path | Purpose |
|--------|------|---------|
| Apache Error Log | `/var/log/apache2/error.log*` | PHP errors, SQL injection payloads, WP_DEBUG output |
| Apache Access Log | `/var/log/apache2/access.log*` | HTTP requests — enumeration, exploitation, webshell commands |
| WordPress Debug Log | `/var/www/html/wordpress/wp-content/debug.log` | Full SQL injection payloads (hex-encoded) |
| Auth Log | `/var/log/auth.log` | SSH authentication events |
| Bash History | `/root/.bash_history` | Commands executed in the root SSH session |
| SSH Authorized Keys | `/root/.ssh/authorized_keys` | Persistence mechanism |
| MySQL Error Log | `/var/log/mysql/error.log*` | MySQL service start/stop events |
| UAC Bodyfile | `bodyfile/bodyfile.txt` | Filesystem metadata (MAC timestamps) |
| WordPress Config | `/var/www/html/wordpress/wp-config.php` | Database credentials |

### Evidence Limitations

- **auditd logs** were rotated; the five `audit.log*` files only contain records starting from 2026-08-01 09:44:33 UTC (UAC collection artifacts), providing no coverage of the intrusion window.
- **Apache access logs** do not capture POST request bodies — SQL injection payloads were only recoverable from `debug.log` (via `WP_DEBUG`).
- **`.bash_history`** contains no timestamps (HISTTIMEFORMAT was not configured); command attribution relies on correlation with SSH session times and access log data.
- **`config.sql`** (the database dump) was not collected by UAC.
- **No `.mysql_history`** file was present.

---

## 4. Kill Chain Analysis

### 4.1 Reconnaissance

**Timeframe:** 09:09:22 – 09:10:06 UTC

The attacker initiated automated reconnaissance using **WPScan v3.8.28** against the WordPress installation.

**Detection evidence — Apache error.log:**

The first indicator was a surge of PHP warnings and errors from the attacker's IP, generated by WPScan probing for known WordPress files and directories:

```
grep -Ein '192.168.72.131' error.log* | head -5
```

```
[Fri Jul 31 09:09:22 2026] [php:warn] ... PHP Warning: Constant WP_DEBUG already defined
[Fri Jul 31 09:09:22 2026] [php:error] ... script '/var/www/html/wordpress/searchreplacedb2.php' not found
[Fri Jul 31 09:09:23 2026] [php:error] ... script '/var/www/html/wordpress/emergency.php' not found
```

![Apache error.log — WPScan probing for known WordPress files, triggering PHP errors from attacker IP 192.168.72.131](screenshots/03-error-log-exploit-enumeration.png)

![grep results filtering attacker IP in error.log — showing enumeration of searchreplacedb2.php, emergency.php, backup.wp-config.php](screenshots/04-error-log-attacker-ip-grep.png)

**Detection evidence — Apache access.log:**

WPScan's User-Agent confirms the tool:

```
grep -h '192.168.72.131' access.log* | head -1
```
```
192.168.72.131 - - [31/Jul/2026:09:09:22 +0000] "HEAD /wp-content/debug.log HTTP/1.1" 200 285
  "http://192.168.72.164" "WPScan v3.8.28 (https://wpscan.com/wordpress-security-scanner)"
```

The scanner discovered the exposed `debug.log` (HTTP 200, then a full GET returning 472 bytes), which is a critical information leak: `WP_DEBUG` was enabled in production, exposing SQL queries and internal paths.

![WPScan HEAD then GET requests to debug.log — confirming file exposure via HTTP 200/206 responses](screenshots/09-wpscan-debug-log-access.png)

**Credential Stuffing (09:10:04–09:10:06):**

Following enumeration, the attacker launched a credential-stuffing attack against `wp-login.php`:

```
grep -h '192.168.72.131' access.log* |
  awk '$6=="\"POST"' '{print "URI:",$7,"Status:",$9}' |
  sort | uniq -c | sort -nr
```

```
 45 URI: /wp-login.php Status: 200
 18 URI: /?rest_route=/batch/v1 Status: 207
  3 URI: /xmlrpc.php Status: 200
  2 URI: /wp-login.php Status: 302
  2 URI: /wp-admin/update.php?action=upload-plugin Status: 200
  2 URI: /?rest_route=/batch/v1 Status: 200
```

![POST request summary — 45 failed wp-login.php attempts, 18 batch/v1 exploit requests, 2 plugin uploads](screenshots/05-post-requests-summary.png)

**45 POST requests** to `/wp-login.php` returned HTTP 200 (WordPress returns 200 on failed login, 302 on success). None succeeded — the brute-force failed. The attacker then pivoted to the exploit chain.

---

### 4.2 Weaponization

The attacker deployed a pre-built exploit targeting two chained WordPress vulnerabilities:

| CVE | Description | CVSS |
|-----|-------------|------|
| **CVE-2026-63030** | WordPress REST API batch route confusion (`/?rest_route=/batch/v1`) — allows unauthenticated batch requests that bypass normal permission checks | Critical |
| **CVE-2026-60137** | SQL injection in `WP_Query` via `author__not_in` parameter — enables arbitrary SQL execution through the batch endpoint | Critical |

**How the exploit chain works:**

1. The attacker sends POST requests to `/?rest_route=/batch/v1` (the batch API endpoint)
2. The batch route confusion (CVE-2026-63030) allows unauthenticated requests to reach internal API endpoints
3. Through the batch request, the attacker injects SQL via the `author__not_in` parameter in `WP_Query` (CVE-2026-60137)
4. The SQL injection creates a temporary WordPress administrator account (`wp2_` + 12 hex characters)
5. The exploit logs in with this account, uploads a webshell as a WordPress plugin, then cleans up by deleting the temporary account

**Spoofed Timestamps:**

The SQL injection payload (recovered from `debug.log`, lines 43 and 83) injects fake rows with spoofed timestamps to manipulate WordPress queries. The hex-encoded value found in the payload:

```
0x323032302d30312d30312030303a30303a3030
```

Decoded:

```
echo '323032302d30312d30312030303a30303a3030' | xxd -r -p
```
```
2020-01-01 00:00:00
```

This value was injected into `post_date`, `post_date_gmt`, `post_modified`, and `post_modified_gmt` fields via UNION-based SQL injection. The timestamp predates the server's deployment, confirming it is fabricated.

![CVE explanation — CVE-2026-63030 (REST batch route confusion) chained with CVE-2026-60137 (SQL injection via author__not_in)](screenshots/06-cve-wp2shell-explanation.png)

---

### 4.3 Delivery

**Timeframe:** 09:15:14 – 09:16:05 UTC

The exploit was delivered as automated HTTP POST requests to the batch API endpoint. The access log shows 18 POST requests to `/?rest_route=/batch/v1` returning HTTP 207 (Multi-Status), which is the characteristic response for batch operations:

```
grep -aHF '192.168.72.131' access.log* | grep 'rest_route=/batch/v1'
```

The payloads were transmitted in POST bodies, which Apache does not log. However, `WP_DEBUG` being enabled caused WordPress to write the full SQL queries to `debug.log`, allowing forensic recovery of the injection payloads.

![Access log showing batch/v1 POST requests with HTTP 207 Multi-Status responses and wp2shell user-agent](screenshots/07-batch-api-exploit-requests.png)

![Error log filtered for batch/v1, author_exclude, post_date — confirming SQL injection indicators in WordPress processing](screenshots/08-error-log-sqli-indicators.png)

The exploit ran **twice**, creating two separate plugin-based webshells:

| Run | Time | Plugin Created | Admin Account |
|-----|------|---------------|---------------|
| 1 | 09:16:04 | `wp2shell_3bc0ab20` | `wp2_9340b7bbc696` |
| 2 | 09:16:20 | `wp2shell_767ea7d9` | `wp2_758d54eed8a9` |

---

### 4.4 Exploitation

**Timeframe:** 09:16:04 – 09:18:38 UTC

After the SQL injection created the temporary admin accounts, the exploit authenticated via `wp-login.php` (HTTP 302 redirect = successful login) and uploaded malicious plugins:

```
grep -a 'upload-plugin' access.log*
```
```
192.168.72.131 - - [31/Jul/2026:09:16:05 +0000] "POST /wp-admin/update.php?action=upload-plugin HTTP/1.1" 200 78705 "-" "wp2shell"
192.168.72.131 - - [31/Jul/2026:09:16:21 +0000] "POST /wp-admin/update.php?action=upload-plugin HTTP/1.1" 200 78705 "-" "wp2shell"
```

![Plugin upload evidence — two POST requests to wp-admin/update.php with action=upload-plugin and wp2shell user-agent](screenshots/12-plugin-upload-evidence.png)

The User-Agent `"wp2shell"` confirms the automated exploit framework. Each uploaded plugin contained a PHP webshell following the naming convention `wp2shell_<hex>/wp2shell_<hex>.php`.

**Run 1 — Automated test (wp2shell_3bc0ab20):**

All actions occurred at 09:16:08, within the same second — this is the exploit's self-test:

```
09:16:08  c=id                         (verify RCE)
09:16:08  delete_user=wp2_9340b7bbc696 (delete temp admin)
09:16:08  self-delete: case "$d" in */wp-content/plugins/*) cd / && rm -rf "$d" (remove plugin)
```

The 404 response on subsequent requests confirms the plugin self-destructed.

![First webshell access — wp2shell_3bc0ab20.php with authentication token in query parameter](screenshots/13-first-webshell-access.png)

**Run 2 — Interactive operation (wp2shell_767ea7d9):**

This was the attacker's main webshell, used for manual reconnaissance:

```
grep -a 'wp2shell_.*\.php?t=' access.log* |
  grep -oE '[?&]c=[^ ]+' |
  python3 -c "import sys,urllib.parse; [print(urllib.parse.unquote_plus(l.strip())) for l in sys.stdin]"
```

| Time (UTC) | Command | Purpose |
|------------|---------|---------|
| 09:16:08 | `id` | Verify execution context |
| 09:16:24 | `pwd` | Identify working directory |
| 09:16:32 | `uname -a` | OS and kernel fingerprinting |
| 09:16:46 | `cd /` | Navigate to filesystem root |
| 09:16:49 | `ls -la` | Filesystem enumeration |
| 09:17:26 | `cat /etc/passwd` | User account enumeration |
| 09:18:26 | `ps aux` | Running process enumeration |
| 09:18:38 | Cleanup: `delete_user` + `rm -rf` | Anti-forensics |

![All webshell requests sorted — showing both shells wp2shell_3bc0ab20 and wp2shell_767ea7d9 with timestamps](screenshots/14-all-webshell-requests.png)

![Full webshell access log with both shell filenames highlighted — 3bc0ab20 (automated) and 767ea7d9 (interactive)](screenshots/17-webshell-access-log-full.png)

![Decoded webshell commands — URL-decoded c= parameters showing id, pwd, uname, ls, cat /etc/passwd, ps aux](screenshots/16-decoded-commands-detail.png)

![Webshell commands with timestamps and response sizes — parsed from access.log](screenshots/15-webshell-commands-decoded.png)

**Webshell mechanics:** Each HTTP request to the webshell carried the command in the `c=` GET parameter. The shell wrapper prepended `cd <last_dir>` and appended `printf '__wp2shellcwd__%s' "$(pwd)"` to maintain state across stateless HTTP requests — simulating a persistent shell session.

The main webshell path:
```
/var/www/html/wordpress/wp-content/plugins/wp2shell_767ea7d9/wp2shell_767ea7d9.php
```

At 09:18:38, the attacker cleaned up: deleted admin user `wp2_758d54eed8a9`, removed the plugin directory. The webshell no longer exists on disk — it was not captured in the UAC triage because it was deleted before collection.

---

### 4.5 Installation

**Timeframe:** 09:23:10 – 09:32:06 UTC

After gaining situational awareness through the webshell, the attacker established two forms of persistent access:

#### SSH Access via Password Reuse

The attacker leveraged **password reuse** — the WordPress database credentials (or the blog admin password) matched the system `root` password. Three SSH sessions from the attacker IP were recorded:

```
grep -aE 'Accepted (password|publickey)' auth.log*
```
```
auth.log:2026-07-31T09:23:10.784393+00:00 admsrv01 sshd[2130]: Accepted password for root from 192.168.72.131 port 50428 ssh2
auth.log:2026-07-31T09:32:06.719264+00:00 admsrv01 sshd[2287]: Accepted password for root from 192.168.72.131 port 46000 ssh2
auth.log:2026-07-31T09:33:41.218646+00:00 admsrv01 sshd[2353]: Accepted password for root from 192.168.72.131 port 46424 ssh2
```

| Session | PID | Start | End | Duration | Purpose |
|---------|-----|-------|-----|----------|---------|
| 1 | sshd[2130] | 09:23:10 | 09:33:47 | ~10 min | Main interactive session (recon, wp-config, mysqldump, persistence) |
| 2 | sshd[2287] | 09:32:06 | 09:32:07 | ~1 sec | SSH key installation (authorized_keys modification) |
| 3 | sshd[2353] | 09:33:41 | <1 sec | <1 sec | Data exfiltration (read config.sql) |

No failed SSH login attempts were recorded from this IP — the attacker already knew the password from the WordPress configuration or from the blog brute-force.

![auth.log — three accepted SSH password logins for root from attacker IP 192.168.72.131](screenshots/18-ssh-auth-accepted-logins.png)

#### SSH Key Persistence

During session 2 (sshd[2287]), the attacker installed an SSH public key for passwordless return access:

```
cat root/.ssh/authorized_keys
```
```
ssh-rsa AAAAB3Nza[...snip...]== root@kali
```

```
ssh-keygen -lf root/.ssh/authorized_keys
```
```
4096 SHA256:31bGA6yB5oGudE9MN0Gt4Z1IV20QD4N95t6PP4Qq4 root@kali (RSA)
```

The key comment `root@kali` confirms the attacker machine identity. The file was 735 bytes, modified at 09:32 UTC (correlating with sshd[2287]).

No other persistence mechanisms were found: `cron.d`, `cron.daily`, `sudoers.d`, `systemd` services, and `rc.local` contained only default system entries (dated 2024/2025). The `authorized_keys` for user `cyberjunkie` was empty (0 bytes).

---

### 4.6 Command & Control (C2)

The attacker used two C2 channels:

| Phase | Channel | Mechanism |
|-------|---------|-----------|
| Initial access | HTTP webshell | Commands via GET parameter `c=` to `wp2shell_767ea7d9.php` |
| Post-exploitation | SSH | Direct interactive root shell (password, then key-based) |

No external C2 framework (Cobalt Strike, Metasploit, etc.) was identified. The attacker operated manually, using native tools — a hallmark of a skilled operator or a targeted engagement.

---

### 4.7 Actions on Objectives

**Timeframe:** 09:23:10 – 09:33:47 UTC

During the SSH sessions, the attacker executed the following actions (reconstructed from `.bash_history` and filesystem metadata):

#### Database Credential Theft

```bash
cat /var/www/html/wordpress/wp-config.php
```

The WordPress configuration file contains the MySQL credentials in plaintext (`DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_HOST`). This gave the attacker access to the database server.

![bash_history showing attacker commands — cat wp-config.php, mysqldump with wpuser and root, ls, pwd, exit](screenshots/02-webshell-commands-exfiltration.png)

#### Full Database Exfiltration

The attacker dumped all MySQL databases:

```bash
# First attempt — with the WordPress DB user (likely failed or partial)
mysqldump -u wpuser -p --all-databases > config.sql

# Second attempt — with root credentials (successful)
mysqldump -u root -p --all-databases > config.sql
```

**Filesystem metadata from bodyfile** (UAC evidence):

```
grep -a '/root/config.sql' bodyfile/bodyfile.txt
```
```
0|/root/config.sql|524306|-rw-r--r--|0|0|1487161|1785490421|1785490120|1785490120|1785490043
```

| Timestamp | Epoch | UTC Value | Meaning |
|-----------|-------|-----------|---------|
| **crtime** | 1785490043 | **2026-07-31 09:27:23** | File creation (first mysqldump with `>`) |
| **mtime/ctime** | 1785490120 | 2026-07-31 09:28:40 | Last content modification (second mysqldump overwrote with `>`) |
| **atime** | 1785490421 | 2026-07-31 09:33:41 | Last read (exfiltration — correlates with sshd[2353]) |

The `crtime` is preserved when `>` truncates an existing file, while `mtime` changes. The first dump was written at 09:27:23 (crtime), and the root-credential dump overwrote it at 09:28:40 (mtime). The file size of **1,487,161 bytes (~1.4 MB)** confirms a successful dump.

#### Data Exfiltration

The `atime` of `config.sql` (09:33:41) correlates exactly with the third SSH session (sshd[2353], opened at 09:33:41 and closed in under 1 second). This short-lived session is consistent with an **SCP or SFTP file transfer** — the attacker copied `config.sql` to their Kali machine.

The main SSH session (sshd[2130]) ended at 09:33:47, 6 seconds after the exfiltration session connected.

---

## 5. Attack Timeline

```
                    ATTACK TIMELINE — July 31, 2026 (UTC)
 ───────────────────────────────────────────────────────────────────
 09:09:22  ░░ RECON          WPScan enumeration begins
 09:10:04  ░░                Credential stuffing: 45 attempts (all fail)
 09:10:06  ░░                Brute-force ends
           │
 09:15:14  ▓▓ EXPLOITATION   Batch API requests (CVE-2026-63030 + CVE-2026-60137)
 09:16:04  ▓▓                Admin login via SQLi-created account (HTTP 302)
 09:16:05  ▓▓                Webshell plugin uploaded (wp2shell_3bc0ab20) — Run 1
 09:16:08  ▓▓                Run 1: id + self-delete (automated test)
 09:16:20  ▓▓                Webshell plugin uploaded (wp2shell_767ea7d9) — Run 2
 09:16:24  ▓▓                Run 2: manual recon begins (pwd)
 09:16:32  ▓▓                uname -a
 09:16:46  ▓▓                cd /
 09:16:49  ▓▓                ls -la /
 09:17:26  ▓▓                cat /etc/passwd
 09:18:26  ▓▓                ps aux
 09:18:38  ▓▓                Cleanup: delete admin user + rm -rf plugin dir
           │
 09:23:10  ██ PERSISTENCE    SSH root login (password reuse) — Session 1
 09:27:23  ██ EXFILTRATION   First mysqldump (config.sql created)
 09:28:40  ██                Second mysqldump with root creds (overwrites config.sql)
 09:32:06  ██                SSH Session 2: authorized_keys modified (key persistence)
 09:33:41  ██                SSH Session 3: config.sql read (SCP/SFTP exfiltration)
 09:33:47  ██                Session 1 ends — attacker disconnects
 ───────────────────────────────────────────────────────────────────
           Total intrusion window: ~24 minutes
```

---

## 6. Indicators of Compromise (IOCs)

### Network IOCs

| Type | Value | Context |
|------|-------|---------|
| IP Address | `192.168.72.131` | Attacker source IP (all phases) |
| User-Agent | `WPScan v3.8.28` | Reconnaissance tool |
| User-Agent | `wp2shell` | Exploit framework |

### Host IOCs

| Type | Value | Context |
|------|-------|---------|
| File Path | `/var/www/html/wordpress/wp-content/plugins/wp2shell_3bc0ab20/` | Webshell plugin (Run 1, self-deleted) |
| File Path | `/var/www/html/wordpress/wp-content/plugins/wp2shell_767ea7d9/` | Webshell plugin (Run 2, manually deleted) |
| File Path | `/root/config.sql` | Database dump (exfiltrated) |
| SSH Key Comment | `root@kali` | Attacker persistence key |
| SSH Key Fingerprint | `SHA256:31bGA6yB5oGudE9MN0Gt4Z1IV20QD4N95t6PP4Qq4` | Attacker RSA key |
| WordPress User | `wp2_9340b7bbc696` | Temp admin (Run 1, deleted) |
| WordPress User | `wp2_758d54eed8a9` | Temp admin (Run 2, deleted) |
| Regex Pattern | `wp2shell_[0-9a-f]+` | Plugin/webshell naming pattern |
| Regex Pattern | `wp2_[0-9a-f]{12}` | Temp admin username pattern |

### Forensic Artifacts

| Artifact | Location | Significance |
|----------|----------|-------------|
| SQL injection payloads | `debug.log` lines 43, 83 | Full exploitation payload (hex-encoded) |
| Spoofed timestamp | `2020-01-01 00:00:00` | Injected via UNION SQLi into post metadata |
| Batch API requests | `access.log` | 18x POST to `/?rest_route=/batch/v1` returning 207 |
| Webshell commands | `access.log` GET params | URL-encoded OS commands in `c=` parameter |

---

## 7. MITRE ATT&CK Mapping

| Tactic | Technique | ID | Evidence |
|--------|-----------|----|----------|
| **Reconnaissance** | Active Scanning: Vulnerability Scanning | T1595.002 | WPScan v3.8.28 enumeration |
| **Initial Access** | Exploit Public-Facing Application | T1190 | CVE-2026-63030 + CVE-2026-60137 chain |
| **Execution** | Command and Scripting Interpreter: Unix Shell | T1059.004 | Webshell commands via `c=` parameter |
| **Persistence** | Account Manipulation: SSH Authorized Keys | T1098.004 | `root@kali` key added to `/root/.ssh/authorized_keys` |
| **Persistence** | Create Account: Local Account | T1136.001 | Temporary WordPress admin `wp2_*` accounts |
| **Privilege Escalation** | Valid Accounts: Local Accounts | T1078.003 | SSH root login via password reuse |
| **Defense Evasion** | Indicator Removal: File Deletion | T1070.004 | Webshell plugin self-deletion, temp admin deletion |
| **Defense Evasion** | Indicator Removal: Timestomp | T1070.006 | Spoofed `2020-01-01 00:00:00` in SQL payloads |
| **Credential Access** | Unsecured Credentials: Credentials in Files | T1552.001 | `wp-config.php` database credentials |
| **Discovery** | System Information Discovery | T1082 | `uname -a`, `cat /etc/passwd`, `ps aux`, `ls -la /` |
| **Collection** | Data from Local System | T1005 | `mysqldump --all-databases` |
| **Exfiltration** | Exfiltration Over Alternative Protocol | T1048 | SCP/SFTP via short-lived SSH session (sshd[2353]) |

---

## 8. Impact Assessment

### Confidentiality

**CRITICAL** — All MySQL databases were exfiltrated. This potentially includes:
- WordPress user credentials (password hashes)
- Application data stored in the WordPress database
- Any other databases hosted on the MySQL instance
- Database configuration and privilege information

### Integrity

**HIGH** — The attacker had full root access and could have modified any system file. While no evidence of data tampering beyond the attack artifacts was found, the lack of auditd coverage during the intrusion window means modifications cannot be ruled out.

### Availability

**LOW** — No denial-of-service or destructive actions were observed. The MySQL service remained operational throughout (startup at 08:11:37 UTC, shutdown at 09:39:50 UTC — the shutdown may be related to incident containment).

---

## 9. Root Cause Analysis

The compromise resulted from a chain of security failures:

| # | Root Cause | Severity | Kill Chain Phase |
|---|-----------|----------|-----------------|
| 1 | **Unpatched WordPress** — Vulnerable to CVE-2026-63030 and CVE-2026-60137 (pre-auth RCE) | Critical | Exploitation |
| 2 | **WP_DEBUG enabled in production** — Exposed SQL queries and internal paths in `debug.log`, accessible via web | High | Reconnaissance |
| 3 | **Password reuse** — WordPress/database credentials matched the system root password | Critical | Privilege Escalation |
| 4 | **Root SSH login enabled** — `PermitRootLogin` allowed direct root access | High | Persistence |
| 5 | **No intrusion detection** — No WAF, no fail2ban, no real-time alerting on suspicious Apache activity | Medium | All phases |
| 6 | **auditd not configured for retention** — Logs rotated before forensic collection, losing critical evidence | Medium | — |
| 7 | **No network segmentation** — Internal server directly accessible from attacker network segment | High | Delivery |

---

## 10. Detection Rules

The following detection rules can be deployed to identify this attack pattern and similar WordPress exploitation attempts across the environment.

### Sigma Rules

#### WPScan Enumeration Detection

```yaml
title: WPScan WordPress Scanner Detection
id: a1b2c3d4-5678-90ab-cdef-111111111111
status: experimental
description: Detects WPScan automated scanning against WordPress instances
author: Mohamed Ghayati
date: 2026/08/02
references:
  - https://wpscan.com
  - IR-2026-0731-001
logsource:
  category: webserver
  product: apache
detection:
  selection:
    cs-user-agent|contains: 'WPScan'
  condition: selection
falsepositives:
  - Authorized penetration testing activities
  - Internal vulnerability scanning programs
level: high
tags:
  - attack.reconnaissance
  - attack.t1595.002
```

#### WordPress Batch API Exploitation (CVE-2026-63030)

```yaml
title: WordPress REST API Batch Route Exploitation
id: a1b2c3d4-5678-90ab-cdef-222222222222
status: experimental
description: >
  Detects exploitation of CVE-2026-63030 via batch API requests returning
  HTTP 207 (Multi-Status), indicating batch route confusion abuse.
author: Mohamed Ghayati
date: 2026/08/02
references:
  - CVE-2026-63030
  - CVE-2026-60137
  - IR-2026-0731-001
logsource:
  category: webserver
  product: apache
detection:
  selection_uri:
    cs-uri-query|contains:
      - 'rest_route=/batch/v1'
      - 'wp-json/batch/v1'
  selection_method:
    cs-method: 'POST'
  selection_status:
    sc-status: 207
  condition: selection_uri and selection_method and selection_status
falsepositives:
  - Legitimate WordPress REST API batch operations (rare in standard usage)
level: critical
tags:
  - attack.initial_access
  - attack.t1190
  - cve.2026-63030
```

#### wp2shell Webshell Activity

```yaml
title: wp2shell WordPress Webshell Detection
id: a1b2c3d4-5678-90ab-cdef-333333333333
status: experimental
description: >
  Detects the wp2shell exploit framework webshell activity — plugin upload
  with wp2shell user-agent, webshell command execution via c= parameter,
  and cleanup requests with delete_user.
author: Mohamed Ghayati
date: 2026/08/02
references:
  - IR-2026-0731-001
logsource:
  category: webserver
  product: apache
detection:
  selection_ua:
    cs-user-agent: 'wp2shell'
  selection_plugin:
    cs-uri-stem|contains: 'wp2shell_'
  selection_cmd:
    cs-uri-query|contains: 'c='
    cs-uri-stem|contains: 'wp-content/plugins/wp2shell_'
  selection_cleanup:
    cs-uri-query|contains: 'delete_user=wp2_'
  condition: selection_ua or selection_plugin or selection_cmd or selection_cleanup
falsepositives:
  - None expected — wp2shell is a known exploit framework
level: critical
tags:
  - attack.execution
  - attack.t1059.004
  - attack.persistence
  - attack.t1136.001
  - attack.defense_evasion
  - attack.t1070.004
```

#### WordPress Credential Stuffing

```yaml
title: WordPress Login Brute-Force / Credential Stuffing
id: a1b2c3d4-5678-90ab-cdef-444444444444
status: experimental
description: >
  Detects credential-stuffing attacks against wp-login.php.
  WordPress returns HTTP 200 on failed login and 302 on success.
  Threshold: more than 10 failed attempts (HTTP 200) within 60 seconds from a single IP.
author: Mohamed Ghayati
date: 2026/08/02
logsource:
  category: webserver
  product: apache
detection:
  selection:
    cs-method: 'POST'
    cs-uri-stem: '/wp-login.php'
    sc-status: 200
  condition: selection | count(cs-uri-stem) by c-ip > 10
  timeframe: 60s
falsepositives:
  - Users with password managers submitting multiple attempts
level: high
tags:
  - attack.credential_access
  - attack.t1110.004
```

#### SSH Root Login After Web Exploitation

```yaml
title: SSH Root Login from Web Attacker IP
id: a1b2c3d4-5678-90ab-cdef-555555555555
status: experimental
description: >
  Detects SSH root login from an IP that previously performed
  web-based attacks — indicates password reuse exploitation.
  Correlate with webserver logs showing malicious activity from the same IP.
author: Mohamed Ghayati
date: 2026/08/02
logsource:
  product: linux
  service: auth
detection:
  selection:
    syslog.message|contains: 'Accepted password for root'
  condition: selection
falsepositives:
  - Legitimate root SSH access (should be disabled in production)
level: critical
tags:
  - attack.privilege_escalation
  - attack.t1078.003
```

### YARA Rules

#### wp2shell Webshell on Disk

```yara
rule wp2shell_webshell {
    meta:
        description = "Detects wp2shell WordPress webshell plugin"
        author      = "Mohamed Ghayati"
        reference   = "IR-2026-0731-001"
        date        = "2026-08-02"
        severity    = "critical"

    strings:
        $wp2shell_marker = "__wp2shellcwd__" ascii
        $wp2shell_printf = "printf '__wp2shellcwd__%s' \"$(pwd)\"" ascii
        $wp2shell_name   = /wp2shell_[0-9a-f]{8}/ ascii
        $plugin_header   = "Plugin Name:" ascii
        $shell_exec1     = "shell_exec" ascii
        $shell_exec2     = "system(" ascii
        $shell_exec3     = "passthru(" ascii
        $shell_exec4     = "exec(" ascii

    condition:
        filesize < 50KB and
        ($wp2shell_marker or $wp2shell_printf or $wp2shell_name) and
        $plugin_header and
        any of ($shell_exec*)
}
```

#### wp2shell SQL Injection Payload in Logs

```yara
rule wp2shell_sqli_payload {
    meta:
        description = "Detects wp2shell SQL injection payloads in WordPress debug logs"
        author      = "Mohamed Ghayati"
        reference   = "CVE-2026-63030, CVE-2026-60137"
        date        = "2026-08-02"

    strings:
        $union_select = "UNION ALL SELECT" ascii nocase
        $author_not   = "author__not_in" ascii
        $batch_route  = "rest_route=/batch/v1" ascii
        $hex_stamp    = "0x323032302d30312d30312030303a30303a3030" ascii  // 2020-01-01 00:00:00
        $wp2_user     = /wp2_[0-9a-f]{12}/ ascii

    condition:
        any of them
}
```

#### Exfiltrated Database Dump

```yara
rule mysql_full_dump_exfil {
    meta:
        description = "Detects a full MySQL database dump file — potential exfiltration artifact"
        author      = "Mohamed Ghayati"
        reference   = "IR-2026-0731-001"
        date        = "2026-08-02"

    strings:
        $header     = "-- MySQL dump" ascii
        $all_db     = "-- Current Database:" ascii
        $create_db  = "CREATE DATABASE" ascii nocase
        $mysqldump  = "mysqldump" ascii

    condition:
        filesize > 100KB and
        $header at 0 and
        (#create_db > 1 or $all_db) and
        $mysqldump
}
```

---

## 11. SQL Injection Payload Analysis

### Payload Recovery

The SQL injection payloads were not visible in Apache access logs (POST bodies are not logged). They were recovered from the WordPress debug log (`/var/www/html/wordpress/wp-content/debug.log`) because `WP_DEBUG` was enabled in production — an operational security failure that, ironically, became the analyst's most valuable evidence source.

The payloads appear on **lines 43 and 83** of `debug.log`, corresponding to the two exploit runs.

![Raw SQL injection payload from debug.log — massive hex-encoded UNION ALL SELECT statements](screenshots/10-sql-injection-payload-raw.png)

### Extraction Method

```bash
sed -n '43p' var/www/html/wordpress/wp-content/debug.log | \
  grep -oE '0x[0-9a-f]+' | sort -u | \
  while read h; do echo -n "$h => "; echo "${h#0x}" | xxd -r -p; echo; done
```

![Hex decode output — all 0x values from the SQLi payload decoded to plaintext using xxd, revealing WordPress internal values and a crafted nav_menu_item JSON](screenshots/11-hex-decoded-sql-values.png)

### Decoded Values

The hex-encoded values in the payload reveal the exploit's internal operations:

| Hex Value | Decoded | Purpose |
|-----------|---------|---------|
| `0x323032302d30312d30312030303a30303a3030` | `2020-01-01 00:00:00` | Spoofed timestamp injected into post_date, post_modified fields |
| `0x6361636865` | `cache` | WordPress transient key |
| `0x636861six7657365xxxxxxx74` | `changeset` | WordPress customizer changeset |
| `0x636c6f736564` | `closed` | Comment status value |
| `0x647261six674` | `draft` | Post status manipulation |
| `0x637573746f6d697a655f6368616e6765736574` | `customize_changeset` | Post type for injection target |
| `0x667574757265` | `future` | Post status value |
| `0x696e6e6572` | `inner` | Internal marker |
| `0x6f75746572` | `outer` | Internal marker |
| `0x7075626c697368` | `publish` | Published post status |
| `0x706172736xxxxxxx5` | `parse` | Internal operation |
| `0x706f7374` | `post` | Post type |
| `0x72657175657374` | `request` | Internal marker |
| `0x74726967676572` | `trigger` | Execution trigger |

### Attack SQL Structure

The payload uses a **UNION-based SQL injection** through the `author__not_in` parameter in `WP_Query`. The injected SQL:

1. **Closes** the legitimate WHERE clause with `) AND 1=0`
2. **Appends** a `UNION ALL SELECT` that returns fabricated rows
3. Each fake row contains the spoofed timestamp `2020-01-01 00:00:00` in date fields
4. The UNION SELECT also injects a `nav_menu_item` with crafted JSON in the `post_content` field
5. This crafted content triggers WordPress to create an admin user (`wp2_<hex>`) when the response is processed
6. A second UNION creates the conditions for the plugin upload capability

The injection terminates with:
```sql
AND ((wp_posts.post_type = 'post' AND (wp_posts.post_status = 'publish'
```
This cleanly closes the query syntax so WordPress does not throw a parse error.

### Why Standard Log Analysis Fails

The payloads are entirely hex-encoded in `debug.log` — searching for `wp2_`, `admin`, `UNION`, or any plaintext keyword returns nothing:

```bash
# These return 0 results:
grep 'wp2_' var/www/html/wordpress/wp-content/debug.log
grep -i 'union' var/www/html/wordpress/wp-content/debug.log
grep 'author__not_in' var/www/html/wordpress/wp-content/debug.log
```

Analysts must decode the hex values to understand the payload. This is a deliberate evasion technique — the exploit framework encodes all string literals as `0x` hex to bypass WAF rules and log-based detection that rely on pattern matching.

---

## 12. Network Diagram

```
                        ┌─────────────────────────────────────┐
                        │        INTERNAL NETWORK              │
                        │        Alliance Systems              │
                        │                                      │
  ┌──────────────┐      │   ┌──────────────────────────────┐   │
  │  ATTACKER    │      │   │      admsrv01 (Target)       │   │
  │              │      │   │                              │   │
  │  Kali Linux  │      │   │  ┌─────────┐  ┌──────────┐  │   │
  │  root@kali   │◄─────┼──►│  │ Apache  │  │ MySQL    │  │   │
  │              │      │   │  │  :80     │  │ 8.0.46   │  │   │
  │ 192.168.72   │      │   │  │         │  │          │  │   │
  │  .131        │      │   │  └────┬────┘  └────┬─────┘  │   │
  └──────┬───────┘      │   │       │             │        │   │
         │              │   │  ┌────▼─────────────▼────┐   │   │
         │              │   │  │     WordPress          │   │   │
         │              │   │  │  /var/www/html/        │   │   │
         │              │   │  │  wordpress/            │   │   │
         │              │   │  │                        │   │   │
         │              │   │  │  wp-config.php ──────► │   │   │
         │              │   │  │  (DB creds in          │   │   │
         │              │   │  │   plaintext)           │   │   │
         │              │   │  └────────────────────────┘   │   │
         │              │   │                              │   │
         │              │   │  ┌─────────┐                 │   │
         │              │   │  │ SSH :22 │◄── root login   │   │
         │              │   │  │         │   (password     │   │
         │              │   │  │         │    reuse)       │   │
         │              │   │  └─────────┘                 │   │
         │              │   └──────────────────────────────┘   │
         │              │                                      │
         │              │   ┌──────────────┐                   │
         │              │   │ Legitimate   │                   │
         │              │   │ Admin        │                   │
         │              │   │ 192.168.72   │                   │
         │              │   │  .88         │                   │
         │              │   └──────────────┘                   │
         │              └─────────────────────────────────────┘
         │
         │  ATTACK FLOW:
         │
         │  1. WPScan ──────────────────────────► :80 (HTTP)
         │  2. Credential stuffing ─────────────► wp-login.php
         │  3. CVE-2026-63030/60137 ────────────► /?rest_route=/batch/v1
         │  4. Webshell upload ─────────────────► wp-admin/update.php
         │  5. Webshell commands ───────────────► wp2shell_767ea7d9.php?c=
         │  6. SSH root login (password reuse) ─► :22 (SSH)
         │  7. mysqldump ──────────────────────── config.sql (local)
         │  8. SCP/SFTP exfiltration ───────────► config.sql → Kali
         │  9. SSH key persistence ─────────────── authorized_keys
         │
```

---

## 13. Recommendations

### Immediate Actions (0–48h)

1. **Revoke and rotate all credentials**: MySQL root and wpuser passwords, WordPress admin passwords, any secrets stored in `wp-config.php`
2. **Remove the attacker's SSH key** from `/root/.ssh/authorized_keys`
3. **Patch WordPress** to the latest version addressing CVE-2026-63030 and CVE-2026-60137
4. **Disable WP_DEBUG** in production (`define('WP_DEBUG', false)` in `wp-config.php`)
5. **Review and rebuild** `admsrv01` from a known-clean image — a compromised root account means the entire system is untrusted

### Short-Term (1–2 weeks)

6. **Disable direct root SSH login** (`PermitRootLogin no` in `sshd_config`)
7. **Enforce unique passwords** across all services — implement a password manager and policy
8. **Deploy a Web Application Firewall (WAF)** — block common WordPress exploit patterns
9. **Configure auditd** with proper retention policies (90+ days) and ship logs to a SIEM
10. **Enable fail2ban** for SSH and WordPress login endpoints

### Long-Term (1–3 months)

11. **Implement network segmentation** — isolate web servers, databases, and management interfaces
12. **Deploy an EDR/HIDS solution** (OSSEC, Wazuh, or similar) for real-time file integrity monitoring
13. **Establish a vulnerability management program** — automated scanning and patching cadence for all WordPress instances
14. **Implement centralized log management** — ship Apache, auth, and audit logs to an external SIEM with tamper-proof storage
15. **Conduct a password audit** across all infrastructure to identify additional cases of credential reuse

---

## 14. Evidence Appendix

### A. Key Commands Used During Analysis

**Identifying the attacker IP and scan start:**
```bash
grep -Ein '192.168.72.131' var/log/apache2/error.log* | head
```

**Counting credential-stuffing attempts:**
```bash
grep -h '192.168.72.131' var/log/apache2/access.log* |
  awk '$6=="\"POST"' | grep 'wp-login.php' | grep 'Status: 200' | wc -l
```

**Extracting batch API (exploit) requests:**
```bash
grep -aHF '192.168.72.131' var/log/apache2/access.log* | grep 'rest_route=/batch/v1'
```

**Decoding SQL injection hex payloads from debug.log:**
```bash
sed -n '43p' var/www/html/wordpress/wp-content/debug.log |
  grep -oE '0x[0-9a-f]+' | sort -u |
  while read h; do echo -n "$h => "; echo "${h#0x}" | xxd -r -p; echo; done
```

**Decoding webshell commands from access.log:**
```bash
grep -a 'wp2shell_.*\.php?t=' var/log/apache2/access.log* |
  grep -oE '[?&]c=[^ ]+' |
  python3 -c "import sys,urllib.parse; [print(urllib.parse.unquote_plus(l.strip())) for l in sys.stdin]"
```

**Identifying the exploit's temporary admin accounts:**
```bash
grep -a 'delete_user=wp2_' var/log/apache2/access.log* |
  sed -E 's/.*\[([^]]*)\].*plugins\/(wp2shell_[0-9a-f]+)\/.*delete_user=(wp2_[0-9a-f]+).*/\1  \2  \3/'
```

**Extracting SSH authentication events:**
```bash
grep -aE 'Accepted (password|publickey)' var/log/auth.log*
```

**Analyzing file timestamps from UAC bodyfile:**
```bash
grep -a '/root/config.sql' bodyfile/bodyfile.txt
# Fields: MD5|name|inode|mode|uid|gid|size|atime|mtime|ctime|crtime
TZ=UTC date -d @1785490043 '+%F %T'  # crtime → 2026-07-31 09:27:23
TZ=UTC date -d @1785490120 '+%F %T'  # mtime  → 2026-07-31 09:28:40
TZ=UTC date -d @1785490421 '+%F %T'  # atime  → 2026-07-31 09:33:41
```

**Verifying SSH key persistence:**
```bash
cat root/.ssh/authorized_keys
ssh-keygen -lf root/.ssh/authorized_keys
```

### B. Analyst Notes

- The exploit framework (`wp2shell`) is purpose-built for WordPress pre-auth RCE. The naming pattern (`wp2shell_<hex>`, `wp2_<hex>`) and automated cleanup behavior (self-deleting plugin, temporary admin deletion) indicate a mature, well-tested tool designed to minimize forensic artifacts.
- The attacker's operational discipline (cleanup, short sessions, native tools) suggests an experienced operator. However, the reliance on password reuse and lack of lateral movement may indicate a targeted but limited engagement, or that the attacker achieved their objective (database exfiltration) quickly.
- The 5-minute gap between webshell cleanup (09:18:38) and the first SSH login (09:23:10) may indicate the attacker was reviewing `wp-config.php` output obtained via the webshell to extract credentials, or preparing for the SSH phase.
- MySQL error logs show shutdown at 09:39:50 — this may correspond to incident containment actions by the legitimate administrator.

---

### C. Screenshots

> Screenshots are stored in the `screenshots/` directory of this repository.

| Figure | File | Description |
|--------|------|-------------|
| Fig. 1 | `screenshots/01-uac-triage-structure.png` | UAC triage output — directory structure (bodyfile, hash_executables, live_response, system) |
| Fig. 2 | `screenshots/02-webshell-commands-exfiltration.png` | .bash_history — attacker commands (cat wp-config.php, mysqldump, ls, pwd, exit) |
| Fig. 3 | `screenshots/03-error-log-exploit-enumeration.png` | Apache error.log — WPScan probing (searchreplacedb2.php, emergency.php errors) |
| Fig. 4 | `screenshots/04-error-log-attacker-ip-grep.png` | grep for attacker IP in error.log — enumeration of backup files and config variants |
| Fig. 5 | `screenshots/05-post-requests-summary.png` | POST request summary — 45 failed wp-login.php, 18 batch/v1, 2 upload-plugin |
| Fig. 6 | `screenshots/06-cve-wp2shell-explanation.png` | CVE explanation — CVE-2026-63030 + CVE-2026-60137 chain (wp2shell) |
| Fig. 7 | `screenshots/07-batch-api-exploit-requests.png` | Access log — batch/v1 POST requests with HTTP 207 and wp2shell user-agent |
| Fig. 8 | `screenshots/08-error-log-sqli-indicators.png` | Error log filtered for batch/v1, author_exclude, post_date — SQLi indicators |
| Fig. 9 | `screenshots/09-wpscan-debug-log-access.png` | WPScan HEAD+GET requests to debug.log — confirming file exposure |
| Fig. 10 | `screenshots/10-sql-injection-payload-raw.png` | debug.log — raw hex-encoded UNION ALL SELECT SQL injection payload |
| Fig. 11 | `screenshots/11-hex-decoded-sql-values.png` | Decoded hex values — timestamps, WordPress types, crafted nav_menu_item JSON |
| Fig. 12 | `screenshots/12-plugin-upload-evidence.png` | Plugin upload — two POST requests to update.php?action=upload-plugin |
| Fig. 13 | `screenshots/13-first-webshell-access.png` | First webshell access — wp2shell_3bc0ab20.php with authentication token |
| Fig. 14 | `screenshots/14-all-webshell-requests.png` | All webshell requests sorted — both shells with timestamps and response sizes |
| Fig. 15 | `screenshots/15-webshell-commands-decoded.png` | Webshell commands parsed with timestamps — awk extraction from access.log |
| Fig. 16 | `screenshots/16-decoded-commands-detail.png` | URL-decoded c= parameters — id, pwd, uname -a, ls -la, cat /etc/passwd, ps aux |
| Fig. 17 | `screenshots/17-webshell-access-log-full.png` | Full access log — both wp2shell_3bc0ab20 and wp2shell_767ea7d9 highlighted |
| Fig. 18 | `screenshots/18-ssh-auth-accepted-logins.png` | auth.log — three accepted SSH root logins from 192.168.72.131 |

<!-- 
HOW TO ADD SCREENSHOTS TO THIS REPORT:

1. Create a screenshots/ folder in the repo:
   mkdir screenshots

2. Copy your terminal screenshots there with the names from the table above:
   cp ~/Pictures/screenshot1.png screenshots/01-uac-triage-structure.png

3. Reference them in the report with Markdown image syntax:
   ![UAC triage structure](screenshots/01-uac-triage-structure.png)

4. For inline placement within a section, add the image right after 
   the relevant text block. Example:

   ```bash
   grep -Ein '192.168.72.131' error.log* | head -5
   ```
   
   ![Error log showing attacker enumeration](screenshots/02-error-log-enumeration.png)

5. GitHub renders images automatically in Markdown. 
   Maximum recommended width: 900px.
   Use PNG for terminal screenshots (sharp text).
-->

---

*Report prepared by Mohamed Ghayati — Cybersecurity Engineer*  
*Analysis performed using UAC triage artifacts on Kali Linux*  
*All timestamps are in UTC unless otherwise noted*
