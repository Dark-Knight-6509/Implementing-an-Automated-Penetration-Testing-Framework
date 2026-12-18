# Dark_Hunter-APT — Penetration Test Report

**Engagement:** N/A  
**Target:** `scanme.nmap.org`  
**Operator:** admin  
**Authorization ref:** N/A  
**Generated (UTC):** 2026-10-17T18:47:27.472591+00:00  
**Run ID:** 1d224f57f422

> ⚠️ This assessment was performed under the operator's authorization and in non-destructive mode unless explicitly noted. Do not test systems you are not authorized to test.

## Executive Summary

| Severity | Count |
|----------|-------|
| Critical | 0 |
| High | 3 |
| Medium | 2 |
| Low | 7 |
| Info | 13 |
| **Total** | **25** |

## Target & Authorization

- **Target:** scanme.nmap.org
- **Authorization reference:** N/A

## Methodology / Phases Executed

- Network discovery & service enumeration (Nmap)
- Vulnerability assessment (Searchsploit correlation / OpenVAS)
- Web server/application scanning (WhatWeb, Nikto, OWASP ZAP)
- Web content discovery / fuzzing (Wfuzz)
- Controlled exploitation (Metasploit: map/verify)
- Post-exploitation impact analysis

## Findings

### 1. [HIGH] Public exploits may match 'OpenSSH 6.6.1' on 45.33.32.156

- **Target:** `45.33.32.156`
- **Source tool:** searchsploit
- **Risk score:** 100.0/100
- **CVE:** CVE-2016-10009, CVE-2016-10010, CVE-2018-15473

**Description:** 5 Exploit-DB entries matched the detected service banner 'OpenSSH 6.6.1'. Presence of a public exploit indicates elevated, verifiable risk.

**Evidence:**
```
- OpenSSH 2.3 < 7.7 - Username Enumeration (PoC)  [EDB-45210]
- OpenSSH 2.3 < 7.7 - Username Enumeration  [EDB-45233]
- OpenSSH < 7.4 - 'UsePrivilegeSeparation Disabled' Forwarded Unix Domain Sockets Privilege Escalation  [EDB-40962]
- OpenSSH < 7.4 - agent Protocol Arbitrary Library Loading  [EDB-40963]
- OpenSSH < 7.7 - User Enumeration (2)  [EDB-45939]
```

**Remediation:** Patch/upgrade OpenSSH to a fixed version, remove or restrict the exposed service, and validate exploitability in a controlled test.

_Raw evidence: `/home/kali/Desktop/tools/Dark_Hunter-APT/logs/raw/20261017-184259_searchsploit_OpenSSH_6.6.1.json`_

---

### 2. [HIGH] Public exploits may match 'Apache 2.4.7' on 45.33.32.156

- **Target:** `45.33.32.156`
- **Source tool:** searchsploit
- **Risk score:** 100.0/100
- **CVE:** CVE-2002-0082, CVE-2008-2938, CVE-2012-1823, CVE-2012-2311, CVE-2012-2336, CVE-2013-2160, CVE-2014-0226, CVE-2015-0252, CVE-2016-0784, CVE-2017-12615, CVE-2017-12617, CVE-2017-9798

**Description:** 17 Exploit-DB entries matched the detected service banner 'Apache 2.4.7'. Presence of a public exploit indicates elevated, verifiable risk.

**Evidence:**
```
- Apache + PHP < 5.3.12 / < 5.4.2 - cgi-bin Remote Code Execution  [EDB-29290]
- Apache + PHP < 5.3.12 / < 5.4.2 - Remote Code Execution + Scanner  [EDB-29316]
- Apache 2.4.7 + PHP 7.0.2 - 'openssl_seal()' Uninitialized Memory Code Execution  [EDB-40142]
- Apache 2.4.7 mod_status - Scoreboard Handling Race Condition  [EDB-34133]
- Apache < 2.2.34 / < 2.4.27 - OPTIONS Memory Leak  [EDB-42745]
- Apache CXF < 2.5.10/2.6.7/2.7.4 - Denial of Service  [EDB-26710]
- Apache mod_ssl < 2.8.7 OpenSSL - 'OpenFuck.c' Remote Buffer Overflow  [EDB-21671]
- Apache mod_ssl < 2.8.7 OpenSSL - 'OpenFuckV2.c' Remote Buffer Overflow (1)  [EDB-764]
- Apache mod_ssl < 2.8.7 OpenSSL - 'OpenFuckV2.c' Remote Buffer Overflow (2)  [EDB-47080]
- Apache OpenMeetings 1.9.x < 3.1.0 - '.ZIP' File Directory Traversal  [EDB-39642]
- Apache Tomcat < 5.5.17 - Remote Directory Listing  [EDB-2061]
- Apache Tomcat < 6.0.18 - 'utf8' Directory Traversal (PoC)  [EDB-6229]
- Apache Tomcat < 6.0.18 - 'utf8' Directory Traversal  [EDB-14489]
- Apache Tomcat < 9.0.1 (Beta) / < 8.5.23 / < 8.0.47 / < 7.0.8 - JSP Upload Bypass / Remote Code Execution (1)  [EDB-42953]
- Apache Tomcat < 9.0.1 (Beta) / < 8.5.23 / < 8.0.47 / < 7.0.8 - JSP Upload Bypass / Remote Code Execution (2)  [EDB-42966]
```

**Remediation:** Patch/upgrade Apache httpd to a fixed version, remove or restrict the exposed service, and validate exploitability in a controlled test.

_Raw evidence: `/home/kali/Desktop/tools/Dark_Hunter-APT/logs/raw/20261017-184300_searchsploit_Apache_2.4.7.json`_

---

### 3. [HIGH] Impact analysis for scanme.nmap.org

- **Target:** `scanme.nmap.org`
- **Source tool:** post-exploit
- **Risk score:** 70.0/100

**Description:** If the following high-severity / confirmed exposures were exploited, an attacker could plausibly gain code execution, access sensitive data, or pivot further into the environment. This analysis is derived from earlier phases without performing intrusive actions.

**Evidence:**
```
- [HIGH] Public exploits may match 'OpenSSH 6.6.1' on 45.33.32.156 (source: searchsploit)
- [HIGH] Public exploits may match 'Apache 2.4.7' on 45.33.32.156 (source: searchsploit)
```

**Remediation:** Remediate the underlying findings; apply network segmentation and least-privilege to limit blast radius of any single compromise.

---

### 4. [MEDIUM] Candidate exploitation paths identified for 45.33.32.156

- **Target:** `45.33.32.156`
- **Source tool:** metasploit
- **Risk score:** 70.0/100

**Description:** 6 Metasploit module(s) may apply to the detected services/CVEs. These are mapped only; none were launched at this tier.

**Evidence:**
```
- exploit/multi/persistence/ssh_key
- exploit/windows/local/unquoted_service_path
- exploit/multi/http/
- exploit/windows/http/
- exploit/unix/webapp/wp_phpmailer_host_header
- exploit/unix/webapp/jquery_file_upload
```

**Remediation:** Treat each mapped module as a concrete, exploitable risk until proven otherwise; patch the underlying service.

---

### 5. [MEDIUM] Nikto: [600050] Apache/2.4.7 appears to be outdated (current is at least 2.4.68).

- **Target:** `scanme.nmap.org`
- **Source tool:** nikto
- **Risk score:** 49.0/100

**Description:** [600050] Apache/2.4.7 appears to be outdated (current is at least 2.4.68).

**Evidence:**
```
+ [600050] Apache/2.4.7 appears to be outdated (current is at least 2.4.68).
```

**Remediation:** Review the referenced issue; apply vendor guidance, remove default files, and harden server configuration/headers.

_Raw evidence: `/home/kali/Desktop/tools/Dark_Hunter-APT/logs/raw/20261017-184611_nikto_scanme.nmap.org.txt`_

---

### 6. [INFO] Exploitation verification completed for 45.33.32.156

- **Target:** `45.33.32.156`
- **Source tool:** metasploit
- **Risk score:** 30.0/100

**Description:** Ran non-destructive `check`/version modules against candidate paths; no module positively confirmed exploitability at this tier.

**Evidence:**
```
itability. Could not determine WordPress version
[1m[34m[*][0m 45.33.32.156:80 - Cannot reliably check exploitability. Could not determine WordPress version
resource (/tmp/tmpxnmhszvw.rc)> back
resource (/tmp/tmpxnmhszvw.rc)> back
[0m[0mresource (/tmp/tmpxnmhszvw.rc)> use exploit/unix/webapp/jquery_file_upload
resource (/tmp/tmpxnmhszvw.rc)> use exploit/unix/webapp/jquery_file_upload
[0m[0m[1m[34m[*][0m No payload configured, defaulting to php/meterpreter/reverse_tcp
[1m[34m[*][0m No payload configured, defaulting to php/meterpreter/reverse_tcp
resource (/tmp/tmpxnmhszvw.rc)> set RHOSTS 45.33.32.156
resource (/tmp/tmpxnmhszvw.rc)> set RHOSTS 45.33.32.156
[0m[0mRHOSTS => 45.33.32.156
RHOSTS => 45.33.32.156
resource (/tmp/tmpxnmhszvw.rc)> check
resource (/tmp/tmpxnmhszvw.rc)> check
[0m[0m[1m[34m[*][0m 45.33.32.156:80 - Cannot reliably check exploitability. Could not determine the target status
[1m[34m[*][0m 45.33.32.156:80 - Cannot reliably check exploitability. Could not determine the target status
resource (/tmp/tmpxnmhszvw.rc)> back
resource (/tmp/tmpxnmhszvw.rc)> back
[0m[0mresource (/tmp/tmpxnmhszvw.rc)> exit
resource (/tmp/tmpxnmhszvw.rc)> exit
[0m[0m
```


_Raw evidence: `/home/kali/Desktop/tools/Dark_Hunter-APT/logs/raw/20261017-184727_msf_verify_45.33.32.156.txt`_

---

### 7. [LOW] Nikto: [013587] /: Suggested security header missing: referrer-policy. See: https://dev

- **Target:** `scanme.nmap.org`
- **Source tool:** nikto
- **Risk score:** 24.0/100

**Description:** [013587] /: Suggested security header missing: referrer-policy. See: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy

**Evidence:**
```
+ [013587] /: Suggested security header missing: referrer-policy. See: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy
```

**Remediation:** Review the referenced issue; apply vendor guidance, remove default files, and harden server configuration/headers.

_Raw evidence: `/home/kali/Desktop/tools/Dark_Hunter-APT/logs/raw/20261017-184611_nikto_scanme.nmap.org.txt`_

---

### 8. [LOW] Nikto: [013587] /: Suggested security header missing: content-security-policy. See: htt

- **Target:** `scanme.nmap.org`
- **Source tool:** nikto
- **Risk score:** 24.0/100

**Description:** [013587] /: Suggested security header missing: content-security-policy. See: https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP

**Evidence:**
```
+ [013587] /: Suggested security header missing: content-security-policy. See: https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP
```

**Remediation:** Review the referenced issue; apply vendor guidance, remove default files, and harden server configuration/headers.

_Raw evidence: `/home/kali/Desktop/tools/Dark_Hunter-APT/logs/raw/20261017-184611_nikto_scanme.nmap.org.txt`_

---

### 9. [LOW] Nikto: [013587] /: Suggested security header missing: permissions-policy. See: https://

- **Target:** `scanme.nmap.org`
- **Source tool:** nikto
- **Risk score:** 24.0/100

**Description:** [013587] /: Suggested security header missing: permissions-policy. See: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy

**Evidence:**
```
+ [013587] /: Suggested security header missing: permissions-policy. See: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy
```

**Remediation:** Review the referenced issue; apply vendor guidance, remove default files, and harden server configuration/headers.

_Raw evidence: `/home/kali/Desktop/tools/Dark_Hunter-APT/logs/raw/20261017-184611_nikto_scanme.nmap.org.txt`_

---

### 10. [LOW] Nikto: [013587] /: Suggested security header missing: strict-transport-security. See: h

- **Target:** `scanme.nmap.org`
- **Source tool:** nikto
- **Risk score:** 24.0/100

**Description:** [013587] /: Suggested security header missing: strict-transport-security. See: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security

**Evidence:**
```
+ [013587] /: Suggested security header missing: strict-transport-security. See: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security
```

**Remediation:** Review the referenced issue; apply vendor guidance, remove default files, and harden server configuration/headers.

_Raw evidence: `/home/kali/Desktop/tools/Dark_Hunter-APT/logs/raw/20261017-184611_nikto_scanme.nmap.org.txt`_

---

### 11. [LOW] Nikto: [013587] /: Suggested security header missing: x-content-type-options. See: http

- **Target:** `scanme.nmap.org`
- **Source tool:** nikto
- **Risk score:** 24.0/100

**Description:** [013587] /: Suggested security header missing: x-content-type-options. See: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options

**Evidence:**
```
+ [013587] /: Suggested security header missing: x-content-type-options. See: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options
```

**Remediation:** Review the referenced issue; apply vendor guidance, remove default files, and harden server configuration/headers.

_Raw evidence: `/home/kali/Desktop/tools/Dark_Hunter-APT/logs/raw/20261017-184611_nikto_scanme.nmap.org.txt`_

---

### 12. [LOW] Nikto: [999100] /index: Uncommon header(s) 'tcn' found, with contents: list.

- **Target:** `scanme.nmap.org`
- **Source tool:** nikto
- **Risk score:** 24.0/100

**Description:** [999100] /index: Uncommon header(s) 'tcn' found, with contents: list.

**Evidence:**
```
+ [999100] /index: Uncommon header(s) 'tcn' found, with contents: list.
```

**Remediation:** Review the referenced issue; apply vendor guidance, remove default files, and harden server configuration/headers.

_Raw evidence: `/home/kali/Desktop/tools/Dark_Hunter-APT/logs/raw/20261017-184611_nikto_scanme.nmap.org.txt`_

---

### 13. [LOW] Nikto: [999965] /index: Apache mod_negotiation is enabled with MultiViews, which allows

- **Target:** `scanme.nmap.org`
- **Source tool:** nikto
- **Risk score:** 24.0/100

**Description:** [999965] /index: Apache mod_negotiation is enabled with MultiViews, which allows attackers to easily brute force file names. The following alternatives for 'index' were found: index.html. See: https://exchange.xforce.ibmcloud.com/vulnerabilities/8275

**Evidence:**
```
+ [999965] /index: Apache mod_negotiation is enabled with MultiViews, which allows attackers to easily brute force file names. The following alternatives for 'index' were found: index.html. See: https://exchange.xforce.ibmcloud.com/vulnerabilities/8275
```

**Remediation:** Review the referenced issue; apply vendor guidance, remove default files, and harden server configuration/headers.

_Raw evidence: `/home/kali/Desktop/tools/Dark_Hunter-APT/logs/raw/20261017-184611_nikto_scanme.nmap.org.txt`_

---

### 14. [INFO] Nikto: Platform:           Unknown

- **Target:** `scanme.nmap.org`
- **Source tool:** nikto
- **Risk score:** 9.0/100

**Description:** Platform:           Unknown

**Evidence:**
```
+ Platform:           Unknown
```

**Remediation:** Review the referenced issue; apply vendor guidance, remove default files, and harden server configuration/headers.

_Raw evidence: `/home/kali/Desktop/tools/Dark_Hunter-APT/logs/raw/20261017-184611_nikto_scanme.nmap.org.txt`_

---

### 15. [INFO] Nikto: Multiple IPs found: 45.33.32.156, 2600:3c01::f03c:91ff:fe18:bb2f

- **Target:** `scanme.nmap.org`
- **Source tool:** nikto
- **Risk score:** 9.0/100

**Description:** Multiple IPs found: 45.33.32.156, 2600:3c01::f03c:91ff:fe18:bb2f

**Evidence:**
```
+ Multiple IPs found: 45.33.32.156, 2600:3c01::f03c:91ff:fe18:bb2f
```

**Remediation:** Review the referenced issue; apply vendor guidance, remove default files, and harden server configuration/headers.

_Raw evidence: `/home/kali/Desktop/tools/Dark_Hunter-APT/logs/raw/20261017-184611_nikto_scanme.nmap.org.txt`_

---

### 16. [INFO] Nikto: No CGI Directories found (use '-C all' to force check all possible dirs). CGI te

- **Target:** `scanme.nmap.org`
- **Source tool:** nikto
- **Risk score:** 9.0/100

**Description:** No CGI Directories found (use '-C all' to force check all possible dirs). CGI tests skipped.

**Evidence:**
```
+ No CGI Directories found (use '-C all' to force check all possible dirs). CGI tests skipped.
```

**Remediation:** Review the referenced issue; apply vendor guidance, remove default files, and harden server configuration/headers.

_Raw evidence: `/home/kali/Desktop/tools/Dark_Hunter-APT/logs/raw/20261017-184611_nikto_scanme.nmap.org.txt`_

---

### 17. [INFO] Nikto: [999990] OPTIONS: Allowed HTTP Methods: GET, HEAD, POST, OPTIONS .

- **Target:** `scanme.nmap.org`
- **Source tool:** nikto
- **Risk score:** 9.0/100

**Description:** [999990] OPTIONS: Allowed HTTP Methods: GET, HEAD, POST, OPTIONS .

**Evidence:**
```
+ [999990] OPTIONS: Allowed HTTP Methods: GET, HEAD, POST, OPTIONS .
```

**Remediation:** Review the referenced issue; apply vendor guidance, remove default files, and harden server configuration/headers.

_Raw evidence: `/home/kali/Desktop/tools/Dark_Hunter-APT/logs/raw/20261017-184611_nikto_scanme.nmap.org.txt`_

---

### 18. [INFO] Nikto: Scan terminated: 0 errors and 9 items reported on the remote host

- **Target:** `scanme.nmap.org`
- **Source tool:** nikto
- **Risk score:** 9.0/100

**Description:** Scan terminated: 0 errors and 9 items reported on the remote host

**Evidence:**
```
+ Scan terminated: 0 errors and 9 items reported on the remote host
```

**Remediation:** Review the referenced issue; apply vendor guidance, remove default files, and harden server configuration/headers.

_Raw evidence: `/home/kali/Desktop/tools/Dark_Hunter-APT/logs/raw/20261017-184611_nikto_scanme.nmap.org.txt`_

---

### 19. [INFO] Nikto: 1 host(s) tested

- **Target:** `scanme.nmap.org`
- **Source tool:** nikto
- **Risk score:** 9.0/100

**Description:** 1 host(s) tested

**Evidence:**
```
+ 1 host(s) tested
```

**Remediation:** Review the referenced issue; apply vendor guidance, remove default files, and harden server configuration/headers.

_Raw evidence: `/home/kali/Desktop/tools/Dark_Hunter-APT/logs/raw/20261017-184611_nikto_scanme.nmap.org.txt`_

---

### 20. [INFO] Content discovery completed: no extra resources on scanme.nmap.org

- **Target:** `scanme.nmap.org`
- **Source tool:** wfuzz
- **Risk score:** 8.0/100

**Description:** Wfuzz did not discover resources outside the hidden response codes.

**Evidence:**
```
 [0m


[0K[1A
[0K000001476:[0m   [31m404     [0m   9 L   [0m   32 W    [0m   288 Ch   [0m   "erraddsave"   [0m


[0K[1A
[0K000001477:[0m   [31m404     [0m   9 L   [0m   32 W    [0m   284 Ch   [0m   "errata"       [0m


[0K[1A
[0K000001475:[0m   [31m404     [0m   9 L   [0m   32 W    [0m   281 Ch   [0m   "err"          [0m


[0K[1A
[0K000001469:[0m   [31m404     [0m   9 L   [0m   32 W    [0m   285 Ch   [0m   "environ"      [0m


[0K[1A
[0K000001471:[0m   [31m404     [0m   9 L   [0m   32 W    [0m   280 Ch   [0m   "ep"           [0m


[0K[1A
[0K000001472:[0m   [31m404     [0m   9 L   [0m   32 W    [0m   287 Ch   [0m   "eproducts"    [0m


[0K[1A
[0K

Total time: 0
Processed Requests: 1500
Filtered Requests: 1495
Requests/sec.: 0


```


_Raw evidence: `/home/kali/Desktop/tools/Dark_Hunter-APT/logs/raw/20261017-184713_wfuzz_scanme.nmap.org.txt`_

---

### 21. [INFO] Open service: ssh on 45.33.32.156:22/tcp

- **Target:** `45.33.32.156`
- **Source tool:** nmap
- **Risk score:** 7.0/100

**Description:** Service 'ssh' — OpenSSH 6.6.1p1 Ubuntu 2ubuntu2.13

**Evidence:**
```
45.33.32.156:22/tcp open  ssh OpenSSH 6.6.1p1 Ubuntu 2ubuntu2.13
```

**Remediation:** Confirm the service is required and in scope; restrict exposure with firewalling, enforce authentication/encryption, and patch to the latest version.

_Raw evidence: `/home/kali/Desktop/tools/Dark_Hunter-APT/logs/raw/20261017-184258_nmap_scanme.nmap.org.xml`_

---

### 22. [INFO] Open service: http on 45.33.32.156:80/tcp

- **Target:** `45.33.32.156`
- **Source tool:** nmap
- **Risk score:** 7.0/100

**Description:** Service 'http' — Apache httpd 2.4.7

**Evidence:**
```
45.33.32.156:80/tcp open  http Apache httpd 2.4.7
```

**Remediation:** Confirm the service is required and in scope; restrict exposure with firewalling, enforce authentication/encryption, and patch to the latest version.

_Raw evidence: `/home/kali/Desktop/tools/Dark_Hunter-APT/logs/raw/20261017-184258_nmap_scanme.nmap.org.xml`_

---

### 23. [INFO] Open service: nping-echo on 45.33.32.156:9929/tcp

- **Target:** `45.33.32.156`
- **Source tool:** nmap
- **Risk score:** 7.0/100

**Description:** Service 'nping-echo' — Nping echo

**Evidence:**
```
45.33.32.156:9929/tcp open  nping-echo Nping echo
```

**Remediation:** Confirm the service is required and in scope; restrict exposure with firewalling, enforce authentication/encryption, and patch to the latest version.

_Raw evidence: `/home/kali/Desktop/tools/Dark_Hunter-APT/logs/raw/20261017-184258_nmap_scanme.nmap.org.xml`_

---

### 24. [INFO] Host up: 45.33.32.156 (3 open ports)

- **Target:** `45.33.32.156`
- **Source tool:** nmap
- **Risk score:** 7.0/100

**Description:** Live host discovered during network scan.

**Evidence:**
```
Open ports:
  22/tcp ssh (OpenSSH 6.6.1p1 Ubuntu 2ubuntu2.13)
  80/tcp http (Apache httpd 2.4.7)
  9929/tcp nping-echo (Nping echo)
```

**Remediation:** Review exposed services against the asset's intended role.

_Raw evidence: `/home/kali/Desktop/tools/Dark_Hunter-APT/logs/raw/20261017-184258_nmap_scanme.nmap.org.xml`_

---

### 25. [INFO] Web technology fingerprint: scanme.nmap.org

- **Target:** `scanme.nmap.org`
- **Source tool:** whatweb
- **Risk score:** 5.0/100

**Description:** Technology stack identified by WhatWeb. Exposed version strings can aid an attacker in matching known exploits.

**Evidence:**
```
http://scanme.nmap.org [200 OK] Apache[2.4.7], Country[RESERVED][ZZ], Google-Analytics[Universal] [UA-11009417-1], HTML5, HTTPServer[Ubuntu Linux][Apache/2.4.7 (Ubuntu)], IP[45.33.32.156], Script, Title[Go ahead and ScanMe!]
```

**Remediation:** Suppress unnecessary version banners (Server/X-Powered-By headers) and keep identified components patched.

_Raw evidence: `/home/kali/Desktop/tools/Dark_Hunter-APT/logs/raw/20261017-184306_whatweb_scanme.nmap.org.txt`_

---
