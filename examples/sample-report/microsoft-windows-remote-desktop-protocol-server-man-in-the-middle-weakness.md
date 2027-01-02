# Microsoft Windows Remote Desktop Protocol Server Man-in-the-Middle Weakness

**Severity**: Medium

**CVSS Score**: 5.1 (CVSS2#AV:N/AC:H/Au:N/C:P/I:P/A:P)

**Source**: nessus

**Port**: 3389/tcp

**Identifiers**: nessus-plugin:18405, CVE-2005-1794

## Description
It may be possible to get access to the remote host.

The remote version of the Remote Desktop Protocol Server (Terminal Service) is vulnerable to a man-in-the-middle (MiTM) attack. The RDP client makes no effort to validate the identity of the server when setting up encryption. An attacker with the ability to intercept traffic from the RDP server can establish encryption with the client and server without being detected. A MiTM attack of this nature would allow the attacker to obtain any sensitive information transmitted, including authentication credentials.

This flaw exists because the RDP server stores a hardcoded RSA private key in the mstlsapi.dll library. Any local user with access to this file (on any Windows system) can retrieve the key and use it for this attack.

## Remediation
- Force the use of SSL as a transport layer for this service if supported, or/and
- Select the 'Allow connections only from computers running Remote Desktop with Network Level Authentication' setting if it is available.

## References
- <http://www.oxid.it/downloads/rdp-gbu.pdf>
- <http://www.nessus.org/u?e2628096>
- <http://technet.microsoft.com/en-us/library/cc782610.aspx>


## Reported by


### nessus

**Severity**: Medium, **CVSS Score**: 5.1 (CVSS2#AV:N/AC:H/Au:N/C:P/I:P/A:P), **Hosts**: 10.31.112.24 (qa3app04)

It may be possible to get access to the remote host.

The remote version of the Remote Desktop Protocol Server (Terminal Service) is vulnerable to a man-in-the-middle (MiTM) attack. The RDP client makes no effort to validate the identity of the server when setting up encryption. An attacker with the ability to intercept traffic from the RDP server can establish encryption with the client and server without being detected. A MiTM attack of this nature would allow the attacker to obtain any sensitive information transmitted, including authentication credentials.

This flaw exists because the RDP server stores a hardcoded RSA private key in the mstlsapi.dll library. Any local user with access to this file (on any Windows system) can retrieve the key and use it for this attack.


**Remediation**:

- Force the use of SSL as a transport layer for this service if supported, or/and
- Select the 'Allow connections only from computers running Remote Desktop with Network Level Authentication' setting if it is available.


### nessus

**Severity**: Medium, **CVSS Score**: 5.1 (CVSS2#AV:N/AC:H/Au:N/C:P/I:P/A:P), **Hosts**: 10.31.112.23 (qa3app03)

It may be possible to get access to the remote host.

The remote version of the Remote Desktop Protocol Server (Terminal Service) is vulnerable to a man-in-the-middle (MiTM) attack. The RDP client makes no effort to validate the identity of the server when setting up encryption. An attacker with the ability to intercept traffic from the RDP server can establish encryption with the client and server without being detected. A MiTM attack of this nature would allow the attacker to obtain any sensitive information transmitted, including authentication credentials.

This flaw exists because the RDP server stores a hardcoded RSA private key in the mstlsapi.dll library. Any local user with access to this file (on any Windows system) can retrieve the key and use it for this attack.


**Remediation**:

- Force the use of SSL as a transport layer for this service if supported, or/and
- Select the 'Allow connections only from computers running Remote Desktop with Network Level Authentication' setting if it is available.


## Merge explanation
- Rule: same title (ignoring case and surrounding space), same identifiers without a tool prefix (CVE, GHSA, CWE, ...), same port, same (method, location) places and file ranges, and no different ids of the same tool
- Matched on: title "microsoft windows remote desktop protocol server man-in-the-middle weakness"; identifiers CVE-2005-1794; port 3389/tcp
- Merged from: nessus (nessus\_v\_unknown\_two\_smallest\_hosts.nessus), nessus (nessus\_v\_unknown\_two\_smallest\_hosts.nessus)
- Severity: Medium from nessus (nessus\_v\_unknown\_two\_smallest\_hosts.nessus)
- CVSS: 5.1 CVSS2#AV:N/AC:H/Au:N/C:P/I:P/A:P (v2.0) from nessus (nessus\_v\_unknown\_two\_smallest\_hosts.nessus)
- Evidence 1 (port-info): Source: nessus; Input: nessus\_v\_unknown\_two\_smallest\_hosts.nessus


## Hosts
- 10.31.112.24 (qa3app04) - OS: Microsoft Windows Server 2008 R2 Standard Service Pack 1
- 10.31.112.23 (qa3app03) - OS: Microsoft Windows Server 2008 R2 Standard Service Pack 1


## Evidence
### port-info (nessus)

Source: nessus; Hosts: 10.31.112.24 (qa3app04), 10.31.112.23 (qa3app03)

```
Port: 3389/tcp
Service: msrdp
```


