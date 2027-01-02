# SMB Signing Disabled

**Severity**: Medium

**CVSS Score**: 5.0 (CVSS2#AV:N/AC:L/Au:N/C:N/I:P/A:N)

**Source**: nessus

**Port**: 445/tcp

**Identifiers**: nessus-plugin:57608

## Description
Signing is disabled on the remote SMB server.  This can allow man-in-the-middle attacks against the SMB server.

## Remediation
Enforce message signing in the host's configuration.  On Windows, this is found in the Local Security Policy.  On Samba, the setting is called 'server signing'.  See the 'see also' links for further details.

## References
- <http://support.microsoft.com/kb/887429>
- <http://www.nessus.org/u?74b80723>
- <http://www.samba.org/samba/docs/man/manpages-3/smb.conf.5.html>


## Reported by


### nessus

**Severity**: Medium, **CVSS Score**: 5.0 (CVSS2#AV:N/AC:L/Au:N/C:N/I:P/A:N), **Hosts**: 10.31.112.24 (qa3app04)

Signing is disabled on the remote SMB server.  This can allow man-in-the-middle attacks against the SMB server.


**Remediation**:

Enforce message signing in the host's configuration.  On Windows, this is found in the Local Security Policy.  On Samba, the setting is called 'server signing'.  See the 'see also' links for further details.


### nessus

**Severity**: Medium, **CVSS Score**: 5.0 (CVSS2#AV:N/AC:L/Au:N/C:N/I:P/A:N), **Hosts**: 10.31.112.23 (qa3app03)

Signing is disabled on the remote SMB server.  This can allow man-in-the-middle attacks against the SMB server.


**Remediation**:

Enforce message signing in the host's configuration.  On Windows, this is found in the Local Security Policy.  On Samba, the setting is called 'server signing'.  See the 'see also' links for further details.


## Merge explanation
- Rule: same title (ignoring case and surrounding space), same identifiers without a tool prefix (CVE, GHSA, CWE, ...), same port, same (method, location) places and file ranges, and no different ids of the same tool
- Matched on: title "smb signing disabled"; port 445/tcp
- Merged from: nessus (nessus\_v\_unknown\_two\_smallest\_hosts.nessus), nessus (nessus\_v\_unknown\_two\_smallest\_hosts.nessus)
- Severity: Medium from nessus (nessus\_v\_unknown\_two\_smallest\_hosts.nessus)
- CVSS: 5.0 CVSS2#AV:N/AC:L/Au:N/C:N/I:P/A:N (v2.0) from nessus (nessus\_v\_unknown\_two\_smallest\_hosts.nessus)
- Evidence 1 (port-info): Source: nessus; Input: nessus\_v\_unknown\_two\_smallest\_hosts.nessus


## Hosts
- 10.31.112.24 (qa3app04) - OS: Microsoft Windows Server 2008 R2 Standard Service Pack 1
- 10.31.112.23 (qa3app03) - OS: Microsoft Windows Server 2008 R2 Standard Service Pack 1


## Evidence
### port-info (nessus)

Source: nessus; Hosts: 10.31.112.24 (qa3app04), 10.31.112.23 (qa3app03)

```
Port: 445/tcp
Service: cifs
```


