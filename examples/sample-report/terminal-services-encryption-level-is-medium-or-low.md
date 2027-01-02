# Terminal Services Encryption Level is Medium or Low

**Severity**: Medium

**CVSS Score**: 4.3 (CVSS2#AV:N/AC:M/Au:N/C:P/I:N/A:N)

**Source**: nessus

**Port**: 3389/tcp

**Identifiers**: nessus-plugin:57690

## Description
The remote host is using weak cryptography.

The remote Terminal Services service is not configured to use strong cryptography. 

Using weak cryptography with this service may allow an attacker to eavesdrop on the communications more easily and obtain screenshots and/or keystrokes.

## Remediation
Change RDP encryption level to one of :

3. High

4. FIPS Compliant

## Reported by


### nessus

**Severity**: Medium, **CVSS Score**: 4.3 (CVSS2#AV:N/AC:M/Au:N/C:P/I:N/A:N), **Hosts**: 10.31.112.24 (qa3app04)

The remote host is using weak cryptography.

The remote Terminal Services service is not configured to use strong cryptography. 

Using weak cryptography with this service may allow an attacker to eavesdrop on the communications more easily and obtain screenshots and/or keystrokes.


**Remediation**:

Change RDP encryption level to one of :

3. High

4. FIPS Compliant


### nessus

**Severity**: Medium, **CVSS Score**: 4.3 (CVSS2#AV:N/AC:M/Au:N/C:P/I:N/A:N), **Hosts**: 10.31.112.23 (qa3app03)

The remote host is using weak cryptography.

The remote Terminal Services service is not configured to use strong cryptography. 

Using weak cryptography with this service may allow an attacker to eavesdrop on the communications more easily and obtain screenshots and/or keystrokes.


**Remediation**:

Change RDP encryption level to one of :

3. High

4. FIPS Compliant


## Merge explanation
- Rule: same title (ignoring case and surrounding space), same identifiers without a tool prefix (CVE, GHSA, CWE, ...), same port, same (method, location) places and file ranges, and no different ids of the same tool
- Matched on: title "terminal services encryption level is medium or low"; port 3389/tcp
- Merged from: nessus (nessus\_v\_unknown\_two\_smallest\_hosts.nessus), nessus (nessus\_v\_unknown\_two\_smallest\_hosts.nessus)
- Severity: Medium from nessus (nessus\_v\_unknown\_two\_smallest\_hosts.nessus)
- CVSS: 4.3 CVSS2#AV:N/AC:M/Au:N/C:P/I:N/A:N (v2.0) from nessus (nessus\_v\_unknown\_two\_smallest\_hosts.nessus)
- Evidence 1 (port-info): Source: nessus; Input: nessus\_v\_unknown\_two\_smallest\_hosts.nessus
- Evidence 2 (plugin-output): Source: nessus; Input: nessus\_v\_unknown\_two\_smallest\_hosts.nessus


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


### plugin-output (nessus)

Source: nessus; Hosts: 10.31.112.24 (qa3app04), 10.31.112.23 (qa3app03)

```
The terminal services encryption level is set to :

2. Medium
```


