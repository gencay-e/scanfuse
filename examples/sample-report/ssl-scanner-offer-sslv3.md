# \[SSL Scanner\] Offer SSLv3

**Severity**: High

**Source**: burp

**Port**: 443/tcp

**Affected**:

- 127.0.0.1 /


**Identifiers**: burp-type:134217728

## Description
The host uses SSLv3, which is a weak encryption scheme broken by the POODLE attack. (CWE-326)

## Remediation
SSLv3 should never be enabled on production systems.

## Hosts
- 127.0.0.1 (127.0.0.1)


## Evidence
### path

Source: burp; Hosts: 127.0.0.1

```
/
```


### burp-details

Source: burp; Hosts: 127.0.0.1

```
Confidence: Certain
```


