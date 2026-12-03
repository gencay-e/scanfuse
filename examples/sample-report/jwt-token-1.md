# JWT token

**Severity**: Medium

**Source**: trivy

**Identifiers**: trivy-rule:jwt-token

## Description
Secret detected: jwt-token

## Hosts
- local (filesystem)


## Evidence
### target

Source: trivy; Hosts: local (filesystem)

```
frontend/src/app/last-login-ip/last-login-ip.component.spec.ts
```


### match

Source: trivy; Hosts: local (filesystem)

```
Match: ocalStorage.setItem('token', '*******************************************************************************************************************************')
```


