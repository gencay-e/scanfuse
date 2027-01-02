# JWT token

**Severity**: Medium

**Source**: trivy

**Affected**:

- local frontend/src/app/app.guard.spec.ts (line 40 to line 40)
- local frontend/src/app/last-login-ip/last-login-ip.component.spec.ts (line 50 to line 50)


**Identifiers**: trivy-rule:jwt-token

## Description
Secret detected: jwt-token

## Hosts
- local (filesystem)


## Evidence
### target (trivy)

Source: trivy; Hosts: local (filesystem)

```
frontend/src/app/app.guard.spec.ts
```


### match (trivy)

Source: trivy; Hosts: local (filesystem)

```
Match: ocalStorage.setItem('token', '***********************************************************************************************************************************************************')
```


### target (trivy)

Source: trivy; Hosts: local (filesystem)

```
frontend/src/app/last-login-ip/last-login-ip.component.spec.ts
```


### match (trivy)

Source: trivy; Hosts: local (filesystem)

```
Match: ocalStorage.setItem('token', '*******************************************************************************************************************************')
```


