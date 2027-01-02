import json
import math

from scanfuse.models import Evidence, Finding, Host, Observation, PhysicalLocation, host_key
from scanfuse.parsers.base import (
    BaseParser,
    PartialImportError,
    clean_ids,
    cve_ids,
    cwe_id,
    extract_urls,
    package_name,
    path_to_uri,
    positive_int,
)

# Score and vector keys per CVSS version, newest first.
_TRIVY_CVSS_KEYS = (("V40Score", "V40Vector"), ("V3Score", "V3Vector"), ("V2Score", "V2Vector"))


def _valid_cvss(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        return None
    try:
        parsed = float(value)
    except (ValueError, TypeError, OverflowError):
        return None
    return parsed if math.isfinite(parsed) and 0.0 <= parsed <= 10.0 else None


def _select_trivy_cvss(cvss_data: object) -> tuple[float | None, str | None]:
    """Select one CVSS score and its own vector.

    The newest CVSS version with a valid score wins (V4 > V3 > V2). Within that version NVD
    wins; otherwise the highest score, ties broken by provider name in alphabetical order.
    Without any valid score, the vector of the newest version (alphabetical provider) is kept.
    """
    if not isinstance(cvss_data, dict) or not cvss_data:
        return None, None

    providers = [
        (str(provider), scores)
        for provider, scores in sorted(cvss_data.items(), key=lambda kv: str(kv[0]))
        if isinstance(scores, dict)
    ]
    fallback_vector: str | None = None
    for score_key, vector_key in _TRIVY_CVSS_KEYS:
        valid_scores: list[tuple[str, float, str | None]] = []
        for provider, scores in providers:
            vector = scores.get(vector_key)
            vector_str = vector.strip() or None if isinstance(vector, str) else None
            cvss_val = _valid_cvss(scores.get(score_key))
            if cvss_val is not None:
                if provider == "nvd":
                    return cvss_val, vector_str
                valid_scores.append((provider, cvss_val, vector_str))
            elif vector_str is not None and fallback_vector is None:
                fallback_vector = vector_str
        if valid_scores:
            _, best_score, best_vector = min(valid_scores, key=lambda item: (-item[1], item[0]))
            return best_score, best_vector
    return None, fallback_vector


_TRIVY_OS_TYPES = frozenset({
    "debian", "ubuntu", "alpine", "redhat", "centos", "rocky", "alma", "amazon",
    "oracle", "suse", "opensuse", "opensuse.leap", "opensuse.tumbleweed",
    "photon", "wolfi", "chainguard", "mariner", "azurelinux", "cbl-mariner",
    "arch", "fedora", "gentoo", "freebsd", "windows",
})
_TRIVY_LANG_TYPES = frozenset({
    "pip", "pipenv", "poetry", "uv", "python-pkg", "npm", "yarn", "pnpm", "bun",
    "gomod", "gobinary", "cargo", "bundler", "gemspec", "composer", "jar", "pom",
    "gradle", "nuget", "dotnet-core", "pub", "cocoapods", "swift", "conan",
    "mix", "hex", "conda",
})


_LOCAL_NAMES = frozenset({"", ".", "./", ".\\"})


def _text_list(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    return [text for text in (str(item).strip() for item in value if isinstance(item, (str, int, float))) if text]


def _artifact_identity(data: dict) -> tuple[Host, Evidence | None]:
    """The asset of an object-format report and, if Trivy recorded one, its image identity.

    The asset is `ArtifactName`. Without it, the first `Metadata.RepoTags` entry, then the first
    `Metadata.RepoDigests` entry, then `Metadata.ImageID`. A local path (`.`) or no name at all
    gives the local asset named after `ArtifactType`. Result `Target` paths are never the asset.
    """
    metadata = data.get("Metadata")
    if not isinstance(metadata, dict):
        metadata = {}
    artifact_name = str(data.get("ArtifactName") or "").strip()
    artifact_type = str(data.get("ArtifactType") or "").strip()
    repo_tags = _text_list(metadata.get("RepoTags"))
    repo_digests = _text_list(metadata.get("RepoDigests"))
    image_id = metadata.get("ImageID")
    image_id = image_id.strip() if isinstance(image_id, str) else ""
    cluster_name = str(data.get("ClusterName") or "").strip()

    name = artifact_name or next(iter(repo_tags + repo_digests), "") or image_id or cluster_name
    if name in _LOCAL_NAMES:
        host = Host(ip="local", hostname=artifact_type or "artifact")
    else:
        host = Host(ip="unknown", hostname=name)

    if not (image_id or repo_digests):
        return host, None
    lines = [f"Artifact: {host.hostname}"]
    if artifact_type:
        lines.append(f"Type: {artifact_type}")
    if image_id:
        lines.append(f"Image ID: {image_id}")
    if repo_digests:
        lines.append(f"Repo digests: {', '.join(repo_digests)}")
    return host, Evidence(type="artifact", data="\n".join(lines))


def _file_observations(target: object, details: object, host: Host) -> list[Observation]:
    """An observation with the file and lines of a misconfiguration or secret. Trivy names the
    file in `Target` and the lines in `StartLine` and `EndLine`, which can be missing."""
    if not isinstance(details, dict) or not isinstance(target, str):
        return []
    start_line = positive_int(details.get("StartLine"))
    uri = path_to_uri(target)
    if uri is None:
        return []
    return [Observation(
        host=host_key(host), source_tool="trivy",
        physical_location=PhysicalLocation(
            uri=uri, start_line=start_line, end_line=positive_int(details.get("EndLine")) if start_line else None,
        ),
    )]


def _kubernetes_results(resources: list, parse_errors: list[str]) -> list[tuple[object, Host]]:
    """The results of a `trivy k8s` report with the asset each belongs to: the workload."""
    pairs: list[tuple[object, Host]] = []
    for resource in resources:
        if not isinstance(resource, dict):
            parse_errors.append("Trivy Kubernetes resource entry must be an object")
            continue
        parts = [str(resource.get(key) or "") for key in ("Namespace", "Kind", "Name")]
        name = "/".join(part for part in parts if part) or "unknown resource"
        if resource.get("Error"):
            parse_errors.append(f"Trivy could not scan {name}: {resource['Error']}")
        results = resource.get("Results")
        if results is not None and not isinstance(results, list):
            parse_errors.append(f"Trivy 'Results' for {name} must be a list")
            continue
        pairs.extend((result, Host(ip="unknown", hostname=name)) for result in results or [])
    return pairs


class TrivyParser(BaseParser):
    def parse(self, file_path: str) -> list[Finding]:
        findings = []

        with open(file_path, encoding="utf-8-sig") as f:
            try:
                data = json.load(f)
            except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as e:
                raise ValueError(f"Invalid JSON in {file_path}: {e}")

        # Older Trivy versions write a bare list of results. Current versions write an object.
        legacy_list = isinstance(data, list)
        if legacy_list:
            if not data or not all(isinstance(item, dict) and "Target" in item for item in data):
                raise ValueError(f"Not a valid Trivy JSON file: {file_path}")
            data = {"ArtifactName": str(data[0].get("Target") or "unknown-artifact"), "Results": data}

        # Basic check to see if it looks like a Trivy report
        if not isinstance(data, dict) or not (data.keys() & {"SchemaVersion", "ArtifactName", "ClusterName"}):
            raise ValueError(f"Not a valid Trivy JSON file: {file_path}")

        default_host, artifact_evidence = _artifact_identity(data)

        severity_map = {
            "CRITICAL": "Critical",
            "HIGH": "High",
            "MEDIUM": "Medium",
            "LOW": "Low",
            "INFO": "Info",
            "UNKNOWN": "Info"
        }

        raw_results = data.get("Results")
        if "Results" in data and raw_results is not None and not isinstance(raw_results, list):
            raise ValueError(f"Not a valid Trivy JSON file: 'Results' must be a list in {file_path}")
        parse_errors: list[str] = []
        results: list[tuple[object, Host]] = [(result, default_host) for result in raw_results or []]
        # `trivy k8s`: `--report all` writes "Resources" (up to 0.4x "Vulnerabilities" and
        # "Misconfigurations"), `--report summary` writes "Findings".
        for key in ("Resources", "Findings", "Vulnerabilities", "Misconfigurations", "Secrets"):
            resources = data.get(key)
            if resources is not None and not isinstance(resources, list):
                raise ValueError(f"Not a valid Trivy JSON file: '{key}' must be a list in {file_path}")
            results.extend(_kubernetes_results(resources or [], parse_errors))
        current_image_host: Host | None = None

        for result, result_host in results:
            if not isinstance(result, dict):
                parse_errors.append("Trivy result entry must be an object")
                continue

            target = str(result.get("Target") or "Unknown Target")
            if legacy_list:
                target_raw = str(result.get("Target") or "").strip()
                res_class = str(result.get("Class") or "").strip().lower()
                res_type = str(result.get("Type") or "").strip().lower()

                def _host_for_target(raw: str) -> Host:
                    if raw in {"", ".", "./", ".\\"}:
                        return Host(ip="local", hostname="artifact")
                    return Host(ip="unknown", hostname=raw)

                if res_class == "os-pkgs" or res_type in _TRIVY_OS_TYPES:
                    host_model = _host_for_target(target_raw)
                    current_image_host = host_model
                elif current_image_host is not None and (
                    res_class == "lang-pkgs"
                    or res_type in _TRIVY_LANG_TYPES
                    or ("/" in target_raw and ":" not in target_raw)
                ):
                    host_model = current_image_host
                else:
                    host_model = _host_for_target(target_raw)
                    current_image_host = None
            else:
                host_model = result_host

            # Parse Vulnerabilities (CVEs)
            raw_vulns = result.get("Vulnerabilities")
            if "Vulnerabilities" in result and raw_vulns is not None and not isinstance(raw_vulns, list):
                parse_errors.append(f"Trivy 'Vulnerabilities' for {target} must be a list")
                vulns: list[object] = []
            else:
                vulns = raw_vulns or []
            for vuln in vulns:
                if not isinstance(vuln, dict):
                    parse_errors.append(f"Trivy vulnerability entry for {target} must be an object")
                    continue
                vuln_id = str(vuln.get("VulnerabilityID") or "").strip() or "Unknown ID"
                pkg_name = str(vuln.get("PkgName") or "").strip()
                title_raw = vuln.get("Title")
                title_text = str(title_raw).strip() if title_raw is not None else ""
                title = title_text or (f"{vuln_id} in {pkg_name}" if pkg_name else vuln_id)

                desc_raw = vuln.get("Description")
                desc = str(desc_raw).strip() if desc_raw is not None else ""
                sev_raw = str(vuln.get("Severity") or "UNKNOWN").upper()
                severity = severity_map.get(sev_raw, "Info")

                installed_ver = str(vuln.get("InstalledVersion") or "").strip()
                fixed_ver = str(vuln.get("FixedVersion") or "").strip()

                remediation = (
                    f"Update {pkg_name or 'package'} from {installed_ver} to {fixed_ver}."
                    if fixed_ver and installed_ver
                    else (f"Update {pkg_name or 'package'} to {fixed_ver}." if fixed_ver else None)
                )

                # Extract CVSS deterministically
                cvss_score, cvss_vector = _select_trivy_cvss(vuln.get("CVSS", {}))

                evidence_list = [Evidence(type="target", data=target), *([artifact_evidence.model_copy()] if artifact_evidence else [])]
                if pkg_name:
                    evidence_list.append(Evidence(type="package", data=f"Package: {pkg_name}\nInstalled: {installed_ver}"
                                                  + (f"\nPath: {vuln['PkgPath']}" if vuln.get("PkgPath") else "")))

                cwe_ids = vuln.get("CweIDs")
                vuln_identifiers = clean_ids(
                    cve_ids(vuln_id) or (vuln_id if vuln_id != "Unknown ID" else None),
                    [cwe_id(c) for c in cwe_ids] if isinstance(cwe_ids, list) else None,
                )

                finding = Finding(
                    title=title,
                    severity=severity,
                    description=desc,
                    remediation=remediation,
                    identifiers=vuln_identifiers,
                    cvss_score=cvss_score,
                    cvss_vector=cvss_vector,
                    references=extract_urls(vuln.get("PrimaryURL"), vuln.get("References")),
                    hosts=[host_model],
                    evidence=evidence_list,
                    # The lock file: a retest must not take one for another.
                    observations=_file_observations(result.get("Target"), {}, host_model) if result.get("Class") == "lang-pkgs" else [],
                    source_tool="trivy"
                )
                if pkg_name:
                    pkg_identifier = vuln.get("PkgIdentifier")
                    finding._package = package_name(
                        str(pkg_name), pkg_identifier.get("PURL") if isinstance(pkg_identifier, dict) else None)
                findings.append(finding)

            # Parse Misconfigurations (IaC)
            raw_misconfs = result.get("Misconfigurations")
            if "Misconfigurations" in result and raw_misconfs is not None and not isinstance(raw_misconfs, list):
                parse_errors.append(f"Trivy 'Misconfigurations' for {target} must be a list")
                misconfs: list[object] = []
            else:
                misconfs = raw_misconfs or []
            for misconf in misconfs:
                if not isinstance(misconf, dict):
                    parse_errors.append(f"Trivy misconfiguration entry for {target} must be an object")
                    continue
                misconf_status = str(misconf.get("Status") or "").strip().upper()
                if misconf_status in {"PASS", "OK", "EXCEPTION", "SKIP", "NOT_APPLICABLE"}:
                    continue
                misconf_id = misconf.get("ID") or "Unknown ID"
                title_raw = misconf.get("Title")
                title = (str(title_raw).strip() if title_raw is not None else "") or str(misconf_id)

                desc_raw = misconf.get("Description")
                desc = str(desc_raw).strip() if desc_raw is not None else ""

                sev_raw = str(misconf.get("Severity") or "UNKNOWN").upper()
                severity = severity_map.get(sev_raw, "Info")

                rem_raw = misconf.get("Resolution")
                remediation = str(rem_raw).strip() if rem_raw else ""

                evidence_list = [Evidence(type="target", data=target), *([artifact_evidence.model_copy()] if artifact_evidence else [])]
                cause = misconf.get("CauseMetadata", {})
                if isinstance(cause, dict) and cause:
                    cause_text = f"Provider: {cause.get('Provider', '')}\nService: {cause.get('Service', '')}"
                    code_data = cause.get("Code")
                    if isinstance(code_data, dict) and "Lines" in code_data:
                        lines = code_data.get("Lines") or []
                        if isinstance(lines, list):
                            code_str = "\n".join([str(line.get("Content", "")) for line in lines if isinstance(line, dict)])
                            if code_str:
                                cause_text += f"\nCode snippet:\n{code_str}"
                    elif code_data:
                        cause_text += f"\nCode snippet:\n{code_data}"
                    evidence_list.append(Evidence(type="cause", data=cause_text.strip()))
                elif cause:
                    evidence_list.append(Evidence(type="cause", data=str(cause).strip()))

                if misconf.get("Message"):
                    evidence_list.append(Evidence(type="message", data=str(misconf["Message"])))

                finding = Finding(
                    title=title,
                    severity=severity,
                    description=desc,
                    remediation=remediation if remediation else None,
                    identifiers=clean_ids(f"trivy-id:{misconf_id}" if misconf.get("ID") else None),
                    references=extract_urls(misconf.get("PrimaryURL"), misconf.get("References")),
                    hosts=[host_model],
                    evidence=evidence_list,
                    observations=_file_observations(result.get("Target"), cause, host_model),
                    source_tool="trivy"
                )
                findings.append(finding)

            # Parse Secrets
            raw_secrets = result.get("Secrets")
            if "Secrets" in result and raw_secrets is not None and not isinstance(raw_secrets, list):
                parse_errors.append(f"Trivy 'Secrets' for {target} must be a list")
                secrets: list[object] = []
            else:
                secrets = raw_secrets or []
            for secret in secrets:
                if not isinstance(secret, dict):
                    parse_errors.append(f"Trivy secret entry for {target} must be an object")
                    continue
                sec_id = secret.get("RuleID") or "Unknown Secret"
                title_raw = secret.get("Title")
                title = (str(title_raw).strip() if title_raw is not None else "") or str(sec_id)
                desc = f"Secret detected: {sec_id}"
                sev_raw = str(secret.get("Severity") or "CRITICAL").upper()
                severity = severity_map.get(sev_raw, "Critical")

                evidence_list = [Evidence(type="target", data=target), *([artifact_evidence.model_copy()] if artifact_evidence else [])]
                if secret.get("Match"):
                    evidence_list.append(Evidence(type="match", data=f"Match: {secret.get('Match')}"))

                finding = Finding(
                    title=title,
                    severity=severity,
                    description=desc,
                    identifiers=clean_ids(f"trivy-rule:{sec_id}" if secret.get("RuleID") else None),
                    hosts=[host_model],
                    evidence=evidence_list,
                    observations=_file_observations(result.get("Target"), secret, host_model),
                    source_tool="trivy"
                )
                findings.append(finding)

            # Parse Licenses (`--scanners license`)
            raw_licenses = result.get("Licenses")
            if raw_licenses is not None and not isinstance(raw_licenses, list):
                parse_errors.append(f"Trivy 'Licenses' for {target} must be a list")
                raw_licenses = []
            for lic in raw_licenses or []:
                if not isinstance(lic, dict):
                    parse_errors.append(f"Trivy license entry for {target} must be an object")
                    continue
                lic_name = str(lic.get("Name") or "Unknown license")
                subject = str(lic.get("PkgName") or lic.get("FilePath") or target)
                category = str(lic.get("Category") or "unknown")
                findings.append(Finding(
                    title=f"License {lic_name} in {subject}",
                    severity=severity_map.get(str(lic.get("Severity") or "UNKNOWN").upper(), "Info"),
                    description=f"Trivy reports the license {lic_name} (category: {category}) for {subject}.",
                    references=extract_urls(lic.get("Link")),
                    hosts=[host_model],
                    evidence=[Evidence(type="target", data=target),
                              *([artifact_evidence.model_copy()] if artifact_evidence else [])],
                    source_tool="trivy",
                ))

            if result.get("CryptoFindings"):
                parse_errors.append(f"Trivy 'CryptoFindings' for {target} are not supported and were left out")

        if parse_errors:
            message = "; ".join(parse_errors)
            if findings:
                raise PartialImportError(message, findings)
            raise ValueError(message)

        return findings
