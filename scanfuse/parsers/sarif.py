import json
import re
from pathlib import Path
from typing import Literal, cast
from urllib.parse import urljoin, urlsplit

from pydantic import ValidationError

from scanfuse.models import (
    Evidence,
    Finding,
    Host,
    LogicalLocation,
    Observation,
    PhysicalLocation,
    Triage,
)
from scanfuse.parsers.base import (
    BaseParser,
    PartialImportError,
    as_dict,
    clean_ids,
    clean_text,
    cve_ids,
    cwe_id,
    cwe_ids_from_text,
    extract_urls,
    path_to_uri,
    positive_int,
)
from scanfuse.parsers.nuclei import split_endpoint


class SarifParser(BaseParser):
    """Parse SARIF 2.1.0 results into scanfuse findings."""

    def parse(self, file_path: str) -> list[Finding]:
        try:
            data = json.loads(Path(file_path).read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise ValueError(f"Invalid SARIF file {file_path}: {exc}") from exc

        if not isinstance(data, dict) or data.get("version") != "2.1.0":
            raise ValueError("SARIF input must declare version 2.1.0")
        runs = data.get("runs")
        if not isinstance(runs, list):
            raise ValueError("SARIF input must contain a runs array")

        findings: list[Finding] = []
        parse_errors: list[str] = []

        for run in runs:
            if not isinstance(run, dict):
                parse_errors.append("SARIF run entry must be an object")
                continue
            invocations = run.get("invocations")
            if "invocations" in run and invocations is not None and not isinstance(invocations, list):
                parse_errors.append("SARIF run 'invocations' must be a list")
            elif isinstance(invocations, list):
                for inv in invocations:
                    if not isinstance(inv, dict):
                        parse_errors.append("SARIF invocation entry must be an object")
                    elif inv.get("executionSuccessful") is False:
                        parse_errors.append("SARIF invocation did not complete (executionSuccessful=false)")
            source_tool = "sarif"
            tool = as_dict(run.get("tool"))
            driver = as_dict(tool.get("driver"))
            if driver.get("name"):
                source_tool = str(driver.get("name"))
            self._read_notifications(invocations, source_tool, parse_errors, Path(file_path).name)
            self.tools = (*self.tools, clean_text(source_tool))

            def _component_rules(component: dict, label: str) -> tuple[list[dict], dict[str, dict]]:
                raw_comp_rules = component.get("rules")
                if "rules" in component and raw_comp_rules is not None and not isinstance(raw_comp_rules, list):
                    parse_errors.append(f"SARIF {label} 'rules' must be a list")
                comp_rules = [as_dict(r) for r in raw_comp_rules if isinstance(r, dict)] if isinstance(raw_comp_rules, list) else []
                comp_map = {
                    str(r.get("id")): r
                    for r in comp_rules
                    if r.get("id") is not None
                }
                return comp_rules, comp_map

            driver_rules, driver_rule_map = _component_rules(driver, "driver")
            raw_extensions = tool.get("extensions")
            if "extensions" in tool and raw_extensions is not None and not isinstance(raw_extensions, list):
                parse_errors.append("SARIF tool 'extensions' must be a list")
            extensions = [as_dict(ext) for ext in raw_extensions] if isinstance(raw_extensions, list) else []
            extension_rules = [
                _component_rules(ext, f"extensions[{idx}]")
                for idx, ext in enumerate(extensions)
            ]
            raw_artifacts = run.get("artifacts")
            if "artifacts" in run and raw_artifacts is not None and not isinstance(raw_artifacts, list):
                parse_errors.append("SARIF run 'artifacts' must be a list")
            artifacts = raw_artifacts if isinstance(raw_artifacts, list) else []
            raw_logical_locs = run.get("logicalLocations")
            if "logicalLocations" in run and raw_logical_locs is not None and not isinstance(raw_logical_locs, list):
                parse_errors.append("SARIF run 'logicalLocations' must be a list")
            run_logical_locs = raw_logical_locs if isinstance(raw_logical_locs, list) else []
            raw_results = run.get("results")
            if "results" in run and raw_results is not None and not isinstance(raw_results, list):
                parse_errors.append("SARIF run 'results' must be a list")
                continue
            # SARIF 2.1.0, 3.14.23: an empty list means that nothing was found, null or no list that nobody looked.
            if raw_results is None:
                parse_errors.append("SARIF run has no results: the tool did not determine any")
            if as_dict(run.get("externalPropertyFileReferences")).get("results"):
                parse_errors.append("SARIF run keeps results in external files, which are not read")
            results = raw_results if isinstance(raw_results, list) else []
            for result in results:
                if not isinstance(result, dict):
                    parse_errors.append("SARIF result entry must be an object")
                    continue
                kind = str(result.get("kind") or "").strip().lower()
                baseline_state = str(result.get("baselineState") or "").strip().lower()
                status_map: dict[str, Literal["new", "unchanged", "resolved"]] = {
                    "absent": "resolved",
                    "new": "new",
                    "unchanged": "unchanged",
                    "updated": "unchanged",
                }
                properties = as_dict(result.get("properties"))
                if source_tool == "scanfuse" and "scanfuse-finding-version" in properties:
                    version = properties["scanfuse-finding-version"]
                    if type(version) is not int or version != 1:
                        parse_errors.append("Unsupported scanfuse SARIF finding version")
                        continue
                    if kind in {"pass", "notapplicable"}:
                        continue
                    try:
                        finding = Finding.model_validate(properties)
                    except ValidationError as exc:
                        parse_errors.append(f"Invalid scanfuse SARIF finding: {exc}")
                        continue
                    if baseline_state in status_map:
                        finding.status = status_map[baseline_state]
                    if finding.status == "resolved":
                        finding.triage = None
                    elif isinstance(result.get("suppressions"), list):
                        sup = _suppression(result)
                        if sup is not None:
                            if finding.triage is None:
                                finding.triage = sup
                        else:
                            finding.triage = None
                    findings.append(finding)
                    continue
                if kind in {"pass", "notapplicable"}:
                    continue
                finding_status: Literal["new", "unchanged", "resolved"] | None = status_map.get(baseline_state)

                rule_ref = as_dict(result.get("rule"))
                tc_ref = as_dict(rule_ref.get("toolComponent"))
                rule_id = str(result.get("ruleId") or rule_ref.get("id") or "")
                rule_index = result.get("ruleIndex")
                if not isinstance(rule_index, int) or isinstance(rule_index, bool):
                    rule_index = rule_ref.get("index")

                target_comp = driver
                rules = driver_rules
                rule_map = driver_rule_map
                if tc_ref:
                    tc_idx = tc_ref.get("index")
                    tc_guid = tc_ref.get("guid")
                    tc_name = tc_ref.get("name")
                    matched_ext: int | None = None
                    if isinstance(tc_idx, int) and not isinstance(tc_idx, bool):
                        if tc_idx == -1:
                            matched_ext = -1
                        elif 0 <= tc_idx < len(extensions):
                            matched_ext = tc_idx
                        else:
                            parse_errors.append(f"SARIF toolComponent index {tc_idx} out of range")
                    elif tc_guid is not None or tc_name is not None:
                        for idx, ext in enumerate(extensions):
                            if (tc_guid and ext.get("guid") == tc_guid) or (tc_name and ext.get("name") == tc_name):
                                matched_ext = idx
                                break
                        if matched_ext is None and (
                            (tc_guid and driver.get("guid") == tc_guid)
                            or (tc_name and driver.get("name") == tc_name)
                        ):
                            matched_ext = -1
                        if matched_ext is None:
                            parse_errors.append(
                                f"Unresolved SARIF toolComponent reference: {tc_guid or tc_name!r}"
                            )
                    if matched_ext is not None and matched_ext >= 0:
                        target_comp = extensions[matched_ext]
                        rules, rule_map = extension_rules[matched_ext]
                    elif matched_ext is None:
                        # Do not silently fall back to driver when an explicit toolComponent failed to resolve.
                        target_comp = {}
                        rules, rule_map = [], {}

                if not rule_id and isinstance(rule_index, int) and not isinstance(rule_index, bool):
                    if 0 <= rule_index < len(rules):
                        rule_id = str(as_dict(rules[rule_index]).get("id") or "")
                rule = rule_map.get(rule_id, {})
                # Two rules can share an id, and `CA1000/1` is a variant of the rule `CA1000`.
                if isinstance(rule_index, int) and not isinstance(rule_index, bool) and 0 <= rule_index < len(rules) \
                        and str(as_dict(rules[rule_index]).get("id")) in {rule_id, rule_id.rpartition("/")[0]}:
                    rule = as_dict(rules[rule_index])
                if not rule and "/" in rule_id:
                    rule = rule_map.get(rule_id.rpartition("/")[0], {})
                if not rule and isinstance(rule_index, int) and not isinstance(rule_index, bool) and 0 <= rule_index < len(rules):
                    rule = as_dict(rules[rule_index])
                try:
                    description = self._message(result.get("message"), rule, target_comp, driver)
                except ValueError as exc:
                    parse_errors.append(str(exc))
                    description = self._text(result.get("message"))
                # The title names the rule; the per-result message goes into the description.
                short = as_dict(rule.get("shortDescription"))
                rule_title = self._text(short) or self._text(rule.get("name"))
                if rule_title:
                    title = rule_title.strip()
                elif rule_id:
                    title = rule_id
                else:
                    first_line = description.strip().splitlines()
                    title = (first_line[0][:120] if first_line else "") or "SARIF finding"
                full_description = as_dict(rule.get("fullDescription"))
                rule_text = self._text(full_description)
                if description and rule_text and rule_text != description:
                    description = f"{description}\n\n{rule_text}"
                else:
                    description = description or rule_text or title
                level = str(result.get("level") or ("none" if kind == "informational" else "")
                            or as_dict(rule.get("defaultConfiguration")).get("level") or "warning").lower()
                properties = as_dict(result.get("properties"))
                rule_properties = as_dict(rule.get("properties"))
                score_value = properties.get("security-severity")
                if self._score(score_value) is None:
                    score_value = rule_properties.get("security-severity")
                severity = self._severity(score_value, level)
                declared_severity = properties.get("scanfuse-severity")
                if isinstance(declared_severity, str) and declared_severity in {"Critical", "High", "Medium", "Low", "Info"}:
                    severity = declared_severity
                score = self._score(score_value)
                cvss_raw = properties.get("cvss")
                if cvss_raw is None:
                    cvss_raw = rule_properties.get("cvss")
                cvss_vector = None
                if isinstance(cvss_raw, str):
                    cvss_vector = cvss_raw.strip() or None
                elif isinstance(cvss_raw, dict):
                    vector = cvss_raw.get("vector") or cvss_raw.get("vectorString")
                    obj_vector = vector.strip() or None if isinstance(vector, str) else None
                    obj_score = self._score(cvss_raw.get("baseScore"))
                    if score is None or obj_score is None or obj_score == score:
                        cvss_vector = obj_vector
                    if score is None:
                        score = obj_score
                elif isinstance(cvss_raw, list) and cvss_raw:
                    if isinstance(cvss_raw[0], dict):
                        vector = cvss_raw[0].get("vector") or cvss_raw[0].get("vectorString")
                        obj_vector = vector.strip() or None if isinstance(vector, str) else None
                        obj_score = self._score(cvss_raw[0].get("baseScore"))
                        if score is None or obj_score is None or obj_score == score:
                            cvss_vector = obj_vector
                        if score is None:
                            score = obj_score
                    elif isinstance(cvss_raw[0], str):
                        cvss_vector = cvss_raw[0].strip() or None
                locations = result.get("locations")
                if not isinstance(locations, list):
                    locations = []
                hosts: list[Host] = []
                evidence: list[Evidence] = []
                observations: list[Observation] = []
                for location in locations:
                    if not isinstance(location, dict):
                        continue
                    physical = as_dict(location.get("physicalLocation"))
                    artifact = as_dict(physical.get("artifactLocation"))
                    uri_raw = artifact.get("uri")
                    if not isinstance(uri_raw, str) or not uri_raw:
                        art_index = artifact.get("index")
                        if isinstance(art_index, int) and not isinstance(art_index, bool):
                            if 0 <= art_index < len(artifacts) and isinstance(artifacts[art_index], dict):
                                art_loc = as_dict(artifacts[art_index].get("location"))
                                uri_raw = art_loc.get("uri")
                                artifact = {**art_loc, **artifact, "uri": uri_raw}
                            else:
                                parse_errors.append(f"SARIF artifactLocation index {art_index} out of range")
                    uri_error = False
                    try:
                        uri = self._artifact_uri(artifact, as_dict(run.get("originalUriBaseIds")))
                    except ValueError as exc:
                        parse_errors.append(str(exc))
                        uri_error = True
                        uri = uri_raw if isinstance(uri_raw, str) else None
                    try:
                        parsed = urlsplit(uri or "")
                        is_file_target = parsed.scheme not in {"http", "https"}
                        hostname = parsed.hostname if not is_file_target else None
                    except ValueError as exc:
                        if not uri_error:
                            parse_errors.append(str(exc))
                        is_file_target = False
                        hostname = None
                    url_port: int | None = None
                    if not is_file_target and hostname:
                        try:
                            raw_url_port = parsed.port
                            if raw_url_port is not None and 1 <= raw_url_port <= 65535:
                                url_port = raw_url_port
                        except ValueError:
                            url_port = None
                    if hostname and not any(h.ip == hostname and h.port == url_port for h in hosts):
                        hosts.append(Host(ip=hostname, port=url_port))
                    region = as_dict(physical.get("region"))
                    start_line = positive_int(region.get("startLine"))
                    physical_location = None
                    if uri and not hostname and is_file_target:
                        physical_location = self._physical_location(
                            artifact, region, as_dict(run.get("originalUriBaseIds")),
                        )

                    logical_raw = location.get("logicalLocations")
                    logical_names: list[str] = []
                    logical_details: list[str] = []
                    logical_locations: list[LogicalLocation] = []
                    if isinstance(logical_raw, list):
                        for ll in logical_raw:
                            if not isinstance(ll, dict):
                                continue
                            ll_idx = ll.get("index")
                            resolved_ll = ll
                            if isinstance(ll_idx, int) and not isinstance(ll_idx, bool):
                                if 0 <= ll_idx < len(run_logical_locs) and isinstance(run_logical_locs[ll_idx], dict):
                                    resolved_ll = {**run_logical_locs[ll_idx], **ll}
                                else:
                                    parse_errors.append(f"SARIF logicalLocation index {ll_idx} out of range")
                            ll_name = str(
                                resolved_ll.get("fullyQualifiedName")
                                or resolved_ll.get("decoratedName")
                                or resolved_ll.get("name")
                                or ""
                            ).strip()
                            if not ll_name:
                                continue
                            ll_kind = str(resolved_ll.get("kind") or "").strip()
                            logical_names.append(ll_name)
                            logical_details.append(f"{ll_kind}: {ll_name}" if ll_kind else ll_name)
                            logical_locations.append(LogicalLocation(
                                name=self._optional_text(resolved_ll.get("name")),
                                fully_qualified_name=self._optional_text(resolved_ll.get("fullyQualifiedName")),
                                decorated_name=self._optional_text(resolved_ll.get("decoratedName")),
                                kind=ll_kind or None,
                            ))

                    if uri:
                        loc_str = f"{uri}:{start_line}" if start_line is not None else str(uri)
                        details = str(uri)
                        if region.get("startLine") is not None:
                            details += f":{region['startLine']}"
                        if region.get("startColumn") is not None:
                            details += f":{region['startColumn']}"
                        if logical_names:
                            # Two results in one file line can differ only in the function or class.
                            loc_str += f" [{', '.join(logical_names)}]"
                            details += "\n" + "; ".join(logical_details)
                    elif logical_names:
                        loc_str = ", ".join(logical_names)
                        details = "; ".join(logical_details)
                    else:
                        loc_str = None
                        details = "location"

                    observations.append(Observation(
                        host=hostname, location=loc_str, source_tool=source_tool, logical_locations=logical_locations,
                        physical_location=physical_location,
                    ))
                    snippet = as_dict(region.get("snippet"))
                    evidence.append(Evidence(type="location", data=details, code=str(snippet.get("text") or "")))
                # Nuclei names the template file as the location and the target in the properties.
                target = properties.get("target")
                if source_tool.lower() == "nuclei" and not hosts and isinstance(target, str) and target.strip():
                    target_host = split_endpoint(target)[0]
                    # A scanned file or a free text is no host.
                    if target_host and not re.search(r"[\s/\\]", target_host):
                        hosts.append(Host(ip=target_host))
                        observations = [Observation(host=target_host, location=target.strip(), source_tool=source_tool)]
                # Trivy names the scanned image once per run.
                image = as_dict(run.get("properties")).get("imageName")
                if source_tool.lower() == "trivy" and not hosts and isinstance(image, str) and image.strip():
                    hosts.append(Host(ip="unknown", hostname=image.strip()))
                rule_properties = as_dict(rule.get("properties"))
                reference_values = cast(list[object], rule_properties["references"]) \
                    if isinstance(rule_properties.get("references"), list) else []
                references = extract_urls(
                    rule.get("helpUri"), as_dict(rule.get("help")).get("text"),
                    as_dict(rule.get("help")).get("markdown"),
                    "\n".join(str(ref) for ref in reference_values),
                )
                identifiers = clean_ids(rule_id)
                for raw_cwe in (rule_properties.get("cwe"), properties.get("cwe")):
                    cwe_items = raw_cwe if isinstance(raw_cwe, list) else [raw_cwe]
                    for item in cwe_items:
                        if isinstance(item, (str, int)) and not isinstance(item, bool):
                            normalized = cwe_id(item)
                            if normalized and normalized not in identifiers:
                                identifiers.append(normalized)
                            else:
                                for parsed_cwe in cwe_ids_from_text(item):
                                    if parsed_cwe not in identifiers:
                                        identifiers.append(parsed_cwe)
                # CodeQL ("external/cwe/cwe-079"), Semgrep ("CWE-79: ...") and others name CWE and CVE
                # ids in the tags, and container scanners a CVE inside the rule id.
                tags = [tag for source in (rule_properties, as_dict(result.get("properties")))
                        if isinstance(source.get("tags"), list) for tag in source["tags"]]
                # ZAP and gosec point to the CWE list instead.
                relationships = rule.get("relationships")
                for relation in relationships if isinstance(relationships, list) else []:
                    related = as_dict(as_dict(relation).get("target"))
                    if str(as_dict(related.get("toolComponent")).get("name")).upper() == "CWE":
                        tags.append(f"CWE-{str(related.get('id')).upper().removeprefix('CWE-')}")
                known = {identifier.upper() for identifier in identifiers}
                for identifier in dict.fromkeys([*cve_ids([rule_id, *tags]), *cwe_ids_from_text(*tags)]):
                    if identifier not in known:
                        identifiers.append(identifier)
                findings.append(Finding(
                    status=finding_status,
                    title=title,
                    severity=severity,
                    cvss_score=score,
                    cvss_vector=cvss_vector,
                    description=description or title,
                    remediation=self._text(rule.get("help")) or None,
                    hosts=hosts,
                    evidence=evidence,
                    source_tool=source_tool,
                    identifiers=identifiers,
                    references=references,
                    observations=observations,
                    triage=_suppression(result) if finding_status != "resolved" else None,
                ))
        if parse_errors:
            raise PartialImportError("; ".join(dict.fromkeys(parse_errors)), findings)
        return findings

    def _read_notifications(self, invocations: object, tool: str, parse_errors: list[str], file_name: str) -> None:
        """Files that the tool could not read, timeouts and the like. An error makes the import
        incomplete; a warning gives a note."""
        texts: dict[str, list[str]] = {"error": [], "warning": []}
        for invocation in invocations if isinstance(invocations, list) else []:
            for key in ("toolExecutionNotifications", "toolConfigurationNotifications"):
                notifications = as_dict(invocation).get(key)
                for entry in notifications if isinstance(notifications, list) else []:
                    level = str(as_dict(entry).get("level") or "warning").lower()
                    if level not in texts:
                        continue
                    text = " ".join((self._text(as_dict(entry).get("message")) or "no details").split())[:200]
                    locations = as_dict(entry).get("locations")
                    for location in locations[:1] if isinstance(locations, list) else []:
                        uri = as_dict(as_dict(as_dict(location).get("physicalLocation")).get("artifactLocation")).get("uri")
                        if isinstance(uri, str) and uri not in text:
                            text += f" ({uri})"
                    texts[level].append(text)

        def summary(found: list[str]) -> str:
            return "; ".join(found[:3]) + (f"; and {len(found) - 3} more" if len(found) > 3 else "")

        if texts["error"]:
            parse_errors.append(f"{tool} reported {len(texts['error'])} error(s): {summary(texts['error'])}")
        if texts["warning"]:
            self.notes = (*self.notes, f"{file_name}: {tool} reported {len(texts['warning'])} warning(s): "
                          f"{summary(texts['warning'])}. Findings in these places can be missing.")

    @classmethod
    def _physical_location(cls, artifact: dict, region: dict, bases: dict) -> PhysicalLocation | None:
        """The file location as the input gives it: relative URI, base id and region. The base id
        keeps its URI from originalUriBaseIds when the input names one."""
        uri = artifact.get("uri")
        if not isinstance(uri, str) or not uri:
            return None
        base_id = artifact.get("uriBaseId")
        try:
            has_scheme = bool(urlsplit(uri).scheme)
        except ValueError:
            has_scheme = False
        base_id = base_id if isinstance(base_id, str) and base_id and not has_scheme else None
        base_uri = None
        if base_id is not None:
            try:
                base_uri = cls._artifact_uri(as_dict(bases.get(base_id)), bases)
            except ValueError:
                base_uri = None
        return PhysicalLocation(
            uri=uri,
            uri_base_id=base_id,
            uri_base=base_uri,
            start_line=positive_int(region.get("startLine")),
            start_column=positive_int(region.get("startColumn")),
            end_line=positive_int(region.get("endLine")),
            end_column=positive_int(region.get("endColumn")),
        )

    @staticmethod
    def _optional_text(value: object) -> str | None:
        text = str(value).strip() if isinstance(value, (str, int, float)) and not isinstance(value, bool) else ""
        return text or None

    @staticmethod
    def _text(value: object) -> str:
        if isinstance(value, dict):
            value = value.get("text") or value.get("markdown")
        return value if isinstance(value, str) else ""

    @classmethod
    def _message(cls, value: object, rule: dict, component: dict, driver: dict | None = None) -> str:
        message = as_dict(value)
        text = cls._text(value)
        if not text and isinstance(message.get("id"), str):
            message_id = message["id"]
            text = cls._text(as_dict(rule.get("messageStrings")).get(message_id))
            if not text:
                text = cls._text(as_dict(component.get("globalMessageStrings")).get(message_id))
            if not text and driver is not None and driver is not component:
                text = cls._text(as_dict(driver.get("globalMessageStrings")).get(message_id))
            if not text:
                raise ValueError(f"Unresolved SARIF message id: {message_id!r}")
        arguments = message.get("arguments")
        # A small file could otherwise ask for gigabytes: one long argument, thousands of times.
        longest = max((len(a) for a in arguments if isinstance(a, str)), default=0) if isinstance(arguments, list) else 0
        if text.count("{") * longest > 200_000:
            raise ValueError("SARIF message is too long")

        def substitute(match: re.Match[str]) -> str:
            token = match.group(0)
            if token in {"{{", "}}"}:
                return token[0]
            # Tools without arguments write `{0}` of the scanned code as it is.
            if "arguments" not in message:
                return token
            if not isinstance(arguments, list):
                raise ValueError("SARIF message arguments must be an array")
            index = int(match.group(1))
            if index >= len(arguments) or not isinstance(arguments[index], str):
                raise ValueError(f"Invalid SARIF message argument: {index}")
            return arguments[index]

        return re.sub(r"\{\{|\}\}|\{([0-9]+)\}", substitute, text)

    @staticmethod
    def _artifact_uri(artifact: dict, bases: dict) -> str | None:
        uri = artifact.get("uri")
        if not isinstance(uri, str) or not uri:
            return None
        seen: set[str] = set()
        relative_uris: list[str] = []
        while not urlsplit(uri).scheme:
            base_id = artifact.get("uriBaseId")
            if base_id is None:
                break
            if not isinstance(base_id, str):
                raise ValueError("SARIF uriBaseId must be a string")
            if base_id in seen:
                raise ValueError(f"Cyclic SARIF URI base: {base_id!r}")
            seen.add(base_id)
            artifact = as_dict(bases.get(base_id))
            base_uri = artifact.get("uri")
            if not artifact or "uri" not in artifact or base_uri is None:
                # A producer may leave base URIs for the consumer to configure.
                uri = f"{base_id}:{uri}"
                if relative_uris:
                    raise ValueError(f"Unresolved chained SARIF URI base: {base_id!r}")
                return uri
            if not isinstance(base_uri, str) or not base_uri:
                raise ValueError(f"Invalid SARIF URI base: {base_id!r}")
            relative_uris.append(uri)
            uri = base_uri
        if re.match(r"^[A-Za-z]:[/\\]", uri):
            uri = path_to_uri(uri) or uri
        for relative_uri in reversed(relative_uris):
            uri = urljoin(uri, relative_uri)
        return uri

    @staticmethod
    def _score(value: object) -> float | None:
        try:
            score = float(str(value))
        except (TypeError, ValueError):
            return None
        return score if 0 <= score <= 10 else None

    @classmethod
    def _severity(cls, score_value: object, level: str) -> str:
        score = cls._score(score_value)
        if score is not None:
            if score >= 9:
                return "Critical"
            if score >= 7:
                return "High"
            if score >= 4:
                return "Medium"
            if score > 0:
                return "Low"
            return "Info"
        return {"error": "High", "warning": "Medium", "note": "Low", "none": "Info"}.get(level, "Medium")


def _suppression(result: dict) -> Triage | None:
    """Set if every SARIF suppression entry is accepted or has no status. A finding with a
    suppression that is under review or rejected stays open."""
    suppressions = result.get("suppressions")
    if not isinstance(suppressions, list) or not suppressions:
        return None
    if not all(isinstance(entry, dict) and entry.get("status") in (None, "accepted") for entry in suppressions):
        return None
    reasons = [text for entry in suppressions
               if isinstance(text := entry.get("justification"), str) and (text := text.strip())]
    if not reasons:
        in_source = any(entry.get("kind") == "inSource" for entry in suppressions)
        reasons = ["Suppressed in the source code." if in_source else "Suppressed in the scan file."]
    return Triage(status="suppressed", reason="; ".join(dict.fromkeys(reasons)))
