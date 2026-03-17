from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


DEFAULT_SERVICE_PROBES_PATH = Path("/home/mlnba4090/final/service_identify/nmap-service-probes")
DEFAULT_OS_DB_PATH = Path("/home/mlnba4090/final/service_identify/nmap-os-db")


def _parse_ports(spec: str) -> set[int]:
    result: set[int] = set()
    for part in spec.split(","):
        token = part.strip()
        if not token:
            continue
        if "-" in token:
            left, right = token.split("-", 1)
            if left.isdigit() and right.isdigit():
                start = int(left)
                end = int(right)
                if start > end:
                    start, end = end, start
                result.update(range(start, end + 1))
        elif token.isdigit():
            result.add(int(token))
    return result


def _parse_test_values(spec: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for part in spec.split("%"):
        token = part.strip()
        if not token or "=" not in token:
            continue
        key, value = token.split("=", 1)
        result[key.strip()] = value.strip()
    return result


def _split_test_line(line: str) -> tuple[str, dict[str, str]] | None:
    match = re.match(r"^([A-Z0-9]+)\((.*)\)$", line.strip())
    if not match:
        return None
    return match.group(1), _parse_test_values(match.group(2))


def _parse_hexish_int(value: str) -> int | None:
    text = value.strip().upper()
    if not text:
        return None
    try:
        return int(text, 16)
    except ValueError:
        return None


def _match_expression(subject: str, reference: str) -> bool:
    for clause in reference.split("|"):
        token = clause.strip()
        if token == "":
            if subject == "":
                return True
            continue
        if token.startswith(">"):
            subject_num = _parse_hexish_int(subject)
            ref_num = _parse_hexish_int(token[1:])
            if subject_num is not None and ref_num is not None and subject_num > ref_num:
                return True
            continue
        if token.startswith("<"):
            subject_num = _parse_hexish_int(subject)
            ref_num = _parse_hexish_int(token[1:])
            if subject_num is not None and ref_num is not None and subject_num < ref_num:
                return True
            continue
        if "-" in token:
            left, right = token.split("-", 1)
            subject_num = _parse_hexish_int(subject)
            left_num = _parse_hexish_int(left)
            right_num = _parse_hexish_int(right)
            if subject_num is not None and left_num is not None and right_num is not None and left_num <= subject_num <= right_num:
                return True
            continue
        if subject == token:
            return True
    return False


def _parse_class_fields(raw: str) -> dict[str, str]:
    vendor, family, generation, device_type = [part.strip() for part in (raw.split("|", 3) + ["", "", "", ""])[:4]]
    return {
        "vendor": vendor,
        "os_family": family,
        "generation": generation,
        "device_type": device_type,
    }


def _decode_probe_payload(raw: str) -> bytes:
    out = bytearray()
    idx = 0
    while idx < len(raw):
        ch = raw[idx]
        if ch != "\\":
            out.append(ord(ch))
            idx += 1
            continue
        idx += 1
        if idx >= len(raw):
            out.append(ord("\\"))
            break
        esc = raw[idx]
        if esc == "r":
            out.append(13)
        elif esc == "n":
            out.append(10)
        elif esc == "t":
            out.append(9)
        elif esc == "0":
            digits = "0"
            look = idx + 1
            while look < len(raw) and len(digits) < 3 and raw[look] in "01234567":
                digits += raw[look]
                look += 1
            out.append(int(digits, 8))
            idx = look - 1
        elif esc == "x":
            digits = raw[idx + 1: idx + 3]
            if len(digits) == 2 and all(ch in "0123456789abcdefABCDEF" for ch in digits):
                out.append(int(digits, 16))
                idx += 2
            else:
                out.append(ord("x"))
        else:
            out.append(ord(esc))
        idx += 1
    return bytes(out)


def _decode_match_text(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin1", errors="ignore")


def _parse_delimited(text: str, start: int) -> tuple[str, int]:
    delimiter = text[start]
    idx = start + 1
    buf: list[str] = []
    escaped = False
    while idx < len(text):
        ch = text[idx]
        if not escaped and ch == delimiter:
            return "".join(buf), idx + 1
        if ch == "\\" and not escaped:
            escaped = True
            buf.append(ch)
            idx += 1
            continue
        escaped = False
        buf.append(ch)
        idx += 1
    raise ValueError("unterminated delimited token")


def _decode_quoted(raw: str) -> str:
    return raw.encode("utf-8").decode("unicode_escape")


def _apply_template(template: str, match: re.Match[bytes]) -> str:
    def group_text(index: int) -> str:
        value = match.group(index)
        if value is None:
            return ""
        return _decode_match_text(value)

    def subst_macro(macro: re.Match[str]) -> str:
        index = int(macro.group(1))
        old = _decode_quoted(macro.group(2))
        new = _decode_quoted(macro.group(3))
        return group_text(index).replace(old, new)

    text = re.sub(
        r'\$SUBST\((\d+),"((?:[^"\\]|\\.)*)","((?:[^"\\]|\\.)*)"\)',
        subst_macro,
        template,
    )
    text = re.sub(r"\$(\d+)", lambda m: group_text(int(m.group(1))), text)
    return text.strip()


@dataclass(slots=True)
class NmapMatch:
    service: str
    pattern: re.Pattern[bytes]
    is_soft: bool = False
    product_template: str | None = None
    version_template: str | None = None
    info_template: str | None = None
    hostname_template: str | None = None
    os_template: str | None = None
    device_type_template: str | None = None
    cpe_templates: list[str] = field(default_factory=list)

    def match_response(self, payload: bytes) -> dict[str, Any] | None:
        found = self.pattern.search(payload)
        if not found:
            return None
        return {
            "service": self.service,
            "is_soft": self.is_soft,
            "product": _apply_template(self.product_template, found) if self.product_template else "",
            "version": _apply_template(self.version_template, found) if self.version_template else "",
            "info": _apply_template(self.info_template, found) if self.info_template else "",
            "hostname": _apply_template(self.hostname_template, found) if self.hostname_template else "",
            "os": _apply_template(self.os_template, found) if self.os_template else "",
            "device_type": _apply_template(self.device_type_template, found) if self.device_type_template else "",
            "cpes": [_apply_template(item, found) for item in self.cpe_templates],
        }


@dataclass(slots=True)
class NmapServiceProbe:
    name: str
    protocol: str
    payload: bytes
    rarity: int = 9
    totalwaitms: int = 5000
    ports: set[int] = field(default_factory=set)
    sslports: set[int] = field(default_factory=set)
    fallback: list[str] = field(default_factory=list)
    matches: list[NmapMatch] = field(default_factory=list)

    @property
    def use_tls(self) -> bool:
        return bool(self.sslports)


class NmapServiceProbes:
    def __init__(self, probes: list[NmapServiceProbe]) -> None:
        self.probes = probes
        self.by_name = {probe.name: probe for probe in probes}

    @classmethod
    def load(cls, path: Path | str | None = None) -> "NmapServiceProbes | None":
        probe_path = Path(path or DEFAULT_SERVICE_PROBES_PATH)
        if not probe_path.exists():
            return None
        probes: list[NmapServiceProbe] = []
        current: NmapServiceProbe | None = None
        for raw_line in probe_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("Exclude "):
                continue
            if line.startswith("Probe "):
                current = cls._parse_probe(line)
                if current is not None:
                    probes.append(current)
                continue
            if current is None:
                continue
            if line.startswith("ports "):
                current.ports |= _parse_ports(line[6:])
            elif line.startswith("sslports "):
                current.sslports |= _parse_ports(line[9:])
            elif line.startswith("rarity "):
                current.rarity = int(line[7:])
            elif line.startswith("totalwaitms "):
                current.totalwaitms = int(line[12:])
            elif line.startswith("fallback "):
                current.fallback = [item.strip() for item in line[9:].split(",") if item.strip()]
            elif line.startswith("match ") or line.startswith("softmatch "):
                parsed = cls._parse_match(line)
                if parsed is not None:
                    current.matches.append(parsed)
        return cls(probes)

    @staticmethod
    def _parse_probe(line: str) -> NmapServiceProbe | None:
        match = re.match(r"Probe\s+(TCP|UDP)\s+(\S+)\s+q(.)", line)
        if not match:
            return None
        protocol = match.group(1)
        name = match.group(2)
        payload, _ = _parse_delimited(line, match.end() - 1)
        return NmapServiceProbe(name=name, protocol=protocol, payload=_decode_probe_payload(payload))

    @staticmethod
    def _parse_match(line: str) -> NmapMatch | None:
        is_soft = line.startswith("softmatch ")
        prefix_len = len("softmatch " if is_soft else "match ")
        remainder = line[prefix_len:]
        try:
            service, rest = remainder.split(" ", 1)
        except ValueError:
            return None
        if not rest.startswith("m") or len(rest) < 2:
            return None
        try:
            pattern_raw, next_idx = _parse_delimited(rest, 1)
        except ValueError:
            return None
        flags_raw = ""
        while next_idx < len(rest) and rest[next_idx].isalpha():
            flags_raw += rest[next_idx]
            next_idx += 1
        info = rest[next_idx:].strip()
        version_info = NmapServiceProbes._parse_versioninfo(info)
        flags = 0
        if "i" in flags_raw:
            flags |= re.IGNORECASE
        if "s" in flags_raw:
            flags |= re.DOTALL
        if "m" in flags_raw:
            flags |= re.MULTILINE
        try:
            compiled = re.compile(pattern_raw.encode("latin1", errors="ignore"), flags)
        except re.error:
            return None
        return NmapMatch(
            service=service,
            pattern=compiled,
            is_soft=is_soft,
            product_template=version_info.get("product"),
            version_template=version_info.get("version"),
            info_template=version_info.get("info"),
            hostname_template=version_info.get("hostname"),
            os_template=version_info.get("os"),
            device_type_template=version_info.get("device_type"),
            cpe_templates=version_info.get("cpes", []),
        )

    @staticmethod
    def _parse_versioninfo(text: str) -> dict[str, Any]:
        result: dict[str, Any] = {"cpes": []}
        idx = 0
        while idx < len(text):
            while idx < len(text) and text[idx].isspace():
                idx += 1
            if idx >= len(text):
                break
            if text.startswith("cpe:", idx):
                key = "cpe"
                idx += 4
            else:
                key = text[idx]
                idx += 1
            if idx >= len(text):
                break
            try:
                value, idx = _parse_delimited(text, idx)
            except ValueError:
                break
            if key == "p":
                result["product"] = value
            elif key == "v":
                result["version"] = value
            elif key == "i":
                result["info"] = value
            elif key == "h":
                result["hostname"] = value
            elif key == "o":
                result["os"] = value
            elif key == "d":
                result["device_type"] = value
            elif key == "cpe":
                result["cpes"].append(value)
        return result

    def probes_for_port(self, port: int, *, protocol: str = "TCP", limit: int = 8) -> list[NmapServiceProbe]:
        wanted_protocol = protocol.strip().upper() or "TCP"
        fallback_names = (
            {"NULL", "GenericLines", "GetRequest", "SSLSessionReq"}
            if wanted_protocol == "TCP"
            else {
                "DNSStatusRequest",
                "DNSVersionBindReq",
                "NTPRequest",
                "RPCCheck",
                "Help",
                "SIPOptions",
                "SNMPv1public",
                "SNMPv3GetRequest",
                "LDAPSearchReqUDP",
                "Kerberos",
                "memcached",
                "coap-request",
                "OpenVPN",
                "ipmi-rmcp",
                "QUIC",
            }
        )
        selected = [probe for probe in self.probes if probe.protocol == wanted_protocol and (port in probe.ports or port in probe.sslports)]
        if not selected:
            selected = [probe for probe in self.probes if probe.protocol == wanted_protocol and probe.name in fallback_names]
        selected.sort(
            key=lambda probe: (
                0 if (port in probe.ports or port in probe.sslports) else 1,
                0 if probe.name == "NULL" else 1,
                probe.rarity,
            )
        )
        expanded: list[NmapServiceProbe] = []
        seen: set[str] = set()
        for probe in selected:
            if probe.name in seen:
                continue
            seen.add(probe.name)
            expanded.append(probe)
            for fallback_name in probe.fallback:
                fallback_probe = self.by_name.get(fallback_name)
                if fallback_probe and fallback_probe.protocol == wanted_protocol and fallback_probe.name not in seen:
                    seen.add(fallback_probe.name)
                    expanded.append(fallback_probe)
            if len(expanded) >= limit:
                break
        return expanded[:limit]

    def ports_for_protocol(self, protocol: str = "TCP") -> list[int]:
        wanted_protocol = protocol.strip().upper() or "TCP"
        ports: set[int] = set()
        for probe in self.probes:
            if probe.protocol != wanted_protocol:
                continue
            ports.update(port for port in probe.ports if 1 <= port <= 65535)
            ports.update(port for port in probe.sslports if 1 <= port <= 65535)
        return sorted(ports)

    def match_probe_response(self, probe: NmapServiceProbe, payload: bytes) -> dict[str, Any] | None:
        soft_candidate: dict[str, Any] | None = None
        for source_probe in self._probe_match_chain(probe):
            for matcher in source_probe.matches:
                matched = matcher.match_response(payload)
                if not matched:
                    continue
                if matched["is_soft"] and soft_candidate is None:
                    soft_candidate = matched
                    soft_candidate["probe_name"] = probe.name
                    continue
                if not matched["is_soft"]:
                    matched["probe_name"] = probe.name
                    return matched
        if soft_candidate:
            soft_candidate["probe_name"] = probe.name
        return soft_candidate

    def _probe_match_chain(self, probe: NmapServiceProbe) -> list[NmapServiceProbe]:
        chain = [probe]
        seen = {probe.name}
        queue = list(probe.fallback)
        while queue:
            name = queue.pop(0)
            if name in seen:
                continue
            fallback_probe = self.by_name.get(name)
            if fallback_probe is None:
                continue
            seen.add(name)
            chain.append(fallback_probe)
            queue.extend(fallback_probe.fallback)
        return chain


@dataclass(slots=True)
class NmapOsFingerprint:
    name: str
    classes: list[str] = field(default_factory=list)
    cpes: list[str] = field(default_factory=list)
    tests: dict[str, dict[str, str]] = field(default_factory=dict)


@dataclass(slots=True)
class NmapOsMatch:
    fingerprint: NmapOsFingerprint
    accuracy: float
    match_points: int
    possible_points: int
    classes: list[dict[str, str]] = field(default_factory=list)


class NmapOsDatabase:
    def __init__(self, fingerprints: list[NmapOsFingerprint], match_points: dict[str, dict[str, int]]) -> None:
        self.fingerprints = fingerprints
        self.match_points = match_points

    @classmethod
    def load(cls, path: Path | str | None = None) -> "NmapOsDatabase | None":
        db_path = Path(path or DEFAULT_OS_DB_PATH)
        if not db_path.exists():
            return None
        fingerprints: list[NmapOsFingerprint] = []
        current: NmapOsFingerprint | None = None
        match_points: dict[str, dict[str, int]] = {}
        parsing_match_points = False
        for raw_line in db_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("MatchPoints"):
                parsing_match_points = True
                continue
            if line.startswith("Fingerprint "):
                if current is not None:
                    fingerprints.append(current)
                current = NmapOsFingerprint(name=line[len("Fingerprint "):].strip())
                parsing_match_points = False
                continue
            parsed_test = _split_test_line(line)
            if parsing_match_points and parsed_test is not None:
                category, values = parsed_test
                match_points[category] = {
                    key: int(value)
                    for key, value in values.items()
                    if value.isdigit()
                }
                continue
            if current is None:
                continue
            if line.startswith("Class "):
                current.classes.append(line[len("Class "):].strip())
            elif line.startswith("CPE "):
                current.cpes.append(line[len("CPE "):].strip())
            elif parsed_test is not None:
                category, values = parsed_test
                current.tests[category] = values
        if current is not None:
            fingerprints.append(current)
        return cls(fingerprints, match_points)

    def match_subject(self, subject: dict[str, dict[str, str]], *, limit: int = 5) -> list[NmapOsMatch]:
        matches: list[NmapOsMatch] = []
        for fingerprint in self.fingerprints:
            match_points = 0
            possible_points = 0
            for category, subject_tests in subject.items():
                reference_tests = fingerprint.tests.get(category)
                if not reference_tests:
                    continue
                category_points = self.match_points.get(category, {})
                for test_name, subject_value in subject_tests.items():
                    if test_name not in reference_tests:
                        continue
                    points = category_points.get(test_name, 0)
                    possible_points += points
                    if _match_expression(subject_value, reference_tests[test_name]):
                        match_points += points
            if possible_points <= 0:
                continue
            accuracy = match_points / possible_points
            matches.append(
                NmapOsMatch(
                    fingerprint=fingerprint,
                    accuracy=accuracy,
                    match_points=match_points,
                    possible_points=possible_points,
                    classes=[_parse_class_fields(item) for item in fingerprint.classes],
                )
            )
        matches.sort(
            key=lambda item: (
                item.accuracy,
                item.match_points,
                -math.fabs(len(item.fingerprint.name)),
            ),
            reverse=True,
        )
        return matches[:limit]
