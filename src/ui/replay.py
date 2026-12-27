"""Load sanitized detector summaries for the dashboard demonstration."""
import ipaddress
import json
import re
from pathlib import Path

from jsonschema import Draft7Validator

from src.agents.orchestrator import ATTACK_CLASS_BY_ENGINE
from src.enforcer.defenses import run_defense
from src.ui.event_normalizer import normalize_alert

_ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DIR = _ROOT / "data" / "replay_fixtures"
_FIXTURE_FILES = {
    "ICMP_REDIRECT_POISON": "icmp_redirect.json",
    "DNS_SPOOF_MITM": "dns_spoof.json",
    "ROGUE_DHCP_MITM": "rogue_dhcp.json",
    "MAC_FLOOD_CAM_OVERFLOW": "mac_flood.json",
    "UDP_FLOOD": "udp_flood.json",
}
REPLAY_CLASSES = frozenset(_FIXTURE_FILES)
_METADATA = {"replay", "source", "incident_id"}
_LAB = ipaddress.IPv4Network("172.28.0.0/24")
_IP_FIELDS = {"claimed_ip", "src_ip", "dst_ip", "claimed_gateway", "trusted_gateway", "trusted_ip", "observed_ip"}
_SCHEMA_PATH = _ROOT / "schemas" / "AegisNetAnomalyAlert-v1.json"


class FixtureNotFoundError(FileNotFoundError):
    """The requested replay fixture file was not found."""


class FixtureSchemaError(ValueError):
    """The replay fixture did not satisfy the alert or replay contract."""


def load_fixture(attack_class: str) -> dict:
    filename = _FIXTURE_FILES.get(attack_class)
    if filename is None:
        raise FixtureSchemaError(f"Unsupported replay class: {attack_class}")
    path = FIXTURE_DIR / filename
    display_path = path.relative_to(_ROOT) if path.is_relative_to(_ROOT) else path
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise FixtureNotFoundError(f"Fixture not found: {display_path.as_posix()}") from exc
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise FixtureSchemaError(f"Invalid fixture JSON in {display_path.as_posix()}: {exc}") from exc
    if not isinstance(payload, dict):
        raise FixtureSchemaError(f"Expected one JSON object in {display_path.as_posix()}")
    return payload


def validate_fixture(alert: dict) -> None:
    """Validate replay metadata and the unmodified sensor schema independently."""
    schema = json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))
    required = set(schema["required"]) | _METADATA
    missing = required - alert.keys()
    if missing:
        raise FixtureSchemaError(f"Missing keys: {', '.join(sorted(missing))}")
    if alert["replay"] is not True or alert["source"] != "fixture":
        raise FixtureSchemaError("Expected replay=true and source=fixture")
    if not isinstance(alert["incident_id"], str) or not re.fullmatch(r"REPLAY-[A-Z0-9-]+", alert["incident_id"]):
        raise FixtureSchemaError("incident_id must use the REPLAY- prefix")

    engine = alert["detection_engine"]
    if not isinstance(engine, str) or ATTACK_CLASS_BY_ENGINE.get(engine) not in REPLAY_CLASSES:
        raise FixtureSchemaError(f"Unsupported fixture detection_engine: {engine}")
    telemetry = {key: value for key, value in alert.items() if key not in _METADATA}
    validator = Draft7Validator(schema, format_checker=Draft7Validator.FORMAT_CHECKER)
    errors = list(validator.iter_errors(telemetry))
    missing_fields = {
        ".".join([*map(str, error.absolute_path), key])
        for error in errors if error.validator == "required"
        for key in error.validator_value if key not in error.instance
    }
    if missing_fields:
        raise FixtureSchemaError(f"Missing keys: {', '.join(sorted(missing_fields))}")
    if errors:
        error = errors[0]
        location = ".".join(map(str, error.absolute_path)) or "alert"
        raise FixtureSchemaError(f"Invalid fixture field {location}: {error.message}")

    for group, fields in telemetry.items():
        if isinstance(fields, dict):
            for key in _IP_FIELDS & fields.keys():
                if ipaddress.IPv4Address(fields[key]) not in _LAB:
                    raise FixtureSchemaError(f"{group}.{key} must be inside {_LAB}")
    host = telemetry.get("dns_state", {}).get("queried_host")
    if host is not None and not re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", host):
        raise FixtureSchemaError("dns_state.queried_host must be a DNS name")


def replay_alert(attack_class: str) -> dict:
    alert = load_fixture(attack_class)
    validate_fixture(alert)
    event = normalize_alert(alert)
    if event["attack_class"] != attack_class:
        raise FixtureSchemaError(f"Expected {attack_class}, got {event['attack_class']}")
    return {**event, **{key: alert[key] for key in _METADATA}}


def preview_replay(event: dict) -> dict:
    """Display the same deterministic mitigation plan used for live observations."""
    decision = run_defense(event["raw_payload"])
    return {
        "status": decision["status"],
        "reason": decision["reason"],
        "target_mac": None,
        "ipsec_proposed": False,
        "dry_run": decision["output"],
        "mitigations": decision["policy"]["mitigations"],
    }
