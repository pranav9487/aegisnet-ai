"""Verify a MAC-scoped HTTP defense using benign GETs in a disposable Docker lab."""
import argparse
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
import sys

from src.memory.network_graph import NetworkGraph
from src.workload import viva_ipsec as viva
from src.workload.ipsec_benchmark import (
    CLIENT_IP, DIRECTIONS, FLOWS, ROOT, SERVER_IP, BenchmarkError, BenchmarkLab,
    disposable_lab, esp_increase,
)

OVERLAY = ROOT / "docker/defense-effectiveness.compose.yml"
TEST_SERVICE = "test-client"
TEST_IP = "172.29.82.66"
TEST_MAC = "02:42:ac:1d:52:66"
RULE_NAME = "aegis-defense-effectiveness"
RULE = [
    "-p", "tcp", "--dport", viva.PORT, "-m", "mac", "--mac-source", TEST_MAC,
    "-m", "comment", "--comment", RULE_NAME, "-j", "DROP",
]


@dataclass(frozen=True)
class Probe:
    status: int
    exit_code: int

    @property
    def ok(self) -> bool:
        return self.status == 200 and self.exit_code == 0

    @property
    def timed_out(self) -> bool:
        return self.status == 0 and self.exit_code == 28

    def label(self) -> str:
        if self.timed_out:
            return "Timed out"
        if self.status:
            return f"HTTP {self.status}" + (f" (curl exit {self.exit_code})" if self.exit_code else "")
        return f"Connection failed (curl exit {self.exit_code})"


def probe(lab: BenchmarkLab, service: str, source: str) -> Probe:
    result = lab._run([
        "exec", "-T", service, "curl", "--disable", "--noproxy", "*",
        "--interface", source, "--silent", "--connect-timeout", "0.75",
        "--max-time", "1", "--output", "/dev/null", "--write-out", "%{http_code}",
        f"http://{SERVER_IP}:{viva.PORT}/",
    ], timeout=5)
    status = result.stdout.strip()
    if len(status) != 3 or not status.isascii() or not status.isdigit():
        raise BenchmarkError(f"The HTTP probe could not run in {service}.")
    return Probe(int(status), result.returncode)


def drop_packets(lab: BenchmarkLab) -> int:
    output = lab.execute(viva.SERVER, ["iptables", "-w", "1", "-nvx", "-L", "INPUT"])
    rows = [row.split() for row in output.splitlines() if f"/* {RULE_NAME} */" in row]
    if len(rows) != 1 or not rows[0][0].isdigit():
        raise BenchmarkError("Could not read the temporary filter's packet counter.")
    return int(rows[0][0])


def measure(lab: BenchmarkLab) -> dict:
    if not NetworkGraph().check_gateway_protection(target_ip=TEST_IP, target_mac=TEST_MAC):
        raise BenchmarkError("The test client matches a protected host.")
    lab.enable()
    baseline_client = probe(lab, viva.CLIENT, CLIENT_IP)
    baseline_test = probe(lab, TEST_SERVICE, TEST_IP)
    if not (baseline_client.ok and baseline_test.ok):
        raise BenchmarkError(f"Both clients must pass the baseline. Protected client: "
                             f"{baseline_client.label()}. Test client: {baseline_test.label()}.")

    lab.execute(viva.SERVER, ["iptables", "-w", "1", "-I", "INPUT", "1", *RULE])
    try:
        hits_before = drop_packets(lab)
        esp_before = lab.counters()
        filtered_client = probe(lab, viva.CLIENT, CLIENT_IP)
        esp_after = lab.counters()
        filtered_test = probe(lab, TEST_SERVICE, TEST_IP) if filtered_client.ok else None
        hits = drop_packets(lab) - hits_before
    finally:
        lab.execute(viva.SERVER, ["iptables", "-w", "1", "-D", "INPUT", *RULE])

    restored_client = probe(lab, viva.CLIENT, CLIENT_IP)
    restored_test = probe(lab, TEST_SERVICE, TEST_IP)
    esp = {}
    for direction, flow in zip(DIRECTIONS, FLOWS):
        delta = esp_increase(flow, esp_before, esp_after)
        esp[direction] = asdict(delta) if delta is not None else None
    checks = {
        "test_traffic_blocked": bool(filtered_test and filtered_test.timed_out and hits > 0),
        "protected_request_succeeded": filtered_client.ok,
        "bidirectional_esp": all(esp.values()),
        "http_restored": restored_client.ok and restored_test.ok,
    }
    return {
        "verified": all(checks.values()),
        "checks": checks,
        "completed_at": datetime.now(timezone.utc).isoformat(),
        "stages": [
            {"phase": phase, "protected_client": protected.label(),
             "test_client": test.label() if test else "Skipped after protected HTTP failure"}
            for phase, protected, test in (
                ("Before filter", baseline_client, baseline_test),
                ("Filter active", filtered_client, filtered_test),
                ("After removal", restored_client, restored_test),
            )
        ],
        "drop_packets": hits,
        "esp": esp,
    }


def run_verification() -> dict:
    """Return measured results after the disposable lab has been removed."""
    with disposable_lab(BenchmarkLab(overlay=OVERLAY)) as lab:
        return measure(lab)


def main() -> int:
    argparse.ArgumentParser(description=__doc__).parse_args()
    try:
        result = run_verification()
    except BenchmarkError as exc:
        print(exc, file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0 if result["verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
