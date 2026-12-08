"""Query the lab DNS service from victim-client."""

import argparse
import os

import dns.exception
import dns.resolver


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, help="DNS name to resolve")
    args = parser.parse_args()

    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = [os.environ.get("SERVER_HOST", "172.28.0.20")]
    try:
        answer = resolver.resolve(args.host, "A", search=False, lifetime=2.0)
    except (dns.exception.DNSException, OSError) as exc:
        parser.exit(1, f"DNS lookup failed for {args.host}: {exc}\n")
    for record in answer:
        print(f"{args.host} -> {record.address}")


if __name__ == "__main__":
    main()
