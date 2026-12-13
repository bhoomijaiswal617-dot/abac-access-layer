"""Command line demo of the ABAC data access layer."""
import argparse
import sys

from audit import read_log
from data_layer import SecureDataLayer
from scenarios import SCENARIOS


def str_to_bool(text):
    return text.lower() in ("true", "yes", "1")


def run_demo(layer):
    print(f"{'USER':6} {'ACTION':7} {'TABLE':14} {'ENVIRONMENT':18} {'RESULT':6} REASON")
    unexpected = 0
    for user, table, action, env, expected in SCENARIOS:
        decision, _ = layer.query(user, table, action, env)
        env_text = ", ".join(f"{k}={v}" for k, v in env.items()) or "default"
        result = "ALLOW" if decision.allowed else "DENY"
        note = " (PII masked)" if "mask_pii_columns" in decision.obligations else ""
        print(f"{user:6} {action:7} {table:14} {env_text:18} {result:6} {decision.reason}{note}")
        unexpected += decision.allowed != expected
    print(f"\n{len(SCENARIOS) - unexpected}/{len(SCENARIOS)} scenarios behaved as expected")


def run_query(layer, args):
    env = {"hour": args.hour, "network": args.network, "mfa_verified": args.mfa}
    env = {key: value for key, value in env.items() if value is not None}
    decision, rows = layer.query(args.user, args.table, args.action, env)
    print(f"{'ALLOW' if decision.allowed else 'DENY'}: {decision.reason}")
    if decision.obligations:
        print("obligations:", ", ".join(decision.obligations))
    for row in rows:
        print(row)


def run_audit(last):
    for entry in read_log(last):
        print(f"{entry['timestamp'][:19]} {entry['user']:6} {entry['action']:7} "
              f"{entry['resource']:14} {entry['decision']:5} {entry['reason']}")


def build_parser():
    parser = argparse.ArgumentParser(description="ABAC data access layer demo")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("demo", help="run all sample scenarios")
    query = commands.add_parser("query", help="run a single request")
    query.add_argument("--user", required=True)
    query.add_argument("--table", required=True)
    query.add_argument("--action", default="read", choices=["read", "export"])
    query.add_argument("--hour", type=int, help="simulated hour of day (0-23)")
    query.add_argument("--network", choices=["corporate", "vpn", "public"])
    query.add_argument("--mfa", type=str_to_bool, help="true or false")
    audit = commands.add_parser("audit", help="show recent audit log entries")
    audit.add_argument("--last", type=int, default=10)
    return parser


def main():
    args = build_parser().parse_args()
    try:
        layer = SecureDataLayer()
        if args.command == "demo":
            run_demo(layer)
        elif args.command == "query":
            run_query(layer, args)
        else:
            run_audit(args.last)
    except (ValueError, FileNotFoundError) as error:
        print(f"error: {error}")
        sys.exit(1)


if __name__ == "__main__":
    main()