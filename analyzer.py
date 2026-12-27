import argparse
import json
import re
from collections import Counter
from pathlib import Path

FAILED_PATTERNS = [
    re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"),
    re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"),
]


def analyze_log(log_path: Path, threshold: int) -> dict:
    ip_counts = Counter()
    user_counts = Counter()
    total_failed = 0

    with log_path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            for pattern in FAILED_PATTERNS:
                match = pattern.search(line)
                if match:
                    total_failed += 1
                    ip_counts[match.group("ip")] += 1
                    user_counts[match.group("user")] += 1
                    break

    alerts = [
        {"ip": ip, "attempts": count}
        for ip, count in ip_counts.most_common()
        if count >= threshold
    ]

    return {
        "source_file": str(log_path),
        "total_failed_attempts": total_failed,
        "unique_ips": len(ip_counts),
        "threshold": threshold,
        "alerts": alerts,
        "top_targeted_users": user_counts.most_common(5),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze SSH brute-force attempts from auth.log")
    parser.add_argument("log_file", type=Path, help="Path to auth.log file")
    parser.add_argument("--threshold", type=int, default=5, help="Failed attempts threshold for alert")
    parser.add_argument("--json-out", type=Path, help="Optional path to save JSON report")
    args = parser.parse_args()

    report = analyze_log(args.log_file, args.threshold)

    print(f"File: {report['source_file']}")
    print(f"Total failed attempts: {report['total_failed_attempts']}")
    print(f"Unique attacker IPs: {report['unique_ips']}")
    print(f"Alerts (threshold >= {report['threshold']}):")
    for alert in report["alerts"]:
        print(f"  - {alert['ip']}: {alert['attempts']} attempts")

    if args.json_out:
        args.json_out.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"JSON report saved to {args.json_out}")


if __name__ == "__main__":
    main()
