"""
rov_validate.py - Route Origin Validation (RFC 6811) for the Northlake Fiber prototype.

Reads roas.csv and announcements.csv (next to this script) and labels every
announcement Valid, Invalid, or NotFound.

  covers:  the ROA prefix contains the route prefix
  matches: the ROA covers the route, the route length <= max_length,
           and the ROA's origin AS equals the route's origin AS

  Valid    - at least one ROA matches
  Invalid  - at least one ROA covers the route, but none match
  NotFound - no ROA covers the route

Exit codes:
  0 - every northlake and customer announcement is Valid
  1 - at least one northlake or customer announcement is not Valid
  2 - an input file is missing or has a bad row
"""

import csv
import ipaddress
import sys
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent
OUR_SOURCES = {"northlake", "customer"}   # routes we would announce ourselves
STATES = ["Valid", "Invalid", "NotFound"]


class DataError(Exception):
    pass


def parse_prefix(text, where):
    try:
        # strict=True rejects things like 198.18.1.5/24 (host bits set)
        return ipaddress.ip_network(text.strip(), strict=True)
    except ValueError as e:
        raise DataError(f"{where}: bad prefix {text!r} ({e})")


def parse_asn(text, where):
    try:
        asn = int(text.strip().upper().removeprefix("AS"))
    except ValueError:
        raise DataError(f"{where}: bad AS number {text!r}")
    if not 0 <= asn <= 4294967295:
        raise DataError(f"{where}: AS number {asn} out of range")
    return asn


def read_rows(filename, columns):
    path = DATA_DIR / filename
    if not path.exists():
        raise DataError(f"{filename} not found in {DATA_DIR}")
    with open(path, newline="") as f:
        reader = csv.DictReader(f)
        missing = set(columns) - set(reader.fieldnames or [])
        if missing:
            raise DataError(f"{filename}: missing column(s) {', '.join(sorted(missing))}")
        # line 1 is the header, so data starts on line 2
        return [(f"{filename} line {n}", row) for n, row in enumerate(reader, start=2)]


def load_roas():
    roas = []
    for where, row in read_rows("roas.csv", ["prefix", "max_length", "origin_as"]):
        prefix = parse_prefix(row["prefix"], where)
        try:
            max_len = int(row["max_length"])
        except ValueError:
            raise DataError(f"{where}: bad max_length {row['max_length']!r}")
        if not prefix.prefixlen <= max_len <= prefix.max_prefixlen:
            raise DataError(f"{where}: max_length {max_len} must be between "
                            f"{prefix.prefixlen} and {prefix.max_prefixlen}")
        roas.append((prefix, max_len, parse_asn(row["origin_as"], where)))
    return roas


def load_announcements():
    routes = []
    for where, row in read_rows("announcements.csv", ["prefix", "origin_as", "source"]):
        prefix = parse_prefix(row["prefix"], where)
        asn = parse_asn(row["origin_as"], where)
        routes.append((where, prefix, asn, row["source"].strip().lower()))
    return routes


def validate(prefix, origin_as, roas):
    """Return (state, list of reasons). Reasons are only filled in for Invalid."""
    covering = [r for r in roas
                if r[0].version == prefix.version and prefix.subnet_of(r[0])]
    if not covering:
        return "NotFound", []

    reasons = []
    for roa_prefix, max_len, roa_as in covering:
        length_ok = prefix.prefixlen <= max_len
        as_ok = roa_as == origin_as
        if length_ok and as_ok:
            return "Valid", []
        problems = []
        if not as_ok:
            problems.append(f"origin AS{origin_as} is not the authorized AS{roa_as}")
        if not length_ok:
            problems.append(f"length {prefix.prefixlen} exceeds max length {max_len}")
        reasons.append(f"covered by {roa_prefix} but {' and '.join(problems)}")
    return "Invalid", reasons


def main():
    try:
        roas = load_roas()
        routes = load_announcements()
    except DataError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2

    counts = {}           # (source, state) -> count
    invalid = []          # (where, prefix, asn, source, reasons)
    our_bad = []          # our own routes that are not Valid
    for where, prefix, asn, source in routes:
        state, reasons = validate(prefix, asn, roas)
        counts[(source, state)] = counts.get((source, state), 0) + 1
        if state == "Invalid":
            invalid.append((where, prefix, asn, source, reasons))
        if source in OUR_SOURCES and state != "Valid":
            our_bad.append((where, prefix, asn, source, state))

    # ---- Summary table ----
    sources = sorted({s for s, _ in counts})
    print(f"Checked {len(routes)} announcements against {len(roas)} ROAs\n")
    header = f"{'source':<10}" + "".join(f"{s:>10}" for s in STATES) + f"{'total':>10}"
    print(header)
    print("-" * len(header))
    for src in sources + ["TOTAL"]:
        row = [sum(v for (s, st), v in counts.items()
                   if st == state and (src == "TOTAL" or s == src)) for state in STATES]
        if src == "TOTAL":
            print("-" * len(header))
        print(f"{src:<10}" + "".join(f"{n:>10}" for n in row) + f"{sum(row):>10}")

    # ---- Invalid details ----
    print(f"\nInvalid routes ({len(invalid)}):")
    for where, prefix, asn, source, reasons in invalid:
        print(f"  {str(prefix):<18} AS{asn:<6} {source:<9} [{where}]")
        for reason in reasons:
            print(f"      - {reason}")

    # ---- Our own routes ----
    if our_bad:
        print(f"\nFAIL: {len(our_bad)} Northlake/customer announcement(s) are not Valid:",
              file=sys.stderr)
        for where, prefix, asn, source, state in our_bad:
            print(f"  {prefix} AS{asn} ({source}) is {state} [{where}]", file=sys.stderr)
        return 1
    print("\nOK: all Northlake and customer announcements are Valid.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
