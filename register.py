#!/usr/bin/env python3
"""
section69a-blocking-register
============================

Educational content-blocking request register modelled on the workflow used under
Section 69A of the Information Technology Act, 2000 read with the Information
Technology (Procedure and Safeguards for Blocking for Access of Information by
Public) Rules, 2009.

The register maintains a TAMPER-EVIDENT, hash-chained audit trail: every record
stores the SHA-256 digest of the previous record, so any retroactive edit to an
earlier entry breaks the chain and is detectable via `verify-chain`.

Disclaimer
----------
Educational reference and workflow demonstration only -- NOT legal advice, and
NOT affiliated with any government body. This tool does not block anything and
does not connect to any real system.

Pure Python standard library. No third-party dependencies.
"""

import argparse
import csv
import hashlib
import io
import json
import os
import sys
from datetime import datetime, timezone

REGISTER_FILE = os.environ.get("S69A_REGISTER", "register.json")

GENESIS_HASH = "0" * 64

# Legal ground categories mirror the grounds enumerated in Section 69A(1).
LEGAL_GROUNDS = {
    "sovereignty": "Sovereignty and integrity of India",
    "defence": "Defence of India",
    "security": "Security of the State",
    "friendly-relations": "Friendly relations with foreign States",
    "public-order": "Public order",
    "incitement": "Preventing incitement to the commission of a cognizable offence",
}

REVIEW_STATUS = ("pending", "approved", "rejected")


# --------------------------------------------------------------------------- #
# Hash-chain primitives
# --------------------------------------------------------------------------- #
def _canonical(record):
    """Return the canonical JSON of a record WITHOUT its own hash field.

    The record hash is computed over every field except ``record_hash`` itself,
    with keys sorted so the serialization is deterministic and reproducible.
    """
    payload = {k: v for k, v in record.items() if k != "record_hash"}
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def compute_hash(record):
    """SHA-256 over the canonical record body (which already includes prev_hash)."""
    return hashlib.sha256(_canonical(record).encode("utf-8")).hexdigest()


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------- #
# Storage
# --------------------------------------------------------------------------- #
def load_register(path=REGISTER_FILE):
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def save_register(records, path=REGISTER_FILE):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(records, fh, indent=2, ensure_ascii=False)


def next_request_id(records):
    n = len(records) + 1
    year = datetime.now(timezone.utc).year
    return "S69A-{}-{:04d}".format(year, n)


# --------------------------------------------------------------------------- #
# Core operations
# --------------------------------------------------------------------------- #
def add_request(records, agency, url, ground, status="pending",
                decision="", request_id=None, dated=None):
    if ground not in LEGAL_GROUNDS:
        raise ValueError(
            "Unknown legal ground '{}'. Choose from: {}".format(
                ground, ", ".join(LEGAL_GROUNDS)))
    if status not in REVIEW_STATUS:
        raise ValueError(
            "Unknown status '{}'. Choose from: {}".format(
                status, ", ".join(REVIEW_STATUS)))

    prev_hash = records[-1]["record_hash"] if records else GENESIS_HASH
    record = {
        "seq": len(records),
        "request_id": request_id or next_request_id(records),
        "requesting_agency": agency,
        "target_uri": url,
        "legal_ground": ground,
        "legal_ground_text": LEGAL_GROUNDS[ground],
        "review_committee_status": status,
        "decision": decision,
        "request_date": dated or now_iso(),
        "recorded_at": now_iso(),
        "prev_hash": prev_hash,
    }
    record["record_hash"] = compute_hash(record)
    records.append(record)
    return record


def verify_chain(records):
    """Return (ok, list_of_problems). Detects both broken links and edits."""
    problems = []
    prev_hash = GENESIS_HASH
    for i, rec in enumerate(records):
        # 1. link integrity: prev_hash must point at the real previous hash
        if rec.get("prev_hash") != prev_hash:
            problems.append(
                "seq {}: prev_hash mismatch (expected {}, found {})".format(
                    i, prev_hash[:12], str(rec.get("prev_hash"))[:12]))
        # 2. content integrity: recomputed hash must equal stored hash
        recomputed = compute_hash(rec)
        if recomputed != rec.get("record_hash"):
            problems.append(
                "seq {}: record altered -- stored hash {} != recomputed {}".format(
                    i, str(rec.get("record_hash"))[:12], recomputed[:12]))
        prev_hash = rec.get("record_hash")
    return (len(problems) == 0, problems)


# --------------------------------------------------------------------------- #
# Exports / reports
# --------------------------------------------------------------------------- #
def to_csv(records):
    if not records:
        return ""
    cols = ["seq", "request_id", "requesting_agency", "target_uri",
            "legal_ground", "legal_ground_text", "review_committee_status",
            "decision", "request_date", "recorded_at", "prev_hash",
            "record_hash"]
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    writer.writeheader()
    for rec in records:
        writer.writerow(rec)
    return buf.getvalue()


def affidavit_markdown(records):
    """Generate an 'affidavit input' summary document in Markdown.

    This is a *worksheet* to help an authorised officer assemble facts before
    drafting a real affidavit. It is not a legal instrument.
    """
    ok, problems = verify_chain(records)
    lines = []
    lines.append("# Affidavit Input Summary")
    lines.append("")
    lines.append("**Educational reference only -- NOT legal advice, and not "
                 "affiliated with any government body.**")
    lines.append("")
    lines.append("_Generated: {}_".format(now_iso()))
    lines.append("")
    lines.append("## Register integrity attestation")
    lines.append("")
    lines.append("- Total records: **{}**".format(len(records)))
    lines.append("- Hash-chain status: **{}**".format(
        "INTACT (no tampering detected)" if ok else "BROKEN -- see anomalies"))
    if records:
        lines.append("- Head record hash: `{}`".format(records[-1]["record_hash"]))
    if not ok:
        lines.append("")
        lines.append("### Chain anomalies detected")
        for p in problems:
            lines.append("- {}".format(p))
    lines.append("")

    approved = [r for r in records if r["review_committee_status"] == "approved"]
    lines.append("## Approved blocking requests ({} of {})".format(
        len(approved), len(records)))
    lines.append("")
    if not approved:
        lines.append("_No approved requests in register._")
    for r in approved:
        lines.append("### {} -- {}".format(r["request_id"], r["requesting_agency"]))
        lines.append("")
        lines.append("- **Target URI:** {}".format(r["target_uri"]))
        lines.append("- **Legal ground [s.69A(1)]:** {}".format(r["legal_ground_text"]))
        lines.append("- **Committee status:** {}".format(r["review_committee_status"]))
        lines.append("- **Decision / remarks:** {}".format(r["decision"] or "-"))
        lines.append("- **Request date:** {}".format(r["request_date"]))
        lines.append("- **Record hash:** `{}`".format(r["record_hash"]))
        lines.append("")

    lines.append("## Statement of facts (worksheet)")
    lines.append("")
    lines.append("1. The Committee constituted under Rule 7 of the IT (Blocking) "
                 "Rules, 2009 examined the request(s) enumerated above.")
    lines.append("2. Each request was examined against the grounds enumerated in "
                 "Section 69A(1) of the IT Act, 2000.")
    lines.append("3. The register is maintained as a hash-chained record; the "
                 "integrity attestation above evidences whether any entry was "
                 "altered after recording.")
    lines.append("")
    lines.append("---")
    lines.append("_This worksheet is a workflow demonstration and must be "
                 "reviewed and rewritten by a competent authority before any "
                 "real use._")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- #
# Pretty printing
# --------------------------------------------------------------------------- #
def print_table(records):
    if not records:
        print("(register is empty)")
        return
    fmt = "{:<3} {:<16} {:<22} {:<34} {:<16} {:<9}"
    print(fmt.format("#", "REQUEST ID", "AGENCY", "TARGET URI",
                     "GROUND", "STATUS"))
    print("-" * 104)
    for r in records:
        print(fmt.format(
            r["seq"],
            r["request_id"][:16],
            r["requesting_agency"][:22],
            r["target_uri"][:34],
            r["legal_ground"][:16],
            r["review_committee_status"][:9],
        ))


# --------------------------------------------------------------------------- #
# Demo
# --------------------------------------------------------------------------- #
SAMPLE_REQUESTS = [
    ("CERT-In", "http://phishing-example-onlinebank.test/login",
     "public-order", "approved", "Blocked; phishing kit confirmed via sandbox."),
    ("Ministry of Home Affairs", "https://propaganda-mirror.test/feed",
     "sovereignty", "approved", "Blocked on MHA reference; content review annexed."),
    ("State Police Cyber Cell", "https://market.test/illegal-listing-9931",
     "incitement", "pending", "Awaiting committee hearing on 2026-07-25."),
    ("MeitY (nodal officer)", "https://leak-mirror.test/defence-docs",
     "defence", "approved", "Blocked; classified-material mirror."),
    ("Grievance Cell", "https://parody-account.test/user/xyz",
     "public-order", "rejected", "Rejected; protected speech, not a valid ground."),
]


def run_demo():
    demo_path = "register.demo.json"
    if os.path.exists(demo_path):
        os.remove(demo_path)
    records = []
    print("=" * 68)
    print("  DEMO: Section 69A blocking-request register (educational)")
    print("=" * 68)
    print()
    print("[1] Seeding sample blocking requests...")
    for agency, url, ground, status, decision in SAMPLE_REQUESTS:
        rec = add_request(records, agency, url, ground, status, decision)
        print("    + {}  {:<9}  {}".format(
            rec["request_id"], status, url))
    save_register(records, demo_path)
    print()

    print("[2] Register contents:")
    print_table(records)
    print()

    print("[3] Verifying hash chain (as recorded)...")
    ok, problems = verify_chain(records)
    print("    Result: {}".format("INTACT -- no tampering detected" if ok
                                   else "BROKEN"))
    print("    Head hash: {}".format(records[-1]["record_hash"]))
    print()

    print("[4] Simulating tampering: an insider edits an APPROVED record's")
    print("    decision from 'Blocked' to 'Unblocked' directly in storage...")
    tampered = json.loads(json.dumps(records))  # deep copy
    tampered[0]["decision"] = "Unblocked -- (silently altered)"
    ok2, problems2 = verify_chain(tampered)
    print("    Re-verifying chain after tamper...")
    print("    Result: {}".format("INTACT" if ok2 else "BROKEN -- tamper detected!"))
    for p in problems2:
        print("      ! {}".format(p))
    print()

    print("[5] Affidavit-input worksheet (first lines):")
    md = affidavit_markdown(records)
    for line in md.splitlines()[:14]:
        print("    " + line)
    print("    ...")
    print()
    print("Demo register written to: {}".format(demo_path))
    print("Try:  python register.py --register {} verify-chain".format(demo_path))
    return 0


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def build_parser():
    p = argparse.ArgumentParser(
        description="Educational Section 69A content-blocking request register "
                    "with a tamper-evident hash-chained audit trail. "
                    "NOT legal advice; not affiliated with any government body.")
    p.add_argument("--register", default=REGISTER_FILE,
                   help="path to register JSON (default: %(default)s)")
    p.add_argument("--demo", action="store_true",
                   help="run a self-contained demonstration and exit")
    sub = p.add_subparsers(dest="cmd")

    a = sub.add_parser("add", help="add a blocking request")
    a.add_argument("--agency", required=True)
    a.add_argument("--url", required=True, help="target URL/URI")
    a.add_argument("--ground", required=True, choices=sorted(LEGAL_GROUNDS))
    a.add_argument("--status", default="pending", choices=REVIEW_STATUS)
    a.add_argument("--decision", default="")

    sub.add_parser("list", help="list all requests")
    sub.add_parser("verify-chain", help="verify the tamper-evident hash chain")

    e = sub.add_parser("export", help="export the register")
    e.add_argument("--format", choices=("csv", "json"), default="csv")
    e.add_argument("--out", help="output file (default: stdout)")

    af = sub.add_parser("affidavit", help="generate affidavit-input Markdown")
    af.add_argument("--out", help="output file (default: stdout)")

    g = sub.add_parser("grounds", help="list legal ground categories")
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.demo:
        return run_demo()

    if not args.cmd:
        parser.print_help()
        return 0

    path = args.register

    if args.cmd == "grounds":
        for k, v in LEGAL_GROUNDS.items():
            print("{:<20} {}".format(k, v))
        return 0

    records = load_register(path)

    if args.cmd == "add":
        rec = add_request(records, args.agency, args.url, args.ground,
                          args.status, args.decision)
        save_register(records, path)
        print("Added {} ({})".format(rec["request_id"], rec["review_committee_status"]))
        print("Record hash: {}".format(rec["record_hash"]))
        return 0

    if args.cmd == "list":
        print_table(records)
        return 0

    if args.cmd == "verify-chain":
        ok, problems = verify_chain(records)
        if ok:
            print("Chain INTACT: {} record(s), no tampering detected.".format(
                len(records)))
            return 0
        print("Chain BROKEN: {} anomaly/anomalies detected.".format(len(problems)))
        for pnote in problems:
            print("  ! {}".format(pnote))
        return 1

    if args.cmd == "export":
        data = to_csv(records) if args.format == "csv" else json.dumps(
            records, indent=2, ensure_ascii=False)
        if args.out:
            with open(args.out, "w", encoding="utf-8", newline="") as fh:
                fh.write(data)
            print("Wrote {} ({} records) to {}".format(
                args.format.upper(), len(records), args.out))
        else:
            sys.stdout.write(data)
        return 0

    if args.cmd == "affidavit":
        md = affidavit_markdown(records)
        if args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(md)
            print("Wrote affidavit-input worksheet to {}".format(args.out))
        else:
            sys.stdout.write(md)
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
