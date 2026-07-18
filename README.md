# section69a-blocking-register

**A tamper-evident, hash-chained register for content-blocking requests modelled on the Section 69A / IT (Blocking) Rules 2009 workflow.**

> **Disclaimer:** Educational reference and workflow demonstration only — **NOT legal advice, and not affiliated with any government body.** This tool does not block anything, connects to no real system, and must not be used to make or record actual legal decisions.

## Why this project

During my Young Scholar Traineeship with **MeitY (Nov 2023–Nov 2024)** I worked with the **Section 69A Committee** on content-blocking under the IT (Blocking) Rules, 2009 — log analysis, link blocking, and preparing court/affidavit inputs. A recurring practical need was a defensible, auditable register: who requested a block, on which of the Section 69A(1) grounds, what the review committee decided, and — critically — proof that no entry was quietly altered afterwards. This project reconstructs that workflow as a small, self-contained tool with a **SHA-256 hash-chained audit trail** so any retroactive edit to a past record is mathematically detectable.

## Features

- **Structured register** with the fields the workflow actually uses: request id, requesting agency, target URL/URI, legal-ground category, review-committee status, decision, and dates.
- **Legal-ground categories** mapped to the grounds enumerated in **Section 69A(1)**: sovereignty & integrity, defence, security of the State, friendly relations, public order, and incitement.
- **Tamper-evident hash chain** — every record stores the SHA-256 of the previous record; `verify-chain` detects both broken links and edited content.
- **Exports** to CSV and JSON.
- **Affidavit-input generator** — produces a Markdown worksheet summarising approved requests and an integrity attestation.
- **`--demo`** seeds sample requests, verifies the chain, then simulates tampering and shows it being detected.
- Pure **Python standard library** — no dependencies.

## Tech stack

Python 3 (standard library only: `argparse`, `hashlib`, `json`, `csv`).

## Installation

```bash
git clone https://github.com/arpitgupta369/section69a-blocking-register.git
cd section69a-blocking-register
python --version   # Python 3.8+
# no dependencies to install
```

## Usage

Run the built-in demonstration:

```bash
python register.py --demo
```

Expected output (abridged):

```
====================================================================
  DEMO: Section 69A blocking-request register (educational)
====================================================================

[1] Seeding sample blocking requests...
    + S69A-2026-0001  approved   http://phishing-example-onlinebank.test/login
    + S69A-2026-0002  approved   https://propaganda-mirror.test/feed
    ...
[3] Verifying hash chain (as recorded)...
    Result: INTACT -- no tampering detected
[4] Simulating tampering: an insider edits an APPROVED record's...
    Result: BROKEN -- tamper detected!
      ! seq 0: record altered -- stored hash a1b2c3d4e5f6 != recomputed 9f8e7d6c5b4a
      ! seq 1: prev_hash mismatch (expected 9f8e7d6c5b4a, found a1b2c3d4e5f6)
```

Everyday commands:

```bash
# add a request
python register.py add --agency "CERT-In" \
    --url "http://phishing-example-onlinebank.test/login" \
    --ground public-order --status approved \
    --decision "Blocked; phishing kit confirmed"

# list the register
python register.py list

# verify the tamper-evident chain
python register.py verify-chain

# export
python register.py export --format csv --out register.csv
python register.py export --format json --out register.json

# generate an affidavit-input worksheet
python register.py affidavit --out affidavit-input.md

# see the Section 69A(1) ground categories
python register.py grounds
```

Example `verify-chain` output on an intact register:

```
Chain INTACT: 5 record(s), no tampering detected.
```

## How the hash chain works

Each record's `record_hash` is `SHA-256` over its canonical JSON body, which
includes the `prev_hash` pointing at the previous record's hash. Because every
hash depends on the one before it, editing any earlier record changes its hash,
which breaks the `prev_hash` link of every record that follows — exactly the
property you want for an auditable blocking register.

## Project structure

```
section69a-blocking-register/
├── register.py            # CLI + hash-chain engine (single file, stdlib only)
├── samples/
│   └── register.sample.json   # a pre-built sample register
├── README.md
├── LICENSE
└── .gitignore
```

## Disclaimer

This project is for **educational, defensive, and workflow-demonstration use only**. It is **not legal advice** and is **not affiliated with any government body, ministry, or committee**. The sample data is fictional; all `.test` URLs are non-routable by design. Any real content-blocking action is governed by statute and must be carried out only by the competent authority.

---

Built by **Arpit Gupta** — [LinkedIn](https://linkedin.com/in/arpit-gupta-060b302a7/) · [GitHub](https://github.com/arpitgupta369)
