#!/usr/bin/env python3
"""Generate the cross-language normalisation contract.

Two normalisers exist — Python for detection content and evaluation, Go for the
ingest hot path — and two implementations of the same mapping drift silently.
This writes what Python produces for a sample of every source into
`ingester/internal/normalise/testdata/contract.json`, which the Go test suite
reads and asserts against.

Drift then fails a build instead of quietly producing events the rules no longer
match. Regenerate after any parser change:

    python evals/gen_contract.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from alertsmith.events import Source, normalise  # noqa: E402
from alertsmith.logs import generate_logs  # noqa: E402

OUT = (Path(__file__).resolve().parents[1]
       / "ingester" / "internal" / "normalise" / "testdata" / "contract.json")

# Fields whose value is generated per-run or is genuinely implementation-local.
SKIP = {"process.hash.sha256"}


def main() -> int:
    docs = generate_logs(120, seed=20260720)

    # One representative document per source, plus the filtered variants, so the
    # contract covers the fields the rules actually key on.
    chosen: dict[Source, list] = {}
    for d in docs:
        chosen.setdefault(d.source, [])
        if len(chosen[d.source]) < 4:
            chosen[d.source].append(d)

    cases = []
    for source, items in chosen.items():
        for item in items:
            event = normalise(source, item.doc)
            fields = {k: v for k, v in event.fields.items()
                      if k not in SKIP and v is not None and v != ""}
            cases.append({
                "source": source.value,
                "note": item.note,
                "doc": item.doc,
                "fields": fields,
            })

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(cases, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    by_source = {}
    for c in cases:
        by_source[c["source"]] = by_source.get(c["source"], 0) + 1
    print(f"wrote {OUT.relative_to(Path.cwd()) if OUT.is_relative_to(Path.cwd()) else OUT}")
    for source, count in sorted(by_source.items()):
        print(f"  {source:<20} {count} cases")
    print(f"  {'total':<20} {len(cases)} cases, "
          f"{sum(len(c['fields']) for c in cases)} asserted fields")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
