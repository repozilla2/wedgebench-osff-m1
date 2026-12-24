# Trace comparison pilot

Use this optional, local example to check that your parser delivers the expected events after malformed input. It works with observations from your existing parser test harness. It uses only the Python standard library, with no device access, network access or package installation. It was tested on Python 3.15.2; other versions are untested.

## Try it

From this directory:

```sh
python3 -B example.py
python3 -B tracecheck.py fixtures/expect.json fixtures/good.json
python3 -B tracecheck.py fixtures/expect.json fixtures/duplicate.json
python3 -B -m unittest -v
python3 -B adapter_demo.py
```

The example writes invented fixtures in a local `fixtures/` directory. The first comparison returns exit 0 (match). The duplicate comparison intentionally returns exit 1 (mismatch). Exit 2 means evidence is incomplete, unreadable or inconsistent, or the command usage is invalid. The adapter demo covers all 128 nonempty chunk partitions of an eight-byte toy stream. A correct parser matches all partitions, and two deliberate variants (drop B or repeat A in place of B) mismatch all partitions. Expected delivery windows are derived separately for each partition.

## Try your own parser

1. Pick a known stream with a valid frame, malformed input and a second valid frame. Create an expected trace following the schema below. Use opaque, non-sensitive identifiers for frame and error events.
2. Run your parser using your existing test harness, recording the actual events, in sequence. For each event, capture cumulative bytes fed at delivery time. Count each chunk as fed before passing it to the parser. When events are delivered during a feed call, the earliest offset is normally the byte that completes the event and the latest is the end of its chunk. Define delivery windows that reflect your protocol and buffering rules, using a separate expected trace and scenario ID for each chunking.
3. Record whether the run completed and whether your harness detected a crash or stall. Compare the expected and actual traces locally. Try multiple chunk boundaries, resets and malformed inputs.

### Trace fields

Both JSON objects require `schema` (integer 1), `scenario` (a short scenario identifier), `input_sha256` (lowercase hex SHA-256 of the full planned input), `bytes` (length of that input) and `events` (ordered list).

| Expected event | Observed event |
| --- | --- |
| `kind`, `id`, `earliest`, `latest` | `kind`, `id`, `at` |

Offsets are cumulative bytes, inclusive, between zero and `bytes`. Expected lower bounds and actual offsets must be nondecreasing. The observation additionally requires strict boolean flags `complete`, `crash` and `stall`. Set `complete` true only after the intended input and observation window finish. Compute the digest from the input used to drive the harness. If a run stops early, its input identity must still identify the planned stream, and completion must be false.

For Python integration call `compare(expected, observed)` in `tracecheck.py` with two dictionaries. It returns a result dictionary. The CLI accepts JSON files up to 1 MiB and at most 4,096 events per trace. All comparison happens locally. The comparator rejects mismatched input identities and malformed traces. A crash or stall explicitly reported for the same valid scenario is a mismatch, even if the run stopped early.

A match establishes agreement between the supplied traces for this scenario. It does not execute your parser, measure liveness, authenticate the reported digest or establish certification or hardware behavior. The harness must capture the events and implement any timeout itself.

## Share feedback

If you use this in an actual review, onboarding session or regression test, we'd appreciate a short note on [the WedgeBench parser recovery discussion](https://github.com/repozilla2/wedgebench-osff-m1/issues/19). Was the pilot useful, already covered by your checks, or missing something? No source code, payloads, private logs or team details are needed. Even a digest of short or guessable input may disclose information; do not share private traces.

This pilot is part of this repository and follows its Apache-2.0 license.
