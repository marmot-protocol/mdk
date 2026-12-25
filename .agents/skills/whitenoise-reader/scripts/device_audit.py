#!/usr/bin/env python3
"""Read the audit files that a White Noise app exported.

usage: device_audit.py overview PATH...
       device_audit.py builds PATH...
       device_audit.py groups [filters] PATH...
       device_audit.py sessions [filters] [--longer SECONDS] PATH...
       device_audit.py rows [filters] [--limit N] [--json] PATH...
       device_audit.py refs NPUB | HEX | RELAY-URL...

overview  one block per account on a device: what the files cover, which builds, what is missing, problems
builds    a table per account: how many rows of each kind every build wrote, and how many per minute of
          its sessions
groups    one line per group and account: epochs, state and size, and whether another device of the same
          person has no row about the group; rows of a start do not count as activity
sessions  one line per recorder session: when, how long, the longest time without a row, the busiest kinds
rows      the rows themselves in the order of their time, short and at most 200; with --json complete and
          all of them, for jq; --limit sets another number, 0 means all
refs      the references under which an account, a group, an event or a relay appears in the files

filters   --account, --session, --group    the beginning of the reference; --group also takes an MLS group ID
          --kind 'welcome_*,ingest_outcome'
          --from, --until                  2026-12-04T07:30, UTC unless it ends in an offset like +01:00
          sessions shows a session whole if one of its rows matches

PATH is an archive, a folder or a single file, whatever its name, together at most 1 GiB. Archives are read
in place, nothing is unpacked. A row that several files hold counts once. If they disagree about it, every
version counts, and a note names the row. Times are UTC, by the clock of the device.
"start-up rows" are what every start writes about each group (reasons "opened" and "hydrate_...").
Exits 1 if there is no audit row, or if a file cannot be read.
"""

from __future__ import annotations

import argparse
import hashlib
import heapq
import io
import json
import re
import signal
import sys
import zipfile
import zlib
from collections import Counter, defaultdict
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from functools import lru_cache
from itertools import islice
from pathlib import Path

SCHEMA = "marmot-forensics-audit/v5"
REF = "marmot-audit-ref/v5"
REFERENCE = re.compile(r"[0-9a-f]{32,}")
PROBLEM = re.compile(r"_(error|failure|failed|loss|not_started|paused|quarantined|refused|rolled_back|withdrawn)$")
BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
LONGEST_LINE = 1 << 20  # MDK writes rows of up to 64 KiB
MOST_BYTES = 1 << 30  # a device keeps 256 MiB per account, unless its user chose otherwise
MOST_CELLS = 10_000  # nobody reads a larger table
YEAR_10000 = 253_402_300_800_000  # Python knows no later time


def lines(path: Path):
    """Each line with the name of its file. The files that macOS adds to an archive are left out."""
    if path.is_dir():
        for child in sorted(child for child in path.rglob("*") if child.is_file()):
            yield from lines(child)
    elif path.name.startswith("._"):
        return
    elif zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            for member in archive.infolist():
                name = member.filename.rsplit("/", 1)[-1]
                if name and not name.startswith("._"):
                    with io.BufferedReader(archive.open(member)) as file:
                        yield from pieces(name, file)
    else:
        with path.open("rb") as file:
            yield from pieces(path.name, file)


def pieces(name: str, file: io.BufferedReader):
    """A line that is far too long for a row comes in pieces, so that it cannot fill the memory."""
    while line := file.readline(LONGEST_LINE):
        yield name, line


def audit_row(line: bytes) -> dict | None:
    try:
        row = json.loads(line)
        if row["schema_version"] != SCHEMA:
            return None
        row["seq"], row["wall_time_ms"] = int(row["seq"]), int(row["wall_time_ms"])
        group = row["group_ref"]
        texts = row["source_ref"], row["session_id"], row["event"]["type"], "" if group is None else group
    except (ValueError, TypeError, KeyError, RecursionError, OverflowError):
        return None
    return row if all(isinstance(text, str) for text in texts) and 0 <= row["wall_time_ms"] < YEAR_10000 else None


def inside(value, *path):
    """What stands there in a row, or None. A row may lack it, and a damaged one may have anything anywhere."""
    try:
        for step in path:
            value = value[step]
    except (KeyError, IndexError, TypeError):
        return None
    return value


def name_of(row: dict) -> str:
    return f"{row['source_ref'][:8]} {row['session_id'][:8]}:{row['seq']}"


class Files:
    """The audit rows of all files, each version of a row once, and a count of everything else."""

    def __init__(self, paths: list[Path]) -> None:
        self.paths = paths
        self.rows = self.twice = 0
        self.read: dict[Path, int] = {}
        self.others: Counter = Counter()
        self.disputed: dict[str, None] = {}

    def __iter__(self):
        seen: dict[tuple[str, str], set[int]] = defaultdict(set)
        versions: set[int] = set()
        size = 0
        for path in self.paths:
            self.read.setdefault(path, 0)
            for name, line in lines(path):
                size += len(line)
                if size > MOST_BYTES:
                    raise OSError("there is more than 1 GiB in these files, so name only those that you need")
                if not line.strip():
                    continue
                row = audit_row(line)
                if row is None:
                    self.others[name] += 1
                    continue
                version = hash(json.dumps(row, sort_keys=True))
                if version in versions:
                    self.twice += 1
                    continue
                versions.add(version)
                numbers = seen[row["source_ref"], row["session_id"]]
                if row["seq"] in numbers:
                    self.disputed[name_of(row)] = None
                numbers.add(row["seq"])
                self.rows += 1
                self.read[path] += 1
                yield row

    def report(self) -> None:
        if self.twice:
            print(f"{self.twice} rows are in more than one file and count once", file=sys.stderr)
        if disputed := list(self.disputed):
            more = f" and {len(disputed) - 8} more" if len(disputed) > 8 else ""
            print(f"files disagree about a row, every version counts: {', '.join(disputed[:8])}{more}", file=sys.stderr)
        if self.others:
            names = [f"{name} ({count} lines)" for name, count in self.others.most_common(8)]
            more = f" and {len(self.others) - 8} more files" if len(self.others) > 8 else ""
            print(f"not {SCHEMA} rows: {', '.join(names)}{more}", file=sys.stderr)


def of_a_start(event: dict) -> bool:
    """Every start of the app writes such rows about each group. They are no activity."""
    reason = str(event.get("reason"))
    return reason == "opened" or reason.startswith("hydrate_")


def problem(event: dict) -> str | None:
    kind, state = event["type"], event.get("new_state")
    if state == "unrecoverable":
        return f"{kind}: {state}"
    if not PROBLEM.search(kind):
        return None
    refusal = inside(event, "refusals", 0, "refusal_category")
    return f"{kind}: {event.get('reason') or event.get('error_kind') or refusal or 'no reason given'}"


class Session:
    """What one opening of the recorder wrote: one account, one run of the app or of its extension."""

    def __init__(self) -> None:
        self.rows: list[tuple[int, int]] = []
        self.kinds: Counter = Counter()
        self.source = None
        self.stopped = False

    def add(self, row: dict) -> None:
        event = row["event"]
        kind = event["type"]
        self.rows.append((row["seq"], row["wall_time_ms"]))
        self.kinds["start-up rows" if of_a_start(event) else kind] += 1
        self.stopped |= kind == "recording_session_stopped"
        if kind == "source_context":
            self.source = event.get("source")

    def finish(self) -> None:
        self.rows.sort()
        numbers, times = zip(*self.rows)
        self.start, self.end = min(times), max(times)
        self.seconds = (self.end - self.start) / 1000
        self.pause, self.pause_start = max((after - before, before) for before, after in zip(times, times[1:] or times))
        self.build = str(inside(self.source, "app_version") or "unknown build")[:64]  # MDK allows no more either
        self.holes = [(a + 1, b - 1) for a, b in zip((0,) + numbers, numbers) if b > a + 1]

    def remarks(self) -> list[str]:
        middle = [f"{a}-{b}" for a, b in self.holes if a > 1]
        found = ["its beginning is not in the files"] if len(middle) < len(self.holes) else []
        if middle:
            found.append(f"rows {', '.join(middle[:5])}{' and more' if len(middle) > 5 else ''} are missing")
        return found if self.stopped else [*found, "no stop row"]


def collect(rows) -> dict[tuple[str, str], Session]:
    sessions: dict[tuple[str, str], Session] = defaultdict(Session)
    for row in rows:
        sessions[row["source_ref"], row["session_id"]].add(row)
    for session in sessions.values():
        session.finish()
    return dict(sorted(sessions.items(), key=lambda item: (item[0][0], item[1].start)))


def clock(milliseconds: int, form: str = "%m-%d %H:%M:%S") -> str:
    return datetime.fromtimestamp(milliseconds / 1000, timezone.utc).strftime(form)


def length(seconds: float) -> str:
    if seconds < 100:
        return f"{seconds:.1f}s"
    minutes, rest = divmod(round(seconds), 60)
    return f"{minutes}m{rest:02}s" if minutes < 100 else f"{seconds / 3600:.1f}h"


def most(kinds: Counter, count: int | None = None) -> str:
    return ", ".join(f"{kind} {number}" for kind, number in kinds.most_common(count))


def total(counters) -> Counter:
    whole: Counter = Counter()
    for counter in counters:
        whole.update(counter)
    return whole


def by_person(person: dict[str, str]) -> dict[str, list[str]]:
    """The accounts of each person: the same Nostr account on several devices."""
    accounts = defaultdict(list)
    for source, who in person.items():
        accounts[who].append(source)
    return accounts


def named(accounts, count: int, form: str, rest: str) -> str:
    """The first five of these accounts, and how many of the `count` are left."""
    return "".join(form.format(account[:8]) for account in islice(accounts, 5)) + (rest.format(count - 5) if count > 5 else "")


def overview(files: Files) -> None:
    groups: dict[str, set[str]] = defaultdict(set)
    failures: dict[str, Counter] = defaultdict(Counter)
    problems: dict[str, Counter] = defaultdict(Counter)
    latest: dict[tuple[str, str], int] = defaultdict(int)

    def noted():
        for row in files:
            source, event = row["source_ref"], row["event"]
            if row["group_ref"]:
                groups[source].add(row["group_ref"])
            if found := problem(event):
                problems[source][found] += 1
                latest[source, found] = max(latest[source, found], row["wall_time_ms"])
            if event["type"] == "recorder_health":
                for name in ("write_failures", "flush_failures", "serialization_failures"):
                    count = event.get(name)
                    failures[source][name] = max(failures[source][name], count if isinstance(count, int) else 0)
            yield row

    accounts: dict[str, dict[str, Session]] = defaultdict(dict)
    for (source, name), session in collect(noted()).items():
        accounts[source][name] = session
    abouts = {
        source: next((run.source for run in reversed(list(own.values())) if run.source), None)
        for source, own in accounts.items()
    }
    person = {source: str(inside(about, "local_member_ref") or source) for source, about in abouts.items()}
    people = by_person(person)
    for source, own in accounts.items():
        runs, about = list(own.values()), abouts[source]
        kinds = total(run.kinds for run in runs)
        devices = people[person[source]]
        others = (device for device in devices if device != source)
        same = named(others, len(devices) - 1, ", the same person as {}", " and {} more")
        print(f"account {source}  local_member_ref {inside(about, 'local_member_ref') or 'unknown'}{same}")
        print(f"  device    {inside(about, 'platform') or 'unknown'} {inside(about, 'hardware_model') or ''}".rstrip())
        start, end = (clock(when, "%Y-%m-%d %H:%M:%S") for when in (runs[0].start, max(run.end for run in runs)))
        print(f"  covers    {start} to {end} UTC, {sum(kinds.values())} rows")
        of_build = defaultdict(list)
        for run in runs:
            of_build[run.build].append(run)
        for build, its in of_build.items():
            period = f"{clock(its[0].start)} to {clock(max(run.end for run in its))}"
            print(f"  build     {build}: {period}, sessions {len(its)}, {length(sum(run.seconds for run in its))} in all")
        brief, middle = sum(run.seconds < 30 for run in runs), sum(30 <= run.seconds < 300 for run in runs)
        print(f"  sessions  {brief} under 30 s, {middle} under 5 min, {len(runs) - brief - middle} longer")
        print(f"  groups    {len(groups[source])} appear in rows")
        runs[-1].stopped = True  # it was still running when the export was made
        gaps = [(name, run) for name, run in own.items() if run.remarks()]
        for name, run in gaps[:10]:
            print(f"  look at   session {name[:8]} from {clock(run.start)}: {'; '.join(run.remarks())}")
        if len(gaps) > 10:
            print(f"  look at   {len(gaps) - 10} more sessions like these")
        if any(failures[source].values()):
            print(f"  recorder  {most(+failures[source])}: rows are missing")
        if problems[source]:
            each = (
                f"{found} {count} (last {clock(latest[source, found])})"
                for found, count in problems[source].most_common()
            )
            print(f"  problems  {', '.join(each)}")
        print(f"  kinds     {most(kinds)}\n")
    print("rows from")
    for path, count in files.read.items():
        print(f"  {count:>7}  {path}")


def matches(row: dict, args: argparse.Namespace) -> bool:
    return (
        row["source_ref"].startswith(args.account)
        and row["session_id"].startswith(args.session)
        and (row["group_ref"] or "").startswith(args.group)
        and any(fnmatchcase(row["event"]["type"], kind.strip()) for kind in args.kind.split(","))
        and args.since <= row["wall_time_ms"] < args.until
    )


def builds(files: Files) -> None:
    accounts: dict[str, dict[str, list[Session]]] = defaultdict(lambda: defaultdict(list))
    for (source, _), session in collect(files).items():
        accounts[source][session.build].append(session)
    for source, own in accounts.items():
        minutes = [sum(run.seconds for run in runs) / 60 for runs in own.values()]
        kinds = [total(run.kinds for run in runs) for runs in own.values()]
        whole = total(kinds)

        def line(name: str, cells) -> None:
            print(f"  {name:<30}", *(f"{cell:>{max(16, len(build))}}" for cell, build in zip(cells, own)))

        print(f"account {source}")
        if len(own) * len(whole) > MOST_CELLS:
            print(f"  {len(own)} builds and {len(whole)} kinds are too many for a table, so name fewer files\n")
            continue
        line("rows (per minute)", own)
        line("sessions", map(len, own.values()))
        line("minutes in sessions", (f"{time:.1f}" for time in minutes))
        for kind, _ in whole.most_common():
            rates = (f" ({its[kind] / time:.1f})" if time else "" for its, time in zip(kinds, minutes))
            line(kind, (f"{its[kind]}{rate}" for its, rate in zip(kinds, rates)))
        print()


def state_of_group(event: dict) -> dict:
    """What a row says about its group. group_context counts devices, group_baseline counts accounts."""
    kind = event["type"]
    if kind == "group_context":
        return {
            "epoch": inside(event, "context", "epoch"),
            "devices": inside(event, "context", "member_count"),
            "admins": inside(event, "context", "admin_count"),
            "required components": inside(event, "context", "required_app_component_count"),
        }
    if kind == "group_baseline":
        return {"epoch": event.get("epoch"), "accounts": event.get("member_count")}
    if kind == "epoch_state_changed":
        state = "removed" if event.get("reason") == "hydrate_removed_group" else event.get("new_state")
        return {"epoch": event.get("epoch"), "state": None if state == "seeded" else state}
    if kind in ("group_state_changed", "welcome_join_finished"):
        return {"epoch": event.get("epoch")}
    return {"epoch": event.get("to_epoch")} if kind in ("epoch_confirmed", "human_action") else {}


def list_groups(files: Files, args: argparse.Namespace) -> bool:
    person: dict[str, str] = {}
    known: dict[str, set[str]] = defaultdict(set)
    said: dict[tuple[str, str], list[tuple]] = defaultdict(list)
    for row in files:
        source, group, event = row["source_ref"], row["group_ref"], row["event"]
        person.setdefault(source, source)
        if event["type"] == "source_context":
            person[source] = str(inside(event, "source", "local_member_ref") or source)
        if group:
            known[group].add(source)
            if matches(row, args):
                said[group, source].append((row["wall_time_ms"], row["seq"], of_a_start(event), state_of_group(event)))
    people = by_person(person)
    knowing = Counter((group, person[source]) for group, sources in known.items() for source in sources)

    @lru_cache(None)
    def lacking(group: str, who: str) -> str:
        """The devices of this person that have no row about the group."""
        others = (device for device in people[who] if device not in known[group])
        count = len(people[who]) - knowing[group, who]
        return named(others, count, "  [{}, the same person, has no row about it]", "  [and {} more]")

    for (group, source), found in sorted(said.items()):
        found.sort(key=lambda one: one[:2])
        latest: dict = dict.fromkeys(("devices", "accounts", "admins", "required components"))
        epochs = []
        for *_, state in found:
            latest.update({name: value for name, value in state.items() if value is not None})
            epochs.append(latest.get("epoch"))
        first, last = next((epoch for epoch in epochs if epoch is not None), "unknown"), latest.pop("epoch", "unknown")
        epoch, state = last if str(first) == str(last) else f"{first} to {last}", latest.pop("state", "not opened")
        size = "".join(f", {value} {name}" for name, value in latest.items() if value is not None)
        active = sum(not start for _, _, start, _ in found)
        print(
            f"{group[:8]} {source[:8]}  epoch {epoch}, {state}{size}, {active} rows, last {clock(found[-1][0])}"
            + lacking(group, person[source])
        )
    return bool(said)


def list_sessions(files: Files, args: argparse.Namespace) -> bool:
    chosen = set()

    def noted():
        for row in files:
            if matches(row, args):
                chosen.add((row["source_ref"], row["session_id"]))
            yield row

    sessions = {key: run for key, run in collect(noted()).items() if key in chosen and run.seconds >= args.longer}
    for (source, name), run in sessions.items():
        print(
            f"{source[:8]} {name[:8]}  {clock(run.start)}  {length(run.seconds):>6}"
            f"  longest pause {length(run.pause / 1000):>6} from {clock(run.pause_start, '%H:%M:%S')}"
            f"  {len(run.rows):>6} rows  {run.build}  {most(run.kinds, 4)}"
            + "".join(f"  [{remark}]" for remark in run.remarks())
        )
    return bool(sessions)


def short(value) -> str:
    if isinstance(value, dict):
        return "{" + " ".join(f"{key}={short(child)}" for key, child in value.items() if child is not None) + "}"
    if isinstance(value, list):
        return "[" + ", ".join(map(short, value)) + "]" if len(value) <= 4 else f"[{len(value)} entries]"
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, str) and REFERENCE.fullmatch(value):
        # Some references only count up from zero within a session.
        return value.lstrip("0") or "0" if value.startswith("0" * 16) else value[:8]
    return str(value)


def list_rows(files: Files, args: argparse.Namespace) -> bool:
    matching = 0

    def chosen():
        nonlocal matching
        for row in files:
            if matches(row, args):
                matching += 1
                yield row

    def place(row: dict) -> tuple:
        return row["wall_time_ms"], row["source_ref"], row["session_id"], row["seq"]

    limit = args.limit if args.limit is not None else 0 if args.json else 200
    for row in heapq.nsmallest(limit, chosen(), place) if limit > 0 else sorted(chosen(), key=place):
        if args.json:
            as_written = {name: str(row[name]) for name in ("seq", "wall_time_ms")}
            print(json.dumps({**row, **as_written}, separators=(",", ":")))
            continue
        event = dict(row["event"])
        kind, context = event.pop("type"), event.pop("record_context", None)
        if inside(context, "human_action", "origin") not in (None, "system"):
            event.setdefault("action", inside(context, "human_action", "action"))
        event["operation_ref"] = inside(context, "operation_ref") or event.get("operation_ref")
        when = f"{clock(row['wall_time_ms'])}.{row['wall_time_ms'] % 1000:03}"
        print(f"{when} {name_of(row)} group {(row['group_ref'] or '-')[:8]} {kind} {short(event)[1:-1]}".rstrip())
    if 0 < limit < matching:
        print(f"{matching - limit} more rows match: narrow the filters, or use --limit 0", file=sys.stderr)
    return bool(matching)


def npub(text: str) -> bytes:
    values = [BECH32.find(letter) for letter in text.lower()[5:]]
    check = 1
    for value in [ord(c) >> 5 for c in "npub"] + [0] + [ord(c) & 31 for c in "npub"] + values:
        top, check = check >> 25, (check & 0x1FFFFFF) << 5 ^ value
        for bit, factor in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            check ^= factor if top >> bit & 1 else 0
    if -1 in values or len(values) != 58 or check != 1:
        raise ValueError("not a valid npub, a character is wrong or missing")
    number = 0
    for value in values[:52]:
        number = number << 5 | value
    return (number >> 4).to_bytes(32, "big")


def reference(domain: str, kind: str, data: bytes) -> str:
    head = domain.encode() + b"\0" + kind.encode() + b"\0" + len(data).to_bytes(4, "big")
    return hashlib.sha256(head + data).hexdigest()


def references(value: str) -> list[tuple[str, str]]:
    """What stands in the files for this value, and in which fields."""
    diagnostic = "marmot-audit-operational-ref/v5"
    if value.isascii() and (relay := re.fullmatch(r"(wss?)://([^/?#\s]+)(\S*)", value)):
        scheme, host, path = relay.groups()
        address = f"{scheme}://{re.sub(':443$' if scheme == 'wss' else ':80$', '', host.lower())}"
        # MDK defines the address with the slash, but its rows also have it without, as the app wrote it.
        spellings = [address + "/", address] if path in ("", "/") else [address + "/" * (path[0] != "/") + path]
        return [(reference(REF, "endpoint", text.encode()), f"endpoint_ref of {text}") for text in spellings]
    is_npub = value.lower().startswith("npub1")
    if not is_npub and not re.fullmatch("(?:[0-9a-fA-F]{2})+", value):
        raise ValueError("not an npub, a hex ID or a relay URL")
    data = npub(value) if is_npub else bytes.fromhex(value)
    text = data.hex().encode()
    member = hashlib.sha256(b"marmot-audit-member-ref/v1" + data).hexdigest()[:32]
    group = [(reference(REF, "group", data), "group_ref of this MLS group ID")]
    event = [
        (
            reference(REF, "engine_message", data),
            "message_ref, commit_ref, origin_commit_ref, basis_commit_ref, invalidated_message_ref of this event",
        ),
        (reference(REF, "nostr_event", data), "outer_event_ref, key_package_event_ref of this event"),
        (reference(diagnostic, "nostr_event_id", text), "nostr_event_diagnostic_ref of this event"),
        (reference(diagnostic, "gift_wrap_event_id", text), "gift_wrap_event_diagnostic_ref of this event"),
        (reference(diagnostic, "transport_group_id", text), "transport_group_ref of this Nostr group ID"),
    ]
    account = [
        (member, "local_member_ref, actor_member_ref, subject_member_ref, sender_ref of this account"),
        (reference(REF, "member", data), "member_ref, recipient_ref of this account"),
    ]
    if is_npub:
        return account
    return [*group, *event, *account] if len(data) == 32 else group


def group_refs(text: str) -> tuple[str, ...]:
    """The beginning of a group_ref, or an MLS group ID, which has at least 16 bytes."""
    whole = re.fullmatch("(?:[0-9a-f]{2}){16,}", text.lower())
    return (text.lower(), *([reference(REF, "group", bytes.fromhex(text))] if whole else []))


def moment(text: str) -> int:
    when = datetime.fromisoformat(re.sub("[zZ]$", "+00:00", text))
    return int((when if when.tzinfo else when.replace(tzinfo=timezone.utc)).timestamp() * 1000)


def main() -> int:
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)  # a reader like `head` may stop early
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    for name in ("overview", "builds", "groups", "sessions", "rows"):
        command = commands.add_parser(name, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
        command.add_argument("paths", nargs="+", type=Path, metavar="PATH")
        if name in ("overview", "builds"):
            continue
        for option in ("--account", "--session"):
            command.add_argument(option, default="", type=str.lower, metavar="REF")
        command.add_argument("--group", default="", type=group_refs, metavar="REF|ID")
        command.add_argument("--kind", default="*")
        command.add_argument("--from", dest="since", type=moment, default=0, metavar="TIME")
        command.add_argument("--until", type=moment, default=1 << 63, metavar="TIME")
        if name == "sessions":
            command.add_argument("--longer", type=float, default=0, metavar="SECONDS")
        elif name == "rows":
            command.add_argument("--limit", type=int, metavar="N")
            command.add_argument("--json", action="store_true")
    commands.add_parser("refs").add_argument("values", nargs="+", metavar="VALUE")
    args = parser.parse_args()
    if args.command == "refs":
        if any(value.lower().startswith("nsec") for value in args.values):
            parser.error("one of these is a secret key: never hand it to a tool, and tell its owner")
        for value in args.values:
            try:
                found = references(value)
            except ValueError as error:
                parser.error(f"{value}: {error}")
            print(value, *(f"  {text}  {fields}" for text, fields in found), sep="\n")
        return 0
    files = Files(args.paths)
    try:
        if args.command in ("overview", "builds"):
            (overview if args.command == "overview" else builds)(files)
        else:
            show = {"groups": list_groups, "sessions": list_sessions, "rows": list_rows}[args.command]
            if not show(files, args) and files.rows:
                print(f"none of the {files.rows} rows matches", file=sys.stderr)
    except (OSError, EOFError, RuntimeError, zipfile.BadZipFile, zlib.error) as error:
        print(f"cannot read everything: {error}", file=sys.stderr)
        return 1
    files.report()
    if not files.rows:
        print("no audit rows found", file=sys.stderr)
    return 0 if files.rows else 1


if __name__ == "__main__":
    sys.exit(main())
