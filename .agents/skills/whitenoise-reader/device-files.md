# Audit files that an app exported

The rows that MDK wrote on one device, taken from the app itself. They are the
same rows the reader has, before delivery: also those that never arrived. You
need no token for them.

| App | Where the user finds them (Settings) | What is in the export |
| --- | --- | --- |
| iOS | Developer Tools → Export Latest Audit Logs → Last 24, 48 or 72 Hours: `white-noise-audit-logs-<day>-last-72h.zip` | Every file that changed in that time, whole, for all accounts. So it begins earlier than that. |
| Mac | Developer Tools → Audit Log Files: the button beside a file. "Export…" below takes only the newest. | One file. A file ends at 1 MiB or after a day, so a busy hour can fill several. |
| Android | Diagnostics & improvements → Export diagnostic logs: `white-noise-diagnostic-logs.zip` | Everything the device still has, and other logs, for example of dictation. |
| Android | the same page → Choose audit files | What the user picked: one file, or `white-noise-audit-logs.zip`. |

A device keeps them for 30 days, or less if the user chose so or if they grow
too big.

**They are as private as the reader's answers.** Read them where they are.
Anything you write goes to a scratch directory outside every repository. No
file, row or reference goes into an issue, a pull request, a commit or another
service.

```bash
AUDIT="<directory of this file>/scripts/device_audit.py"
"$AUDIT" overview <file, folder or zip>...      # accounts, builds, times, what is missing, problems
"$AUDIT" builds <files>                         # what each build wrote, in all and per minute
"$AUDIT" groups --group <MLS group ID> <files>  # epoch, state and size, account by account
"$AUDIT" sessions --longer 60 <files>           # one line per run of the app
"$AUDIT" rows --kind 'welcome_*' --from 2026-12-04T07:30 --until 2026-12-04T08:00 <files>
"$AUDIT" refs <npub, hex ID or relay URL>       # under which references it appears in the rows
```

`--help` has the other filters. `rows --json` gives complete rows for `jq`, all
of them, so write them to a file or filter first. Give the script all files of
a question together, also those of different devices.

## 1. Can these files answer the question?

Settle this with `overview` before you look for a cause:

- **Build.** Is the fix or the MDK version in question in a build that these
  files show, and did that build run long enough? Ten minutes of the new build
  prove nothing. The MDK version is in `producer.mdk_revision` (`rows --json`)
  only if the build set it. Where that is empty, the app repository at the
  commit of the build names it, and `ship-app` looks it up.
- **Account.** An export holds every account of the device, each under its own
  `source_ref`. `refs <npub>` prints the `local_member_ref` that belongs to a
  person, and `overview` says when two devices belong to the same one.
- **Time.** Is the moment covered? All times are UTC by the clock of the
  device. Ask for the time zone if the user gave a local time.
- **Side.** One device shows only what it did itself. Why an invitation was
  not sent stands in the files of the sender; why it was not accepted, in
  those of the invited person.
- **Gaps.** The lines `look at` and `recorder` name missing rows.

If they cannot answer it, say so at once, and ask for exactly the export that
can: which device, which build, which time. Do not make do with a neighbouring
question.

The line `problems` counts the rows that report an error or a refusal. They are
worth a look, but none of them has to be the cause.

## 2. How the rows hang together

- A session (`session_id`) is one run of the recorder for one account, and
  `seq` counts its rows from 1. It begins with `recording_session_started` and
  ends with `recording_session_stopped`. Without the last row the app was
  killed, crashed or still running, or the end is in another file.
- On a phone most short sessions are the app being woken in the background. The
  rows do not say whether the app was on screen, nor whether it was suspended
  during a pause.
- `operation_ref`, `op_id`, `receive_id`, `attempt_id` and `update_id` link
  rows within one session. The same `operation_ref` in two sessions proves
  nothing: most only count up from the start of the session. The sending of an
  app message (`send_*`, `publish_*`) does keep its own after a restart.
  Between sessions and devices use `group_ref`, `message_ref`,
  `outer_event_ref` and `endpoint_ref`.
- Every start writes some rows about each group. The script counts them as
  "start-up rows". They are no activity of the group, but with many groups each
  start is work.
- A group has devices and accounts: 19 devices of 13 accounts is not a
  contradiction. `group_context` counts the first, `group_baseline` the second.
- One account has several references. `local_member_ref` is the same value as
  `actor_member_ref`, `subject_member_ref` and `sender_ref`, but not as
  `member_ref`. Only `refs` with the npub or its hex key gives all of them.

## 3. Where to look

| Question | Rows |
| --- | --- |
| Hot, slow, or the battery is empty | `sessions` first: which runs were long, and what did they write most? Then `recovery_runner_fetched` (`duration_ms`, `purpose`, `outcome`), `sync_drain`, `publish_*`, `message_state_changed` |
| An invitation, at the sender | `welcome_prepared`, `welcome_publish_*`, `welcome_withdrawn` (`reason`) |
| An invitation, at the invited person | `welcome_observed`, `welcome_unwrapped`, `ingest_outcome` (`stale_reason`), `ingest_error`. `welcome_join_finished` is written only when it worked |
| A message was not sent | `send_*`, `publish_*`, `message_state_changed` |
| A message did not arrive | `transport_received`, `ingest_*`, `message_state_changed` |
| History is missing or catches up for ever | `recovery_need_changed`, `recovery_runner_*`, `epoch_stall_backfill_*`, `subscription_refused` |
| A group is stuck or out of step | `groups` first: do the devices agree on the epoch? Then `epoch_state_changed`, `pending_commit_changed`, `convergence_*`, `group_state_changed`, `group_hydration_quarantined` |
| A chat is missing on one of a person's devices | `groups` marks a group that another device of the same person has no row about; that counts if its files hold a start ("start-up rows"). The device that approved the link adds the new one to chats, so you need its files too: action `add_own_account_devices`, then `welcome_*` on both sides |

For everything else see "Coverage audit" in MDK's
`docs/marmot-architecture/audit-logging.md`, and for the meaning of a field the
part about its row there.

## 4. Traps

- **Silence.** The rows show what MDK records and nothing else. If the app was
  hot, slow or stuck and wrote no row (`longest pause` in `sessions`), more
  reading will not tell you why. Say so and profile the running app instead.
  The user has to connect and unlock the iPhone and open the app:

  ```bash
  xcrun devicectl list devices
  xcrun devicectl device info processes --device <udid> --search <app name>
  xcrun xctrace record --device <udid> --template 'Time Profiler' --attach <pid> \
    --time-limit 20s --no-prompt --output <scratch>/app.trace
  xcrun xctrace export --input <scratch>/app.trace \
    --xpath '/trace-toc/run[@number="1"]/data/table[@schema="time-profile"]' > <scratch>/app.xml
  ```

  Leave out `--device` for an app on this Mac. In the XML a repeated element is
  only a `ref` to the `id` of the first. Without a cable the phone's own reports
  help: Settings → Privacy & Security → Analytics & Improvements → Analytics
  Data, the files that begin with the name of the app. `cpu_resource` in the
  name means too much CPU, the others are mostly crashes.
- **One request, several rows.** `recovery_runner_fetched` is written once for
  every group, but one request can serve up to 16 groups. Such rows stand next
  to each other with the same `endpoint_ref` and `duration_ms`: count the
  request once.
- **One relay, two references.** A row hashes the relay's address as the app
  wrote it, with or without the slash at its end. The same relay can stand
  there under both, so look for both. `refs` prints them.
- **A reason is a category, not the error.** Many different errors are written
  as `invalid_encoding`, and `unclassified` means that the text was withheld.
  Before you name a cause, find every place in MDK that writes that value.
- **The code of that build.** Read MDK at the version the build has, not at the
  newest.
- **Did the fix work?** Compare with `builds`, per minute or per session, never
  by totals: they ran for different times. A quiet night against a busy day is
  no comparison either.

## 5. The files and the reader

`source_ref`, `session_id`, `seq`, `group_ref` and `outer_event_ref` are the
same in both. With them you can ask the reader for the other members' side, or
whether the rows of this device arrived. Its windows are server receipt time,
the times here are the device's.

What a conclusion may say is in section 6 of [SKILL.md](SKILL.md), also for
these files. If the script says that files disagree about a row, report every
version of it. Cite `session_id` (its beginning) and `seq`; finding, record and
query ids exist only in the reader.
