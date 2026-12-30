# Adding Your Own Signature Rules (YARA, Suricata, Sigma)

The detection lane is the `get-sybers/signatures` image: YARA, Suricata, Hayabusa,
Zircolite and the gomount→goyara disk scan as five sub-tools of one hardened container,
run by the `godfir_signatures` role (`dx process signatures`) from the image's
contract (`docker/GoDFIR-toolz/signatures/contract.yml`). The image **bakes its
rulesets**: the [DetectRaptor](https://github.com/mgreen27/DetectRaptor) YARA merge
(yara + scan), the ET Open Suricata merge, Hayabusa's default Sigma set, and
Zircolite's SigmaHQ rulesets for Windows and Linux. An
operator ruleset replaces the baked one for a run: the role bind-mounts it
read-only into the container and names it to the sub-tool through its `*_RULES`
variable. There is **no registration step** and nothing is copied into the image.

Outputs land in `data_store/processed/detections/[<collection>/]<sub-tool>/<item>/` as
self-describing JSONL. Lane basics are in
[Processing lanes](architecture/processing-lanes.md#the-eight-lanes).

---

## YARA (the `yara` and `scan` sub-tools)

**What:** one rules file (or a compiled index): `godfir_signatures_yara_rules`.
It is mounted at `/rules/yara.yar` and passed as `SIGNATURES_YARA_RULES` (the
`yara` sub-tool: loose files, memory images) and `SIGNATURES_SCAN_RULES` (the
`scan` sub-tool: disk images and UAC collections streamed through goyara). Several rule files are
merged into one first: yara compiles one file, and duplicate rule identifiers
across files are a compile error, so namespace your rule names.

```bash
# merge your rules into one file
cat mine/*.yar > data_store/dependencies/yara-rules/mine.yar

# run just the yara sub-tool over the loose files with it
ansible-playbook ansible/collections/get_sybers.dxdfir/playbooks/dxdfir-process-signatures.yml \
    -e '{"godfir_signatures_lanes":["yara"],"godfir_signatures_yara_sources":["files"]}' \
    -e godfir_signatures_yara_rules="$PWD/data_store/dependencies/yara-rules/mine.yar"
```

### DetectRaptor content

[DetectRaptor](https://github.com/mgreen27/DetectRaptor) (Matt Green / mgreen27)
is bulk Velociraptor detection content; the part this pipeline consumes is its
**YARA** sets: a curated webshell ruleset plus per-OS file and process sets,
YARA-Forge-derived with per-rule provenance metadata. The image bakes a merge of
them at build time; the fetcher is GoDFIR-toolz's
[`signatures/detectraptor.py`](https://github.com/Get-Sybers/GoDFIR-toolz/blob/main/signatures/detectraptor.py), a **commit-pinned, sha256-verified**
merge into `yara-rules/detectraptor/detectraptor.yar` (~10,700 rules). To
build a host copy to mount in place of the baked one, run that same script
standalone from a GoDFIR-toolz checkout:

```bash
python3 docker/GoDFIR-toolz/signatures/detectraptor.py \
    --rules-dir data_store/dependencies/yara-rules
```

The merge is required: upstream publishes each set for a separate Velociraptor
artifact and freely repeats rule identifiers across files: duplicates are dropped
first-wins, and rules needing module features the image's yara lacks (`telfhash`)
are skipped. Per-rule `meta` blocks (author, `source_url`, `license_url`) are kept
byte-for-byte.

- **Idempotent:** an existing `detectraptor.yar` is left alone; delete it or
  pass `--force` to refresh.
- **Do not combine with YARA-Forge packages** (e.g. a downloaded YARA-Forge
  release) in one merged file: DetectRaptor's sets are largely YARA-Forge
  extracts, and duplicate identifiers fail the compile.
- **Advancing the pin:** bump `_PIN` in GoDFIR-toolz's
  `signatures/detectraptor.py`, run it with `--print-hashes`, paste the
  digests into `ASSETS`; the next image build bakes the new set.
- **Not consumed:** DetectRaptor's VQL artifacts and CSV lookups (they need a
  Velociraptor server); it ships no Sigma or Suricata rules. Licensing and
  attribution: [GoDFIR-toolz's THIRD_PARTY_NOTICES.md](https://github.com/Get-Sybers/GoDFIR-toolz/blob/main/THIRD_PARTY_NOTICES.md).

**Verify:** each hit is one JSON object naming your rule:

```bash
jq -r '.rule' data_store/processed/detections/yara/files/*/yara.jsonl | sort | uniq -c
```

The `files` source scans `data_store/raw/other_raw_data/` (every immediate child
is one target). Plant an EICAR-style test file there to prove a rule fires.

**Gotchas:**

- **One broken rule aborts the scan:** the ruleset compiles as one unit, so a
  syntax error in any rule fails the whole target. Pre-check a new file with the
  image's debug pass-through:

  ```bash
  docker run --rm -v "$PWD/data_store/dependencies/yara-rules":/rules:ro \
      get-sybers/signatures:latest yara /rules/mine.yar /dev/null
  ```

- A target whose output already exists is skipped; pass
  `godfir_signatures_force=true` (or delete its folder) to re-scan.

---

## Suricata

**What:** a **single `suricata.rules` file**: `godfir_signatures_suricata_rules`.
It is mounted at `/rules/suricata.rules` and passed as `SIGNATURES_SURICATA_RULES`,
which the sub-tool loads with `suricata -S` **exclusively**; the baked ET Open
merge is ignored for that run. Merge several rule sources into that one file:

```bash
mkdir -p data_store/dependencies/suricata-rules
cat et-open.rules my-local.rules > data_store/dependencies/suricata-rules/suricata.rules

ansible-playbook ansible/collections/get_sybers.dxdfir/playbooks/dxdfir-process-signatures.yml \
    -e '{"godfir_signatures_lanes":["suricata"]}' \
    -e godfir_signatures_suricata_rules="$PWD/data_store/dependencies/suricata-rules/suricata.rules"
```

To refresh ET Open on the host, run GoDFIR-toolz's
[`signatures/suricata_rules.py`](https://github.com/Get-Sybers/GoDFIR-toolz/blob/main/signatures/suricata_rules.py) standalone: it downloads the
version-pinned ruleset tarball and writes the one `suricata.rules`
(`python3 docker/GoDFIR-toolz/signatures/suricata_rules.py --rules-dir data_store/dependencies/suricata-rules`);
append your own rules to it.

**Verify:** check the per-capture EVE output for alerts from your signatures:

```bash
jq -r 'select(.event_type=="alert") | .alert.signature' \
    data_store/processed/detections/suricata/*/eve.json | sort | uniq -c
```

**Gotchas:**

- A rules file with syntax errors shows up as a failed capture in the run
  summary. Test first with the image's debug pass-through:

  ```bash
  docker run --rm -v "$PWD/data_store/dependencies/suricata-rules":/rules:ro \
      get-sybers/signatures:latest suricata -T -S /rules/suricata.rules
  ```

- Every rule needs a **unique `sid`** (use ≥ 1000000 for local rules):
  duplicates are rejected at load.
- A capture whose output already exists is skipped; pass
  `godfir_signatures_force=true` after changing rules.

### Tuning

`HOME_NET` is Suricata's primary tuning variable: ET/Sigma-style rules key their
direction off `$HOME_NET` / `$EXTERNAL_NET`, so a `HOME_NET` matching the
capture's real internal range is what makes directional rules fire. Tuning is
passed to the sub-tool as `--set` entries through `SIGNATURES_SURICATA_SET`
(`godfir_signatures_suricata_set`), comma- or space-separated `key=value`,
and applies to every capture of the run:

```bash
-e godfir_signatures_suricata_set='vars.address-groups.HOME_NET=[10.0.0.0/8,192.168.0.0/16],vars.port-groups.HTTP_PORTS=[80,8080]'
```

`EXTERNAL_NET` defaults to `!$HOME_NET` in the image's suricata.yaml; set it
explicitly the same way when it should differ.

---

## Hayabusa (Sigma over Windows Event Logs)

The `hayabusa` sub-tool scans every event-log host (the loose logs under
`data_store/raw/logs/winevt/<host>/` and every disk image under
`raw/disk_images/` and `raw/VM_files/`, read on the image itself: the baked
gomount pulls its event logs into `/work` while hayabusa runs) with the image's
default Sigma set.
An operator rules directory (`godfir_signatures_hayabusa_rules`) is mounted at
`/rules/hayabusa` and passed as `SIGNATURES_HAYABUSA_RULES`; the output profile
is `verbose` (the MITRE columns) unless `godfir_signatures_hayabusa_profile` says
otherwise. Detections land in `detections/[<collection>/]hayabusa/<host>/timeline.jsonl`.
A disk image with no `.evtx` (a Linux or Mac disk) is an empty timeline, not a
failure.

---

## Zircolite (Sigma over Windows, Linux auditd and Sysmon for Linux)

The `zircolite` sub-tool runs [Zircolite](https://github.com/wagga40/Zircolite)
(the pinned `4.10.2` release bundle) over every host it can read, one run per
evidence tree:

- the event-log hosts (`data_store/raw/logs/winevt/<host>/`);
- the Linux hosts (`raw/logs/linux/<host>/`: loose logs, or a root tree, whose
  logs are read under its `var/log`);
- every disk image and VM disk (`raw/disk_images/`, `raw/VM_files/`) and every
  UAC collection (`raw/UAC/`), read on the image: the baked gomount pulls the
  Windows event logs and the Linux `var/log/audit/*`, `var/log/syslog*` and
  `var/log/messages*` into `/work` while Zircolite runs.

What it reads, per platform, in each of its two modes:

| Platform | Raw mode: the logs, Zircolite's own parsers and rulesets | Records mode: godaemonhunter's records, SigmaHQ fitted at image build |
| --- | --- | --- |
| Windows | `.evtx` (Security, System, Sysmon, PowerShell, …): `rules_windows_merged.json` (4529 rules) | not yet |
| Linux | auditd `audit.log*` (rotations too); Sysmon for Linux in `syslog*`/`messages*`: `rules_linux.json` (217 rules) | execve events (122 `process_creation` rules), sudo/cron command lines and shell history (13), typed sudo lines (1), syslog and journal keywords (26) |
| macOS | none | shell history (7 `process_creation` rules) |

**Records mode** reads what godaemonhunter already parsed for the same scope
(`processed/daemonhunter/[<collection>/]<sub-tool>/<asset>.jsonl`), so a host
is detected on its raw logs, its parsed records, or both; the lane runs after
godaemonhunter. Signatures parses no log for it: at image build it fetches
SigmaHQ at the revision Zircolite's own rulesets come from and fits each rule
onto the records' native fields with a pySigma processing pipeline
(`Image` → `Exe`, `CommandLine` → `Proctitle`, the record type as a
condition), dropping a rule that needs a field the records lack. Its
detections land in `detections/[<collection>/]zircolite-daemonhunter/<asset>/zircolite.jsonl`.

**macOS.** SigmaHQ's 75 macOS rules are 70 `process_creation` and 5
`file_event` rules over `Image`, `CommandLine`, `ParentImage` and
`TargetFilename`. They are not tied to an EDR: any record of a process
execution or a file creation feeds them, and the command-line-only ones
already run over a Mac's shell history. The rest wait on Go parsers that emit
those records for a Mac (processes from UAC's `live_response` listings, file
creations from FSEvents). Zircolite's own rulesets leave macOS out only
because its rules build has no macOS profile.

**Your own rules** (raw mode): `godfir_signatures_zircolite_rules` names a Zircolite
JSON ruleset, or a Sigma YAML rule or directory of them (Zircolite converts
Sigma with pySigma at run time). It is mounted read-only at
`/rules/zircolite/<its name>` (the name is kept: Zircolite tells JSON from
YAML by extension), passed as `SIGNATURES_ZIRCOLITE_RULES`, and used for
**every** log family in place of both baked rulesets.
`godfir_signatures_zircolite_min_level` (`informational`, `low`, `medium`,
`high` or `critical`) loads only the rules at that level and above.

```bash
# run just zircolite over the Linux hosts with your Sigma rules, medium and up
ansible-playbook ansible/collections/get_sybers.dxdfir/playbooks/dxdfir-process-signatures.yml \
    -e '{"godfir_signatures_lanes":["zircolite"]}' \
    -e godfir_signatures_zircolite_rules="$PWD/data_store/dependencies/sigma/linux" \
    -e godfir_signatures_zircolite_min_level=medium
```

Raw mode's detections land in `detections/[<collection>/]zircolite/<host>/zircolite.jsonl`,
one row per detection: Zircolite's timeline columns (`Timestamp`, `Computer`,
`Channel`, `EventID`, `Level`, `RuleTitle`, `RuleID`, `Tactics`,
`Techniques`, `Details`, …) plus `LogType` (raw: `evtx`, `auditd` or
`sysmon_linux`; records: the target, such as `auditd_exec`, with `Parser`). In Elasticsearch they are `event.module: zircolite`, with
`threat.tactic.name`/`threat.technique.id` from the MITRE columns and
Zircolite's own columns under `zircolite.*`, with `zircolite.input` `raw` or
`daemonhunter`. An auditd record names no host
(Zircolite writes `offline`), so the host folder, image or collection stands
in as `host.name`.

**Verify:**

```bash
jq -r '[.LogType, .Level, .RuleTitle] | @tsv' \
    data_store/processed/detections/*/zircolite/*/zircolite.jsonl | sort | uniq -c
```

**Gotchas:**

- **Hayabusa and Zircolite both run Sigma over the same `.evtx`.** They convert
  the rules differently (Hayabusa's own set, Zircolite's pySigma build of
  SigmaHQ), so expect overlapping detections from the two engines; filter on
  `event.module`.
- **auditd only shows what the host's audit rules recorded.** The Linux rules
  match `EXECVE`, `SYSCALL`, `PATH` and similar records, which exist only where
  auditd was configured to log them (an `execve` watch, for example).
- **Sysmon for Linux** detections need Sysmon for Linux installed on the host;
  a plain syslog yields none.
