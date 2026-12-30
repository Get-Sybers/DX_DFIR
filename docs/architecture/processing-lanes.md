# Processing lanes

A **lane** processes one family of evidence with one specialist tool, and is named
after it. There are eight. All but one, [velociraptor](#velociraptor-exports), which
`dx` runs itself, is an Ansible role that declares one or more runs of a
[GoDFIR-toolz](https://github.com/Get-Sybers/GoDFIR-toolz) tool image and delegates
them to a shared skeleton, which builds each confined `docker run` purely from the
tool's `contract.yml` (`-e` for its environment variables, `-v` for its mounts)
and gates on the single JSON summary line the container prints. The container
discovers its inputs, batches over them, skips items that already have valid output
and writes deterministic output; no host-side processor exists.

`dx process [SCOPE] [TOOL]` picks the tool; `all` runs every lane that has
evidence. See the [command reference](../dx-cli.md#evidence).

## The eight lanes

Every lane writes `data_store/processed/<tool>/[<collection>/]<host>/…`: one leaf
per tool, a collection-scoped run one level below it, one folder per **host** (the
evidence item: a disk image, a capture, a memory image, a folder of loose logs
staged as `logs/<os>/<host>/`), and the tool's own items under that.

| Lane (aliases) | Evidence in | Tool | Container(s) | Output under `data_store/processed/` |
| --- | --- | --- | --- | --- |
| **zeek** | Packet captures (`data_store/raw/pcaps`) | Zeek → JSON logs | `get-sybers/zeek` | `zeek/[<collection>/]<capture>/*.json` + `zeek.jsonl` |
| **gowindowlicker** (`windowlicker`, `lick`, `evtx`) | Windows hosts: loose event logs (`raw/logs/winevt/<host>/`) and disk images + VM exports (`raw/disk_images`, `raw/VM_files`), exported once by the shared [`dxdfir_export`](../../ansible/collections/get_sybers.dxdfir/roles/dxdfir_export/README.md) step | The [GoDFIR-toolz](https://github.com/Get-Sybers/GoDFIR-toolz) Windows parsers, each a sub-tool of one static-Go image (goevtx, gore, gosbe, gomft, goprefetch, goese, goamcache, goappcompat, gorb, gole, gojle, gowxt): one run per (parser, host) | `get-sybers/gowindowlicker` (+ `get-sybers/plaso` for the export) | `windowlicker/[<collection>/]<subtool>/<host>/<item>/<subtool>.jsonl` |
| **godaemonhunter** (`daemonhunter`, `hunt`) | Linux and macOS hosts: loose logs / root trees (`raw/logs/linux/<host>/`), every disk image, run ON the image, and every **UAC collection** (`raw/UAC/`: the `uac-<host>-<os>-<ts>.tar.gz\|.tar\|.zip` the Unix-like Artifacts Collector writes), hunted ON like an image | The GoDFIR-toolz daemon matrix: Layer 1 (gohost, gousers, gonetwork; gomachost, gomacusers for a Mac) into a per-host knowledge store, then the daemon parsers (gojournal, goauditd, gowtmp, gosyslog, gounit, gocron, goshell, gotrash, goctl, golaunchd) enriched by it, one run per (parser, host); a Mac's System volume pulled in a second pass | `get-sybers/godaemonhunter` | `daemonhunter/[<collection>/]<subtool>/<host>/<item>/<subtool>.jsonl` + `knowledge/<host>/` |
| **anamnesis** (`memory`) | Memory images (`raw/memory`) | [anamnesis](https://github.com/Get-Sybers/Anamnesis) (MemProcFS) | `get-sybers/anamnesis` | `anamnesis/[<collection>/]<image>/plugins/*.jsonl` + `car.db` |
| **plaso** (`log2timeline`, `psort`) | Disk images + VM exports, and every **UAC collection** (`raw/UAC/`), read by the image's baked gomount | Plaso (`log2timeline` → `psort` sub-tools) | `get-sybers/plaso` | `log2timeline/[<collection>/]<host>/<host>.plaso` + `timeline.jsonl`, side by side |
| **slopmop** (`slop`, `slopMop`) | Disk images + VM exports, and every **UAC collection** (`raw/UAC/`) | [slopMop](https://github.com/Get-Sybers/slopMop): what an AI agent framework left on the host | `get-sybers/slopmop` | `slopmop/[<collection>/]<image>/slopmop.jsonl` + `report.html` and slopMop's other files; `<image>` without its extension |
| **velociraptor** | Exports of a Velociraptor server (`raw/velociraptor/`): hunts, summaries, single collections, offline collectors | none: `dx` itself | none | `velociraptor/[<collection>/]<hostname>-<clientID>/<flowID>/<artefact>.jsonl` |
| **signatures** | loose files · memory · PCAPs · event-log hosts · Linux hosts · disk images (+ their export) · UAC collections | YARA · Suricata replay · Hayabusa Sigma · Zircolite Sigma (Windows, Linux auditd, Sysmon for Linux) · gomount→goyara disk scan (five sub-tools of one image) | `get-sybers/signatures` | `detections/[<collection>/]{yara,suricata,hayabusa,zircolite,zircolite-daemonhunter}/<host>/` |

`godfir-toolz` is a group alias: it runs `gowindowlicker` + `godaemonhunter`.
Disk images are exported once into the shared stage
`processed/_extracted/[<collection>/]<image>/export/`. That artefact set
(registry hives + transaction logs, Amcache, jump lists, `$MFT`, Prefetch, SRUM,
the event logs, the Linux core: gomount's `windows-core` + `linux-core` sets)
is a utility no lane includes: gowindowlicker, godaemonhunter and signatures
(hayabusa, zircolite and the scan) all run **on** the image through the gomount baked
into each and export nothing. An operator's playbook can write the stage
first; the others find every image done and skip. The stage is `_`-prefixed:
never a CAR source, never shipped.

A **UAC collection** is a host too. The [Unix-like Artifacts Collector](https://github.com/tclahr/uac)
writes one archive per host — `uac-<hostname>-<os>-<timestamp>.tar.gz` (a
plain `.tar` where the host has no gzip) or `.zip` — holding the host's files
under `[root]/` with their paths intact, plus the collector's own output
(`uac.log`, `bodyfile/`, `hash_executables/`, `live_response/`, …) and, beside
the archive, a `uac-<…>.log` acquisition log. Both land in the `UAC` lane
(`raw/UAC/`, or `collections/<name>/UAC/`): `dx sort` claims them by
**content** — the archive by UAC's own layout inside the zip/gzip/tar, the log
by its banner — never by name. Four lanes read the archive itself, each
through the gomount baked into its image, which reads it as an image whose
root volume is the `[root]/` tree. Each confirms a collection by content
(`gomount identify`) and skips a zip or tar of anything else:

- **godaemonhunter** hunts on it exactly as on a disk image: the same
  `linux-core` surface, the records under
  `daemonhunter/[<collection>/]<subtool>/<archive>/`, every record's `Origin`
  naming the archive and `[root]`.
- **plaso** timelines it. The image stages the host's files and UAC's
  `bodyfile/bodyfile.txt` under its disk-backed `/work`
  (`processed/_scratch/plaso/`), runs `log2timeline` over that host root and
  removes the stage. The output is `log2timeline/[<collection>/]<archive>/<archive>.plaso`
  plus `timeline.jsonl`. The parser expression is the image's
  `linux,macos,bodyfile,!filestat`. The bodyfile carries the host's real
  file-system MAC times, and `filestat` would only report the staged copies'.
  Because the stage root is the host root, plaso's preprocessing finds the
  OS, hostname and timezone, and the Elastic pipeline maps each event's path
  back to the host path. `godfir_plaso_uac_parsers` overrides the expression.
- **slopmop** traces what an AI agent framework left in it, as on a disk image:
  `slopmop/[<collection>/]<archive>/`. It reads the `[root]/` tree and not what
  the collector wrote beside it, whose hash lists would count as indicators.
- **signatures**' scan streams its `[root]/` files through goyara like an
  image's volume: hits in `detections/[<collection>/]yara/<archive>/scan.jsonl`.
  Its `zircolite` sub-tool pulls the collection's auditd and syslog files and
  runs the Linux Sigma rules over them (auditd, Sysmon for Linux):
  `detections/[<collection>/]zircolite/<archive>/zircolite.jsonl`; its
  records mode runs SigmaHQ, fitted onto godaemonhunter's records, over what
  godaemonhunter parsed of the collection:
  `detections/[<collection>/]zircolite-daemonhunter/<asset>/`. See
  [Signature rules](../Signature-Rules.md#zircolite-sigma-over-windows-linux-auditd-and-sysmon-for-linux).

A collection that already has output is not identified again on a rerun,
except under `--force`. A gzip'd collection is decompressed into a spool on
the run's disk-backed `/work`, never the 1 GiB tmpfs. A collection made on a
live host carries more than a disk does (`live_response/`: ps,
netstat/ss, systemctl, lsmod, who); that snapshot is not read yet
([godaemonhunter#8](https://github.com/Get-Sybers/godaemonhunter/issues/8)).
Prefer UAC's `tar` output: its `zip` dereferences symlinks at collection time,
so the systemd `*.wants/` enablement links do not survive it. To build
collections to test with from the Linux disk and VM images in the data store
(gomount stages the root tree, UAC runs over it in a throwaway container), see
[`scripts/dev/make-uac-collection.sh`](../scripts/Scripts-Overview.md#make-uac-collection).

Each tool discovers its items by **content first** (magic bytes / signatures),
extension as a fallback, so a mislabelled `.pcap` is still recognised. Every tool
runs in a [hardened container](../Containers.md): fixed non-root user, no network,
read-only rootfs.

## Velociraptor exports

Put the zip a [Velociraptor](https://docs.velociraptor.app/) server makes of a hunt
(*Hunt → Download Results*) into the dropzone or `raw/velociraptor/`. `dx sort` claims it by
content, never by name, and leaves it there as it is.

**Export a hunt of `Linux.Triage.UAC` with *Full Download*, never as a summary.** What it collects
is files, and a summary holds none: its rows are imported and no UAC collection comes of it. `dx`
says so when it finds such a summary without the whole hunt. For artefacts that return rows alone
a summary is enough.

Four kinds are read:

| Export | Holds |
| --- | --- |
| a hunt, `H.<id>.zip` | `<hostname>-<clientID>/` for each client: `results/<artefact>.json`, `uploads/<accessor>/<path>` |
| its summary, `H.<id>-summary.zip` | `results/All <artefact>.json`: the rows of all clients, no files |
| one collection, `<hostname>-<clientID>-<flowID>.zip`, or an offline collector's zip | what a client's folder in a hunt does, at the root |

Two things come out of it.

**The rows of every artefact.** The `velociraptor` lane saves them as Velociraptor wrote them, one
file for each artefact, client and flow:

```bash
dx process <case> velociraptor
```

A summary fills the same files as the whole hunt, and both together import nothing twice. A file that is there stays, except under `--force`: that is what to use for a hunt
exported again after more rows came in. In Elastic each row is an event of `logs-dxdfir.velociraptor-*`,
with `velociraptor.artifact`, `.source`, `.client_id` and `.flow_id` beside it. The row stays whole under
`velociraptor.row`, one `flattened` field, since the columns of one name differ in type from artefact to
artefact. Such a field finds whole values and beginnings, not `*wildcards*`: for those there are
`message`, the row as text, and `process.command_line` and `file.path`. The CAR engine has no map for
these rows, so they are not in the CAR.

**The files of `Linux.Triage.UAC`.** That
[artefact](https://triage.velocidex.com/docs/linux.triage.uac/) collects by UAC's rules, but its export
is not UAC's archive: many hosts are in one zip, dotfiles are called `%2Ebash_history`, and every file has
the time of the export. `dx sort`, and `dx process` before a lane that reads UAC collections, writes each
host as one that all four of them read:

```text
velociraptor/H.DCQGRU33QQCKQ.zip
  -> UAC/uac-web01-C.762ddadf36b1070e-F.DCQGRU33QQCKQ.H.zip
```

The files are under `[root]/` with their own names, times and modes. `bodyfile/bodyfile.txt` has the
times of every file the artefact matched, also of those it did not upload. This takes the space of the
uploads a second time. What the export does not have, the collection does not either:

- the output of UAC's commands (`live_response/`): the artefact runs none;
- the owner of a file: it stays empty in the timeline;
- symbolic links: Velociraptor uploads what they point to. A backslash in a name stays `%5C` in
  the archive, since gomount would take it for a folder.

The uploads of other artefacts stay in the export; no lane reads them. An export with a password, and one
with CSV alone, cannot be read: `dx` says so, and the lane fails until it is exported again.

## The scope of the slopmop lane

[slopMop](https://github.com/Get-Sybers/slopMop) traces and raises no alert. It
reads every script as one an agent wrote, so over a whole host it names what the
system's own scripts do as well: a clean Debian host shows account creation, in
the scripts of its packages. By default the lane reads the whole of each image.
Where the place or the time of the intrusion is known, narrow the run to it:

```bash
dx process <case> slopmop -e godfir_slopmop_start=2026-10-22 -e 'godfir_slopmop_folder=/Users/*/Downloads'
```

| Variable | Reads only |
| --- | --- |
| `godfir_slopmop_folder` | this folder of each image and all below it, from the root of a volume; `*`, `?` and `**` are wildcards, and `p2:/inetpub` names the volume too |
| `godfir_slopmop_start`, `godfir_slopmop_stop` | the files, and the requests of a web-server log, of this time or later, or earlier: a day or `2026-10-22T09:30:00Z` |
| `godfir_slopmop_intel_file` | everything, and attributes the indicators to a watchlist (JSON or STIX 2.1) |

An item that has output is skipped unless its file has changed, so a changed scope
needs `--force`. The first
record of `slopmop.jsonl` says what scope a run had.

slopMop hides no secret: a password or a token stands in its output, and in the
`logs-dxdfir.slopmop-*` stream, as it stands in the evidence.

### Its folders

Each image and each collection has a folder of its own, called like the file without
the extension: `disk_images/dc01.E01` goes to `dc01/`, `VM_files/web-vm/web.vmdk` to
`web-vm_web/` and `UAC/uac-web01-linux-20261022093000.tar.gz` to
`uac-web01-linux-20261022093000/`. A second image of the same name, in the same or in
another of these directories, gets a hash behind it (`dc01-1f3a9c2e/`) and never the folder
of the first. The first record of `slopmop.jsonl` says which file a folder was read from.

An image put in the place of another under the same name is read again: a changed size or
modified time is enough, without `--force`.

Its folder then holds the new results alone. **Elasticsearch keeps the old ones beside them**,
after every rerun of an item: Filebeat adds records and takes none away. Remove those of the
item before the rerun, in Kibana's Dev Tools:

```text
POST logs-dxdfir.slopmop-*/_delete_by_query
{"query": {"bool": {"filter": [
  {"term": {"labels.case": "case42"}},
  {"term": {"labels.item": "dc01"}}
]}}}
```

## The shared lane skeleton

Each lane role (`godfir_zeek`, `godfir_gowindowlicker`, …) carries only its own per-lane piece
(asserting its inputs and declaring its runs, `{contract, subtool, env, mounts}`),
then delegates to the shared **`dxdfir_lane`** role. That skeleton is the same for
every lane:

```text
build ──────────▶ preflight ──────▶ process ──────▶ verify/gate
  │                  │                 │                │
 read the         docker up?      run each          assert failed == 0,
 contract,        image built +   container in      find output on disk,
 assert the       hardened?       order; changed    surface every summary
 spec fits it,                    when its summary  + stderr on failure
 build the                        says processed>0  (rescue)
 confined argv
```

The confinement every run gets: `--cap-drop ALL --security-opt no-new-privileges
--pids-limit 512 --read-only`, a tmpfs for `/tmp` and every optional read-write
mount the contract declares (the tool's `/work` scratch), `--network none` unless
the contract allows it and the lane asks, and `--group-add` for the group owning
each read-only evidence mount. The contract's exit table is honoured: 0 success,
1 nothing to do, 3 partial (judged by the summary line and the lane's gate), 2
config error (fails).

This is the house rule in action: **the role groups, the playbook decides, and
idempotence lives in the tool container**: an item whose output already exists is
skipped by the tool, not in an Ansible `when:`. See
[Ansible standards](../reference/ansible-standards.md).

## Output

Every lane writes the processed tree the [CAR pipeline](car-pipeline.md)
builds from and [Filebeat](the-stack.md) ships.

## Collections

A **collection** groups raw evidence into one named, registered set so the whole
pipeline can be scoped to it. Physically it's a folder under
`data_store/raw/collections/<NAME>/` with the lane subdirs, plus control files: a SQLite
registry (`.registry.db`), a `.collection` marker, a log, and a `.collection.hashes`
SHA-1 manifest. `dx process <NAME> <tool>` passes the role its collection subdirs
as inputs and `dxdfir_<lane>_collection=<NAME>` for the output, so everything the
run writes lands one level below the tool's leaf (`processed/<tool>/<NAME>/…`) and
the CAR engine names every store after that path, so two cases never share one.

The **dropzone** is `data_store/raw/sort/`. Drop a mixed pile there and:

```bash
dx register case-a              # promote data_store/raw/sort/case-a/ → a tracked collection + hash it
dx sort case-a                  # magic-byte-sort loose files into the lane subdirs
dx select case-a                # make it the active target
```

The registry read path (`list collections`, the lane and state reads) is native Go, no
subprocess, and shares the SQLite schema as its contract with the Python writers. Full command
list: [commands → evidence](../dx-cli.md#evidence).
