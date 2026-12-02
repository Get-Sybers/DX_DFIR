# Processing lanes

A **lane** processes one family of evidence with one specialist tool, and is named
after it. There are six.
Each is an Ansible role that declares one or more runs of a
[GoDFIR-toolz](https://github.com/Get-Sybers/GoDFIR-toolz) tool image and delegates
them to a shared skeleton, which builds each confined `docker run` purely from the
tool's `contract.yml` (`-e` for its environment variables, `-v` for its mounts)
and gates on the single JSON summary line the container prints. The container
discovers its inputs, batches over them, skips items that already have valid output
and writes deterministic output; no host-side processor exists.

`dx process [SCOPE] [TOOL]` picks the tool; `all` runs every lane that has
evidence. See the [command reference](../dx-cli.md#evidence).

## The six lanes

Every lane writes `data_store/processed/<tool>/[<collection>/]<host>/…`: one leaf
per tool, a collection-scoped run one level below it, one folder per **host** (the
evidence item: a disk image, a capture, a memory image, a folder of loose logs
staged as `logs/<os>/<host>/`), and the tool's own items under that.

| Lane (aliases) | Evidence in | Tool | Container(s) | Output under `data_store/processed/` |
|---|---|---|---|---|
| **zeek** | Packet captures (`data_store/raw/pcaps`) | Zeek → JSON logs | `get-sybers/zeek` | `zeek/[<collection>/]<capture>/*.json` + `zeek.jsonl` |
| **gowindowlicker** (`windowlicker`, `lick`, `evtx`) | Windows hosts: loose event logs (`raw/logs/winevt/<host>/`) and disk images + VM exports (`raw/disk_images`, `raw/VM_files`), exported once by the shared [`dxdfir_export`](../../ansible/collections/get_sybers.dxdfir/roles/dxdfir_export/README.md) step | The [GoDFIR-toolz](https://github.com/Get-Sybers/GoDFIR-toolz) Windows parsers, each a sub-tool of one static-Go image (goevtx, gore, gosbe, gomft, goprefetch, goese, goamcache, goappcompat, gorb, gole, gojle, gowxt): one run per (parser, host) | `get-sybers/gowindowlicker` (+ `get-sybers/plaso` for the export) | `windowlicker/[<collection>/]<subtool>/<host>/<item>/<subtool>.jsonl` |
| **godaemonhunter** (`daemonhunter`, `hunt`) | Linux and macOS hosts: loose logs / root trees (`raw/logs/linux/<host>/`), every disk image, run ON the image, and every **UAC collection** (`raw/UAC/`: the `uac-<host>-<os>-<ts>.tar.gz\|.tar\|.zip` the Unix-like Artifacts Collector writes), hunted ON like an image | The GoDFIR-toolz daemon matrix: Layer 1 (gohost, gousers, gonetwork; gomachost, gomacusers for a Mac) into a per-host knowledge store, then the daemon parsers (gojournal, goauditd, gowtmp, gosyslog, gounit, gocron, goshell, gotrash, goctl, golaunchd) enriched by it, one run per (parser, host); a Mac's System volume pulled in a second pass | `get-sybers/godaemonhunter` | `daemonhunter/[<collection>/]<subtool>/<host>/<item>/<subtool>.jsonl` + `knowledge/<host>/` |
| **anamnesis** (`memory`) | Memory images (`raw/memory`) | [anamnesis](https://github.com/Get-Sybers/Anamnesis) (MemProcFS) | `get-sybers/anamnesis` | `anamnesis/[<collection>/]<image>/plugins/*.jsonl` + `car.db` |
| **plaso** (`log2timeline`, `psort`) | Disk images + VM exports, and every **UAC collection** through its [stage](#uac-collections-in-plaso-and-signatures) | Plaso (`log2timeline` → `psort` sub-tools) | `get-sybers/plaso` (+ `get-sybers/gomount` for the UAC stage) | `log2timeline/[<collection>/]<host>/<host>.plaso` + `timeline.jsonl`, side by side |
| **signatures** | loose files · memory · PCAPs · event-log hosts · disk images (+ their export) · UAC collections (YARA, through the [stage](#uac-collections-in-plaso-and-signatures)) | YARA · Suricata replay · Hayabusa Sigma · gomount→goyara disk scan (four sub-tools of one image) | `get-sybers/signatures` (+ `get-sybers/gomount` for the UAC stage) | `detections/{yara,suricata,hayabusa}/[<collection>/]<host>/` |

`godfir-toolz` is a group alias: it runs `gowindowlicker` + `godaemonhunter`.
Disk images are exported once into the shared stage
`processed/_extracted/[<collection>/]<image>/export/`. That artefact set
(registry hives + transaction logs, Amcache, jump lists, `$MFT`, Prefetch, SRUM,
the event logs, the Linux core: gomount's `windows-core` + `linux-core` sets)
is a utility no lane includes: gowindowlicker, godaemonhunter and signatures
(hayabusa and the scan) all run **on** the image through the gomount baked
into each and export nothing. (UAC collections have a stage of their own,
which the plaso and signatures lanes do include: see below.) An operator's playbook can write the stage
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
by its banner — never by name. Three lanes read it. godaemonhunter hunts
**on** the archive: gomount reads it as an image whose root volume is the
`[root]/` tree, so the layered run goes over a collection exactly as over a
disk image (the same `linux-core` surface, the records under
`daemonhunter/[<collection>/]<subtool>/<archive>/`, every record's `Origin`
naming the archive and `[root]`). plaso and signatures read it through the
UAC stage below. A collection made on a live host carries more than a disk
does (`live_response/`: ps,
netstat/ss, systemctl, lsmod, who); that snapshot is not read yet
([godaemonhunter#8](https://github.com/Get-Sybers/godaemonhunter/issues/8)).
Prefer UAC's `tar` output: its `zip` dereferences symlinks at collection time,
so the systemd `*.wants/` enablement links do not survive it. To build a
collection from a Linux disk image already in a case (gomount stages the
root tree, UAC runs over it in a throwaway container), see
[`scripts/dev/make-uac-collection.sh`](../scripts/Scripts-Overview.md#make-uac-collection).

### UAC collections in plaso and signatures

Neither `log2timeline` nor `yara` reads an archive. Both read a tree. So
before its UAC pass each of the two playbooks runs
[`dxdfir_export`](../../ansible/collections/get_sybers.dxdfir/roles/dxdfir_export/README.md#the-uac-entry-point-the-uac-collection-stage)'s
`uac` entry point. That stage has gomount's `materialise` pull every
collection **once** into a host root, which both lanes then read:

```
data_store/processed/_uac/[<collection>/]<item>/…               volume 1, [root]: the host's files at their own paths
                                         <item>/materialise.jsonl  the origin manifest = the done marker
                                         <item>/[uac]/bodyfile/…   volume 2: UAC's bodyfile (the live host's MAC times)
```

`<item>` is the archive's name with separators and every `.` folded to `_`
(`uac-web01-linux-20260101000000.tar.gz` → `uac-web01-linux-20260101000000_tar_gz`),
so plaso's `<item>/<item>.plaso` and the timeline psort renders land in one
folder. Whichever lane runs first stages the collection; the other finds it
done and pulls nothing. A gzip'd collection is decompressed by gomount into a
spool on the disk-backed `processed/_scratch/uac/`, never the 1 GiB `/tmp`
tmpfs. Like `_extracted/`, `_uac/` is `_`-prefixed: never shipped, never a CAR
source.

- **plaso** makes a second pass of the lane over the stage, one item per
  collection, into the same `log2timeline/[<collection>/]` leaf. It runs a
  parser expression of its own, `dxdfir_uac_plaso_parsers` (default
  `linux,macos,bodyfile,!filestat`). An explicit expression switches plaso's
  OS-detected preset off, so `linux` and `macos` together cover every Unix
  UAC collects. `bodyfile` reads UAC's `bodyfile.txt`, which carries the host's
  real file-system MAC times. `!filestat` drops the stat of the staged
  **copies**: their change and birth times belong to the staging run, not the
  host. The item root is the host root, so plaso's preprocessing finds the
  OS, hostname and timezone (syslog stamps carry no zone).
- **signatures** makes a second pass with only `yara`: one target per
  collection, hits in `detections/[<collection>/]yara/<item>/yara.jsonl`,
  each hit's `target` the path inside the item. Hayabusa and suricata have
  nothing to read in a Unix collection.

A collection gomount cannot open (not a UAC collection after all, a truncated
copy) writes no manifest. It is named in a note in the lane's log and both
lanes skip it. To re-stage a collection, pass `-e dxdfir_export_force=true`.
`--force` reprocesses the lanes' output but keeps the stage, a fixed copy of
fixed evidence.

Each tool discovers its items by **content first** (magic bytes / signatures),
extension as a fallback, so a mislabelled `.pcap` is still recognised. Every tool
runs in a [hardened container](../Containers.md): fixed non-root user, no network,
read-only rootfs.

## The shared lane skeleton

Each lane role (`godfir_zeek`, `godfir_gowindowlicker`, …) carries only its own per-lane piece
(asserting its inputs and declaring its runs, `{contract, subtool, env, mounts}`),
then delegates to the shared **`dxdfir_lane`** role. That skeleton is the same for
every lane:

```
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
