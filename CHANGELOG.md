# Changelog

All notable changes are documented here, following
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). While the major version
is `0`, anything may change without notice.

## [Unreleased]

### Added

- **slopMop in the processing line: what an AI agent framework left on a host.** The new lane
  `slopmop` runs [slopMop](https://github.com/Get-Sybers/slopMop) 0.8.1 on every disk image, VM
  export and UAC collection, from the new image `get-sybers/slopmop` of GoDFIR-toolz
  (`get_sybers.godfir_run` 0.2.17, #162 and #164 there; `slopmop:v0.9.0` →
  `sha256:c43fef4c64d24e50c0bab8979596bab2036cdabd737332c823a6fcc190cce59d`).
  `dx process <case>` runs it before the detection lane, `dx process <case> slopmop` alone;
  `slop` and `slopMop` name it too.
  - `processed/slopmop/[<case>/]<image>/` holds slopMop's report (`report.html`), its tables and
    `slopmop.jsonl`, their rows as one record per line. The folder is called like the image or the
    collection without its extension, and two of one name never share one.
  - **In Elastic** each record lands in `logs-dxdfir.slopmop-*` at the time the evidence gives it,
    under `slopmop.*`, with the tactics, techniques, addresses, accounts and hashes as ECS fields
    beside it. slopMop raises no alert, so its records are events and not in the detections stream.
  - It reads every script as one an agent wrote, so a clean host gives findings too.
    `godfir_slopmop_folder`, `godfir_slopmop_start` and `godfir_slopmop_stop`
    [narrow a run](docs/architecture/processing-lanes.md#the-scope-of-the-slopmop-lane).
  - Secrets stand in its output, and in Elasticsearch, as they stand in the evidence.
- **Velociraptor exports.** The zip a Velociraptor server makes of a hunt, of its summary or of one
  collection goes into the new folder `data_store/raw/velociraptor/`; `dx sort` finds it by content.
  [Velociraptor exports](docs/architecture/processing-lanes.md#velociraptor-exports) has the details.
  - **The rows of every artefact.** The new lane `velociraptor` saves them to
    `processed/velociraptor/[<case>/]<hostname>-<clientID>/<flowID>/<artefact>.jsonl`, and Elastic has
    them in `logs-dxdfir.velociraptor-*`. `dx` does this itself, without a container. A hunt and its
    summary fill the same files.
  - **Hosts that `Linux.Triage.UAC` ran on are UAC collections.** `dx sort` and `dx process` write one
    archive for each into `UAC/`, with the names, times and modes the files had on the host, and
    godaemonhunter, plaso, slopmop and signatures read it like any other. This needs the full
    export of the hunt: a summary holds no files, and `dx` warns of one without the whole hunt.
  - An export with a password, or with CSV alone, is reported and has to be exported again.

### Fixed

- **`make-uac-collection.sh` runs without options.** It asked for a gomount binary on the host, which no
  setup installs. It now runs the pinned `get-sybers/gomount` image as the lanes do, and builds a UAC
  collection in `data_store/raw/UAC/` from every Linux disk or VM image in `data_store/raw/collections/`
  and `data_store/raw/disk_images/`. An image that has one is skipped.

### Changed

- **Every Ansible collection comes from GitHub.** `requirements.yml` names the repositories
  of `community.docker`, `ansible.posix` and `community.crypto`, in the versions they had,
  and `community.library_inventory_filtering_v1` 1.1.5, which `community.docker` needs.
  `setup-environment.sh` installs them with `--offline` and asks no Ansible Galaxy server.
  The checks refuse a collection that comes from elsewhere, and
  [`ansible-standards.md`](docs/reference/ansible-standards.md) says so. The standard also no
  longer asks for the deprecated `ansible_managed` option of `ansible.cfg`.

### Security

- **What a setup and the tests fetch is held to a commit or a checksum.** `requirements.txt` has the
  checksums of every Python package and is compiled from the new `requirements.in`, and
  `setup-environment.sh` installs nothing else. It holds the Go toolchain to `go/toolchain.sha256`, which
  the weekly raise writes, instead of a checksum from the server that the toolchain comes from. The
  collections in `requirements.yml` and UAC in `make-uac-collection.sh` are pinned by full commit, the
  images of the Molecule and UAC runners by digest, and the key of Docker's repository by checksum.
- **The images of the Elastic stack are compared with their digests** (`dxdfir_elastic_digests`) before a
  deploy runs them and before `save-docker-images.sh` saves them.
- `cryptography` stays below 51, which warns of DSA on every command of Ansible.
  Dependabot leaves it out, and `ansible-core` from 2.22 on, which needs Python 3.13.
- **Dependabot can raise the images of the Molecule runner.** Its Dockerfile is in `scripts/`: below `.github/`
  GitHub lets Dependabot change workflow files alone.
- Docker's apt source is written as a deb822 file, `docker.sources`: `apt_repository` is deprecated.

## [0.8.0] - 2026-12-26

Every tool image is built on the latest release of its tool. The detection lane
gains Zircolite, log2timeline and the signatures read UAC collections, and
Elasticsearch takes every row of a case. **Build and load each case again after the
upgrade**: the values in it are written in one form now.

### Added

- **The practices of the [OpenSSF](https://openssf.org/).** Its Scorecard runs every
  week and shows what it finds under *Security, Code scanning*. `SECURITY.md` says by
  when a report is answered, and GitHub's form for a private report is switched on.
- **Zircolite in the detection lane (Sigma over Windows and Linux).** The
  signatures lane gains a fifth sub-tool, `zircolite`, from GoDFIR-toolz
  signatures `v0.4.0` (`get_sybers.godfir_run` 0.2.10). It runs Zircolite's
  SigmaHQ rulesets over Windows `.evtx` and over Linux auditd and Sysmon for
  Linux logs, on every event-log host, every Linux host (`raw/logs/linux`,
  newly wired into the lane as `godfir_signatures_linux_dir`), every disk
  image and VM disk, and every UAC collection. Records land in
  `detections/[<case>/]zircolite/<host>/zircolite.jsonl`. Its **records mode**
  also runs SigmaHQ, fitted at image build onto godaemonhunter's native record
  fields, over what godaemonhunter already parsed for the same scope
  (`godfir_signatures_daemonhunter_dir`), into
  `detections/[<case>/]zircolite-daemonhunter/<asset>/`: Linux execve events,
  sudo/cron command lines, shell history and syslog/journal keywords, and a
  Mac's shell history. More macOS coverage (processes, file creations) waits
  on Go parsers that emit those records. The detections
  ingest pipeline maps them to `event.module: zircolite`, `threat.*` from the
  MITRE columns and Zircolite's own columns under `zircolite.*`
  (`zircolite.input` raw or `daemonhunter`), so its
  `Details` string never collides with Hayabusa's `Details` object; an
  auditd row names no host, so the scanned item stands in. `dx process logs`
  and collection-scoped runs scope `logs/linux` for the lane, and its
  progress counts `zircolite.jsonl`. Operator rules and a minimum level:
  [signature rules](docs/Signature-Rules.md#zircolite-sigma-over-windows-linux-auditd-and-sysmon-for-linux).
- **log2timeline and signatures over UAC collections.** The plaso and
  signatures lanes now read the `UAC` lane as well as godaemonhunter. Each
  image reads the archive itself through its baked gomount, which needs
  GoDFIR-toolz plaso and signatures `v0.3.0` and `get_sybers.godfir_run`
  0.2.9. plaso timelines a collection's host files plus UAC's `bodyfile`
  with `linux,macos,bodyfile,!filestat`: the bodyfile carries the host's real
  file-system times, and `filestat` would only report the staging copies'.
  The signatures scan streams a collection's files through goyara. `group_vars`
  wires `godfir_plaso_uac_dir`, `godfir_signatures_uac_dir` and a disk-backed
  `godfir_plaso_work_dir` (`processed/_scratch/plaso/`). `dx process UAC`
  and collection-scoped runs pick up both lanes. The log2timeline ingest
  pipeline maps a UAC event's path back to the host path, and a bodyfile
  row's `file.path` to the file it describes. See
  [processing lanes](docs/architecture/processing-lanes.md).
- **Fuzz tests for what `dx` takes from the evidence and from the tools' logs:** the
  classifier and its UAC probe, the sort and its manifest, the log tail, and all that
  is printed. Each says what holds for every input. Writing and running them showed
  the first seven faults below.

### Fixed

- **`dx sort` and `dx register` could move evidence out of the collection.** A link
  in the evidence called `logs`, `filesystem` or `other_raw_data` took the files of
  the lanes below it, such as `logs/winevt`, to wherever it points. The guard looked
  at the lane's own folder and not at the one above it. Such files are skipped now,
  with the reason.
- **A file called like a lane's folder (`memory`, `pcaps`, `logs`) ended the sort.**
  The rest of the evidence stayed where it was, and the summary said that there was
  nothing to sort. The files of that lane are skipped with the reason, and all others
  are sorted. A second sort files them, once that file has gone to its own lane.
- **`dx register` waited for ever at a named pipe** in the dropzone folder.
- **A file that only mentions a member of an Office or Android archive was filed as
  one.** `AndroidManifest.xml` in the first 64 KiB, as a request in a syslog can put
  it there, sent the log to `mobile/`, which no lane reads. Only a ZIP is one now, as
  the taxonomy says.
- **A name in the evidence could act on the analyst's terminal:** set its title, write
  to its clipboard, clear what was printed or turn the text around. Such characters
  are shown as escapes (`\x1b`, `\u202e`), and taken out of the tools' log lines.
- **A file name with a line break added a line of its choice to
  `.collection.hashes`,** with a sum for another file. Such a name is escaped as
  `sha1sum` does it, and `sha1sum -c` reads it.
- **`dx process` miscounted a repeated log line** that itself ends in a count, such as
  `(x5)`.
- **`dx sort` and `dx register` say why they stopped.** The summary ended with "nothing
  to sort" and the reason was lost.
- **`byakugan_loader` can load a new case.** With `--no-setup`, Elasticsearch
  refused every document of a case it did not have yet, in every stream but the
  lookup index: the first one sets the stream's constants, and the account had no
  privilege for that. Its `logs_car_writer` role has `auto_configure` now. It
  still cannot change or delete a document. Run `dx deploy stack` again on a
  stack that is already up.
- **`setup-environment.sh` replaces a Go toolchain that is older by a patch.** It
  compared the minor version alone, so a host with Go 1.27.1 kept it and the build
  then refused a `go.mod` that asks for 1.27.5.
- **`setup-environment.sh --help` prints its usage.** It printed the first lines
  of its own code.
- **The YARA disk and UAC scan's hits never reached Elasticsearch.**
  Filebeat's run-summary exclude list named `yara/<item>/scan.jsonl`, but
  that file is the scan's hit records, not an index. Only `suricata.jsonl`
  and `hayabusa.jsonl` are excluded now, so the scan's hits on disk images
  and UAC collections ship with the YARA processing they already had.
- **Hayabusa failed on every Linux or Mac disk image** ("No .evtx files were
  found"), so a run over a mixed disk-image tree ended partial. Fixed in the
  signatures `v0.4.0` image: an image with no `.evtx` is an empty result.
- **`dx process` counted no detections for a collection-scoped signatures
  run.** The progress watcher looked under `detections/<sub-tool>/<collection>/`,
  but the lane writes `detections/<collection>/<sub-tool>/` (group_vars'
  `godfir_signatures_out_dir`, and the layout Filebeat routes). It now scopes
  like every other lane (`detections/<collection>/`) and counts each
  sub-tool's own output file there. The docs' layout lines say the same.
- **`dx process logs` and `dx process other_raw_data` skipped the detection
  lane.** Its spec listed only pcaps, disk images, VM files, memory and UAC,
  though the lane also runs Hayabusa over `logs/winevt` and yara over
  `other_raw_data`. The spec now reads every subdir the collection map scopes
  for it, and a test holds every lane's spec and collection scoping to the
  same set.

### Changed

- **The pipeline runs the tool images of 26 December 2026** (`get_sybers.godfir_run`
  0.2.13), each built on the latest release of its tool:
  signatures `v0.5.3`, byakugan `v0.4.2`, zeek `v0.2.4`, anamnesis `v0.6.1`,
  plaso `v0.3.5`, gowindowlicker `v0.4.1`, godaemonhunter `v0.5.0`, gomount `v0.7.1`. What
  you notice:
  - **Every disk image and memory image has to be read again.** Files that Windows
    compresses came out of a disk image empty or wrong, and nothing said so: event
    logs, registry snapshots, crash dumps, and programs packed by CompactOS. On a
    public sample disk 107 of 141 event logs were empty. Of memory images the host
    name, the TCP states and the user of a registry row were missing or wrong.
  - **Each case has to be built and loaded again.** Byakugan 0.4.0 writes a value in
    one form whatever its source wrote: `HKLM` for `HKEY_LOCAL_MACHINE`, `REG_SZ`,
    hashes, DNS names and integrity levels in small letters. An indicator from a feed
    finds the row it is about now. No id of a row changes.
    [byakugan's README](https://github.com/Get-Sybers/GoDFIR-toolz/blob/main/byakugan/README.md)
    says how to load a case again.
  - **Elasticsearch takes the rows it refused**: every Windows logon (4624 and
    4625), Zeek's DNS queries, the processes of a memory image that have a SID, and
    its UDP sockets. The CAR trees always had them.
  - `user` in the CAR rows of a memory image is `SYSTEM`, `LOCAL SERVICE` or
    `NETWORK SERVICE` for the service accounts, the names the other lanes use.
  - The detection lane runs YARA 4.6.0, Suricata 8.0.9, Hayabusa 4.6.0 and
    Zircolite 4.12.0, with their newest rules.
- **CI makes the releases.** Once a version section of this file is merged and
  `all_green`, the job `release` tags the commit and makes the GitHub release with
  that section. It also sets `go/vX.Y.Z`, the tag by which Go finds the front-end:
  `go install github.com/Get-Sybers/DX_DFIR/go/cmd/dx@latest` works from this
  release on. `scripts/dev/set-version.sh` makes the two edits a release needs.
- **CI is a caller of [BalrogsGate](https://github.com/Get-Sybers/BalrogsGate),
  pinned to `v0.8.0`.** `checks.yml` became `ci.yml`. BalrogsGate's lint, docs, Go
  and Ansible gates check what every repository has in common, on every file and
  with every optional shellcheck and golangci-lint rule this repository sets.
  `make conform` (`run-checks.sh --own`) holds the rules that are this
  repository's alone, and a check in it that cannot run now fails instead of
  being skipped. `all_green` is the one result. `smoke.yml` still runs the smoke
  test every night, as `make smoke`. What runs where:
  [Checks and Smoke](docs/reference/build-and-test.md#11-what-this-repository-runs).
- **Go 1.27.5.** The front-end was built with 1.27.1, whose standard library has
  seven known vulnerabilities that `govulncheck` finds in reach of it.
- **Files brought to the lint rules, behaviour unchanged:** shell scripts, YAML,
  Markdown and spelling, a few names in the Go code, and code nothing called.
- **`elastic/` has a folder for each Elastic product**, the layout the
  Byakugan engine's own tree takes with its restructure: `filebeat/` is
  `beats/filebeat/`, `pipelines/` and `templates/` are under `elasticsearch/`,
  `dashboards/` and `spaces/` are under `kibana/`. What the stack is given is
  the same. The first deploy after this refreshes the pipelines and templates,
  because each file names its own place, and so rolls every `logs-dxdfir.*`
  stream over once; it also recreates the filebeat container, whose config is
  mounted from the new path (its registry is in a volume, so nothing is read
  twice). A `dxdfir_elastic_config_dir` that points at a tree of your own needs
  the same move: the deploy now stops, before it touches a container, when the
  tree does not have this layout.
- The documents and the CLI help name the Byakugan engine by its sub-tools, not
  by the modules and files inside it, which its restructure moves.
- **Plaso timelines land beside their storage file.** With the new
  `godfir_run` pin, an image's storage file is
  `log2timeline/[<case>/]<image>/<image>.plaso`, and `timeline.jsonl` sits
  beside it. The old image wrote `<image>/<stem>.plaso` and rendered the
  timeline into a second `<image>_<stem>/` folder. Re-run with `--force` to
  move an existing image's output.

### Security

- **Two of the pinned Python packages had a published vulnerability.** `certifi`
  2026.11.20 (was 2026.7.22) no longer trusts `emSign ECC Root CA - G3`, eight of whose
  intermediate keys were compromised: whoever has one could pose as any host to
  `requests` and `pip` (GHSA-6q48-6c7w-9gw2). `wcmatch` 13.0.1 (was 11.0.1), which molecule
  uses, no longer hangs on a crafted path (CVE-2026-132276, CVE-2026-141598). It needs
  `bracex` 3.3.

## [0.7.0] - 2026-10-20

The arc since 0.6.0: the host Python package is gone and the CLI is the Go `dx`
binary, image builds split out to the GoDFIR-toolz galaxy, the stack is
Elastic-native, and the processing lanes gained macOS, a UAC lane, evidence-asset
identity, and flat per-asset output.

### Added

- **Evidence-asset identity on every lane row** — each record carries the artefact
  spindle (`host.id` / `disk_serial` / `volume_guid` / `image_sha256`); gopinfo
  v0.3.0 and gomount v0.4.0 emit it, and the `logs-dxdfir-*` Elastic pipelines set
  `host.id`.
- **macOS** — godaemonhunter hunts a Mac; gomount reads Apple disk images (DMG/UDIF),
  APFS and HFS+/HFSX; the host lanes run on a collection's disk images and VM disks;
  the evidence taxonomy gains `logs/linux` and `logs/macOS`.
- **The UAC lane** — UAC collections are hosts (`data_store/raw/UAC/`), carried
  through godaemonhunter end to end.
- **The STIX / OpenCTI exchange lane** — `dx byakugan export-stix` / `behaviour` /
  `pull` / `sightings` drive the engine's STIX 2.1 / OpenCTI exchange through ansible.
- **The Elastic config tree** (`elastic/` at the repo root) is the single source of
  truth, with Kibana spaces **DX DFIR** (the default; avatars supported), **Byakugan**
  (`dx byakugan load --kibana`) and **malcolm**.

### Changed

- **Flat processing-lane output** — `processed/<proc>/<case>/<subtool>/<asset-id>.jsonl`,
  one file per (sub-tool, evidence asset) keyed by the gomount spindle id
  (`disk_serial` → `volume_guid` → `image_sha256`, else host/item name). Same-asset
  acquisitions append; byakugan dedupes per row and is flat-aware for the CAR build.
  godaemonhunter's Layer-1 knowledge store stays per-item.
- **The CLI is the Go `dx` binary, `dx <verb> <noun>`** (replacing the Python Typer
  `dxdfir`); `process` takes a raw-evidence type as scope, not only a collection.
- **Two-galaxy split** — GoDFIR-toolz owns the image inventory and build logic,
  DX_DFIR only deploys; ansible is the sole container driver (the `images.py` guard
  and repo-root `images.yml` are retired), and smoke CI builds the whole manifest.
- **Elastic-native stack** — `dx deploy stack` deploys it directly (no docker-compose),
  installs Docker when the host lacks it, reads the host before requiring anything,
  and self-heals a short image store. `byakugan-load` mounts `/output` as a named
  docker volume, so the CAR load never touches the processing filesystem.
- The byakugan engine (renamed from PIIAT-MitreCar) pins to its flat-aware main; the
  Eric Zimmerman family is all-Go and Linux-native under the `get-sybers/` namespace;
  the memory lane recovers PDB-derived process fields offline via a persistent symbol
  cache; `godfir_images` re-verifies already-present images against the manifest.

### Fixed

- `dx purge evidence` / `dx purge car` remove flat lane output, and cleanup keeps the
  whole tracked skeleton.
- `dx byakugan load` reaches the engine container again, and Filebeat evidence ingest
  is restored.
- **Fresh-operator setup** — `dx deploy stack` / `dx build images` run unprivileged;
  nothing lands under `/opt/dxdfir` or `~/.ansible`; `dx` works in any shell right
  after `setup-environment.sh`.
- The UAC probe folds member names exactly as gomount does, and
  `make-uac-collection.sh` no longer passes an empty `--case-number`.

### Removed

- **The host Python package** (`python/`, ~4,000 lines) — byakugan owns the engine,
  GoDFIR-toolz owns the detections.
- SOF-ELK, the Kusto/ADX layer, the Python Typer front-end, the Python/shell
  container wrappers, the repo-root `images.yml`, the committed man page, and the
  setup-environment symlink shims.

## [0.6.0] - 2026-08-30

### Added

- Materialized MITRE CAR: the engine ([PIIAT-MitreCar](https://github.com/Get-Sybers/PIIAT-MitreCar)) normalises each source to `car_<object>.jsonl`, ingested as the 13 `mitre.car_*` tables + `car_relationships`, with `Car()`/`CarObjects()` views.
- `dxdfir build-car` (build the per-source CAR stores) and `dxdfir car-timeline` (one property-rich, time-ordered timeline from car.db + superset.db).
- `dxdfir ingest --only car` loads the CAR stores into `mitre.car_*`.
- Zimmerman (EZ-Tools) lane: hardened `dxdfir/*` containers (RECmd, SRUM via Plaso, MFT, …) → CAR.

### Changed

- CAR extraction moved into the PIIAT-MitreCar engine (pinned submodule); memory/Volatility driven via the [Anamnesis](https://github.com/Get-Sybers/Anamnesis) CLI. `40-mitre.kql` is now the materialized tables, schema generated from the engine model.
- `dxdfir verify-car` rewritten against the `mitre.car_*` tables; `car_action` validated against the engine model's vocabulary.

### Removed

- The query-time `Car*()` / `Car<Object>_<Artefact>()` KQL functions — no backwards compatibility; read the `car_*` tables directly.
- The Velociraptor lane (role, playbook, ingest source, `host.VelociraptorJson`).

## [0.5.0] - 2026-08-28

### Added

- **Plaso loose-artefact sources** (`--loose-dir` / `dxdfir_plaso_loose_dir`): one
  folder per host (/var/log copies, mobile filesystem dumps, triage output),
  parsed by log2timeline as directory sources — how the non-image OS families
  reach the timeline. Opt-in (loose trees can be very large).
- **Per-OS CAR validation**: `dxdfir verify-car` now asserts the Linux-facing
  sources with expected values (utmp login/logout + user round-trip, sshd
  logins with client port, cron command/exe round-trip) and reports an
  **OS-family coverage summary** (Windows events/disk/memory, Linux/Unix,
  macOS utmpx/fseventsd, network) so the release gate requires every family,
  not one standing in for all. Proven 66/0 over: Windows XP + Security/Sysmon,
  the 2020 Linux threat-analysis server logs (CentOS + Debian-style + pfSense;
  84k cron runs, real attacker logins), the macOS 2019 tuck image, an Android
  Nexus image, Volatility memory, and Zeek captures.
- **`dxdfir verify-car`** (`get_sybers_dxdfir.carcheck`) — the promotion gate for
  CAR correctness at the ADX level across EVERY lane, ported to Python from the
  original shell harness: asserts expected field VALUES (not just presence) per
  CAR source, round-trip fidelity (each normalized field == its native source
  field), per-artefact identity (every row carries a non-empty SourceFile —
  never data compiled together), roll-up no-fabrication (union == sum of
  sources), that no-producer sources (velociraptor: Srum/RECmd) stay empty, and
  the Plaso-extraction guards (process exe is a program never a parsed
  .pf/hive/$MFT; MFT names the file it describes; UsnJrnl deletes surface).
  Proven green (59/0) on a clean run over host Sysmon + Windows Security,
  network Zeek, memory Volatility (7 objects), and a Windows disk image
  (prefetch/amcache/MFT/UsnJrnl). Replaces the retired `tests/car-runthrough.sh`.

### Fixed

- **CAR-model logic (from a Fable audit against the pinned Volatility 2.28.0 /
  Plaso 20260720 field names)** — bugs a value run-through over Sysmon-dominated
  evidence could not surface: `CarProcess_Plaso` mapped exe/image_path to the
  parsed artefact's own path (a `.pf`/hive/`$MFT`) instead of the executed
  program (H1/H2); `CarFile_Plaso` labelled every MFT row `\$MFT` (H3) and every
  UsnJrnl row `modify`, hiding deletes (M3); `CarService_Evtx` read 7045's keys
  for 4697 (M1); `CarUserSession_Security` read the wrong keys for 4778/4779
  (M2); Sysmon-23 file hashes dropped (M5); svcscan `Binary (Registry)` skipped
  (M6); amcache sha1 / BAM sid wrongly sourced (M4/M7); plus identity/representation
  fixes (SourceFile aliases, Velociraptor host/fqdn, packet_count null,
  vocabulary calls for 4625/4648/4779). Also added provider/Channel guards.
- The `dxdfir` CLI now declares the Python docker SDK (`requests`, `docker`) as
  dependencies — `dxdfir deploy`/`ingest` drive community.docker and failed on a
  clean install (and would have failed from the offline wheel bundle, which is
  built from these declared deps).

### Changed

- **Container posture reworked from the ansible-run-role model to a minimal /
  attack-surface-reduction model** — stronger against both container escape and
  a supply-chain-compromised tool. The runtime images no longer ship ansible or
  an in-container allow-list; each is stripped to the tool (tool-as-ENTRYPOINT),
  with no shell or python except where the tool needs them (yara keeps sh;
  volatility/plaso keep python). Build-time ansible hardening is kept (removed
  from the final image): uid 0 renamed `ansible` and locked, sudo/su and
  package managers/pip removed, setuid stripped, runs as uid 2000. Every
  processor `docker run` now adds `--read-only --tmpfs /tmp --pids-limit 512`
  on top of `--cap-drop ALL --security-opt no-new-privileges --network none`.
  Images shrank substantially (yara 66→40MB, suricata 209→55MB, evtxecmd
  263→93MB).

### Added (offline packaging, image guard)

- **Offline packaging** (`scripts/package-offline.sh` + `scripts/setup-offline.sh`):
  one portable `dxdfir-offline-<ver>-<arch>.tar.gz` carrying the hardened
  images, the CLI + deps as wheels, the pinned collections, the repo, and
  `data_store/dependencies/` (signature rulesets, Hayabusa binary, Volatility
  symbols, EvtxECmd) — set up on an air-gapped host with zero network:
  manifest-verified first, `dxdfir verify-images` proves the loaded inventory
  last. `save-docker-images.sh` now saves the built `dxdfir/*` images instead of
  pulling them, and gained `--build` / `--verify`.
- **Start-time image inventory guard** (`get_sybers_dxdfir.images` /
  `dxdfir verify-images`): each processor preflight refuses to run unless the
  tool image is a known hardened `dxdfir/*` image (label + uid 2000 + expected
  name); the audit flags any unexpected `dxdfir/*` image on the host — something
  added to the namespace that should not be there. The role verifies each build
  with a shell-free `docker export` scan.

## [0.4.0] - 2026-08-27

### Added

- **Build-it-yourself hardened tool containers** (`docker/{yara,suricata,zeek,
  volatility,plaso,evtxecmd}`), Splunk-docker posture: ansible is the
  container's only execution path (pinned `ansible-playbook` ENTRYPOINT running
  the embedded allow-listed run role, `docker/runtime`); interpreters are
  pinned to baked wrappers; the uid-0 account is renamed `ansible` and locked;
  sudo/su and package managers removed; every setuid bit stripped; tools run as
  uid 2000. Hardening is applied by ansible inside every build
  (`docker/hardening/harden.yml`) and squashed.
- `dxdfir_images` role + `dxdfir-build-images.yml` playbook: builds every image and
  verifies the hardening contract statically and from inside the running
  container; molecule scenario proves a non-allow-listed argv is refused.
- Runtime breakout mitigations on every processor `docker run`
  (`get_sybers_dxdfir.container`): `--cap-drop ALL`,
  `--security-opt no-new-privileges`, `--network none`; Volatility ISF symbol
  fetch is an explicit opt-in (`--symbols-online` /
  `dxdfir_volatility_symbols_online`).
- Suricata per-pcap tuning template with the consolidated `SURICATA_VARS`
  registry; every stock suricata.yaml var auto-derived from each capture's own
  traffic and recorded for the operator.
- ansible-lint (production profile) gate; `requirements.yml` wired into
  setup-environment and enforced in CI; pipeline-agnostic `process.yml` per
  role with block/rescue diagnostics and check-mode support; molecule
  scenarios repaired and runnable via the containerised harness.

- The `dxdfir_deploy_adx` role now carries the retired shell deploy's remaining
  security properties: an isolated (masquerade-off, never `--internal`) docker
  network on by default (`dxdfir_deploy_adx_isolated`) with egress probed from
  inside the container after start, a read-back assertion that no port is bound
  to the wildcard address, and a preflight gate that refuses a non-local bind
  unless `dxdfir_deploy_adx_expose=true` is set as well (the Ansible equivalent
  of the shell's "type `expose`" prompt).
- The YARA lane's **disk** and **memory** sources are now in the Python processor
  (`get_sybers_dxdfir.signatures.yara`): disk images mounted read-only in place
  (ewfmount → ntfs-3g, FUSE; nothing extracted) → `disk.jsonl`, and process
  memory via Volatility 3 `windows.vadyarascan` (matches carry PID context) →
  `memory.jsonl`. `--yara-sources` selects sources; the mount/scan invocations
  are pure, unit-tested helpers.

### Changed

- Plaso is built from pinned PyPI with the libyal stack compiled from source
  (GIFT stable lags the `--output_fallback_hostname` the pipeline requires).
- No third-party tool image is pulled at runtime; the proprietary Kusto
  emulator (localhost-gated) and the stock .NET runtime (operator-supplied
  EvtxECmd mode) are the only remaining pulls.
- `data_store/.gitignore` prunes traversal (anchored skeleton whitelist);
  `git status` 25s → 0.014s.

### Removed

- The last data-pipeline shell scripts: `deploy-kusto.sh`,
  `apply-kusto-schema.sh`, `ingest-kusto.sh` and `scripts/lib/`
  (`docker-lifecycle.sh`, `kusto-api.sh`, `l2t-split.py`). The framework fully
  implements them — `dxdfir deploy` (the `dxdfir_deploy_adx` role +
  `get_sybers_dxdfir.deploy`) and `dxdfir ingest` (the `dxdfir_ingest_adx` role +
  `get_sybers_dxdfir.ingest`, whose `prepare.split_l2t` superseded `l2t-split.py`).
  The smoke test now deploys its throwaway emulator through `dxdfir deploy`,
  and the check harness asserts the localhost-bind, EULA-disclosure, isolation,
  ephemeral-default, readiness, endpoint-routing, Zeek-routing, l2t fan-out and
  staging-hygiene guarantees against the role and the Python modules instead of
  the deleted scripts. Not carried over: `KUSTO_REPLACE` (the role converges
  idempotently; remove the container for a fresh ephemeral instance) and
  `--purge`/`--purge-only` (ephemeral default — `docker rm -f kusto-emulator`
  is the purge).
- The retired per-source `process-*.sh` scripts (`process-zeek-ALL.sh`,
  `process-evtx-EvtxECmd.sh`, `process-volatility.sh`,
  `process-log2timeline-Dynamic.sh`, `process-velociraptor.sh`) and the dead
  `process-log2timeline-JSON_Line.sh` — their behaviour lives in the
  `get_sybers_dxdfir` processors (`dxdfir process <source>`). The deploy/apply/ingest
  scripts remain.
- The signature-lane shell scripts (`process-signatures.sh`,
  `scripts/signatures/{yara,suricata,hayabusa}.sh`, `scripts/signatures/lib/disk-image.sh`)
  — fully ported to `get_sybers_dxdfir.signatures` (the `dxdfir_signatures` role /
  `python -m get_sybers_dxdfir.signatures`). Not carried over: the shell lanes'
  online provisioning of the YARA-Forge starter, ET Open (`suricata-update`) and
  the Hayabusa binary — rules/binaries are operator-supplied (the Python
  `--fetch` provisions the pinned DetectRaptor YARA set).

## [0.3.1] - 2026-08-26

### Fixed

- `dxdfir` CLI worked only where `ansible-playbook` happened to be on `PATH`.
  `ansible-core` is now a declared dependency of the package and the CLI resolves the
  `ansible-playbook` installed alongside it, so `dxdfir process`/`ingest`/`deploy`/`detect`
  work on a clean install.
- `scripts/setup-environment.sh` now installs the `dxdfir` CLI (into a dedicated venv),
  not just Docker and the userland tools.
- `dxdfir list` now inventories the evidence staged under `data_store/raw` (per source,
  with file counts and whether it is staged) instead of just naming the source types.
- `-h` is accepted everywhere as an alias for `--help` (`dxdfir -h`, `dxdfir process -h`,
  …), each level showing its own options.

### Added

- Root `README.md` **Quick Start**: clone -> `setup-environment.sh` -> `dxdfir deploy`
  -> `process` / `ingest` / `detect`.

## [0.3.0] - 2026-08-26

### Added

- Hayabusa (Sigma detection) inside the evtx lane (`get_sybers_dxdfir.evtx --hayabusa`,
  `dxdfir_evtx_hayabusa`), scanning the same `.evtx` the lane collects — loose or
  disk-image-extracted.
- Disk-image EVTX extraction in the evtx lane (`--image-src`): WindowsEventLogs pulled
  from E01/raw/VMDK with log2timeline/plaso `image_export.py` (`get_sybers_dxdfir.imageexport`).
- Suricata tuning: `--home-net` / `--external-net` / `--suricata-set`, and
  `--auto-home-net` (HOME_NET derived per-pcap from the observed private subnets).
- DetectRaptor YARA provisioning (`get_sybers_dxdfir.signatures.detectraptor`): commit-pinned,
  sha256-verified fetch merged into the yara-rules ruleset.
- Pipeline smoke test (`tests/smoke-test.sh` + the `smoke` CI workflow): runs the real
  evtx -> EvtxECmd -> ingest pipeline over sha256-pinned Sysmon fixtures and asserts the
  CAR objects populate correctly.
- `docs/Signature-Rules.md`: adding your own YARA / Suricata rules (and tuning HOME_NET).
- **Detection orchestration** (`get_sybers_dxdfir.detect` + `dxdfir_detect_adx` role +
  `dxdfir detect`), modelled on DetectRaptor's StartHunts runner: a registry where
  each detection declares the processed data it targets (an ADX `db.Table` or a
  signature-lane JSONL output), a runner that surveys what is actually present and
  executes only the applicable detections (KQL detections run engine-side via
  `.set-or-append`; JSONL detections stream their lane files), and a unified
  `misc.Detections` output — every hit tagged with detection id, severity, ATT&CK
  techniques, source and a per-sweep `RunId` (`kusto/schema/50-detections.kql`,
  with `DetectionsLatest()`/`DetectionSummary()` views over the newest sweep).
  Seeded with 11 detections spanning EvtxECmd, Plaso prefetch, Zeek, Volatility,
  Velociraptor and the three signature lanes.

### Fixed

- `EvtxPayload()` parses EvtxECmd's JSON payload; it matched only the legacy XML shape
  before, silently emptying every Sysmon/Security-derived CAR field (command line, parent,
  service name/path, Sysmon network 5-tuple, driver/module/thread).
- `CarFlow` end_time preserves sub-second connection duration (was truncated to whole seconds).
- `ZeekSsl()` drops the always-null `Ja3` projection (base Zeek never emits it).

## [0.2.0] - 2026-08-21

### Changed

- Rebuilt the pipeline as three layers: the **`dxdfir` CLI** → the
  **`get_sybers.dxdfir` Ansible collection** (one role per source, one action per task)
  → the **`get_sybers_dxdfir` Python package**. Ten per-source roles/processors, each
  targeting ADX or SOF-ELK via `--pipeline adx|sofelk`. The legacy `process-*.sh`
  scripts remain as the legacy layer.
- Ran the Kusto backend end-to-end against the real `kustainer-linux` engine; all
  nine MITRE CAR objects return live rows (`CarCoverage()` 9/9).
- Made ADX ingest idempotent via an in-DB ledger, and tolerant of a processed file
  vanishing mid-read (concurrent processing).
- Collapsed the `ingest-kusto.sh` sources into a descriptor table and consolidated
  container lifecycle into `scripts/lib/docker-lifecycle.sh`.

### Added

- `dxdfir` CLI (Typer): `process` / `ingest` / `deploy` / `validate`, a man page, and
  80+ unit tests.
- From-source SOF-ELK image (`docker/sof-elk/`) and a bundled `dxdfir/evtxecmd` image
  (`docker/evtxecmd/`, DLL + `Maps/` baked in).
- Memory lane (Volatility 3) → `memory.VolatilityJson`, feeding the memory CAR
  objects (process/module/driver/service/thread/user_session/file/registry).
- Velociraptor loader → `host.VelociraptorJson`, re-sourcing `CarRegistry()`.
- Linux log processing with Plaso (syslog / auditd / utmp) and cross-platform
  `CarUserSession()` / `CarService()` / `CarProcess()`.
- Kusto schema: five databases, typed tables + ingestion mappings, and the MITRE CAR
  model as KQL functions pinned against MITRE's `car_data_model.json`.

### Fixed

- First live-emulator run: bracket-quote reserved database names (`network`),
  `0L` → `long(0)`, broadened the `CarFile` `modify` classifier, confirmed `tolong()`
  hex-pid conversion, and a dozen first-cut defects (query-vs-mgmt endpoint routing,
  per-host EvtxECmd staging collisions, empty-response handling, Zeek sentinel
  coercion, `ppid` source, header/`ignoreFirstRecord` handling).

### Removed

- The entire Splunk stack — deploy scripts, the eight Splunk apps, the in-container
  Ansible, and the ESCU lookups. The Kusto emulator is the analysis backend now.
- The KAPE automation (PowerShell, `KapeJson`); Velociraptor offline collectors
  (EZ Tools) take its place.
- Renamed the project `Splunk_DFIR` → `DX_DFIR`.

## [0.2.0-beta] - 2026-08-04

First versioned release, on the (since-retired) Splunk backend.

### Added

- Licensing: `LICENSE` (Apache-2.0), `NOTICE`, and `THIRD_PARTY_NOTICES.md`.
- The MITRE CAR data model + field mapping (Splunk `MITRE_CAR_App`), generated from
  the vendored `car_data_model.json`.
- Windows Event Log ingestion (`process-evtx-EvtxECmd.sh` + `EvtxECmd_App`), and this
  `CHANGELOG.md`.

### Changed

- `deploy-splunk.sh` gained `--purge` / `--persist`; redeploy became the default;
  first-party app versions demoted `1.0.0` → `0.2.0`.

### Security

- Network-isolated the Splunk container and closed an evidence-leak hole in
  `data_store/.gitignore`.

### Fixed

- Ten defects found by auditing the pre-versioned line — Splunk UI reachability,
  `--purge` safety, the `host` inputs-field literal, and the repository-root
  resolution across seven scripts, among others.

The pre-beta line is frozen on the
[`deprecated`](https://github.com/Get-Sybers/DX_DFIR/-/tree/deprecated) branch.
