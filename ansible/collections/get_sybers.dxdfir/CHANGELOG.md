# Changelog — get_sybers.dxdfir collection

Collection-level changes only; the project-wide history lives in the repository
root [CHANGELOG.md](../../../CHANGELOG.md).

## [Unreleased]

### Added

- **The slopmop lane.** The playbook `dxdfir-process-slopmop` runs
  `get_sybers.godfir_run.godfir_slopmop`, and `group_vars` wires its inputs: the
  disk-image, VM and UAC trees, `processed/slopmop[/<collection>]` and the
  disk-backed `processed/_scratch/slopmop[/<collection>]`. `requirements.yml` pins
  `get_sybers.godfir_run` 0.2.17 at GoDFIR-toolz `2ea0e40` (#162, #164, #166), which
  adds the lane and records the content digest of the published `slopmop v0.9.0`. `dxdfir_stack` deploys the pipeline, the model and the stream template of
  `logs-dxdfir.slopmop-*` with the rest of the config tree.

- **Velociraptor's rows in Elastic.** `dxdfir_stack` deploys the pipeline, the model and the
  stream template of `logs-dxdfir.velociraptor-*` with the rest of the config tree. The lane
  that writes the rows runs in `dx` and has no playbook.

- **Zircolite in the detection lane.** `group_vars` wires
  `godfir_signatures_linux_dir` to the Linux hosts lane (`dxdfir_linux_dir`),
  so the new `zircolite` sub-tool reads each Linux host's auditd and Sysmon
  for Linux logs beside the event-log hosts, disk images, VM disks and UAC
  collections it already gets, and `godfir_signatures_daemonhunter_dir` to
  godaemonhunter's output for the same scope, for its records mode.
  `requirements.yml` pins `get_sybers.godfir_run`
  0.2.10 at GoDFIR-toolz main `55678a0` (#135 and #136), which records the
  published `signatures v0.4.0` image's content digest. The signatures
  playbook's play name says so.

- **The plaso and signatures lanes read UAC collections.** `group_vars` wires
  `godfir_plaso_uac_dir` and `godfir_signatures_uac_dir` to the `UAC` lane
  (`dxdfir_uac_dir`, scoped per collection by the front-end), plus
  `godfir_plaso_work_dir` (`processed/_scratch/plaso[/<collection>]`), the
  disk-backed `/work` the plaso image stages a collection and spools a
  gzip'd one on. `requirements.yml` pins `get_sybers.godfir_run` to the
  GoDFIR-toolz change that adds those inputs plus the recorded `v0.3.0`
  content digests of the plaso and signatures images (GoDFIR-toolz #132,
  #133). The two playbooks' play names say so.
- **`dxdfir_export`'s gomount contract copy re-synced** with GoDFIR-toolz
  gomount v0.4.0: UAC collections, `stream --all`, `--hash` and the
  evidence-asset manifest keys. Descriptions only; the role's runs are
  unchanged.

- **`dxdfir_evidence` discovers UAC collection archives.** Two new inputs,
  `dxdfir_evidence_archive_trees` (the trees to recurse — the inventory wires
  the `UAC` lane, `dxdfir_uac_dir`, taxonomy-driven like the other lanes) and
  `dxdfir_evidence_archive_regex` (by name: `.tar.gz`, `.tgz`, `.tar`, `.zip`;
  the tool confirms the content), register `dxdfir_evidence_archives` —
  `[{tree, rel, name}]`, the shape of a disk image, because the
  `godfir_godaemonhunter` lane hunts ON an archive exactly as on an image.
  `group_vars` appends them to `godfir_godaemonhunter_images`; the Windows
  lane never reads them. The role's molecule scenario gains a collection (+
  its acquisition-log sidecar, which must not match) and asserts the third
  list. The `dxdfir-process-godaemonhunter` playbook's wording says so.

### Fixed

- **`dxdfir_stack`'s engine gate misread a stale docker-group membership as a
  stopped daemon.** `docker_ensure.yml` / `docker_daemon.yml` probed
  `docker version` as the connection user; on a fresh host, right after the
  same run added the operator to the docker group, the probe's
  permission-denied sent deploy into the start-the-daemon branch (under
  sudo) and the final, unescalated probe then failed. The probes now carry
  the same `become: "{{ __dxdfir_stack_escalate }}"` as the start block's
  wait, a refused probe counts as "running, not reachable by this user"
  rather than down, and a new reusable entry point,
  `tasks/docker_access.yml`, asserts the connection user's own access with
  the remedy (`newgrp docker`, a new login, or root): the stack preflight
  runs it after `docker_ensure`, `dxdfir_images` before its first pull
  (where the godfir_images docker module used to fail with a raw
  PermissionError).

### Changed

- **What each `get_sybers.godfir_run` pin brought, newest first**, moved here
  from the comments in `requirements.yml`, which now describe the current pin
  only. `images.yml` at a pin records the release and the content digest of
  every tool image: pull an image by its `:<release>` tag, then verify it
  against that digest. A pin is a commit SHA, not a release tag, because the
  collection is not tagged; it moves to the tag once one is cut.
  - **0.2.13, GoDFIR-toolz main `0d9e2e4`:** #152 and #153 (the images on the
    newest releases of their tools, and the digests of the eight that were
    published). No variable, default or mount that a lane uses changes. An image
    of which a tool cannot read everything ends as `partial` (exit 3) with the
    rest read, where it was given up before. The copy of gomount's contract in
    `dxdfir_export` is the one of the pinned image. Digests:
    - signatures v0.5.3 `sha256:1bf63435e6ba05fb22eaaa4054bf8d328ed902fbc6ad373339730a6c8d60eddd`
    - byakugan v0.4.2 `sha256:34b4f15464c4342c525b2b332a28859ecc1ab71613285cda72e0d9278ef077e1`
    - zeek v0.2.4 `sha256:937b09049719be5962622c1104b68483f5585a3dcf27be91d63e1b7120ca5b2a`
    - anamnesis v0.6.1 `sha256:91d5a09323f2a5753639c77edae97803b4cd2af292605e421b440eb45dad4c5e`
    - plaso v0.3.5 `sha256:5d2e958fd5e52adaa5d3964c5e35e29060fce4dafc3efa390fe8cae59a73eb29`
    - gowindowlicker v0.4.1 `sha256:f975e2cfd94c544d1a344edca9823037bfb7ebd0a688c3d4cb3c945feed0ca35`
    - godaemonhunter v0.5.0 `sha256:dd4fe711ac9819e72309d16ebbe952f7c9d38aa005e87142c94d56fa50fcbab4`
    - gomount v0.7.1 `sha256:e17a9d5a2ac4ca21fda7a286da78f3ca79533f272459b7885549ea17e3f41f86`
  - **0.2.12, GoDFIR-toolz main `b61ce60`:** #148 and #150 (the digests of the
    eight images published on 26 December 2026) on top of #139 to #149. Every image is
    built on the latest release of its tool. No variable, default, mount or exit
    code that a lane uses changes. Digests:
    - signatures v0.5.2 `sha256:5a7f563bfaa1d402108e8c2dff19aefae0846256fea1cbc505c89738bd0130d2`
    - byakugan v0.4.0 `sha256:b724d27bbbf7f4cdd3c583d56bb59c9bdddc614be6f853427845882d90dfced7`
    - zeek v0.2.3 `sha256:23a9c53d541a2aef97247dc4978c94445a3ecd5eead88be7202c8e5f7af1684f`
    - anamnesis v0.5.0 `sha256:6b376f207a0672ab847262db12a793ba06afb027d960b5e66b9ee74d48e683be`
    - plaso v0.3.4 `sha256:e6604a60a2a798b21ed89eabc34e2cce30d395402c5f38596be38be46f311cd5`
    - gowindowlicker v0.3.5 `sha256:5601c0df68f98fbed3ed436721c41e1d5eef9bee3dbbcb045d29a625bdf63ede`
    - godaemonhunter v0.4.4 `sha256:c12b9f0caf3ec38dd01a005a7dd4e750f3f0927d27ac77bcd3ff8b09ac91be10`
    - gomount v0.6.2 `sha256:9442f5c19541ef5e6c3a3f9158e5c2cff8d2ec9979f0f9ee5ff19dd404e737db`
  - **0.2.10, GoDFIR-toolz main `55678a0`:** #136 (the signatures v0.4.0
    content digest) on top of the #135 merge (`c95020b`). #135: Zircolite in
    the detection lane. signatures v0.4.0 bakes the Zircolite 4.10.2 bundle
    behind a `zircolite` sub-tool: raw mode (Sigma over Windows `.evtx`, Linux
    auditd and Sysmon for Linux; hosts, disk images and UAC collections) and
    records mode (SigmaHQ fitted at build onto godaemonhunter's records).
    `godfir_signatures` runs raw mode per host tree, with a new
    `godfir_signatures_linux_dir`, and records mode over
    `godfir_signatures_daemonhunter_dir`. Digest:
    - signatures v0.4.0 `sha256:20656009ec5b361255a3395879fa873f1a1b0aefea8d638b784c86ca89c31533`
  - **0.2.9, GoDFIR-toolz `7488f5c`:** #133 (the v0.3.0 content digests) on
    top of the #132 merge (`c6b3f92`). #132: plaso and signatures read UAC
    collections, with `godfir_plaso_uac_dir` / `_work_dir` / `_uac_parsers` and
    `godfir_signatures_uac_dir`, plaso v0.3.0 (gomount baked in,
    `<item>/<item>.plaso`, `PLASO_VERSION` 20261027) and signatures v0.3.0
    (scan over a collection's `[root]/`). Digests:
    - plaso v0.3.0 `sha256:3196b67714fe2ec67360858876a7ab0febf2c87c23fc370dd35208f21e4dc9ff`
    - signatures v0.3.0 `sha256:93e2138ed739fd9c6abe2c12d2fa4a05fe0980d11265b95d6652ea6d406119b4`
  - **0.2.8, GoDFIR-toolz main at the #131 merge:** the flat lane output, on
    top of the evidence-identity capture. Lane records land flat at
    `<subtool>/<asset-id>.jsonl`, one file per (parser, evidence asset), the
    per-artefact path carried in each row's `Origin.Path`. gowindowlicker
    v0.3.1 and godaemonhunter v0.4.1 do the collapse engine-side (gopinfo
    untouched), and the `godfir_run` loose-host lanes mount `/input/<host>` so
    the flat leaf is named by the host (#129: gowindowlicker's contract now
    declares its input mount optional, matching godaemonhunter, so
    `godfir_run`'s argv gate accepts that mount); godaemonhunter's Layer-1
    knowledge store stays per-item. The evidence-asset identity it builds on
    (gopinfo v0.3.0 Origin fields and stamp hook, gomount v0.4.0 surfacing the
    disk/volume/image ids, `host.id` and `Origin.{DiskSerial,VolumeGUID,ImageSHA256,DiskID,PartGUID,PartOffset}`
    on every row) is carried from #125. byakugan is now v0.2.6: its CAR build
    reads the flat lane layout (#131). Digests:
    - gowindowlicker v0.3.1 `sha256:c128a94401c43a86e00e311a8f32f9b9fe992913035398d0633e51e262776768`
    - godaemonhunter v0.4.1 `sha256:7a1afdd751050ad105223db557fd49fe03dd912005801c62c8187da0e51f788f`
    - gomount v0.4.0 `sha256:0619ddef7ec63d558d249044d88fcf0c1699e2b3c3906490513082ff4d1b1871`
    - signatures v0.2.2 `sha256:04e7209204a0aa936425c24261fc841ba2b631bd66a7a8152abcfb71c5e2bdd0`
    - byakugan v0.2.6 `sha256:870377124f9e995971a5924dcfaca638f9dd665e7f0955458618bb4edfabac03`
- **`dxdfir_stack` reads the config tree's new layout**: a folder for each
  Elastic product (`beats/filebeat/`, `elasticsearch/{pipelines,templates}/`,
  `kibana/{dashboards,spaces}/`). The deploy first checks that
  `dxdfir_stack_config_dir` has it, and stops with what is missing: the files
  are found by globs, so a tree in another layout would have deployed nothing
  and reported success.
- **`dxdfir_stack` deploys the repo-root Elastic config tree.** A new
  `deploy_ingest.yml` stage (after kibana, before filebeat) reconciles
  `dxdfir_stack_config_dir` (inventory: `dxdfir_elastic_config_dir`,
  `<repo>/elastic/`) read-first against the live APIs: ingest pipelines
  (`elastic/pipelines/*.json`, name = filename), component then index
  templates (`elastic/templates/{component,index}/*.json`), and the Kibana
  saved objects (`elastic/dashboards/*.ndjson`, imported with overwrite,
  gated on a content-hash deploy artifact in the secret store). Filebeat's
  config moved out of the role (`files/filebeat.yml` →
  `elastic/filebeat/filebeat.yml`) and its container is fixed to start under
  beats 9 (`--environment=container`; the single-dash spelling is parsed as a
  positional command and exits) and now deploys **before** fleet-server, so a
  Fleet failure cannot take the evidence ingest down with it.

- **`deploy_ingest.yml` handles Kibana spaces and rolls existing streams
  over.** A directory `elastic/dashboards/<id>/` with a `space.json` is a
  Kibana space: created when missing, updated when a field differs, its
  `*.ndjson` imported into it with overwrite behind its own content-hash
  marker and first-object probe, like the default space's objects. After
  the templates, every existing `logs-dxdfir.*` data stream whose write
  index is not on the router pipeline is rolled over once, so a stream
  created before the config tree is routed from its next document on. The
  first space is `malcolm`: 36 dashboards derived from cisagov/Malcolm
  v26.09.0 (Apache-2.0, recorded in `.github/THIRD_PARTY_NOTICES.md`) over
  the Zeek and Suricata streams. The Zeek pipeline gains `network.bytes` on
  `conn` records and the detections pipeline names a Suricata record by its
  EVE `event_type` (`suricata.alert`, `suricata.flow`, …); Filebeat skips the
  signatures lane's run summaries (`suricata.jsonl`, `hayabusa.jsonl`) like
  Zeek's. The repository check harness gains a group that parses the tree's
  pipelines, templates and saved objects and checks the references between
  them.

- **`dxdfir_stack` brought into line with the Ansible standards.** The role's
  config now flows through native precedence with no catering: the inventory
  (`dxdfir_elastic_*`) is the single source of truth and `defaults/main.yml`
  references it directly — the self-contained fallbacks are gone, so a run
  without the inventory fails (cleanly, via a preflight entry assert) instead
  of inventing values. The three monolithic task files (`certs.yml`,
  `deploy.yml`, `docker_ensure.yml`) are split into staged, data-driven files;
  the TLS instance matrix and the Elasticsearch security objects moved from
  task-embedded literals into `vars/main.yml`. Kibana's `publicBaseUrl` is now
  derived from the deploy's bind (via `KIBANA_PUBLIC_BASE_URL`), so exposing
  the stack on the host's address makes the UI reachable there instead of
  being pinned to `127.0.0.1`. Internal `register`/`set_fact` vars carry the
  `__dxdfir_stack_` prefix, dict access uses bracket notation, static includes
  are `import_tasks`, and `argument_specs.yml` now documents every input. A
  `molecule/default/` scenario (status-mode converge + a negative case) ships
  with the role. No behavioural change to a normal `dx deploy stack`.

- **The wrapper roles are gone; the playbooks drive the imported lanes
  directly.** `dxdfir_{zeek,anamnesis,plaso,signatures,gowindowlicker,
  godaemonhunter,byakugan}` — thin assert+rename shims over the
  `get_sybers.godfir_run` lanes — are removed. Each process playbook now
  `include_role`s `get_sybers.godfir_run.godfir_<tool>` itself, and the
  lanes read their `godfir_*` inputs straight from
  `playbooks/group_vars/all.yml`, which gains the evidence geography (the
  taxonomy-derived `dxdfir_{memory,pcap,disk,vm,winevt,linux,files}_dir`
  trees, `dxdfir_processed_dir`, the `dxdfir_collection` scope) and one
  `godfir_*` block per lane — the same inventory-layer wiring the elastic
  block already gives `dxdfir_stack`. The disk-image lanes run the shared
  `dxdfir_evidence` discovery first; its facts feed
  `godfir_{gowindowlicker,godaemonhunter}_{images,hosts}` through
  group_vars. The `dxdfir` CLI passes the same names (`godfir_<lane>_force`,
  `dxdfir_collection`, the geography dirs as collection scope vars).

- **The lanes are the tools, the output is per collection and per host.**
  `dxdfir_evtx` and `dxdfir_godfir_toolz` retire into
  **`dxdfir_gowindowlicker`** and **`dxdfir_godaemonhunter`** — one confined
  run per (parser, host), `<out_dir>/<subtool>/<host>/<item>/<subtool>.jsonl`
  (the daemon lane's Layer 1 into `knowledge/<host>/`, Layer 2 with it mounted
  at `/knowledge`); `dxdfir_memory` is **`dxdfir_anamnesis`**
  (`processed/anamnesis`). Every lane role takes `dxdfir_<lane>_collection`
  and lands one level below its leaf when set. `dxdfir_plaso` writes the
  storage file and the rendered timeline in one `<host>/` folder
  (`dxdfir_plaso_storage_dir` / `_jsonl_dir` are gone); `dxdfir_signatures`
  nests the collection under each sub-tool, its disk scan under `yara/`, and
  reads the shared export for hayabusa. New **`dxdfir_export`**: the one
  disk-image artefact export (`processed/_extracted/[<collection>/]`) the
  three consumers share, one combined filter file. The stack's Filebeat
  excludes `_extracted`. Playbooks follow: `dxdfir-process-gowindowlicker.yml`,
  `dxdfir-process-godaemonhunter.yml`, `dxdfir-process-anamnesis.yml`.

### Added (the exchange role)

- **`dxdfir_exchange`** — the STIX/CTI exchange as a lane role: four actions
  (`export` / `behaviour` / `pull` / `sightings`), each one confined run of
  the byakugan image's own exchange sub-tools (`stix-export`,
  `stix-behaviour`, `cti-pull`, `cti-sightings`) through the shared
  `dxdfir_lane` skeleton, fronted by the four `dxdfir-exchange-*.yml`
  playbooks. Out-dir default `data_store/processed/exchange` (engine-written,
  never commit-able); indicator patterns resolve from the image's baked
  `/rules` set unless `dxdfir_exchange_rules_dir` mounts an operator one; the
  OpenCTI wire comes from the environment and the token rides `secret_env`,
  never argv; `behaviour` requires the case id, `sightings` the alerts tree,
  and every wire-bound run a named docker network (the confined default is
  `--network none`). The role ships its own offline molecule scenario (a
  recording dxdfir_lane stand-in on the scenario's roles path): converge
  asserts the six positive hand-overs — sub-tool selection, the conditional
  `/bundles`/`/rules` and from-bundle `/input` mounts, the env-named
  `/detections`, the token under `secret_env` only, network only on wire
  opt-in — and verify asserts six refusals by name; the real skeleton's
  argv/mount/secret handling for the exchange shape rides `dxdfir_lane`'s
  own scenario, whose converge gained a `stix-behaviour` run against the
  real contract at the pin and whose negatives gained an undeclared-mount
  case. The lane's secret env-file tasks are `changed_when: false`
  (per-invocation scratch the role's `always:` removes — molecule's
  idempotence gate now covers a secret-bearing run).

### Changed (contract-driven lanes)

- **The Windows parser lane is the gowindowlicker sweep; the evtx lane rides its `goevtx` sub-tool.** GoDFIR-toolz ships the parser dozen as ONE multi-tool image now (the bumped gitlink's manifest stands at 8 images; the `.NET` per-tool lane is retired there), so `dxdfir_godfir_toolz` declares one `gowindowlicker lick` run over the export — `/output` is the lane root, so every sub-tool writes the same `<out_dir>/<subtool>/<item>/<subtool>.jsonl` tree the retired per-tool runs wrote, `gowxt` riding the sweep like the rest (`dxdfir_godfir_toolz_tools` is gone: content decides) — beside the unchanged `godaemonhunter hunt` run. `dxdfir_evtx` drives the same image's `goevtx` sub-tool under its canonical `GOEVTX_*` block; layout, record shapes and file names are unchanged everywhere. `dxdfir_lane`'s contract validation honours the multi-tool convention those contracts declare: a sub-run may set its selected sub-tool's own `<SUBTOOL>_*` variables, and a `multi-tool` contract always takes a sub-tool — the whole-matrix sweeps (`lick`, `hunt`) included.
- **`dxdfir_lane` gets its own molecule scenario, and every scenario runs offline.** The contract-validation matrix is a committed test: the `goevtx`/`lick` positives assert the built argv (sub-tool dispatch, env rendering, the `/work` tmpfs) against the real gowindowlicker contract at the submodule pin, and four negatives assert each refusal by name (undeclared variables under both contract kinds, a missing and an unknown sub-tool). Every scenario now resolves the build galaxy's role through the submodule on its roles path (the lane preflight includes it, so this was latent everywhere) and disables molecule's online prerun/galaxy dependency — the collection dep IS the git submodule. Proven with `molecule test` green, idempotence included, for `dxdfir_lane` (offline) and for `dxdfir_evtx` end to end: the really-built gowindowlicker image dispatching `goevtx` over a fixture log.
- **Only ansible interacts with the containers — enforced end to end (house strict rule, now in the standards table).** The molecule harness is a committed playbook (`playbooks/dxdfir-molecule.yml`) with `.github/tests/run-molecule.sh` reduced to its launcher and the runner image's Dockerfile a real file (`.github/tests/molecule-runner.Dockerfile`); the smoke test's direct docker preflights are gone — each lane's ansible preflight (daemon check → `ensure_built` → hardened `verify`) is the gate; `dev-scripts/purge-docker.sh` is retired (`dxdfir-cleanup.yml` is the wipe). Read-only daemon observation (the CLI health probe, the TUI containers panel) is the one documented exception.

- **The image inventory and the build logic are the BUILD galaxy's — GoDFIR-toolz supplies both, this collection consumes them.** The submodule's root `images.yml` (all 24 images: the pipeline five, the 12 Windows Go parsers, godaemonhunter, gomount, and the five `.NET` per-tool images as ordinary manifest entries) is the single source of truth; the repo-root copy is deleted, and `dxdfir_images` and CI read the submodule manifest at the gitlink pin (the runtime verify/audit gates below read the same file through the build galaxy). `dxdfir_images`' build path delegates to the build galaxy's `godfir_build` (resolved in place from the submodule via the repo-root `roles_path`, so the gitlink stays the only pin) run over the submodule tree; `tasks/build.yml` and `tasks/preflight.yml` moved there. The hardcoded shell/python image name-list is gone with them: every image self-declares its posture in `/etc/dfir-hardened` and the build gate holds each image to exactly what it declares.
- **The runtime image guard is ansible; `get_sybers_dxdfir.images` is retired.**
  The lane preflight gate and `dxdfir verify-images` run the build galaxy's
  `verify` / `audit` entries (through `dxdfir_images` `tasks_from: verify|audit`,
  which freeze the submodule root) instead of shelling out to
  `python3 -m get_sybers_dxdfir.images --require/--audit`. Same semantics —
  manifest membership on the digest/tag-normalized repo, USER + hardened-label
  contract on the host, the namespace audit with `non_tool_repos` exemptions —
  now from the same manifest and collection that build the images. The whole
  `*_python_path` plumbing (nine roles + the lane skeleton) existed only to
  find the python guard and is gone with it.
- **The build galaxy resolves in place — no installed copy, no tarball, no
  symlink.** `docker/GoDFIR-toolz/roles` is on the repo-root `roles_path`
  (the same mechanism this collection's own roles use), so `godfir_build`
  resolves straight from the submodule checkout at the gitlink pin. CI and
  setup no longer install it on the primary path; a checkout without the
  submodule has setup-environment.sh import the galaxy by `ansible-galaxy`
  from the `.gitmodules` source at the gitlink revision, into the shared
  path `roles_path` also covers as its degraded-only last entry, and
  run-checks asserts the roles_path wiring.
- **Smoke CI builds everything GoDFIR-toolz supplies.** A new `images` job builds the FULL manifest through the build galaxy (hardening asserted on every image, nightly included); the pipeline smoke job keeps its fast goevtx+byakugan path. The stale repo-root `images.yml` path filter is gone — a manifest change arrives as a gitlink bump.

- **Every tool lane runs its container from the GoDFIR-toolz contract, in ansible.** `dxdfir_lane` gained a data-driven builder (`tasks/argv.yml`): a lane declares runs as `{contract, subtool, env, mounts}` and the skeleton turns each into the confined `docker run` (`-e` per declared variable, `-v` per mount, tmpfs for `/tmp` and every unbound optional read-write contract mount, `--network none` unless the contract allows it, `--group-add` for the evidence group), asserting the spec against the contract first. The process step runs the built containers in order, honours the contract's exit table (0/1/3 judged by the summary line, 2 fails) and gates on "output on disk, or nothing to do". `dxdfir_lane_module` / `dxdfir_lane_argv` / `dxdfir_lane_input_checks` / `dxdfir_lane_preflight_extra` are gone; `dxdfir_lane_runs`, `dxdfir_lane_confinement`, `dxdfir_lane_tmpfs_opts` and `dxdfir_lane_exit_ok` are the interface.
- `dxdfir_zeek`, `dxdfir_evtx`, `dxdfir_plaso`, `dxdfir_godfir_toolz`, `dxdfir_signatures`, `dxdfir_memory` and `dxdfir_byakugan` declare their runs from `docker/GoDFIR-toolz/<tool>/contract.yml`; each gained a `dxdfir_<role>_contract` variable and its `_image` default is now empty (the contract's image; set it to pin a digest). Output layouts follow the contracts: `windows_logs/<log>/goevtx.jsonl`, `log2timeline/storage/<source>/<source>.plaso` + `log2timeline/jsonl/<source>/timeline.jsonl`, `godfir-toolz/<tool>/<item>/`, `detections/<subtool>/<item>/`.
- `dxdfir_evtx`: Hayabusa is no longer bolted onto the lane (it is the signatures image's `hayabusa` sub-tool); `dxdfir_evtx_hayabusa*` are gone, `dxdfir_evtx_image_src` is a directory of images.
- `dxdfir_plaso`: `dxdfir_plaso_module` (the mounted psort output module) is gone — psort renders `json_line` (`dxdfir_plaso_output_format`); `dxdfir_plaso_vss` / `_parsers` / `_storage_dir` / `_jsonl_dir` are new.
- `dxdfir_godfir_toolz`: the artefact set is the role's `files/image-export-filter.yaml`; `dxdfir_godfir_toolz_tools` lists the Go tools run over the export.
- `dxdfir_signatures`: `dxdfir_signatures_lanes` accepts `scan` (gomount→goyara over disk images, userspace); `dxdfir_signatures_yara_sources` is a list of `files`/`memory`; rulesets are the image's baked sets unless `dxdfir_signatures_yara_rules` / `_suricata_rules` / `_hayabusa_rules` mount an operator set; Suricata tuning is `dxdfir_signatures_suricata_set` (the per-pcap tuning file and `dxdfir_signatures_fetch` are gone).
- `dxdfir_byakugan`: `build` and `timeline` are contract-driven (`dxdfir_byakugan_derive` / `_stix` / `_timeline_out_dir` / `_timeline_force` new; the single-source `dxdfir_byakugan_in` / `_out` / `_host` / `_artefacts` and `dxdfir_byakugan_module` gone). `verify` runs the engine's `byakugan.verify` through the contracts' argv pass-through — the one declared deviation until the byakugan contract declares a `verify` sub-tool.

### Removed

- **The SOF-ELK path, entirely** — the `dxdfir_deploy_sofelk` and `dxdfir_ingest_sofelk` roles (with molecule scenarios), the `dxdfir-deploy-sofelk` / `dxdfir-ingest-sofelk` playbooks, and the whole `elastic|sofelk` pipeline axis: `dxdfir_<role>_pipeline`, `dxdfir_<role>_elastic_out_dir` and `dxdfir_<role>_sofelk_out_dir` collapse into the one `dxdfir_<role>_out_dir` default (`data_store/processed/<leaf>`), and `dxdfir_stack` drops `dxdfir_stack_name` (the Elastic backend is the only stack). The stack's Filebeat tails the processed tree directly, so no delivery role replaces the sofelk one.

### Changed (builds from the submodule)

- **Every tool image now builds from the GoDFIR-toolz submodule**: the byakugan/plaso/signatures/zeek build items moved into the submodule (repo-root context, one dir per image), `dxdfir_images_context` defaults to `docker/GoDFIR-toolz`, the separate `dxdfir_images_eztools_context` is gone, and the preflight no longer syncs `hardening/harden.yml` into a `docker/hardening/` mirror — every Dockerfile COPYs the canonical copy straight from the shared context. The Elastic stack moved home to `docker/elastic/` (was `stacks/elastic/`).

### Fixed (the lane preflight)

- The lane preflight **supply-chain guard was a dead no-op**: its `when: item is match('^dxdfir/')` filter predated the `dxdfir/* → get-sybers/*` image rename, so it matched no image and `images.require()` never ran for any lane — the hardened-image gate silently passed everything. Corrected to `^get-sybers/` (require() already no-ops on non-get-sybers images) and refreshed the stale `dxdfir/*` wording in the guard's comments/specs. Also added the two images the `dxdfir_zimmerman` lane actually drives but had omitted from its guard list — `get-sybers/goese` (SRUM) and `get-sybers/goprefetch` (Prefetch) — so all eleven images the processor can run are now guarded (gowxt stays out, deferred #88).

### Removed (Kusto/ADX)

- The Kusto/ADX layer — the `dxdfir_deploy_adx`, `dxdfir_ingest_adx` and `dxdfir_detect_adx` roles (with their molecule scenarios) and the `dxdfir-deploy-adx` / `dxdfir-ingest-adx` / `dxdfir-detect-adx` playbooks. The Elastic-native path (`docker/elastic`, the ES|QL/EQL rules-as-code, the CAR->ECS projection) supersedes the emulator; detection is no longer a role.

### Changed (the all-Go parsers)

- The `dxdfir_zimmerman` lane and `dxdfir_images` build now run the all-Go Eric Zimmerman tool family: RECmd→`gore`, SBECmd→`gosbe`, LECmd→`gole`, JLECmd→`gojle`, WxTCmd→`gowxt` (joining the already-ported `goamcache`/`goappcompat`/`gomft`/`goevtx`/`gorb`/`goprefetch`/`goese`). `gore`/`gosbe` replay dirty-hive `.LOG1/.LOG2` logs into a writable `/work` tmpfs. Only SQLECmd remains .NET. The "no shell/python" image-hardening assertion was corrected to the Go images' real names.
- The processing roles' pipeline axis is `elastic|sofelk` (was `adx|sofelk`): `dxdfir_<role>_pipeline` defaults to `elastic`, and `dxdfir_<role>_adx_out_dir` is now `dxdfir_<role>_elastic_out_dir` — the same default path (`data_store/processed/<source>`, the tree the CAR lane builds from). `dxdfir_<role>_out_dir` still carries the resolved choice.

### Removed (earlier)

- The Velociraptor lane — `dxdfir_velociraptor` role, the `dxdfir-process-velociraptor` playbook, the ingest source and the `host.VelociraptorJson` table: Velociraptor is no longer part of this project (SRUM/RECmd evidence now comes from the hardened EZ-tool containers directly).

## 0.4.0

- New `dxdfir_images` role: builds the hardened dxdfir/* tool images from in-repo
  Dockerfiles (ansible-only execution, allow-listed run role, uid0 renamed and
  locked, no sudo/su, no package managers, non-root runtime) and verifies the
  contract per build, statically and in-container.
- Processor roles default to the dxdfir/* images; `dxdfir_volatility_symbols_online`
  gates the one legitimate network need.
- Process tasks pass runtime hardening through the shared
  `get_sybers_dxdfir.container` invocation layer.

## 0.3.1

- One pipeline-agnostic `tasks/process.yml` per processor role; the adx|sofelk
  decision is carried by the resolved `dxdfir_<role>_out_dir` default.
- Process tasks run as a guarded `block`; a `rescue` surfaces the processor's
  JSON summary and stderr as one diagnostic. Gates are check-mode-safe.
- Molecule scenarios repaired (local connection, roles path) and runnable via
  the containerised harness (`tests/run-molecule.sh`); idempotence enforced.
- New role vars: `dxdfir_signatures_{stage_dir,vss,yara_sources,suricata_tuning_file}`;
  `dxdfir_evtx_stage_dir` pinned to the canonical shared extraction stage.
- ansible-lint (production profile) adopted; collection metadata completed
  (repository/issues, requires_ansible >= 2.16.0).

## 0.2.0

- Initial collection: one role per evidence source (zeek, velociraptor, evtx,
  volatility, plaso, signatures), deploy/ingest/detect roles, adx and sofelk
  pipelines, argument specs and per-role molecule scenarios.
