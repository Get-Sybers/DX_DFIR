# dxdfir_export

gomount's `materialise` stages, two entry points of one role. **`main`** is
the disk-image artefact export, kept as a utility. Not a lane, and no lane
includes it any more — every lane that reads a disk image runs its tool ON
the image (the images' `<TOOL>_IMAGE`, the same gomount baked into each) —
it is here for an operator who wants the artefact set on disk to look at or
to hand to another tool. **[`uac`](#the-uac-entry-point-the-uac-collection-stage)**
stages UAC collections for the plaso and signatures lanes, which cannot read
an archive.

The export: [gomount](https://github.com/Get-Sybers/GoDFIR-toolz/-/tree/main/gomount)'s
`materialise` verb pulls the artefact sets in `dxdfir_export_sets`
(`windows-core`: the registry hives with their transaction logs, Amcache,
NTUSER/UsrClass, SRUM, SUM, the Timeline database, the event logs, Prefetch,
`$MFT`, Recent/jump lists, the Recycle Bin index; `linux-core`: `/etc`,
`/var/log`, journals, units, cron, shell histories, trash — docs/linux §5.4)
out of every disk image under the caller's trees into the one canonical stage:

```
data_store/processed/_extracted/[<collection>/]<image>/export/…                 the artefact tree
                                              <image>/export/materialise.jsonl  the origin manifest = the done marker
```

gomount decodes the image itself — E01/Ex01, raw/dd/img, VMDK (sparse,
streamOptimized, descriptor + flat/split extents, snapshot chains), VHDX, VHD,
QCOW2, VDI — and reads the OS volume's filesystem (NTFS, ext2/3/4, XFS, vfat;
LVM2 peeled) in-process: no mount, no FUSE, no privilege. A VMDK's `-flat` /
`-sNNN` extents and an EWF set's `.E02…` segments belong to their item and are
never items themselves. The tree is bound read-only at `/evidence` (so a
multi-file image finds its parts) and the item's `export/` read-write at
`/output`.

**No lane uses the disk-image stage**: `godfir_gowindowlicker`, `godfir_godaemonhunter`
and `godfir_signatures` (hayabusa and the scan) all run *on* the image and
export nothing. Include the role from a playbook of your own to materialise a
tree; a run finds every image already done and skips — the export happens
once per image, and `dxdfir_export_force` re-pulls it. A tree with no disk
image declares no run at all.

On exit `dxdfir_export_hosts` is the `<host>` level a consumer can fan out
over: one `{name, export}` per exported image, `name` the image's item folder
(the image path relative to its tree, separators folded to `_` — the same
name the lanes give the image).

The stage is `_`-prefixed on purpose: it holds raw artefacts, never
processed output — the CAR engine never walks it and Filebeat never ships
it.

## The `uac` entry point: the UAC collection stage

`include_role: {name: dxdfir_export, tasks_from: uac}`. Plaso's `log2timeline`
and the signatures' `yara` read a staged tree, never an archive, so a **UAC
collection** (`uac-<host>-<os>-<ts>.tar.gz|.tar|.zip`, the
[Unix-like Artifacts Collector](https://github.com/tclahr/uac)'s archive of a
host) is materialised once into a plain host root they both read. This is the
one entry point a lane includes: `dxdfir-process-plaso.yml` and
`dxdfir-process-signatures.yml` both run it before their UAC pass
([processing lanes](../../../../../docs/architecture/processing-lanes.md)).

gomount resolves a collection, detected by content, as two volumes, and
materialise runs once per volume:

```
data_store/processed/_uac/[<collection>/]<item>/…                  volume 1, [root]: the host's files at their own paths
                                         <item>/materialise.jsonl   its origin manifest = the done marker
                                         <item>/[uac]/bodyfile/…    volume 2, uac: the collector's bodyfile
                                         <item>/[uac]/materialise.jsonl
```

- **The item root is the host root**, so plaso's preprocessing finds
  `/etc/os-release`, the hostname and the timezone where it looks, and yara
  reports each hit's path under `<item>/`. Every staged file keeps the volume's
  modification time.
- **`<item>`** is the archive's path relative to its tree, separators and
  every `.` folded to `_` (`uac-web01-linux-20260101000000.tar.gz` →
  `uac-web01-linux-20260101000000_tar_gz`). Plaso names an item's storage file
  after the folder's stem and psort renders the timeline beside it only when
  the two agree, so a dotted name (`.tar.gz`, an FQDN host) would split them;
  the fold also keeps a host's `.tar.gz` and `.zip` apart. Two archives that
  fold to one name stop the run with an assert.
- **Volume 1** pulls `dxdfir_export_uac_root_selects` (default `*`: every
  file). **Volume 2** pulls `dxdfir_export_uac_meta_selects` (default
  `bodyfile/*`: UAC's `bodyfile.txt`, the live host's full MAC-time listing,
  which plaso's `bodyfile` parser reads) into `<item>/[uac]/`; an empty list
  skips it.
- **A gzip'd collection is spooled on disk.** gomount decompresses a
  `.tar.gz` once into an unlinked spool under its `TMPDIR`; each run sets
  `TMPDIR=/work` and binds the disk-backed `dxdfir_export_uac_work_dir`
  (`processed/_scratch/uac[/<collection>]`) there, instead of the 1 GiB `/tmp`
  tmpfs every confined run gets. This role's copy of the gomount contract
  declares `TMPDIR` for that (upstream's declares no env; the comment in
  `files/contract.yml` says why).
- **Idempotent per pass**: a pass whose manifest exists is skipped unless
  `dxdfir_export_force`. A collection gomount cannot open (not a collection
  after all, a truncated copy) writes no manifest; it is named in a note and
  left out of the result.

On exit `dxdfir_export_uac_hosts` is one `{name, root, archive}` per staged
collection — the playbooks skip their UAC pass when it is empty. Like the
disk-image stage, `_uac/` is `_`-prefixed: never shipped, never a CAR source.

## Testing

Offline `godfir_run_build_only` molecule for the `uac` entry point: a fixture
tree with a plain-tar and a gzip'd collection (+ the acquisition-log sidecar
and a nested one), and asserts the built materialise argv per volume, the
stage item names, the `TMPDIR` scratch bind, a marker-bearing pass skipped,
and the uniqueness assert — no daemon, no image.

```bash
molecule test
```

Variables: `meta/argument_specs.yml` (`main` and `uac` entry points).
