# Evidence taxonomy

The single source of truth for the `raw/` evidence lanes, consumed by
**both** sides so the directory a processor reads and the directory `sort`
writes never drift:

- the dxdfir Go front-end (`go/internal/identify`) — the sort classifier
  that types each file **by content** and files it into a canonical lane,
  and the collection/lanes views that count and scope evidence;
- the `get_sybers.dxdfir` ansible roles — their raw input-dir defaults.

One `<name>.yml` per lane; `_index.yml` lists them. `order` is the
precedence the classifier walks: the first lane whose content signature
matches wins; failing any magic, the first lane whose extension claims the
file wins; failing both, the file goes to `catch_all_subdir` (never
dropped). A file's **identity is its content**, not its path — extensions
are only a fallback.

Per-lane fields: `subdir` (the canonical directory under `raw/`), content
`signatures` (magic), claimed `extensions`, and optional notes the
classifier surfaces.

Two optional flags shape how `dx sort` files a lane:

- `host_folders: true` (`logs_winevt`, `logs_linux`, `logs_macos`): the lane
  holds one folder per host, `<subdir>/<host>/…`, which is all its tools
  read. Sort never takes a filed host folder apart.
  - A dropped top-level folder that holds this lane's logs, and nothing
    standalone, moves into the lane whole, layout and all. Drop one folder
    per host: the folder's name is the host's, so a folder of several hosts
    is taken as one.
  - A log outside a host folder is filed into one: the top-level folder it
    came in, with its path inside that folder kept, or, for a log loose at
    the collection root, a folder named after the collection.
  - A rotation of a log the lane names in full (`audit.log.1`,
    `syslog.2.gz`, `messages-20261128`) counts as that log. An extension
    does not rotate: `Security.evtx.gz` or `cap.pcap.gz` stays a catch-all
    file, because no lane's tool reads it compressed.
- `host_content: true` (`filesystem_documents`, `other_raw_data_sql`): such
  files also live inside a host's own tree, so they don't stop a folder
  being taken as a host folder. A file of any other lane (a capture, a disk
  image, memory, a VM export) does: that folder is sorted file by file.
