# Scripts Directory (`./scripts`)

This directory contains **host provisioning** scripts: installing the
environment and seeding the analysis container images. Host artefacts are
collected with **the hardened GoDFIR-toolz containers**.

## Provisioning scripts

The analysis container images are catalogued in [Containers](../Containers.md).

| Script | Description |
| --- | --- |
| `setup-environment.sh` | Bootstraps ansible (userland deps, venv, pinned collections), then provisions the Docker engine THROUGH it (`dxdfir-bootstrap.yml` → the `dxdfir_stack` role's `docker_ensure`); the git submodules; the Python venv, the Go toolchain and the `dx` front-end. The Byakugan CAR engine is cloned + built into the `get-sybers/byakugan` image by `dx build images`, not checked out on the host. Image seeding is split into `save-docker-images.sh`. |
| `save-docker-images.sh` | Save the built hardened `get-sybers/*` images (+ the pulled Elastic-stack images) as tarballs; `--load` / `--verify` restore them and assert the hardened inventory. A launcher only: the sets, pulls, exports and loads are the `dxdfir_images` role's save/load tasks (`dxdfir-images-save.yml` / `dxdfir-images-load.yml`). |

### make-uac-collection

`scripts/dev/make-uac-collection.sh` builds **UAC collections** to test the
`UAC` lane with, one from every Linux disk or VM image in the data store. It is
a dev helper (unsupported, like the rest of `scripts/dev/`) and takes no options:

```bash
bash scripts/dev/make-uac-collection.sh
```

It reads the images in `data_store/raw/collections/` and
`data_store/raw/disk_images/`, and writes each collection to
`data_store/raw/UAC/` as `uac-<host>-linux-<ts>.tar.gz`, with UAC's acquisition
log beside it. An image without a Linux root volume (Windows, macOS, a memory
dump) is skipped, and so is one that already has its collection: the log names
the image as its evidence number. Delete the log to build that collection again.

[gomount](../Containers.md) is the pinned `get-sybers/gomount` image, pulled and
verified by `dx build images` and confined as the lanes confine it. Its
`stream --all` stages the image's root volume into a throwaway docker volume,
directories, symlinks and ownership intact. The pinned
[UAC](https://github.com/tclahr/uac) release (`v3.4.0`, fetched once into
`data_store/dependencies/uac/`) runs its `offline_ir_triage` profile over that
tree in `--mount-point` mode with the network off. A collection takes a few
minutes per image (the bodyfile and executable hashing dominate).
