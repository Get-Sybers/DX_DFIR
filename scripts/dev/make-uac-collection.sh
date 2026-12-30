#!/bin/bash
#
# Build UAC (Unix-like Artifacts Collector) collections to test with, one from
# every Linux disk or VM image in the data store. A dev helper, like the rest of
# scripts/dev/: unsupported, and nothing the pipeline depends on.
#
#   bash scripts/dev/make-uac-collection.sh
#
#   reads    data_store/raw/collections/ and data_store/raw/disk_images/
#   writes   data_store/raw/UAC/uac-<hostname>-linux-<timestamp>.tar.gz, with
#            UAC's acquisition log (uac-<...>.log) beside it
#
# It takes no options. An image without a Linux root volume (Windows, macOS, a
# memory dump) is skipped, and so is one that already has its collection: the
# acquisition log names the image as its evidence number. Delete the log to
# build that collection again.
#
# HOW IT WORKS. gomount is the pinned get-sybers/gomount image, pulled and
# verified by `dx build images` and confined as the lanes confine it. Its
# `stream --all` emits the root volume as a tar with every directory, symlink
# and owner, which is unpacked into a throwaway docker volume, so nothing
# root-owned lands on the host. UAC runs over that tree in `--mount-point` mode
# with the network off. A collection takes minutes per image.

set -euo pipefail

SCRIPT_DIR="$(dirname "$(readlink -f "$0")")"
# this script lives in scripts/dev/, so the repo root is two levels up
REPO_ROOT_DIR="$(realpath "$SCRIPT_DIR/../..")"
cd "$REPO_ROOT_DIR"

RAW="$REPO_ROOT_DIR/data_store/raw"
OUT="$RAW/UAC"
DX=".go/bin/dx"
GOMOUNT_IMAGE="get-sybers/gomount:latest"
UAC_DIR="$REPO_ROOT_DIR/data_store/dependencies/uac"
UAC_REF="db563110cb9d2d3a5ad8aa985c267205d45ce4da" # v3.4.0
RUNNER="dxdfir-uac-runner:3.22"
STAGE="dxdfir-uac-stage-$$"

# what the lanes take for a disk image, and what belongs to another item (a
# VMDK's extents, the later segments of an EWF set): dxdfir_evidence_image_regex
# and dxdfir_evidence_exclude_regex of the dxdfir_evidence role
IMAGE_REGEX='.*\.(e01|ex01|raw|dd|img|vmdk|vhd|vhdx|qcow2|qcow|vdi|dmg|sparseimage|aff4|001|bin)'
EXCLUDE_REGEX='.*(-flat\.vmdk|-s[0-9]{3,}\.vmdk|\.e(0[2-9]|[1-9][0-9]|[a-z]{2}))'

# the help is the comment header: everything from line 2 to the first blank line
if [[ $# -gt 0 ]]; then
  sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'
  case "$1" in -h | --help) exit 0 ;; *) exit 2 ;; esac
fi

command -v docker >/dev/null 2>&1 || {
  echo "docker is required" >&2; exit 2
}
[[ -x "$DX" ]] || {
  echo "$DX not found: run scripts/setup-environment.sh first" >&2; exit 2
}

# gomount <verb> [args]: the docker run the godfir_run engine builds from the
# gomount contract, with the raw tree read-only at /evidence. No log driver: the
# default one would write the whole tar stream to disk a second time
gomount() {
  docker run --rm --log-driver none --cap-drop ALL --security-opt no-new-privileges \
    --pids-limit 512 --read-only --tmpfs /tmp:rw,nosuid,nodev,exec,size=1g --network none \
    --group-add "$(stat -c %g "$RAW")" -v "$RAW:/evidence:ro" "$GOMOUNT_IMAGE" "$@" </dev/null
}

# collect <image, relative to data_store/raw>: stage its root volume, run UAC
collect() {
  local rel="$1" case_id="" st=(0 0)
  [[ "$rel" != collections/*/* ]] || {
    case_id="${rel#collections/}"
    case_id="${case_id%%/*}"
  }

  docker volume create "$STAGE" >/dev/null || return 1
  echo "   staging the root volume"
  gomount stream --all "/evidence/$rel" \
    | docker run --rm --init -i --network none -v "$STAGE:/mnt" "$RUNNER" sh -c '
        mkdir /mnt/image /mnt/out && tar -xpf - --same-owner --numeric-owner -C /mnt/image' \
    || st=("${PIPESTATUS[@]}")
  # gomount exits 2 when it finished but could not read every file
  [[ "${st[0]}" != 2 ]] || echo "   note: gomount could not read every file of this image"
  [[ "${st[0]}" == [02] && "${st[1]}" == 0 ]] || {
    echo "   staging failed (gomount exit ${st[0]}, tar exit ${st[1]})" >&2; return 1
  }

  # the collection moves to the UAC directory once it is whole, its log last:
  # the log is what marks the image as done
  echo "   running UAC"
  docker run --rm --init --network none -v "$STAGE:/mnt" -v "$UAC_DIR:/uac:ro" -v "$OUT:/out" \
    -e REL="$rel" -e CASE_ID="$case_id" -e OWNER="$(id -u):$(stat -c %g "$OUT")" "$RUNNER" sh -c '
      cd /uac
      # UAC refuses an empty --case-number: pass it only when there is a case
      set --
      [ -z "$CASE_ID" ] || set -- --case-number "$CASE_ID"
      ./uac -p offline_ir_triage --mount-point /mnt/image --operating-system linux -f tar \
        --temp-dir /tmp "$@" --evidence-number "$REL" --examiner dx_dfir \
        --description "UAC offline collection of $REL, root volume staged by gomount stream --all" \
        /mnt/out >/tmp/uac.log 2>&1 || {
        rc=$?
        tail -20 /tmp/uac.log
        exit "$rc"
      }
      chown "$OWNER" /mnt/out/uac-* && chmod 0640 /mnt/out/uac-* &&
        cp -p /mnt/out/uac-*.tar.gz /out/ && cp -p /mnt/out/uac-*.log /out/ &&
        ls /mnt/out | sed "s/^/   /"' || {
      echo "   UAC failed" >&2; return 1
    }
}

mapfile -t IMAGES < <(cd "$RAW" && find collections disk_images -type f -regextype posix-extended \
  -iregex "$IMAGE_REGEX" ! -iregex "$EXCLUDE_REGEX" | sort)
[[ ${#IMAGES[@]} -gt 0 ]] || {
  echo "no disk or VM images in data_store/raw/collections/ or data_store/raw/disk_images/" >&2; exit 1
}
mkdir -p "$OUT"

echo "providing $GOMOUNT_IMAGE (dx build images)"
DX_LOG="$("$DX" build images -i gomount 2>&1)" || {
  echo "$DX_LOG" >&2; exit 1
}

# the UAC release, fetched once beside the other operator-supplied tools
if [[ "$(git -C "$UAC_DIR" rev-parse HEAD 2>/dev/null)" != "$UAC_REF" ]]; then
  echo "fetching UAC $UAC_REF"
  git init --quiet "$UAC_DIR"
  git -C "$UAC_DIR" fetch --quiet --depth 1 https://github.com/tclahr/uac.git "$UAC_REF"
  git -C "$UAC_DIR" checkout --quiet --detach FETCH_HEAD
fi

# the runner: alpine + the GNU find/stat/tar/gzip UAC's collectors call. It and
# the staged volume are removed on the way out, a failed run too; an interrupted
# one can still have a container on the volume
cleanup() {
  docker ps -aq --filter "volume=$STAGE" | xargs -r docker rm -f >/dev/null 2>&1 || true
  docker volume rm -f "$STAGE" >/dev/null 2>&1 || true
  docker image rm -f "$RUNNER" >/dev/null 2>&1 || true
}
trap cleanup EXIT
echo "building the runner image $RUNNER"
docker build -q -t "$RUNNER" - <<'DOCKERFILE' >/dev/null
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache tar gzip coreutils findutils
DOCKERFILE

built=0 skipped=0 failed=0
for rel in "${IMAGES[@]}"; do
  echo "== $rel"
  if grep -qsxF "Evidence Number: $rel" "$OUT"/uac-*.log; then
    echo "   skipped: already collected"
    skipped=$((skipped + 1))
  elif ! volumes="$(gomount identify "/evidence/$rel")"; then
    echo "   gomount could not read the image" >&2
    failed=$((failed + 1))
  elif ! grep -q '"os": "linux' <<<"$volumes"; then
    echo "   skipped: no Linux root volume"
    skipped=$((skipped + 1))
  else
    if collect "$rel"; then built=$((built + 1)); else failed=$((failed + 1)); fi
    docker volume rm -f "$STAGE" >/dev/null
  fi
done
echo "done: $built built, $skipped skipped, $failed failed, in data_store/raw/UAC/"
[[ "$failed" == 0 ]]
