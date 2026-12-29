# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# get-sybers/molecule — the containerised molecule runner (a non-tool image:
# GoDFIR-toolz images.yml `non_tool_repos`). Static docker CLI only — the
# daemon is always the host's, reached via the mounted socket.
FROM docker:29.10.2-cli@sha256:cc8dfc3346c62e18fef4a763004e6a4a09edbe23c2796b5a531bc416fea27439 AS cli

FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
COPY --from=cli /usr/local/bin/docker /usr/local/bin/docker
# the repo lock, so that the runner matches the tested set
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt
