# DX_DFIR's own targets. CI (.github/workflows/ci.yml) is a caller of
# BalrogsGate, whose lint, docs, Go and Ansible gates check what every
# repository has in common; conform holds the rules that are this one's alone.
# The Go front-end's own targets are in go/Makefile.
PLAYBOOKS := ansible/collections/get_sybers.dxdfir/playbooks

.PHONY: conform checks smoke

conform: ## the rules that are this repository's alone, as CI runs them
	.github/tests/run-checks.sh -v --own

checks: ## every check, the ones CI leaves to the gates too (dx validate runs these)
	.github/tests/run-checks.sh -v

smoke: ## the real pipeline over pinned samples: needs Docker, the network and the pinned Ansible
	ansible-playbook $(PLAYBOOKS)/dxdfir-build-images.yml -e '{"dxdfir_images_set": ["gowindowlicker", "byakugan"]}'
	.github/tests/smoke-test.sh
