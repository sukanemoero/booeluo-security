PYTHON ?= python3

.PHONY: build up down restart status logs test unseal export-trust reconcile-workloads
.DEFAULT_GOAL := status

build up down restart status logs test unseal export-trust reconcile-workloads:
	@$(PYTHON) -B scripts/securityctl.py $@
