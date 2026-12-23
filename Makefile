PYTHON ?= python3

.PHONY: build up down restart status logs test unseal export-trust
.DEFAULT_GOAL := status

build up down restart status logs test unseal export-trust:
	@$(PYTHON) -B scripts/securityctl.py $@
