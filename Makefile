PYTHON ?= python3

.PHONY: build up down restart status logs test unseal
.DEFAULT_GOAL := status

build up down restart status logs test unseal:
	@$(PYTHON) -B scripts/securityctl.py $@
