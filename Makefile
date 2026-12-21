PYTHON ?= python3

.PHONY: up down restart status unseal
up down restart status unseal:
	@$(PYTHON) -B scripts/securityctl.py $@
