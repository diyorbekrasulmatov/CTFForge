.PHONY: admin setup secrets db-init run dev test lint build clean

VENV_PY := backend/.venv/bin/python
ALEMBIC := $(VENV_PY) -m alembic -c backend/alembic.ini

setup:
	test -d backend/.venv || python3 -m venv backend/.venv
	$(VENV_PY) -m pip install -r backend/requirements-dev.txt
	npm --prefix frontend ci
	$(MAKE) secrets
	$(MAKE) db-init

admin:
	PYTHONPATH=backend $(VENV_PY) -m app.cli create-admin --username admin

secrets:
	./scripts/gen-secrets.sh

db-init:
	umask 077 && mkdir -p data/blobs data/work data/logs && $(ALEMBIC) upgrade head

run:
	./ctfforge

dev:
	./ctfforge --dev

test:
	PYTHONPATH=backend $(VENV_PY) -m pytest -v backend/tests
	npm --prefix frontend test

lint:
	PYTHONPATH=backend $(VENV_PY) backend/scripts/lint_and_typecheck.py
	npm --prefix frontend run typecheck

build:
	npm --prefix frontend run build

clean:
	find backend -name "__pycache__" -type d -exec rm -rf {} +
	rm -rf .pytest_cache frontend/dist
