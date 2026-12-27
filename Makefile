.PHONY: admin setup secrets db-init run dev test lint build browser-deps verify-browser clean

VENV_PY := backend/.venv/bin/python
ALEMBIC := $(VENV_PY) -m alembic -c backend/alembic.ini

# Optional: `make db-init DATA_DIR=/path` and `make admin DATA_DIR=/path` match `./ctfforge --data-dir /path`.
# Only a command-line value counts, so an unrelated DATA_DIR in your shell cannot redirect the database.
ifeq ($(origin DATA_DIR),command line)
DATA_PATH := $(shell realpath -m -- "$(DATA_DIR)")
db-init admin: export CTFFORGE_DATABASE_URL := sqlite:///$(DATA_PATH)/ctfforge.db
else
DATA_PATH := data
endif

setup:
	./scripts/check_prereqs.sh
	test -d backend/.venv || python3 -m venv backend/.venv
	$(VENV_PY) -m pip install -r backend/requirements-dev.txt
	npm --prefix frontend ci
	$(MAKE) secrets
	$(MAKE) db-init
	@echo "Setup complete. Next: make admin, then ./ctfforge --auth"

admin:
	PYTHONPATH=backend $(VENV_PY) -m app.cli create-admin --username admin

secrets:
	./scripts/gen-secrets.sh

db-init:
	umask 077 && mkdir -p "$(DATA_PATH)/blobs" "$(DATA_PATH)/work" "$(DATA_PATH)/logs" && $(ALEMBIC) upgrade head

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

browser-deps:
	$(VENV_PY) -m pip install -r backend/requirements-browser.txt

verify-browser:
	./scripts/verify_browsers.sh

clean:
	find backend -name "__pycache__" -type d -exec rm -rf {} +
	rm -rf .pytest_cache frontend/dist
