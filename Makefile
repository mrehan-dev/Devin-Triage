PY ?= .venv/bin/python

.PHONY: venv lint typecheck test check simulate demo docker docker-demo clean

venv:
	python3 -m venv .venv && .venv/bin/pip install -q -r requirements-dev.txt

lint:
	.venv/bin/ruff check src tests
	.venv/bin/ruff format --check src tests

typecheck:
	.venv/bin/mypy

test:
	$(PY) -m pytest

check: lint typecheck test

# No credentials, no network: canned session results from fixtures/.
simulate:
	TRIAGE_MODE=simulate PYTHONPATH=src $(PY) -m triage simulate --size 12

demo: simulate
	TRIAGE_MODE=simulate PYTHONPATH=src $(PY) -m triage serve

docker:
	docker build -t devin-triage-loop .

docker-demo: docker
	docker run --rm -p 8000:8000 devin-triage-loop \
		sh -c "python -m triage simulate --size 12 && python -m triage serve --host 0.0.0.0"

clean:
	rm -rf data reports .pytest_cache .mypy_cache .ruff_cache
