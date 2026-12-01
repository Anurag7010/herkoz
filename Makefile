.PHONY: test lint bench

test:
	uv run pytest -q

lint:
	uv run ruff check . && uv run ruff format --check .

bench:
	uv run python bench/latency.py
	uv run python bench/fetch_guards.py
	uv run python bench/guardbench_run.py
