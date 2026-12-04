.PHONY: test lint bench replay

test:
	uv run pytest -q

lint:
	uv run ruff check . && uv run ruff format --check .

bench:
	uv run python bench/latency.py
	uv run python bench/fetch_guards.py
	uv run python bench/guardbench_run.py

# Development split only. The held-out split is scored once, by hand:
# uv run herkoz replay bench/traces --heldout --out bench/results/replay_heldout.json
replay:
	uv run python bench/validate_traces.py
	uv run herkoz replay bench/traces --out bench/results/replay.json
