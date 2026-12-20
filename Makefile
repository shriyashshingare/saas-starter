.PHONY: install test lint run docker
install:
	pip install -e ".[dev]"
test:
	pytest -q
lint:
	ruff check src tests
run:
	uvicorn saaskit.api:app --reload
docker:
	docker build -t 11-saas-starter . && docker run -p 8000:8000 --env-file .env 11-saas-starter
