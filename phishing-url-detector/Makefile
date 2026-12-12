export PYTHONPATH := src

.PHONY: install data train test run docker

install:
	pip install -r requirements-dev.txt

data:
	python scripts/make_sample_data.py

train: data
	python -m phishdetect.train --data data/sample_urls.csv

test:
	python -m pytest -q

run:
	uvicorn phishdetect.api:app --reload

docker:
	docker build -t phishguard . && docker run --rm -p 8000:8000 phishguard
