# PhishGuard: Phishing URL Detector
## 🚀 Live Demo

**Try PhishGuard:** [Open Live Application](https://phishguard-phishing-url-detector.onrender.com)

A small, end-to-end ML security project: a model that scores how much a URL looks like phishing, an **explainable** REST API, a web UI, tests, CI and Docker.

> The URL is analysed **as text only**. It is never fetched, resolved or opened, so checking a malicious link is safe.

## What it does

- Extracts 26 lexical features from a URL (length, entropy, IP host, `@` tricks, punycode, brand names outside the real domain, risky TLDs, credential keywords, and more).
- Scores it with a Random Forest and compares against a Logistic Regression baseline.
- Returns a verdict **and the reasons** (`brand_spoof`, `ip_host`, `risky_tld`...) from a separate rule-based layer, so results are easy to audit.
- The web UI splits the URL into parts and highlights the registered domain, which is the site you would actually reach.

```
URL string -> parse + 26 features -> Random Forest -> score + verdict
                    |
                    +-> rule-based explainer -> human-readable red flags
```

## Quick start

```bash
pip install -r requirements-dev.txt
make train        # generates demo data and trains a model into models/
make test
make run          # http://127.0.0.1:8000  (API docs at /docs)
```

Docker:

```bash
docker build -t phishguard . && docker run --rm -p 8000:8000 phishguard
```

## API

```bash
curl -X POST localhost:8000/predict -H 'Content-Type: application/json' \
  -d '{"url":"http://paypal.secure-login-7x2k.top/verify/account.php"}'
```

| Endpoint | Purpose |
|---|---|
| `POST /predict` | Score one URL: `score` (0-1), `verdict`, `parts`, `reasons` |
| `POST /predict/batch` | Up to 100 URLs |
| `GET /health` | Liveness and model status |

Config via env vars: `PHISH_MODEL_PATH`, `PHISH_THRESHOLD`.

## Important: demo data vs real data

The repo ships with `scripts/make_sample_data.py`, which creates **synthetic** URLs so everything runs out of the box. Synthetic phishing is far easier to separate than the real thing, so **any score from the sample data is not a real-world result**.

For meaningful numbers, train on real data:

```bash
python scripts/fetch_data.py --n 5000 --out data/real_urls.csv   # OpenPhish + Tranco
python -m phishdetect.train --data data/real_urls.csv
```

Then paste the real metrics from `models/metrics.json` below. You can also use a public labelled set such as the Kaggle "Phishing Site URLs" dataset (any CSV with `url,label` columns works).

### Results (fill in after training on real data)

| Model | Precision | Recall | F1 | ROC-AUC |
|---|---|---|---|---|
| Logistic Regression (baseline) | | | | |
| Random Forest | | | | |

Dataset: _name, size, class balance, collection date_

## Evaluation design

- Duplicates removed before splitting.
- **Grouped split by registered domain**, so the same site never appears in both train and test (a random split leaks and inflates scores).
- Baseline reported alongside the main model; confusion matrix saved in `models/metrics.json`.

## Limitations (read these)

- **Lexical features only.** No page content, WHOIS age, TLS certificate or reputation data, so a clean-looking phishing URL on a compromised legitimate site will be missed.
- **Dataset bias.** Public feeds differ from benign samples in subtle ways (for example benign lists are often bare domains). The model may learn dataset artefacts, so always test on a fresh, separately collected sample.
- The registered-domain split is a heuristic (no public-suffix list) and can be wrong for unusual TLDs.
- Attackers adapt. Treat the score as one signal, not a verdict.

## Project layout

```
src/phishdetect/   features.py, train.py, predict.py, api.py
scripts/           make_sample_data.py, fetch_data.py
static/            web UI
tests/             feature, API and edge-case tests
.github/workflows/ CI (pytest on 3.10 and 3.12, Docker build)
```

## Deploy

- **Hugging Face Spaces (Docker SDK):** push this repo, set `app_port: 8000` in the Space README header.
- **Render / Railway / Fly.io:** point at the Dockerfile; the service listens on port 8000.

## Ideas for next steps

- Browser extension that calls `/predict` for the current tab
- Add WHOIS domain age and TLS features behind an opt-in flag
- Rate limiting, API keys and request logging
- Model monitoring and a feedback endpoint for false positives

## License

MIT
