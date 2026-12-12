"""Build a real-world dataset from public feeds (run on your own machine).

Phishing: OpenPhish community feed (https://openphish.com/feed.txt)
Benign:   Tranco top-sites list (https://tranco-list.eu)

    python scripts/fetch_data.py --n 5000 --out data/real_urls.csv

Caveat: Tranco gives *domains*, while phishing feeds give full URLs with
paths. To limit the "has a path => phishing" shortcut, benign entries get
common real-looking paths appended. This is still imperfect; for stronger
results also mix in a labelled dataset such as the Kaggle "Phishing Site
URLs" or PhishTank + crawled benign URLs, and document what you used.
"""
import argparse
import io
import random
import zipfile
from urllib.request import Request, urlopen

import pandas as pd

OPENPHISH = "https://openphish.com/feed.txt"
TRANCO = "https://tranco-list.eu/top-1m.csv.zip"
PATHS = ["", "/", "/login", "/about", "/help", "/contact", "/products", "/blog",
         "/account", "/search?q=news", "/en/home", "/signin", "/support/faq"]


def get(url: str) -> bytes:
    req = Request(url, headers={"User-Agent": "phishguard-dataset-builder/1.0"})
    with urlopen(req, timeout=60) as r:  # noqa: S310 (fixed, trusted URLs)
        return r.read()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=5000, help="rows per class (max)")
    ap.add_argument("--out", default="data/real_urls.csv")
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    rng = random.Random(a.seed)

    phish = [u.strip() for u in get(OPENPHISH).decode().splitlines() if u.strip()]
    rng.shuffle(phish)
    phish = phish[: a.n]

    with zipfile.ZipFile(io.BytesIO(get(TRANCO))) as z:
        raw = z.read(z.namelist()[0]).decode()
    domains = [line.split(",")[1] for line in raw.splitlines()[:50000] if "," in line]
    rng.shuffle(domains)
    benign = [f"https://{d}{rng.choice(PATHS)}" for d in domains[: len(phish) or a.n]]

    df = pd.DataFrame({"url": phish + benign, "label": [1] * len(phish) + [0] * len(benign)})
    df = df.drop_duplicates("url").sample(frac=1, random_state=a.seed)
    df.to_csv(a.out, index=False)
    print(f"Wrote {len(df)} rows to {a.out} ({len(phish)} phishing / {len(benign)} benign)")


if __name__ == "__main__":
    main()
