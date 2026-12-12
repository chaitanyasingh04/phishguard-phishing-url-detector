"""Generate a small SYNTHETIC dataset so the project runs out of the box.

This is demo data only: the patterns are invented and far easier to separate
than real phishing. For meaningful numbers, use scripts/fetch_data.py or a
public dataset (see README, "Using real data").
"""
import argparse
import random
import string

import pandas as pd

BENIGN_DOMAINS = [
    "wikipedia.org", "github.com", "stackoverflow.com", "python.org", "nytimes.com",
    "bbc.co.uk", "amazon.in", "flipkart.com", "irctc.co.in", "hdfcbank.com",
    "sbi.co.in", "microsoft.com", "apple.com", "google.com", "linkedin.com",
    "medium.com", "coursera.org", "nptel.ac.in", "accenture.com", "mozilla.org",
    "reddit.com", "youtube.com", "cloudflare.com", "kaggle.com", "arxiv.org",
]
BENIGN_PATHS = ["", "", "/", "/about", "/docs/getting-started", "/blog/2024/ml-basics",
                "/products/laptops", "/wiki/Machine_learning", "/login", "/account/settings",
                "/search?q=python+tutorial", "/en/support/contact", "/jobs/12345"]
BRANDS = ["paypal", "apple", "google", "microsoft", "amazon", "netflix", "sbi", "hdfc",
          "icici", "paytm", "facebook", "instagram"]
KEYWORDS = ["login", "verify", "secure", "account", "update", "confirm", "signin", "wallet"]
TLDS = ["xyz", "top", "click", "tk", "ml", "icu", "work", "cam", "com", "net", "info"]


def rnd(n, rng):
    return "".join(rng.choices(string.ascii_lowercase + string.digits, k=n))


def benign(rng):
    scheme = rng.choices(["https", "http"], weights=[9, 1])[0]
    host = rng.choice(BENIGN_DOMAINS)
    if rng.random() < 0.3:
        host = rng.choice(["www", "blog", "docs", "mail", "support"]) + "." + host
    return f"{scheme}://{host}{rng.choice(BENIGN_PATHS)}"


def phishing(rng):
    brand, kw, tld = rng.choice(BRANDS), rng.choice(KEYWORDS), rng.choice(TLDS)
    style = rng.randint(0, 5)
    scheme = rng.choices(["http", "https"], weights=[6, 4])[0]
    if style == 0:    # brand as subdomain of a throwaway domain
        url = f"{scheme}://{brand}.{kw}-{rnd(6, rng)}.{tld}/{kw}/{rnd(8, rng)}.php"
    elif style == 1:  # raw IP
        ip = ".".join(str(rng.randint(1, 254)) for _ in range(4))
        url = f"http://{ip}/{brand}/{kw}/index.html?id={rnd(10, rng)}"
    elif style == 2:  # hyphen stuffing
        url = f"{scheme}://{brand}-{kw}-{rnd(4, rng)}-support.{tld}/{kw}"
    elif style == 3:  # @ trick
        url = f"{scheme}://www.{brand}.com@{rnd(7, rng)}.{tld}/{kw}?session={rnd(16, rng)}"
    elif style == 4:  # deep subdomains
        url = f"{scheme}://{kw}.{brand}.{rnd(5, rng)}.{rnd(4, rng)}.{tld}/{rnd(12, rng)}"
    else:             # short and plain (harder case)
        url = f"{scheme}://{rnd(rng.randint(5, 9), rng)}.{tld}/{kw}"
    return url


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=1500, help="rows per class")
    ap.add_argument("--out", default="data/sample_urls.csv")
    ap.add_argument("--seed", type=int, default=7)
    a = ap.parse_args()
    rng = random.Random(a.seed)
    rows = [(benign(rng), 0) for _ in range(a.n)] + [(phishing(rng), 1) for _ in range(a.n)]
    rng.shuffle(rows)
    pd.DataFrame(rows, columns=["url", "label"]).drop_duplicates("url").to_csv(a.out, index=False)
    print(f"Wrote {a.out}")


if __name__ == "__main__":
    main()
