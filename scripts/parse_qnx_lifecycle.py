#!/usr/bin/env python3
"""Parse QNX software lifecycle HTML -> structured PRODUCT|GA|EOS|EOL rows.
Strategy: strip noise tokens, then walk tokens detecting rows where a product-name
run is followed by GA-date, EOS-date-or-NA, EOL-date."""
import re
from pathlib import Path

html = Path("/tmp/qnx_lifecycle.html").read_text(encoding="utf-8", errors="replace")  # noqa: S108  # fixed snapshot path of a manually downloaded source page in a research script
html = re.sub(r'<(script|style)[^>]*>.*?</\1>', ' ', html, flags=re.S|re.I)
text = re.sub(r'<[^>]+>', '\n', html)
text = re.sub(r'&nbsp;', ' ', text)
text = re.sub(r'&amp;', '&', text)
lines = [line.strip() for line in text.split('\n') if line.strip()]

NOISE = re.compile(r'^(--clr-|start$|middle$|top$|bottom$|end$|1$|0$|QNX Software Lifecycle|Overview|DOWNLOAD THE FAQS|_blank|View product support timelines|Note:|style$|bg-b-light|section-padding|header-teaser)', re.I)
def is_noise(line): return bool(NOISE.match(line)) or line in {'start','middle','top','bottom','end','1','0'}

# keep meaningful lines: product names + dates
keep = []
for line in lines:
    if is_noise(line):
                continue
    if not re.search(r'[A-Za-z0-9]', line):
                continue
    keep.append(line)

DATE_GA = re.compile(r'^([A-Z][a-z]+ \d{4}|Pre \d{4}|\d{4})$')
DATE_FULL = re.compile(r'^([A-Z][a-z]+ \d{1,2}, \d{4}|\d{4}-\d{2}-\d{2})$')
NA = re.compile(r'^N/A', re.I)

rows = []
i = 0
product_buf: list[str] = []
while i < len(keep):
    line = keep[i]
    if DATE_GA.match(line) or DATE_FULL.match(line) or NA.match(line):
        # this is a date — but is it a GA? Only treat as GA if we have a product buffered
        if product_buf and DATE_GA.match(line):
            ga = line
            i += 1
            # next should be EOS (full date or N/A)
            eos = keep[i] if i < len(keep) else '?'
            if DATE_FULL.match(eos) or NA.match(eos):
                        i += 1
            else:
                        eos = '?'
            eol = keep[i] if i < len(keep) else '?'
            if DATE_FULL.match(eol) or NA.match(eol):
                        i += 1
            else:
                        eol = '?'
            rows.append((' '.join(product_buf), ga, eos, eol))
            product_buf = []
        else:
            i += 1
    else:
        product_buf.append(line)
        i += 1

print(f"Parsed {len(rows)} product rows:\n")
for prod, ga, eos, eol in rows:
    # normalize product: collapse the long "and associated products including:" lists
    p = re.sub(r'\s+', ' ', prod).strip()
    if len(p) > 70:
                p = p[:67] + '...'
    print(f"  {p:70} | GA={ga:14} | EOS={eos:24} | EOL={eol}")
