#!/usr/bin/env python3
"""Megan Price Check — data updater (runs every 3h via cron).

Pipeline:
  1. Login StockOnline (rs account)
  2. M002 Price List (Price1 tier) -> all items PLU/price
  3. T006 Closing Stock for S003 (QBM) and S006 (SCM) -> on-hand qty
  4. Build items_qbm_scm.json: union of in-stock codes, with
     - price  : list price (Price1)
     - disc   : 4% discount, Malaysia 5-sen rounding (nearest 5 sen)
     - qbm/scm: on-hand counts
     - generated_at: UTC ISO timestamp
Writes to items_qbm_scm.json next to this script (atomic via tmp+rename).
Exit 0 on success; non-zero + message on failure (keeps OLD json on failure).
"""
import io, json, os, re, sys, datetime
import requests, openpyxl

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "items_qbm_scm.json")
BASE = "https://megan.itguidance.com.my/StockOnline"
LOGIN = f"{BASE}/material_Default.aspx"
ACT_PRICE = f"{BASE}/Report/material_Report_Action.aspx?fileCode=M002"
ACT_STOCK = f"{BASE}/Report/material_Report_Action.aspx?fileCode=T006"
# Credentials: read from local (gitignored) so_credentials.json or env SO_USER/SO_PASS.
# NEVER hardcode here — this file is published to the public GitHub Pages repo.
import json as _json
_cred_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "so_credentials.json")
try:
    _cred = _json.load(open(_cred_path))
    USER, PW = _cred.get("user"), _cred.get("pass")
except Exception:
    USER = os.environ.get("SO_USER")
    PW = os.environ.get("SO_PASS")
if not USER or not PW:
    raise RuntimeError("POS credentials missing: create so_credentials.json {user,pass} or set SO_USER/SO_PASS env")
DISCOUNT_PCT = 4  # percent off
COST_SQL = "dbo.fnGetSimpleAverageCostByOutlets(@OutletCodes,[mtItem].[ItemCode],'{ClosingDate}')"

def hidden(html, name):
    m = re.search(r'name="__%s"[^>]*value="([^"]*)"' % name, html) or \
        re.search(r'id="__%s"[^>]*value="([^"]*)"' % name, html)
    return m.group(1) if m else ""

def malay_5sen(x):
    """Round RM amount to nearest 5 sen (Malaysia cash rounding)."""
    cents = int(round(x * 100))
    r = cents % 5
    if r:
        cents -= r if r <= 2 else -(5 - r)
    return cents / 100.0

def login():
    s = requests.Session()
    r = s.get(LOGIN, timeout=60)
    r = s.post(LOGIN, data={"__EVENTTARGET": "Login1$Login", "__EVENTARGUMENT": "",
                         "__VIEWSTATE": hidden(r.text, "VIEWSTATE"),
                         "Login1$UserName": USER, "Login1$Password": PW}, timeout=60)
    if "Dashboard" not in r.url:
        raise RuntimeError(f"LOGIN FAILED -> {r.url} body[:300]={r.text[:300]!r}")
    return s

def pull_prices(s):
    r = s.get(ACT_PRICE, timeout=180)
    form = {"__EVENTTARGET": "ctl00$cphBody$lbnExcel", "__EVENTARGUMENT": "",
            "__VIEWSTATE": hidden(r.text, "VIEWSTATE"),
            "__VIEWSTATEGENERATOR": hidden(r.text, "VIEWSTATEGENERATOR"),
            "ctl00$cphBody$gdvFormula$ctl02$txtTextValue": "",
            "ctl00$cphBody$gdvFormula$ctl03$txtTextValue": "",
            "ctl00$cphBody$gdvFormula$ctl04$txtTextValue": "",
            "ctl00$cphBody$gdvFormula$ctl05$txtTextValue": "",
            "ctl00$cphBody$gdvFormula$ctl06$ddlValue": "''",
            "ctl00$cphBody$gdvFormula$ctl07$ddlValue": "ORDER BY [mtItemPLU].PLUCode",
            "ctl00$cphBody$gdvFormula$ctl08$ddlValue": "%",
            "ctl00$cphBody$gdvFormula$ctl09$ddlValue": "Price1"}
    r = s.post(ACT_PRICE, data=form, timeout=600)
    ct = r.headers.get("content-type", "")
    if "spreadsheet" not in ct and "octet-stream" not in ct:
        raise RuntimeError(f"M002 export failed: {r.status_code} {ct}; final_url={r.url}; body[:300]={r.text[:300]!r}")
    wb = openpyxl.load_workbook(io.BytesIO(r.content), read_only=True)
    prices = {}
    for row in wb.active.iter_rows(values_only=True):
        vals = [("" if c is None else str(c)) for c in row]
        if len(vals) >= 6 and vals[1] and vals[0].strip().rstrip('.').isdigit():
            try:
                p = float(vals[5].replace(',', ''))
            except ValueError:
                continue
            prices[vals[1].strip()] = {"name": vals[2], "price": p}
    if len(prices) < 1000:
        raise RuntimeError(f"M002 parsed too few prices: {len(prices)}")
    return prices

def pull_stock(s, outlet, date):
    r = s.get(ACT_STOCK, timeout=180)
    form = {"__EVENTTARGET": "ctl00$cphBody$lbnExcel", "__EVENTARGUMENT": "",
            "__VIEWSTATE": hidden(r.text, "VIEWSTATE"),
            "__VIEWSTATEGENERATOR": hidden(r.text, "VIEWSTATEGENERATOR"),
            "ctl00$cphBody$gdvFormula$ctl02$txtDateValue": date,
            "ctl00$cphBody$gdvFormula$ctl14$ddlValue": outlet,
            "ctl00$cphBody$gdvFormula$ctl15$ddlValue": COST_SQL,
            "ctl00$cphBody$gdvFormula$ctl18$ddlValue": "''",
            "ctl00$cphBody$gdvFormula$ctl19$ddlValue": "ORDER BY [mtItem].ItemCode",
            "ctl00$cphBody$gdvFormula$ctl20$ddlValue": "0"}
    for i in range(3, 14):
        form[f"ctl00$cphBody$gdvFormula$ctl{i:02d}$txtTextValue"] = ""
    r = s.post(ACT_STOCK, data=form, timeout=600)
    if "spreadsheet" not in r.headers.get("content-type", ""):
        raise RuntimeError(f"T006 {outlet} export failed: {r.status_code}")
    wb = openpyxl.load_workbook(io.BytesIO(r.content), read_only=True)
    stock = {}
    for row in wb.active.iter_rows(values_only=True):
        vals = [("" if c is None else str(c)) for c in row]
        if len(vals) > 4 and vals[0].strip().rstrip('.').isdigit() and vals[1] != "Item Code":
            try:
                oh = int(float(vals[4] or 0))
            except ValueError:
                oh = 0
            if oh > 0:
                stock[vals[1].strip()] = oh
    return stock

def categorize(name):
    n = name.lower()
    if 'cincin' in n or 'ring' in n: return 'Ring'
    if 'rantai' in n or 'bracelet' in n or 'bangle' in n or 'gelang' in n: return 'Bracelet'
    if 'anting' in n or 'earring' in n: return 'Earring'
    if 'locket' in n or 'pendant' in n or 'liontin' in n: return 'Pendant'
    if 'jam' in n or 'watch' in n: return 'Watch'
    if 'wafer' in n or 'gold bar' in n: return 'Wafer'
    return 'Other'

def main():
    today = datetime.date.today().strftime("%Y-%m-%d")
    s = login()
    prices = pull_prices(s)
    qbm = pull_stock(s, "S003", today)
    scm = pull_stock(s, "S006", today)
    union = sorted(set(qbm) | set(scm))
    items = []
    for code in union:
        p = prices.get(code)
        if not p:
            continue
        price = p["price"]
        disc = malay_5sen(price * (100 - DISCOUNT_PCT) / 100.0)
        wm = re.search(r'([\d\.]+)\s*gm', p["name"].lower())
        items.append({"code": code, "name": p["name"], "cat": categorize(p["name"]),
                      "gm": float(wm.group(1)) if wm else None,
                      "price": price, "disc": disc,
                      "qbm": qbm.get(code, 0), "scm": scm.get(code, 0)})
    payload = {"generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
               "discount_pct": DISCOUNT_PCT, "items": items}
    tmp = OUT + ".tmp"
    json.dump(payload, open(tmp, "w"), separators=(',', ':'))
    os.replace(tmp, OUT)
    # silent on success (cron watchdog); keep a log line
    with open(os.path.join(HERE, "update.log"), "a") as lg:
        lg.write(f"{payload['generated_at']} OK items={len(items)} qbm={len(qbm)} scm={len(scm)} prices={len(prices)}\n")
    # publish to GitHub Pages repo (best-effort; local JSON already updated)
    try:
        import subprocess
        try:  # pull may fail on detached HEAD (Actions checkout) — that's OK
            subprocess.run(["git", "pull", "--rebase", "--autostash", "origin", "main"], cwd=HERE,
                           check=True, capture_output=True, timeout=120)
        except Exception:
            pass
        subprocess.run(["git", "add", "items_qbm_scm.json"], cwd=HERE, check=True,
                       capture_output=True, timeout=60)
        r = subprocess.run(["git", "diff", "--cached", "--quiet"], cwd=HERE, capture_output=True)
        if r.returncode != 0:  # something changed
            subprocess.run(["git", "-c", "user.name=price-bot", "-c", "user.email=bot@local",
                            "commit", "-m", f"data refresh {payload['generated_at']} ({len(items)} items)"],
                           cwd=HERE, check=True, capture_output=True, timeout=60)
            subprocess.run(["git", "push", "origin", "HEAD:main"], cwd=HERE, check=True,
                           capture_output=True, timeout=120)
    except Exception as ge:
        with open(os.path.join(HERE, "update.log"), "a") as lg:
            lg.write(f"{payload['generated_at']} GIT PUSH FAIL: {ge}\n")

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        msg = f"FAIL: {e}"
        print(msg, file=sys.stderr)
        print(msg)  # stdout so no_agent cron watchdog can notify
        sys.exit(1)