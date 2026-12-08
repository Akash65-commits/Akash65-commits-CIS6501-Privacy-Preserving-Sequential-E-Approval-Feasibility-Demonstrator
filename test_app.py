"""Automated test suite T01-T10. Run:  python test_app.py
Starts the app on a temporary database, plays the coordinator and approvers through the web interface
(links and codes are read from the email outbox, as with Mailpit) and writes test_results.md."""
import os, re, sys, json, hashlib, sqlite3, tempfile, threading, time, urllib.request, urllib.parse, urllib.error, datetime as dt
from io import BytesIO
import app
from reportlab.pdfgen import canvas
from pypdf import PdfReader

TMP = tempfile.mkdtemp(); PORT = 8765; BASE = f"http://127.0.0.1:{PORT}"
app.init(data_dir=TMP, base_url=BASE, max_attempts=5)
srv = app.make_server(PORT); threading.Thread(target=srv.serve_forever, daemon=True).start(); time.sleep(0.3)

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None
OP = urllib.request.build_opener(NoRedirect)
def http(method, path, data=None, headers=None):
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=headers or {})
    try:
        r = OP.open(req); return r.status, r.read(), r.headers
    except urllib.error.HTTPError as e: return e.code, e.read(), e.headers
def post_form(path, **f): return http("POST", path, urllib.parse.urlencode(f).encode(), {"Content-Type": "application/x-www-form-urlencoded"})
def sample_pdf():
    b = BytesIO(); c = canvas.Canvas(b); c.drawString(100, 750, "Sample HDR milestone form (fictional)"); c.save(); return b.getvalue()
PDF = sample_pdf()
def new_request(title, lines):
    bd = "----B"; parts = []
    for k, v in (("title", title), ("approvers", lines)):
        parts.append(f'--{bd}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
    parts.append(f'--{bd}\r\nContent-Disposition: form-data; name="pdf"; filename="f.pdf"\r\nContent-Type: application/pdf\r\n\r\n'.encode() + PDF + b"\r\n")
    parts.append(f"--{bd}--\r\n".encode())
    s, _, h = http("POST", "/requests", b"".join(parts), {"Content-Type": f"multipart/form-data; boundary={bd}"})
    assert s == 303, f"create failed {s}"; return int(h["Location"].rsplit("/", 1)[1])
def q(sql, *a):
    c = app.db(); r = c.execute(sql, a).fetchall(); c.close(); return r
def mails(to): return [m["body"] for m in q("SELECT body FROM emails WHERE to_addr=? ORDER BY id", to)]
def token_for(email, n=-1): return re.search(r"/approve/([\w-]+)", [b for b in mails(email) if "/approve/" in b][n]).group(1)
def code_for(email): return re.findall(r"code is: (\d{6})", "\n".join(mails(email)))[-1]
def approve(email, name, code=None):
    t = token_for(email); http("GET", f"/approve/{t}"); post_form(f"/approve/{t}/code")
    return t, post_form(f"/approve/{t}/confirm", code=code or code_for(email), name=name, agree="1")[0]
def status(rid): return q("SELECT status FROM requests WHERE id=?", rid)[0]["status"]
def blocked(rid, text): return any(text in e["detail"] for e in q("SELECT detail FROM events WHERE request_id=? AND kind='blocked'", rid))

R = []
def test(tid, scenario, expected):
    def deco(fn):
        try: fn(); R.append((tid, scenario, expected, "Pass", ""))
        except AssertionError as e: R.append((tid, scenario, expected, "FAIL", str(e)))
        except Exception as e: R.append((tid, scenario, expected, "ERROR", repr(e)))
        return fn
    return deco

state = {}
@test("T01", "Valid three-stage approval", "Each stage approves in order; workflow completes")
def _():
    rid = new_request("T01 form", "1, Alice One, a1@t.test\n2, Bob Two, b1@t.test\n3, Carol Three, c1@t.test"); state["t1"] = rid
    assert not mails("b1@t.test"), "stage 2 link sent too early"
    assert approve("a1@t.test", "Alice One")[1] == 200
    assert mails("b1@t.test") and not mails("c1@t.test"), "only stage 2 should open"
    assert approve("b1@t.test", "Bob Two")[1] == 200 and approve("c1@t.test", "Carol Three")[1] == 200
    assert status(rid) == "completed"

@test("T02", "Expired Magic Link", "Link rejected; no approval recorded")
def _():
    rid = new_request("T02", "1, Dan Exp, d2@t.test"); t = token_for("d2@t.test")
    c = app.db(); c.execute("UPDATE credentials SET expires_at=?", ((dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1)).isoformat(),)); c.commit(); c.close()
    assert http("GET", f"/approve/{t}")[0] == 403 and status(rid) == "in_progress" and blocked(rid, "expired")

@test("T03", "Reused Magic Link", "Second use rejected")
def _():
    rid = new_request("T03", "1, Eve Once, e3@t.test\n2, Fay Next, f3@t.test"); t, s = approve("e3@t.test", "Eve Once"); assert s == 200
    assert http("GET", f"/approve/{t}")[0] == 403 and blocked(rid, "already been used")

@test("T04", "Incorrect code", "Rejected; attempt counted")
def _():
    rid = new_request("T04", "1, Gus Wrong, g4@t.test"); t = token_for("g4@t.test"); post_form(f"/approve/{t}/code")
    bad = "000000" if code_for("g4@t.test") != "000000" else "111111"
    assert post_form(f"/approve/{t}/confirm", code=bad, name="Gus Wrong", agree="1")[0] == 400
    assert q("SELECT failed_attempts n FROM credentials")[-1]["n"] == 1 and status(rid) == "in_progress"

@test("T05", "Fifth failed attempt", "Access blocked even with the right code")
def _():
    rid = new_request("T05", "1, Hal Lock, h5@t.test"); t = token_for("h5@t.test"); post_form(f"/approve/{t}/code"); good = code_for("h5@t.test")
    bad = "000000" if good != "000000" else "111111"
    for _i in range(5): post_form(f"/approve/{t}/confirm", code=bad, name="Hal Lock", agree="1")
    assert post_form(f"/approve/{t}/confirm", code=good, name="Hal Lock", agree="1")[0] == 403 and status(rid) == "in_progress"

@test("T06", "Out-of-sequence approval", "Blocked by server")
def _():
    rid = new_request("T06", "1, Ian First, i6@t.test\n2, Jo Second, j6@t.test")
    c = app.db(); aid = c.execute("SELECT a.id FROM approvers a WHERE a.email='j6@t.test'").fetchone()["id"]
    tok = app.issue_link(c, aid, "T06"); c.commit(); c.close()      # simulate a link that leaked early
    assert http("GET", f"/approve/{tok}")[0] == 403 and blocked(rid, "out of sequence")

@test("T07", "Shared stage", "Next stage opens only when every approver in the stage has approved")
def _():
    rid = new_request("T07", "1, Kim A, k7@t.test\n1, Lee B, l7@t.test\n2, Max C, m7@t.test")
    approve("k7@t.test", "Kim A"); assert not mails("m7@t.test"), "stage 2 opened after half the shared stage"
    approve("l7@t.test", "Lee B"); assert mails("m7@t.test"); approve("m7@t.test", "Max C"); assert status(rid) == "completed"

@test("T08", "Certificate verification", "Certificate fields match stored events; fingerprint matches the original PDF")
def _():
    rid = state["t1"]; s, body, _ = http("GET", f"/requests/{rid}/certificate"); assert s == 200
    text = PdfReader(BytesIO(body)).pages[-1].extract_text()
    assert hashlib.sha256(PDF).hexdigest() in text.replace("\n", "").replace(" ", "") and f"Request ID: {rid}" in text
    for ev in q("SELECT detail FROM events WHERE request_id=? AND kind='approved'", rid): assert ev["detail"] in text
    assert len(PdfReader(BytesIO(body)).pages) == len(PdfReader(BytesIO(PDF)).pages) + 1

@test("T09", "No signature image stored", "No image data in the database or in the certified PDF")
def _():
    body = http("GET", f"/requests/{state['t1']}/certificate")[1]
    assert all(len(p.images) == 0 for p in PdfReader(BytesIO(body)).pages)
    cols = [r["name"] + " " + r["type"].upper() for t in q("SELECT name FROM sqlite_master WHERE type='table'") for r in q(f"PRAGMA table_info({t['name']})")]
    assert not any("BLOB" in c or "IMAGE" in c.upper() or "SIGNATURE" in c.upper() for c in cols)

@test("T10", "Plaintext credential check", "Only hashes of tokens and codes are stored")
def _():
    rid = new_request("T10", "1, Ned Hash, n10@t.test"); t = token_for("n10@t.test"); post_form(f"/approve/{t}/code"); code = code_for("n10@t.test")
    row = q("SELECT * FROM credentials ORDER BY id DESC LIMIT 1")[0]; vals = " ".join(str(v) for v in dict(row).values())
    assert t not in vals and row["token_hash"] == hashlib.sha256(t.encode()).hexdigest()
    assert row["code_hash"] != code and code not in str(row["code_hash"])

when = dt.datetime.now().strftime("%d %B %Y %H:%M")
lines = [f"# Test results ({when})", "", "| ID | Scenario | Expected | Result | Note |", "|---|---|---|---|---|"] + [f"| {a} | {b} | {c} | {d} | {e} |" for a, b, c, d, e in R]
passed = sum(1 for r in R if r[3] == "Pass"); lines += ["", f"**{passed} of {len(R)} scenarios passed.**"]
open("test_results.md", "w").write("\n".join(lines)); print("\n".join(lines)); srv.shutdown(); sys.exit(0 if passed == len(R) else 1)
