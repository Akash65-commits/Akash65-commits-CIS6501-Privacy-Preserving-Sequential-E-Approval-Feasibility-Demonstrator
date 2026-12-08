"""E-Approval Feasibility Demonstrator (CIS6501, Team 3).
Sequential approvals with time-limited single-use Magic Links, emailed six-digit codes,
typed-name confirmation and an automatically generated Approval Certificate.
FEASIBILITY ONLY: not a legally certified signature system.
Runs with:  python app.py   then open http://localhost:8000
"""
import os, re, io, hmac, hashlib, secrets, sqlite3, datetime as dt
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs
from email.parser import BytesParser
from email.policy import default as email_default
from jinja2 import Environment, DictLoader, select_autoescape
from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import A4
from pypdf import PdfReader, PdfWriter

CFG = dict(data_dir=os.environ.get("DATA_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")),
           base_url="http://localhost:8000", link_ttl_min=60, code_ttl_min=10,
           max_attempts=5, max_pdf_mb=10)

def init(**kw):
    CFG.update(kw)
    os.makedirs(os.path.join(CFG["data_dir"], "pdfs"), exist_ok=True)
    os.makedirs(os.path.join(CFG["data_dir"], "certs"), exist_ok=True)
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY, title TEXT, pdf_sha256 TEXT, status TEXT, created_at TEXT);
        CREATE TABLE IF NOT EXISTS stages(id INTEGER PRIMARY KEY, request_id INTEGER, position INTEGER, status TEXT);
        CREATE TABLE IF NOT EXISTS approvers(id INTEGER PRIMARY KEY, stage_id INTEGER, name TEXT, email TEXT, status TEXT);
        CREATE TABLE IF NOT EXISTS credentials(id INTEGER PRIMARY KEY, approver_id INTEGER, token_hash TEXT UNIQUE,
            expires_at TEXT, used_at TEXT, failed_attempts INTEGER DEFAULT 0, locked INTEGER DEFAULT 0,
            code_hash TEXT, code_salt TEXT, code_expires_at TEXT);
        CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, request_id INTEGER, approver_id INTEGER, kind TEXT, detail TEXT, at TEXT);
        CREATE TABLE IF NOT EXISTS emails(id INTEGER PRIMARY KEY, to_addr TEXT, subject TEXT, body TEXT, at TEXT);
        """)

def db():
    c = sqlite3.connect(os.path.join(CFG["data_dir"], "eapproval.db"), timeout=10)
    c.row_factory = sqlite3.Row
    return c

def now(): return dt.datetime.now(dt.timezone.utc)
def iso(t): return t.isoformat(timespec="seconds")
def future(mins): return iso(now() + dt.timedelta(minutes=mins))
def expired(s): return now() > dt.datetime.fromisoformat(s)
def sha(s): return hashlib.sha256(s.encode()).hexdigest()
def pdf_path(rid): return os.path.join(CFG["data_dir"], "pdfs", f"{rid}.pdf")
def cert_path(rid): return os.path.join(CFG["data_dir"], "certs", f"{rid}_certified.pdf")

# ---------------- core workflow ----------------
def log(c, rid, aid, kind, detail=""):
    c.execute("INSERT INTO events(request_id,approver_id,kind,detail,at) VALUES(?,?,?,?,?)", (rid, aid, kind, detail, iso(now())))

def send_mail(c, to, subject, body):
    c.execute("INSERT INTO emails(to_addr,subject,body,at) VALUES(?,?,?,?)", (to, subject, body, iso(now())))

def issue_link(c, approver_id, title):
    token = secrets.token_urlsafe(32)          # raw token is only ever emailed, never stored
    c.execute("INSERT INTO credentials(approver_id,token_hash,expires_at) VALUES(?,?,?)",
              (approver_id, sha(token), future(CFG["link_ttl_min"])))
    a = c.execute("SELECT * FROM approvers WHERE id=?", (approver_id,)).fetchone()
    send_mail(c, a["email"], f"Please review and approve: {title}",
              f"Hello {a['name']},\n\nYou have a document waiting for your approval.\n"
              f"Link: {CFG['base_url']}/approve/{token}\n\nThis link works once and expires in {CFG['link_ttl_min']} minutes.")
    return token

def activate_stage(c, stage_id):
    s = c.execute("SELECT * FROM stages WHERE id=?", (stage_id,)).fetchone()
    title = c.execute("SELECT title FROM requests WHERE id=?", (s["request_id"],)).fetchone()["title"]
    c.execute("UPDATE stages SET status='active' WHERE id=?", (stage_id,))
    log(c, s["request_id"], None, "stage_opened", f"Stage {s['position']} opened")
    for a in c.execute("SELECT id FROM approvers WHERE stage_id=?", (stage_id,)).fetchall():
        issue_link(c, a["id"], title)

def create_request(title, pdf_bytes, stages):
    """stages: list of lists of (name, email). Same inner list = shared stage."""
    if not title.strip(): raise ValueError("Please enter a title.")
    if not pdf_bytes.startswith(b"%PDF"): raise ValueError("The uploaded file is not a PDF.")
    if len(pdf_bytes) > CFG["max_pdf_mb"] * 1024 * 1024: raise ValueError("PDF is too large.")
    if not stages: raise ValueError("Add at least one approver.")
    with db() as c:
        rid = c.execute("INSERT INTO requests(title,pdf_sha256,status,created_at) VALUES(?,?,?,?)",
                        (title.strip(), hashlib.sha256(pdf_bytes).hexdigest(), "in_progress", iso(now()))).lastrowid
        open(pdf_path(rid), "wb").write(pdf_bytes)
        first = None
        for pos, people in enumerate(stages, 1):
            sid = c.execute("INSERT INTO stages(request_id,position,status) VALUES(?,?,'waiting')", (rid, pos)).lastrowid
            first = first or sid
            for n, e in people:
                c.execute("INSERT INTO approvers(stage_id,name,email,status) VALUES(?,?,?,'pending')", (sid, n, e))
        log(c, rid, None, "created", f"{len(stages)} stage(s)")
        activate_stage(c, first)
    return rid

def parse_approvers(text):
    """Lines: 'stage number, full name, email'. Same stage number = shared stage."""
    groups = {}
    for ln in text.strip().splitlines():
        if not ln.strip(): continue
        parts = [p.strip() for p in ln.split(",")]
        if len(parts) != 3 or not parts[0].isdigit() or "@" not in parts[2]:
            raise ValueError(f"Cannot read line: '{ln}'. Use: stage number, full name, email")
        groups.setdefault(int(parts[0]), []).append((parts[1], parts[2]))
    return [groups[k] for k in sorted(groups)]

def lookup(c, token):
    """Return (cred, approver, stage, request, error). Every refusal is logged."""
    cred = c.execute("SELECT * FROM credentials WHERE token_hash=?", (sha(token),)).fetchone()
    if not cred: return None, None, None, None, "This link is not valid."
    a = c.execute("SELECT * FROM approvers WHERE id=?", (cred["approver_id"],)).fetchone()
    s = c.execute("SELECT * FROM stages WHERE id=?", (a["stage_id"],)).fetchone()
    r = c.execute("SELECT * FROM requests WHERE id=?", (s["request_id"],)).fetchone()
    err = None
    if cred["used_at"]: err = "This link has already been used."
    elif cred["locked"]: err = "This link is locked after too many failed attempts."
    elif expired(cred["expires_at"]): err = "This link has expired."
    elif s["status"] != "active" or r["status"] != "in_progress": err = "This approval is not open yet (out of sequence)."
    if err: log(c, r["id"], a["id"], "blocked", err)
    return cred, a, s, r, err

def send_code(c, cred, a, r):
    code = f"{secrets.randbelow(10**6):06d}"; salt = secrets.token_hex(8)
    c.execute("UPDATE credentials SET code_hash=?,code_salt=?,code_expires_at=? WHERE id=?",
              (sha(salt + code), salt, future(CFG["code_ttl_min"]), cred["id"]))
    send_mail(c, a["email"], "Your verification code", f"Hello {a['name']},\n\nYour verification code is: {code}\n"
              f"It expires in {CFG['code_ttl_min']} minutes. Never share it.")
    log(c, r["id"], a["id"], "code_sent", "")

def confirm(c, cred, a, s, r, code, typed_name, agreed):
    """Returns error text or None on success."""
    def fail(msg):
        n = cred["failed_attempts"] + 1
        lock = 1 if n >= CFG["max_attempts"] else 0
        c.execute("UPDATE credentials SET failed_attempts=?,locked=? WHERE id=?", (n, lock, cred["id"]))
        log(c, r["id"], a["id"], "blocked", msg + (" Link locked." if lock else ""))
        return msg + (" Too many attempts: this link is now locked." if lock else f" ({CFG['max_attempts'] - n} attempts left)")
    if not cred["code_hash"]: return "Please request a verification code first."
    if expired(cred["code_expires_at"]): return "The code has expired. Request a new one."
    if not hmac.compare_digest(cred["code_hash"], sha(cred["code_salt"] + code.strip())): return fail("Incorrect code.")
    if typed_name.strip().lower() != a["name"].strip().lower(): return fail("Typed name does not match the nominated approver.")
    if not agreed: return "Please tick the confirmation box."
    c.execute("UPDATE credentials SET used_at=? WHERE id=?", (iso(now()), cred["id"]))
    c.execute("UPDATE approvers SET status='approved' WHERE id=?", (a["id"],))
    log(c, r["id"], a["id"], "approved", typed_name.strip())
    if c.execute("SELECT COUNT(*) n FROM approvers WHERE stage_id=? AND status!='approved'", (s["id"],)).fetchone()["n"] == 0:
        c.execute("UPDATE stages SET status='complete' WHERE id=?", (s["id"],))
        log(c, r["id"], None, "stage_complete", f"Stage {s['position']} complete")
        nxt = c.execute("SELECT id FROM stages WHERE request_id=? AND position>?  ORDER BY position LIMIT 1", (r["id"], s["position"])).fetchone()
        if nxt: activate_stage(c, nxt["id"])
        else:
            c.execute("UPDATE requests SET status='completed' WHERE id=?", (r["id"],))
            log(c, r["id"], None, "completed", "All stages approved")
            make_certificate(c, r["id"])
    return None

def make_certificate(c, rid):
    r = c.execute("SELECT * FROM requests WHERE id=?", (rid,)).fetchone()
    buf = io.BytesIO(); p = canvas.Canvas(buf, pagesize=A4); y = 800
    p.setFont("Helvetica-Bold", 18); p.drawString(50, y, "APPROVAL CERTIFICATE"); y -= 30
    p.setFont("Helvetica", 10)
    for line in [f"Request ID: {rid}", f"Title: {r['title']}", f"Created: {r['created_at']}", "Document fingerprint (SHA-256 of original PDF):"]:
        p.drawString(50, y, line); y -= 16
    p.setFont("Courier", 8); p.drawString(50, y, r["pdf_sha256"]); y -= 26; p.setFont("Helvetica-Bold", 11)
    p.drawString(50, y, "Approvals (typed name, UTC time)"); y -= 18; p.setFont("Helvetica", 10)
    for ev in c.execute("""SELECT e.at,e.detail,st.position FROM events e JOIN approvers a ON a.id=e.approver_id
                           JOIN stages st ON st.id=a.stage_id WHERE e.request_id=? AND e.kind='approved' ORDER BY e.id""", (rid,)):
        p.drawString(60, y, f"Stage {ev['position']}: {ev['detail']}  at {ev['at']}"); y -= 15
    y -= 10; p.drawString(50, y, "Final status: COMPLETED"); y -= 30
    p.setFont("Helvetica-Oblique", 8)
    p.drawString(50, y, "Feasibility demonstrator. Not a legally certified signature; typed names are not proof of identity.")
    p.save(); buf.seek(0)
    w = PdfWriter()
    for pg in PdfReader(pdf_path(rid)).pages: w.add_page(pg)
    w.add_page(PdfReader(buf).pages[0])
    with open(cert_path(rid), "wb") as f: w.write(f)
    log(c, rid, None, "certificate", "Certificate generated")

# ---------------- web layer ----------------
CSS = """body{font-family:Arial,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;color:#222}
h1{color:#1F4E79}nav a{margin-right:1rem}.card{border:1px solid #ccc;border-radius:8px;padding:1rem;margin:1rem 0}
input,textarea{width:100%;padding:.5rem;margin:.3rem 0 .8rem;box-sizing:border-box}button{background:#1F4E79;color:#fff;border:0;padding:.6rem 1.2rem;border-radius:6px;cursor:pointer}
table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:.4rem;text-align:left;font-size:.9rem}th{background:#eef3f8}
.err{background:#fde8e8;border:1px solid #c00;padding:.8rem;border-radius:6px}.ok{background:#e6f4ea;border:1px solid #2a7;padding:.8rem;border-radius:6px}
.note{font-size:.8rem;color:#666;margin-top:2rem}pre{white-space:pre-wrap;background:#f6f6f6;padding:.6rem}"""
T = {
"base.html": """<!doctype html><html><head><meta charset="utf-8"><title>E-Approval Demonstrator</title><style>""" + CSS + """</style></head><body>
<h1>E-Approval Demonstrator</h1><nav><a href="/">New request</a><a href="/outbox">Email outbox (test inbox)</a></nav>
{% block body %}{% endblock %}<p class="note">Feasibility demonstrator for CIS6501. Not a legally certified signature system; a link and code sent to the same inbox are not multi-factor authentication.</p></body></html>""",
"home.html": """{% extends "base.html" %}{% block body %}<div class="card"><h2>Create approval request (coordinator)</h2>
{% if error %}<p class="err">{{error}}</p>{% endif %}
<form method="post" action="/requests" enctype="multipart/form-data">
<label>Title</label><input name="title" value="{{title or ''}}" required>
<label>PDF document</label><input type="file" name="pdf" accept="application/pdf" required>
<label>Approvers, one per line: <i>stage number, full name, email</i> (same stage number = shared stage)</label>
<textarea name="approvers" rows="6">{{approvers or '1, Alice Supervisor, alice@uni.test\\n2, Bob Dean, bob@uni.test\\n3, Carol Registrar, carol@uni.test'}}</textarea>
<button>Start approval workflow</button></form></div>
<h3>Recent requests</h3><table><tr><th>ID</th><th>Title</th><th>Status</th></tr>
{% for r in recent %}<tr><td><a href="/requests/{{r.id}}">{{r.id}}</a></td><td>{{r.title}}</td><td>{{r.status}}</td></tr>{% endfor %}</table>{% endblock %}""",
"request.html": """{% extends "base.html" %}{% block body %}<h2>Request {{r.id}}: {{r.title}}</h2>
<p>Status: <b>{{r.status}}</b> &nbsp; Document SHA-256: <code>{{r.pdf_sha256}}</code></p>
{% if r.status=='completed' %}<p class="ok">Completed. <a href="/requests/{{r.id}}/certificate">Download PDF with Approval Certificate</a></p>{% endif %}
<table><tr><th>Stage</th><th>Stage status</th><th>Approver</th><th>Approver status</th></tr>
{% for s in stages %}{% for a in s.people %}<tr><td>{{s.position}}</td><td>{{s.status}}</td><td>{{a.name}} ({{a.email}})</td><td>{{a.status}}</td></tr>{% endfor %}{% endfor %}</table>
<h3>Audit trail (including blocked attempts)</h3><table><tr><th>Time (UTC)</th><th>Event</th><th>Detail</th></tr>
{% for e in events %}<tr><td>{{e.at}}</td><td>{{e.kind}}</td><td>{{e.detail}}</td></tr>{% endfor %}</table>
<p><a href="/outbox">Open email outbox</a> to read links and codes.</p>{% endblock %}""",
"outbox.html": """{% extends "base.html" %}{% block body %}<h2>Email outbox (local test inbox)</h2><p>No real email is sent. This page stands in for Mailpit.</p>
{% for m in mails %}<div class="card"><b>To:</b> {{m.to_addr}} &nbsp; <b>Subject:</b> {{m.subject}} &nbsp; <small>{{m.at}}</small><pre>{{m.body}}</pre></div>{% endfor %}{% endblock %}""",
"approve.html": """{% extends "base.html" %}{% block body %}<div class="card"><h2>Approval: {{r.title}}</h2>
<p>Hello <b>{{a.name}}</b>. You are approving at stage {{s.position}}.</p><p><a href="/doc/{{token}}" target="_blank">Open the PDF to review it</a></p>
{% if msg %}<p class="err">{{msg}}</p>{% endif %}{% if info %}<p class="ok">{{info}}</p>{% endif %}
<form method="post" action="/approve/{{token}}/code"><button>Send me a six-digit code</button></form><hr>
<form method="post" action="/approve/{{token}}/confirm"><label>Six-digit code</label><input name="code" inputmode="numeric" maxlength="6" required>
<label>Type your full name</label><input name="name" required>
<label><input type="checkbox" name="agree" value="1" style="width:auto"> I have reviewed this document and I approve it.</label><br><br>
<button>I approve this document</button></form></div>{% endblock %}""",
"msg.html": """{% extends "base.html" %}{% block body %}<div class="{{cls}}"><h2>{{head}}</h2><p>{{text}}</p></div>{% endblock %}"""}
J = Environment(loader=DictLoader(T), autoescape=select_autoescape(["html"]))

def multipart(ctype, body):
    msg = BytesParser(policy=email_default).parsebytes(b"Content-Type: " + ctype.encode() + b"\r\n\r\n" + body)
    fields, files = {}, {}
    for p in msg.iter_parts():
        name = p.get_param("name", header="content-disposition"); fn = p.get_filename(); data = p.get_payload(decode=True) or b""
        if fn is not None: files[name] = data
        else: fields[name] = data.decode("utf-8", "replace")
    return fields, files

class H(BaseHTTPRequestHandler):
    def out(self, body, status=200, ctype="text/html; charset=utf-8", extra=None):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(status); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store"); self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers(); self.wfile.write(b)
    def page(self, name, status=200, **kw): self.out(J.get_template(name).render(**kw), status)
    def msg(self, head, text, ok=False, status=200): self.page("msg.html", status, head=head, text=text, cls="ok" if ok else "err")
    def log_message(self, *a): pass
    def body(self): return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def do_GET(self):
        path = self.path.split("?")[0]; m = None
        with db() as c:
            if path == "/":
                return self.page("home.html", recent=c.execute("SELECT * FROM requests ORDER BY id DESC LIMIT 10").fetchall())
            if path == "/outbox":
                return self.page("outbox.html", mails=c.execute("SELECT * FROM emails ORDER BY id DESC LIMIT 50").fetchall())
            if (m := re.fullmatch(r"/requests/(\d+)", path)):
                r = c.execute("SELECT * FROM requests WHERE id=?", (m[1],)).fetchone()
                if not r: return self.msg("Not found", "No such request.", status=404)
                stages = [dict(position=s["position"], status=s["status"], people=c.execute("SELECT * FROM approvers WHERE stage_id=?", (s["id"],)).fetchall())
                          for s in c.execute("SELECT * FROM stages WHERE request_id=? ORDER BY position", (r["id"],))]
                return self.page("request.html", r=r, stages=stages, events=c.execute("SELECT * FROM events WHERE request_id=? ORDER BY id", (r["id"],)).fetchall())
            if (m := re.fullmatch(r"/requests/(\d+)/certificate", path)):
                if os.path.exists(cert_path(m[1])) and c.execute("SELECT 1 FROM requests WHERE id=? AND status='completed'", (m[1],)).fetchone():
                    return self.out(open(cert_path(m[1]), "rb").read(), ctype="application/pdf")
                return self.msg("Not available", "The certificate exists only after the final approval.", status=404)
            if (m := re.fullmatch(r"/approve/([\w-]+)", path)):
                cred, a, s, r, err = lookup(c, m[1]); c.commit()
                if err: return self.msg("Cannot continue", err, status=403)
                return self.page("approve.html", token=m[1], a=a, s=s, r=r)
            if (m := re.fullmatch(r"/doc/([\w-]+)", path)):
                cred, a, s, r, err = lookup(c, m[1]); c.commit()
                if err: return self.msg("Cannot open document", err, status=403)
                return self.out(open(pdf_path(r["id"]), "rb").read(), ctype="application/pdf")
        self.msg("Not found", "Page not found.", status=404)

    def do_POST(self):
        path = self.path.split("?")[0]; raw = self.body(); m = None
        if path == "/requests":
            fields, files = multipart(self.headers.get("Content-Type", ""), raw)
            try:
                rid = create_request(fields.get("title", ""), files.get("pdf", b""), parse_approvers(fields.get("approvers", "")))
            except ValueError as e:
                with db() as c: recent = c.execute("SELECT * FROM requests ORDER BY id DESC LIMIT 10").fetchall()
                return self.page("home.html", 400, error=str(e), title=fields.get("title"), approvers=fields.get("approvers"), recent=recent)
            return self.out("", 303, extra={"Location": f"/requests/{rid}"})
        form = {k: v[0] for k, v in parse_qs(raw.decode()).items()}
        if (m := re.fullmatch(r"/approve/([\w-]+)/(code|confirm)", path)):
            with db() as c:
                cred, a, s, r, err = lookup(c, m[1]); c.commit()
                if err: return self.msg("Cannot continue", err, status=403)
                if m[2] == "code":
                    send_code(c, cred, a, r); c.commit()
                    return self.page("approve.html", token=m[1], a=a, s=s, r=r, info="A code was sent to your email (see the test outbox).")
                e = confirm(c, cred, a, s, r, form.get("code", ""), form.get("name", ""), form.get("agree") == "1"); c.commit()
                if e:
                    cred2 = c.execute("SELECT locked FROM credentials WHERE id=?", (cred["id"],)).fetchone()
                    return self.page("approve.html", 403 if cred2["locked"] else 400, token=m[1], a=a, s=s, r=r, msg=e)
                return self.msg("Approval recorded", "Thank you. Your approval has been recorded and this link can no longer be used.", ok=True)
        self.msg("Not found", "Page not found.", status=404)

def make_server(port=8000, host="0.0.0.0"):
    return ThreadingHTTPServer((host, port), H)

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8000)); init(base_url=os.environ.get("BASE_URL", f"http://localhost:{port}"))
    print(f"E-Approval demonstrator running at http://localhost:{port}  (Ctrl+C to stop)")
    make_server(port).serve_forever()
