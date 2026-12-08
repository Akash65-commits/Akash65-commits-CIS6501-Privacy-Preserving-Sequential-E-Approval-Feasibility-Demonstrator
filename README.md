# E-Approval Demonstrator (CIS6501, Team 3)

Sequential approval website: Magic Link -> emailed six-digit code -> typed-name confirmation -> Approval Certificate.
Feasibility demonstrator only. Not a legally certified signature system.

## Run it (Windows, Mac or Ubuntu; Python 3.10+)
1. Unzip this folder and open a terminal inside it.
2. `pip install -r requirements.txt`
3. `python app.py`
4. Open http://localhost:8000 in your browser.

## Demo script (use this for your recording)
1. Home page: enter a title, choose `sample_document.pdf`, keep the default three approvers, click **Start approval workflow**.
2. Open **Email outbox**. Stage 1 email has the Magic Link. (This page stands in for Mailpit; no real email is sent.)
3. Open the link as the approver, click **Send me a six-digit code**, read the code in the outbox, type it, type the name exactly as nominated (e.g. Alice Supervisor), tick the box, approve.
4. Stage 2 email appears. Repeat for Bob Dean, then Carol Registrar.
5. On the request page, download the PDF with the Approval Certificate.
6. Blocked attempt for the video: on a new request enter a wrong code, or reopen a used link. See the audit trail on the request page.

Shared stage: give two approvers the same stage number (e.g. `2, Bob Dean, bob@uni.test` and `2, Dee Chair, dee@uni.test`). The next stage opens only when both approve.

## Tests (these produce your real Table 6 results)
`python test_app.py` runs scenarios T01-T10 and writes `test_results.md`.

## Settings (top of app.py, CFG)
link expiry 60 min, code expiry 10 min, 5 attempts, 10 MB PDF limit.

## Files
- app.py: whole website (routes, workflow rules, certificate)
- test_app.py: automated tests
- data/: database, uploaded PDFs, certified PDFs (created automatically)
