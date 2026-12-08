# Test results (08 December 2026 14:53)

| ID | Scenario | Expected | Result | Note |
|---|---|---|---|---|
| T01 | Valid three-stage approval | Each stage approves in order; workflow completes | Pass |  |
| T02 | Expired Magic Link | Link rejected; no approval recorded | Pass |  |
| T03 | Reused Magic Link | Second use rejected | Pass |  |
| T04 | Incorrect code | Rejected; attempt counted | Pass |  |
| T05 | Fifth failed attempt | Access blocked even with the right code | Pass |  |
| T06 | Out-of-sequence approval | Blocked by server | Pass |  |
| T07 | Shared stage | Next stage opens only when every approver in the stage has approved | Pass |  |
| T08 | Certificate verification | Certificate fields match stored events; fingerprint matches the original PDF | Pass |  |
| T09 | No signature image stored | No image data in the database or in the certified PDF | Pass |  |
| T10 | Plaintext credential check | Only hashes of tokens and codes are stored | Pass |  |

**10 of 10 scenarios passed.**