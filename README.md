# VOTARA — Privacy-Preserving and Verifiable Electronic Voting System

VOTARA is a complete, self-contained electronic voting system written in Go as
a final cybersecurity and cryptography project. It covers the full election
lifecycle — administrator setup, candidate and voter registration, encrypted
and signed ballots, replay protection, tamper-evident auditing, independent
verification, tallying and results — through both a command-line interface and
an embedded browser interface.

> **Project scope.** VOTARA is an academic final project designed for
> single-machine deployment (CLI locally, or the web UI on localhost). It is
> not intended for public elections; the threat model, deployment assumptions
> and residual limitations are documented under "Security scope, assumptions
> and limitations" below.

**Project status: complete through Phase 5.** Encryption, signatures, replay
protection, the audit chain, verification, the CLI, the browser interface, the
test suite and the scripted security demonstrations are implemented. Optional
extensions are listed under "Future work".

The repository includes both the CLI (`main.go`) and a browser interface
(`cmd/web`, `internal/web`); the CLI remains fully usable.

---

## Requirements

- Go **1.24 or newer** (developed on Go 1.27; uses standard-library `crypto/hkdf`)
- No database and no external services. The browser UI uses only the Go
  standard library (`net/http`, `html/template`, `embed`).

One dependency:

```
golang.org/x/crypto   (Argon2id password/PIN hashing)
```

---

## Build, run, test

```bash
go build ./...
go vet ./...
go test ./...

go run .                  # main CLI
go run . /tmp/demo-data   # use a different data directory

# Web UI
go run ./cmd/web                              # http://127.0.0.1:8080, data dir ./data
go run ./cmd/web -addr 127.0.0.1:9090 \
                  -data /tmp/votara-web-data  # custom address and data directory
```

### Web UI

VOTARA includes a server-rendered browser interface layered over the same
`voting.Service` and `store.Store`; the CLI and the cryptography are unchanged.
It uses only the Go standard library: `net/http`, `html/template` and `embed`
(templates and CSS are compiled into the binary).

Public pages: home (election status and participation), vote (three-step
identify/choose/confirm form), results and verification. The main navigation
is limited to Home, Vote, Results and Admin. Administrator pages are grouped in
the dashboard into Election Setup, Election Control, Monitoring, Verification,
and Security & Audit (voter list, audit log and the scripted security
demonstrations).

Notes:

- The server binds to `127.0.0.1` by default and serves plain HTTP with local
  password/PIN authentication; do not expose it to a network without TLS and
  hardened authentication. (No HSTS header is sent because the interface does
  not assume HTTPS.)
- The web server holds `data/.lock` for its lifetime, so the CLI cannot use the
  same data directory while the server is running.
- Requests are serialized by one process-wide mutex because `voting.Service`
  and `store.Store` are designed for the single-threaded CLI.
- Admin authorization is enforced by an HTTP session cookie, not by the
  service's process-global `LoggedIn` flag. Sessions are random 256-bit IDs,
  stored server-side, rotated on login and logout, and expire after 30 minutes
  of inactivity. The cookie is `HttpOnly` and `SameSite=Lax`; `Secure` is
  omitted only because the interface runs over plain-HTTP localhost.
- POST forms carry a per-session CSRF token; every state-changing route is POST
  and is rejected without a valid token.
- The web layer sends a restrictive Content-Security-Policy (no scripts are
  used at all, so `script-src 'none'` is possible), `X-Content-Type-Options`,
  `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, COOP/CORP and
  `Cache-Control: no-store`.
- Server-side input limits are enforced in `voting` (title/name length,
  control characters, PIN/password bounds, candidate/voter counts), not only
  by HTML `maxlength` attributes.
- Lightweight in-memory rate limits apply per client IP to login (10/min),
  vote (20/min), verification (10/min) and demonstrations (20/min). The limiter
  is per-process and resets on restart; it is not a defence against distributed
  attackers.
- Error banners are red for invalid input, bad credentials and server errors.
  Security refusals (duplicate vote, replay, forged or tampered ballots) and
  election-state conflicts stay amber, matching the CLI's `[BLOCKED]` output.
- The security demonstrations reuse the `internal/demo` package; the browser
  shows the same output as CLI option [11], including automatic file restore
  after tampering demonstrations.

---

## What this project delivers

- **Confidential ballots** — X25519 + HKDF-SHA256 + AES-256-GCM, with a fresh
  ephemeral key and nonce per ballot and AAD binding the ballot ID and
  election ID.
- **Authenticated ballot records** — Ed25519 signatures over a canonical record
  covering every stored field except the signature itself.
- **Protected credentials** — Argon2id hashing for admin passwords and voter
  PINs, with a fresh salt per record and constant-time verification.
- **One vote per voter and replay protection** — a `has_voted` flag in
  `voters.json` plus an explicit accepted-BallotID check before storage;
  duplicate and replayed ballots are rejected and audited.
- **Privacy by construction** — `voters.json` holds no candidate field and
  `ballots.json` holds no voter reference; the two stores are linked only by
  counts.
- **Tamper-evident audit trail** — a SHA-256 hash-chained audit log that never
  records a candidate choice next to a voter.
- **11-section election verification** — PASS/FAIL checks for election state,
  candidate integrity, signatures, encryption/authentication, replay
  protection, election binding, candidate validity, the one-vote rule,
  privacy structure, the audit chain and tally consistency.
- **Two interfaces** — a 14-option CLI and an embedded server-rendered browser
  interface with sessions, CSRF protection, security headers, input limits and
  per-IP rate limits.
- **Security demonstrations** — a 7-item attack/tamper menu (CLI option [11] /
  admin demos in the web UI) and an automated 10-step presentation flow
  (CLI option [14]) that runs in an isolated temporary directory.
- **Test suite** — Go tests covering the crypto, store, voting, demo,
  presentation and web layers.

---

## Main menu

```
[1]  Admin login / first-run setup
[2]  Create election            (admin)
[3]  Add candidate              (admin)
[4]  Register voter             (admin)
[5]  Open election              (admin)
[6]  Close election             (admin)
[7]  Cast a vote
[8]  Show election status
[9]  Show results
[10] Verify election
[11] Security demonstrations
[12] Show audit log             (admin)
[13] Security summary
[14] Presentation demo          (isolated)
```

Option **[14]** runs the entire demonstration automatically in a temporary
directory. It never reads or writes your real `data/` directory, and it removes
the temporary election when it finishes.

---

## Presentation Demonstration

### Recommended order

| Step | Action | What it shows |
|---|---|---|
| 1 | Admin setup, create election, add candidates, register voters | Only an authenticated admin can configure the election |
| 2 | Open election | `ELECTION STATUS: OPEN`; candidate list is frozen |
| 3 | Voters cast ballots | Each vote is encrypted, signed and accepted |
| 4 | Same voter votes again | `[BLOCKED] Duplicate vote detected.` |
| 5 | Inspect a stored ballot | No voter ID/name; candidate is ciphertext |
| 6 | Replay a captured ballot + submit a forged one | Replay and invalid-ballot defenses |
| 7 | Modify a ballot, verify, restore | Signature/encryption failure detected |
| 8 | Modify an audit event, verify, restore | Hash-chain failure detected |
| 9 | Run final verification | All 11 sections pass on the untouched election |
| 10 | Show results | Candidate totals and accepted ballot count |

The fastest way to present is option **[14]**. To present interactively, follow
the same order using the numbered menu and option **[11]**.

### Attacks, mechanisms and expected results

| Attack | Menu | Mechanism | Expected result |
|---|---|---|---|
| Duplicate voting | 11 → 1 | `has_voted` flag in `voters.json` | `[BLOCKED] Duplicate vote detected.` |
| Replay | 11 → 2 | accepted-BallotID set | `[BLOCKED] Replay attack detected.` |
| Invalid ballot | 11 → 3 | Ed25519 signature check before storage | `[BLOCKED] Invalid ballot rejected.` |
| Ballot tampering | 11 → 4 | Ed25519 + AES-GCM | `[ALERT] Ballot integrity check failed` |
| Audit tampering | 11 → 5 | SHA-256 hash chain | `[ALERT] Audit chain integrity failed` |
| Full verification | 11 → 6 | all checks | `FINAL RESULT: ELECTION VERIFICATION PASSED` |

Tampering demonstrations modify the real file, run verification, and restore
the original bytes automatically. They never leave the election damaged and
never print key material.

### Expected final verification

```
ELECTION VERIFICATION
---------------------
[PASS] Election state
[PASS] Candidate integrity
[PASS] Ballot signatures
[PASS] Ballot encryption/authentication
[PASS] Replay protection
[PASS] Election binding
[PASS] Candidate validity
[PASS] One-vote rule
[PASS] Privacy structure
[PASS] Audit chain
[PASS] Tally consistency

FINAL RESULT: ELECTION VERIFICATION PASSED
```

### How the system fits together

```
Voter identity
    ↓
Eligibility + one-vote check
    ↓
Candidate selection
    ↓
Encrypted ballot            (X25519 + HKDF-SHA256 + AES-256-GCM)
    ↓
Identity separated from ballot
    ↓
Signed ballot record        (Ed25519)
    ↓
Replay protection           (accepted BallotID set)
    ↓
Audit chain                 (SHA-256 hash chain)
    ↓
Verification                (11 independent checks)
    ↓
Tally                       (decrypt, validate, count)
```

The important privacy property is structural: `voters.json` knows who voted
but not what they chose; `ballots.json` knows the encrypted choice but has no
voter field. The two files are connected only by a count.

### Talking points

- "First, the voter is checked for eligibility and whether they have already voted."
- "The candidate choice is encrypted before the ballot is stored."
- "The stored ballot does not contain the voter's identity."
- "Ed25519 protects the integrity of the stored ballot record."
- "The replay protection prevents the same ballot from being submitted twice."
- "The audit log uses a hash chain, so modifying an existing event breaks the chain."
- "Finally, the verification process checks the election before the result is trusted."
- "VOTARA is a complete final project showing privacy-preserving, verifiable voting end to end."

---

## Security architecture

```
                        ┌─────────────────────────────┐
 voter identity         │  voters.json                │
 (USER001, has_voted)   │  no candidate field, ever   │
                        └──────────────┬──────────────┘
                                       │  only a COUNT is shared
                        ┌──────────────▼──────────────┐
 encrypted ballot       │  ballots.json               │
 (no voter reference)   │  ciphertext + signature     │
                        └──────────────┬──────────────┘
                                       │
        ┌──────────────────────────────┼──────────────────────────────┐
        │                              │                              │
┌───────▼────────┐          ┌──────────▼─────────┐          ┌─────────▼────────┐
│ X25519 + HKDF  │          │ Ed25519 signature  │          │ SHA-256 hash     │
│ AES-256-GCM    │          │ over the record    │          │ chain (audit)    │
│ confidentiality│          │ authenticity       │          │ tamper evidence  │
└────────────────┘          └────────────────────┘          └──────────────────┘
```

### Two different cryptographic jobs

| Mechanism | Protects | Detects |
|---|---|---|
| **AES-256-GCM** (sealed to the X25519 election key) | ballot payload **confidentiality** and ciphertext authentication | changed ciphertext, nonce or AAD |
| **Ed25519** (election signing key) | **authenticity/integrity of the whole stored record** | changed `ballot_id`, `election_id`, `ephemeral_pub`, `nonce`, `ciphertext`, `cast_at` or `signature` |
| **SHA-256 hash chain** (audit log) | **tamper evidence of event history** | edited, reordered or removed audit events (not tail truncation) |
| **BallotID set** | **replay protection** | resubmission of an accepted ballot |

Neither encryption nor signing creates anonymity. Privacy comes from the
absence of any voter reference in the ballot record and from the audit log
never recording a vote's content next to the voter.

### Signed canonical record

```
votara-ballot-record-v1
ballot_id=<hex>
election_id=<id>
ephemeral_pub=<base64>
nonce=<base64>
ciphertext=<base64>
cast_at=<RFC3339Nano UTC>
```

`signature=<base64>` is stored alongside but is not part of the signed bytes.

### Audit hash chain

```
Hash(n) = SHA-256( seq | time | type | actor | details | Hash(n-1) )
Hash(0) = SHA-256( ... | 0000…0000 )
```

Events: election created, candidate registered, voter registered, election
opened/closed, vote cast, duplicate vote blocked, replay blocked, invalid
ballot, ballot integrity failure, verification started/completed. A vote event
records the voter ID and "successfully cast a ballot" — never a candidate.

---

## Project layout

```
main.go                     CLI menus, report printing, demo menu
cmd/web/main.go             web server entry point (flags, lock, shutdown)
internal/model/             data structs (ballots, audit, verification)
internal/store/             JSON load/save, atomic writes, lock file
internal/crypto/
  password.go               Argon2id for admin password / voter PIN
  ballot.go                 X25519 + HKDF-SHA256 + AES-256-GCM
  sign.go                   Ed25519 sign / verify
internal/voting/
  service.go  admin.go  election.go  voter.go
  ballot.go   vote.go   tally.go     audit.go  verify.go  errors.go
internal/demo/
  demo.go                   7-item security demonstration menu
  presentation.go           guided 10-step presentation flow
internal/ui/                [PASS]/[BLOCKED]/[ALERT]/[FAIL]/[INFO] output
internal/web/               browser UI (sessions, CSRF, HTML, demos)
  server.go  session.go  ratelimit.go  handlers_public.go
  handlers_admin.go  handlers_demo.go
  templates/  static/style.css  server_test.go
```

---

## Data storage

| File | Contains | Must never contain |
|---|---|---|
| `data/voters.json` | user ID, name, PIN **hash**, has-voted flag | any candidate choice |
| `data/candidates.json` | candidate registry | voter data |
| `data/election.json` | status, candidate snapshot, **public** keys | private keys |
| `data/ballots.json` | ballot ID, election ID, ephemeral pub, nonce, **ciphertext**, **signature** | voter ID, plaintext candidate |
| `data/keys/election.keys.json` | X25519 + Ed25519 **private** keys (0600) | voter or ballot data |
| `data/audit.json` | hash-chained events | voter→candidate links |
| `data/admin.json` | Argon2id hash of the admin password | the password |

All files are written atomically with `0600` permissions inside a `0700`
directory.

---

## Security properties implemented

- ✅ Registered voters can vote; unregistered IDs are rejected
- ✅ PIN required (Argon2id, per-record salt, constant-time compare)
- ✅ One person, one vote; duplicates blocked and audited
- ✅ Invalid candidates rejected without consuming the vote
- ✅ Voting blocked before opening and after closing
- ✅ Candidate list frozen at opening
- ✅ Ballots encrypted; no plaintext candidate in the ballot store
- ✅ Randomized encryption (fresh ephemeral key + nonce per ballot)
- ✅ Stored record integrity via Ed25519 over the canonical record
- ✅ Replay rejected via an explicit accepted-BallotID check
- ✅ Audit log hash chain detects edits/reordering
- ✅ 11-section election verification with PASS/FAIL per section
- ✅ Privacy checks inside verification (no voter link, no candidate leak)
- ✅ Atomic writes and a single-instance lock

---

## Security scope, assumptions and limitations

VOTARA is a complete academic final project evaluated within the following
threat model. These are deliberate scope choices and residual limitations of
the final deliverable:

1. **Scope: single-machine academic deployment.** VOTARA is not certified or
   evaluated against public-election requirements, and an independent security
   audit has not been performed.
2. **Private keys are stored locally** (`keys/election.keys.json`, 0600). Anyone
   who can read that file can decrypt every ballot and forge signatures.
3. **No threshold decryption.** A single key holder can open all ballots.
4. **No homomorphic tallying.** The tally decrypts ballots one at a time.
5. **No independent external auditor.** Verification runs on the same machine
   and trusts the same files and keys; audit-tail truncation is undetectable.
6. **Authentication is local to the application.** "User ID + PIN" is verified
   inside the application; the admin registers voters and knows their PINs, and
   CLI input is echoed.
7. **Timing correlation remains possible.** Ballot order plus `cast_at` can hint
   at who cast which ballot in a very small election.
8. **The signing key is held by the election server**, so a signature proves
   record integrity, not independent voter authorization.
9. **No receipt-freeness or coercion resistance.**
10. **Single machine, no network, no Byzantine fault tolerance.**
11. **Public verification writes audit events.** `/verify` is intentionally
    available to any visitor, and each run appends `VERIFICATION_STARTED` /
    `VERIFICATION_COMPLETED`. Rate limiting reduces but does not eliminate the
    ability to add harmless audit noise.
12. **Rate limiting is in-memory and per-process.** It slows password/PIN
    guessing and accidental floods but does not stop a distributed attacker.
13. **First-run setup is unauthenticated by design.** Whoever reaches the web
    UI before the administrator account exists can create it. This is why the
    server binds to localhost and warns on other addresses.
14. **Security is layered, not absolute.** Verification, signatures and the
    audit chain raise the cost of tampering and make it detectable; they do not
    make the system "unhackable", and no system is.

---

## Future work and optional extensions

Natural extensions beyond the completed scope include ElGamal encryption,
homomorphic tallying, zero-knowledge ballot-validity proofs, and threshold-style
decryption, as well as deployment-oriented hardening such as TLS termination,
persistent shared rate limiting, and an external audit witness. Each addition
should keep the current system stable and remain explainable end to end.
