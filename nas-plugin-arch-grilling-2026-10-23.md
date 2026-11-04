# NAS plugin architecture - grilling session 2026-10-23

Scope: the plugin architecture and its boundaries only. The PHP / Nextcloud incident is out of scope.
Sources: `nas-idea.md`, `nas-idea-review-2026-10-21.md`, plus two independent reviews run on 2026-10-23.

Reviews requested:
- Grok 4.7 Extra High via `cursor-agent` (ACP, read-only).
- GPT-6 Astra via `codex exec` (provider `magpie`, model `group/astra`, reasoning xhigh, read-only).

---

## 1. Headline

"Everything is a plugin except a minimal core" is false as written. All three positions reject the literal slogan.

The strong version that holds:

> The core owns every allow/deny decision, the namespace, the keys, and every byte. A plugin may only submit a control action, or run a client-side plaintext feature inside the trusted client. A control action carries no bytes, no keys, and no allow/deny result.

A required, bundled plugin is a module in the core binary. Calling that module "a plugin" is how bytes leak into RPC.

---

## 2. Agreement across the three positions

1. Enforcement stays in the core. A plugin never issues an allow/deny result.
2. Bulk file bytes never cross a plugin RPC. No Read, Write, Seek, or Decrypt method in the control API.
3. One plugin runtime only. Do not combine process RPC and WASM.
4. The storage driver is in-process, trusted, and pinned to the core build.
5. No plugin host in v1. The interfaces exist in source; the host arrives when a second implementation exists.
6. Recovery and failure fail closed: no plaintext fallback, no MFA skip, no partial version.
7. The sandbox protects against buggy or hostile plugin code under a trusted admin. It does not protect against a hostile admin. The threat model must say this.
8. Auth providers are security-critical trusted code. Isolation cannot make a dishonest success result safe.
9. UI runs on a separate origin with a scoped token. Never the NAS session cookie.

## 3. Disagreement

The split is the trust root, and it is not a plugin question. It is the vault question.

| Decision | Grok 4.7 | GPT-6 Astra |
|---|---|---|
| Where file crypto runs | Server core for normal folders; client for private folders | Client core only; server stores ciphertext |
| File management | Core owns namespace and commit | Client plugin owns directory model; server holds opaque manifests |
| WebDAV / CalDAV | Core for normal folders; client for private | Client plugin (plaintext gateway) |
| v1 vault mode | One normal folder, server-keyed (tiered) | Strict private only; delete the server-unlocked tier from v1 |
| Plugin host in v1 | No | No, but keep one plugin protocol from day one |

Astra also rejects three review claims as unsupported:
- "A file plugin behind RPC cannot carry video at line rate" - no measurement; RPC systems support separate raw-data channels.
- "Media: FFmpeg worker. Not a plugin." - process placement does not determine plugin status.
- "Video cannot be streamed" - wrong. Ciphertext streams; the client decrypts authenticated segments.

Grok rejects three review claims as contradictions:
- The section 7 diagram puts DAV, ranges, and transcode in core, while section 9 says "features are plugins".
- E8 puts auth, policy, quota, and backup in plugins, while the diagram and the "no byte path through a plugin" rule put them in core.
- `nas-idea.md` says "file management as a plugin" and also says the core must enforce everything. Both cannot hold.

## 4. Corrections to the source documents

1. `nas-idea-review-2026-10-21.md:17` - "Video cannot be transcoded or streamed" is wrong. Ciphertext ranges stream to a client that decrypts. Server-side transcode is the only part that needs plaintext on the server.
2. `nas-idea-review-2026-10-21.md:194` - "v1 must be one process and server-unlocked" quietly overrides the chosen private vault. That is a product change, not an implementation detail. It must be an explicit decision, not a review footnote.
3. `nas-idea.md:469` - "Implement files, DAV, calendar, media and MFA providers as plugins" plus "keep enforcement in core" is the slogan that both reviewers reject.
4. Requirement text - "non user must not be able to decrypt the files" is a statement about other users. It does not say the administrator is an adversary. The review correctly identified this ambiguity; the choice is still open.

## 5. Open decisions (round 1)

| # | Decision | Recommended | Status |
|---|---|---|---|
| Q1 | Vault mode: server-unlocked per user, tiered, or strict client-only | Tiered | pending |
| Q2 | What "plugin" means: compile-time module, first-party process, untrusted marketplace | Compile-time module in v1 | pending |
| Q3 | Boundary: no plugin ever owns namespace, keys, byte path, or allow/deny | Yes | pending |
| Q4 | v1 ships no plugin host; interfaces only | Yes | pending |
| Q5 | "Site encryption" means TLS only | Yes | pending |
| Q6 | v1: multiple accounts, no sharing | Yes | pending |

## 6. Grok 4.7 review (verbatim)

The slogan does not survive its own diagram. The boundary below is the one that does.

## 1. Verdict

No. "Everything is a plugin except a minimal core" is false for this NAS.

The strongest true version: **core owns every allow/deny decision, the namespace, and every byte. A plugin may only submit an optional control action. That action carries no bytes, no keys, and no allow/deny result. v1 ships no plugin host.**

Three review claims cannot stand together. Section 9 says "Features are plugins. The data path is core." The section 7 diagram puts DAV, ranges, and transcode in core. Section 6 says v1 "must be one process" and agrees "no plugin boundary until a second implementation exists." The diagram and section 6 are the design. The slogan is advertising.

`nas-idea.md` says "Implement files, DAV, calendar, media and MFA providers as plugins" and, in the same takeaway, "Move decryption, previews, transcoding and calendar processing to authorized clients." Those are two products. Review E1 then says WebDAV, CalDAV, and media "are client-side adapters, not server plugins." Section 7 puts them in the server for normal folders. E1 holds only for a private folder. The review never says that.

Review E8 says auth, policy, sharing, quota, backup, and audit "are plugins." The diagram puts auth and policy in core. Quota checked over plugin RPC sits on the write path. That breaks the review's own sentence: "Do not put the byte path through a plugin boundary."

## 2. Core vs plugin

Core must own:

- Accounts, sessions, the MFA-required bit, and the allow/deny decision
- Object id, version, etag, lock, quota counter, and directory namespace
- Chunk split, AEAD, key wrap, keyring epoch, and the crash commit
- A server binary with no private-tier decrypt function
- TLS, HTTP, and the v1 WebDAV state machine
- Plugin spawn, binary hash pin, and capability minting
- Audit records for authz, key use, and plugin death
- Spawn of a transcode worker, if that worker ever exists

A plugin may own a schedule, a notification transport, or a screen. An external identity server may return a token. Core verifies that token. A plugin must not keep a file store, a calendar store, or a key store.

1. **File management: core.** The namespace and the commit are the vault. A file list screen can be a client.
2. **WebDAV: core** on a normal folder, **client** on a private folder. Locks and `If-Match` are storage rules. A second ACL in a plugin will drift.
3. **CalDAV: core** for a normal calendar, **client** for a private one. The sync token is a core row. A plugin database skips quota and authz.
4. **Video: core** serves ranges. A transcode process is a **worker** that core starts. Playback of a private folder is a **client** decrypt.
5. **2FA: core** checks the proof and stores the MFA-required bit. A plugin that returns success is a backdoor.
6. **File encryption: core** wraps normal-tier keys and refuses private-tier decrypt. The **client** holds private-tier keys and shows the recovery secret once. `nas-idea.md` makes "encryption and key management" a plugin, and says a missing vault plugin must not fall back to plaintext. That stops absence. A replacement plugin can store plaintext and return success. Site encryption means TLS. TLS lives in core.

## 3. Contracts

The control API has no Read, Write, Seek, or Decrypt method. A flag that can add those methods is the data path leaving core.

**Control plane.** Crosses: plugin id, capability, object id, tier, action name, one metadata page, job id, error code. Transport: gRPC on a socketpair that core creates. `SO_PEERCRED` must match the uid core set. Max message is 1 MiB. Deadline is 2 seconds. Version: service name `control.v1`. Handshake may drop capabilities. Handshake must not add methods. Core rejects an unknown major. Must never cross: file bytes, keys, cookies, passwords, blob descriptors, another plugin socket, a user id outside the capability.

**Storage backend.** This class is an in-process driver. Crosses: opaque address and ciphertext. Transport: a function call. Version: the core build. The driver receives no plaintext, no keys, no HTTP, and no path outside its root. An out-of-process store is a second NAS.

**Auth provider.** Crosses: user id, factor type, challenge, and a proof or an OIDC token. Transport: the same socket. The browser talks only to core. Version: `auth.v1`. The provider must not create a session. Core checks WebAuthn and TOTP. Must never cross: vault keys, file bytes, `Set-Cookie`, other users' factors.

**UI.** Crosses: JSON that core already authorized, plus static files. Transport: HTTPS on a separate origin. Token audience equals that origin. No shared cookie. Version: `/v1`. Must never cross: keys, recovery secret, plugin RPC, blob mount. A UI on the NAS origin is core.

Section 7 offers "`go-plugin` (gRPC) or Extism/WASM" and says "Pick one runtime, not two." WASM has no uid and no `SO_PEERCRED`. That is a second runtime. Use the process socket only. Do not load a Go `.so` into core. The keys live in that address space.

Backup and index move bulk data. They are core jobs. A plugin may store a schedule. Section 7 draws "backup job" and "indexer" as plugins. Both need bytes or names, so both sit on the data path.

No synchronous plugin hook on read, write, seek, authz, or commit. A post-commit event is asynchronous. If the plugin is slow, core drops the event. Core must not block the byte path. There is no plugin-to-plugin call. Core mediates every call, so one plugin cannot hand a capability to another.

## 4. Data path

**Normal folder.** The client sends bytes to core. Core checks the session and the object ACL, then accepts the body. Core reserves quota in-process. Core splits fixed-size chunks and seals each chunk. Associated data binds file id, chunk index, and version. Core fsyncs ciphertext, then commits the namespace row and the keyring epoch in one SQLite transaction. A crash before that commit leaves an orphan blob. A read checks authz once, maps the range to chunk indexes, decrypts in core, and writes the socket. No plugin runs in that loop.

**Private folder.** The client seals names and content. Core authorizes the container only. Core stores opaque blobs and does not re-chunk them. Core has no inner names, so core cannot authorize an inner path. Video is a ciphertext range. The client decrypts.

**Transcode, normal folder only.** Core starts a worker under its own uid, with no network and no blob mount. Core sends plaintext of one object on a pipe. The worker gets no key. Core deletes temp output when the job ends. A plugin must not start this worker. `nas-idea.md` gives "the video plugin" FFmpeg and hardware devices. Review E9 names that clash and still does not say who execs the worker. First-party code with plaintext and `/dev/dri` remains a worker. Only core may exec it.

**If file management must be a plugin.** The plugin sends one batch: op, object id, name, expected version. Core checks authz, version, and quota, then writes. A listing is one paged call. Core issues a single-use upload grant. The client sends bytes to core. Cost: the feature stays in core, and you add a second filesystem language. A `PROPFIND` of 10 000 names stays in core, so WebDAV stays in core. A required bundled plugin is a module in the core binary. `nas-idea.md` calls that module a plugin. That name is how bytes leak into RPC.

## 5. Isolation and failure

The sandbox limits a bad plugin under a trusted admin. It does not limit a hostile admin. The review records that split, then places OS permissions beside the vault claim. Private-folder secrecy is client crypto, plus a client update key the NAS does not hold.

These fail closed. Core stays up. The action errors. There is no plaintext fallback and no skip-MFA path.

- Plugin hash or major mismatches
- Auth provider is down during login
- MFA is required and the proof checker is down
- Any private-tier decrypt call
- Control deadline exceeded

Linux is the production sandbox. One uid per plugin. Mount namespace. No blob mount. Seccomp allowlist. Cgroup memory and pid caps. No `ptrace`. No `/dev/dri`. Network default deny. macOS cannot meet this. Disable core dumps. `mlock` key pages.

Hang: kill at the deadline. Crash: restart with backoff, then disable. A user id in the message loses to the user id in the capability. A dead plugin cannot mark a job successful. Plugin death must not stop read or write.

## 6. v1 cut

Ship in order:

1. One process. No plugin socket, no WASM, no registry.
2. Namespace, chunked AEAD, keyring, seek, and `kill -9` during write.
3. WebAuthn, TOTP, sessions, and DAV app passwords, in core.
4. WebDAV for one user and one normal folder.
5. HTTP range read for direct play of that folder.

Delete in order:

1. The plugin boxes in the section 7 diagram.
2. File-management RPC, Extism, and per-chunk RPC.
3. Any server function that decrypts a private folder.
4. CalDAV, until WebDAV locks and quota survive a crash.
5. The transcode worker, until direct play works.
6. Share wraps, indexer, and backup-as-plugin.
7. A second language and a second runtime.

Private folders come later, as client-sealed containers. The first plugin comes only when a second product must schedule a backup that core performs. Section 6 already says this. Section 7 draws the host anyway. Build section 6.

## 7. Questions

1. Is the sandbox aimed at hostile plugin code under a trusted admin? **Yes.** Put that sentence in the threat model. Do not claim the sandbox stops the admin.
2. May a later API add Read, Write, or Decrypt on a plugin? **No.** That change moves the data path out of core. Reject it in review.
3. For a shared normal folder, does core alone wrap the file key? **Yes.** A share plugin that sees a file key is an exfiltration path. v1 has no sharing.
4. For a private folder, is server authz per container only? **Yes.** Core cannot see inner names. Do not add a server ACL on inner paths.
5. May a third-party UI use the NAS origin and the session cookie? **No.** Use a separate origin and a bearer token bound to that origin. First-party UI ships in core.
6. Does "file management is a plugin" mean the plugin owns the namespace database? **No.** Core owns the namespace. The plugin may submit mutations. If you answer yes, the vault is the plugin and core is a process launcher.

---

## 7. GPT-6 Astra review (verbatim, final message)

## 1. Verdict

**Yes. Every feature can be replaceable. Security enforcement and storage guarantees must remain mandatory.** A mandatory, bundled plugin is still a plugin. An unrestricted plugin is part of the trusted base.

The review fails at these boundaries:

- **E8:** “A file plugin behind versioned RPC over a Unix socket cannot carry video at line rate.” Unsupported. Plugin RPC systems support separate raw-data connections. Throughput requires measurement. citeturn175046view0
- **§7:** “Media: FFmpeg worker processes with an HLS cache. Not a plugin.” A worker can implement a plugin contract. Process placement does not determine plugin status.
- **§6:** “v1 must be one process and server-unlocked.” This replaces the selected private vault requirement. Reject it.
- **§2:** “then ignores the update channel.” False. The original explicitly says: “The NAS must not control the client’s update trust key.”

## 2. Core versus plugin boundary

**Server core MUST own:** trusted ingress; principal registry; session issuance and MFA requirements; final authorization; capability grants/revocation; vault/object ownership; quota accounting; immutable blob transfers; atomic publication, conditional transactions and leases; durable plugin namespaces; audit recording; plugin lifecycle, compatibility and route registration.

**Client core MUST own:** independent update verification; enrollment and key custody; recovery; format validation; chunk encryption/authentication; release of plaintext to authorized consumers.

**Plugins may own:** file operations and presentation; DAV protocol mapping; calendar semantics; playback/transcode scheduling; authentication verification; policy proposals; backup scheduling; notifications; audit export; UI; storage drivers.

Review E8 assigns “auth, policy, sharing, quota, notification, backup, audit” to plugins. Proposals and exports are extensible; enforcement and accounting are mandatory core functions.

| Required feature | Classification and reason |
|---|---|
| File management | Client plugin: names/tree/operations; core commits opaque records and objects. |
| WebDAV + CalDAV | Trusted client plugins: plaintext DAV and calendar queries use local decrypted data; optional server WebDAV serves ciphertext only. CalDAV requires calendar semantics. citeturn661181view0 |
| Video streaming | Client playback plugin; client core decrypts ranges; NAS core transfers ciphertext. |
| 2FA | Provider plugin verifies factors; server core enforces assurance and issues sessions. |
| Site/file encryption | TLS at trusted ingress; private encryption/recovery in client core; display the recovery secret once locally. |

## 3. Contracts

All RPC contracts use major version 1, negotiated additive minor fields, deadlines and request IDs. Reject incompatible majors. Version stored formats separately. Core grants intersect principal rights and plugin permissions.

| Class | Boundary data and transport | Capability and forbidden access |
|---|---|---|
| Control plane | Object IDs, commands, paged metadata, events and transaction receipts; Protobuf/gRPC over authenticated Unix sockets. | Nondelegable grants bind principal, plugin instance, object/version, operation/range, byte limit, expiry and revocation epoch. No database handles, arbitrary paths or bulk file bodies. |
| Storage backend | Ciphertext, opaque IDs, ranges, generations and durability results; compiled-in interface v1, pinned to the core build. | Assigned storage pool; fully trusted core privileges. Pool scope provides no memory isolation. No authority to define user permissions. No decryption keys. |
| Auth provider | Challenges, subject IDs and factor evidence; Protobuf/gRPC over authenticated Unix sockets. | Named issuer/factor only. Core binds challenges to sessions. No session-signing keys or vault secrets. A verifier is security-critical trusted code. |
| UI | Selected display data and commands; versioned JSON through an origin-checked message broker in a separate sandboxed origin. | Explicit object grants and trusted-shell consent. No session bearer tokens, vault keys or host DOM access. Validate message origin and schema. citeturn492158view0 |

Vault/recovery secrets never cross into server or ordinary feature plugins. Give approved client consumers plaintext streams without keys.

## 4. Data path

Upload: application → client core chunks/encrypts → HTTPS → server core → bundled storage driver → disk. Publish object references only after durable completion. Download reverses this path. The client authenticates each complete encryption segment before releasing plaintext. citeturn346683search1

The server buffers ciphertext; it does not define encryption chunks. The client maps plaintext seeks to ciphertext ranges. Bind every transfer to an immutable object generation.

Authorize at stream open. Before each buffer, core checks range, remaining quota and the local revocation epoch. Cancel invalid streams. No plugin RPC per buffer or encryption segment. Already delivered bytes cannot be revoked.

A storage plugin necessarily receives bytes. Keep its bundled implementation inside the core process. An isolated storage backend necessarily adds a data transport boundary; benchmark it before adoption.

**File management as a plugin:** let it submit batched operations and receive transfer handles. Clients send bodies directly to core. Core independently validates each handle. Cost: transaction, pagination, cancellation and retry contracts. The plugin cannot define arbitrary byte filters or override storage guarantees.

## 5. Isolation and failure

Use separate OS identities, restricted mounts, syscall filters and denied network/device access for executable plugins. These require explicit OS controls. citeturn870262search1 Limit CPU, memory, processes, descriptors, temporary storage, RPC sizes, queues and runtime. Client decoders need equivalent isolation.

Required failure behavior:

- Crash/hang: cancel dependent requests; preserve unrelated transfers; cap restarts.
- Missing auth/MFA provider: reject affected authentication; never reduce assurance.
- Duplicate/replayed mutation: deduplicate by request ID; enforce generation preconditions.
- Partial write/storage exhaustion: keep uploads invisible; preserve previous committed versions.
- Malformed output/version mismatch: reject and disable the plugin.
- Failed migration: retain the previous data schema; block activation.
- Corrupt/replayed ciphertext: client rejects failed authentication or stale versions against its trusted checkpoint.

A malicious verifier can forge authentication. Treat providers as login trust roots; process isolation cannot validate their claims.

Keep keys out of logs, crash dumps, plugin environments and temporary files. Changing a plugin binary must invalidate its grants. Uninstall must preserve data and security restrictions. A storage driver inside core has core-wide failure scope.

## 6. v1 cut

Ship in order: core storage/transactions and client custody; bundled file plugin; factor provider plus core MFA enforcement; client WebDAV; client direct playback; client CalDAV. Start with one plugin process protocol and one storage driver. Gate release on crash, restore, revocation and isolation checks.

Delete in order: server-unlocked tier; server transcoding/indexing; arbitrary storage plugins; second plugin runtime; marketplace/live upgrades; sharing and offline conflict merging.

## 7. Six decisions

1. **What is the access-control scope?** Recommend vault-level authorization; defer inherited folder ACLs.
2. **May storage drivers run inside core?** Yes, bundled and reviewed only; replacement requires a core release.
3. **Must stock DAV work without a running client gateway?** No. Require the gateway and document its availability dependency.
4. **What is the stream revocation deadline?** Stop before the next bounded transfer buffer; never promise recall.
5. **May client plugins receive plaintext?** Only selected objects after local consent; never keys.
6. **Must plugin upgrades work without restart?** No. Drain requests, migrate transactionally, then activate with new grants.

---

## 8. Round 1 answers (2026-10-25)

1. Vault mode: B (tiered). But private folders must work in a browser after an online password, like OneDrive Personal Vault.
2. Plugin: first-party process, runtime-loaded. Protocol may change during development. Third-party plugins allowed afterwards.
3. Permission model: the user allows or rejects. Dangerous defaults to deny, other permissions default to allow. Host operations are never accessible to a plugin.
4. Scope: POC/MVP first. Plugin host afterwards.
5. "Site encryption": TLS plus database data at rest, controlled by core, with a password supplied on the host (user cited `nextcloud.conf`).
6. Sharing: two kinds, public and user-to-user. Revocation required for both. Public treated as anonymous?

## 9. Round 2 - Grok 4.7 (verbatim)

Private folder: a second login on a server-held key. Public share: an anonymous link to one normal file. The host password encrypts the database; lose it and the recovery key, and the files are gone. No plugin process in the POC. Freeze permission ids and the ban on bytes, keys, and host paths.

## 1. Browser-unlocked private vault

OneDrive Personal Vault is a second login in front of keys Microsoft holds. Microsoft can decrypt. Unlock authorizes a session. After unlock, Microsoft sends plaintext to the browser over TLS. The web session locks after about 20 minutes idle. Windows keeps the synced copy in BitLocker, which protects a stolen locked PC and nothing in the cloud. Sharing from inside the vault is refused; the user moves the file out first.

Build that gate. Normal files decrypt for the whole login. The private key is random and wrapped by the host database key. Core decrypts a private object only after WebAuthn or TOTP, and only until a 20-minute idle lock or an explicit lock. The unlock page is core HTML on the NAS origin. WebDAV, search, transcode, shares, and app passwords do not see private objects. Other users fail the ACL. Core still holds the key.

At rest, this stops a stolen powered-off disk. On lock, core wipes the unwrapped key. The host-key wrap stays, so the operator can open the folder with no session. The flag blocks other users and a stolen cookie. Open-session page scripts see plaintext. A modified core ignores the flag.

Client-keyed storage is the other honest product. The host stores ciphertext, host-shipped JavaScript can take the key, and server WebDAV and transcode stop. A password that core stretches into a key is a false middle: core sees that password on each unlock, and a lost password destroys the folder. Call the gate a lock. Do not call it zero-knowledge.

## 2. Plugin permission model

Default deny until that user allows it: file bytes, names, listings, shares, accounts, sessions, factors, audit, media plaintext, network including DNS, process start, and plugin-to-plugin calls.

Default allow at install: a status line and a scratch directory. No file names. Install is the consent for this class. The user may revoke later. Silence on a default-deny item is refusal.

Host operations have no permission bit. A manifest that asks for one is invalid. The mount contains the scratch directory and the socket core created. It excludes the data volume, database, key header, `/etc`, foreign `/proc`, disks, GPU, `/dev/mem`, NIC, TPM, TCP, UDP, raw and netlink sockets, Docker, systemd, D-Bus, exec, ptrace, bpf, mount, reboot, host password, database key, file keys, cookies, MFA seeds, and the TLS private key.

The admin approves install, publisher keys, caps, and the kill switch. The user approves default-deny grants on their own objects. First-party plugins use the same prompt.

Identity is plugin id, publisher fingerprint, and binary hash. A prompt is one permission, one scope, one expiry, allow unchecked. A new permission id, a new key, or an unsigned hash change drops grants. The same key with a subset keeps them. A permission id never changes meaning.

Grants are SQLCipher rows. Only core writes them. Each call loads the row and drops any user id in the payload. Revoke bumps the epoch. Mount and seccomp repeat the check.

## 3. Third-party path

An external process starts only when all of these hold.

The signature verifies under a publisher key the admin installed. It covers the manifest, binary hashes, permission ids, and protocol major.

Linux: one uid; a mount namespace with scratch and the core socket; seccomp blocking exec, network, ptrace, mount, and bpf; cgroup caps on memory, CPU, and pids; no core dumps; a read-only binary.

Speak one protocol major. Grants bind to plugin id plus that major. A minor may add optional fields only. Any other change is a new major. Keep the previous major for one release, then reject it. Package semver is a separate number.

The admin is the allowlist. A signature names the publisher. It is not a safety review.

Set an RPC deadline, a scratch quota, and a crash cap that disables the plugin. A root-owned kill file is read before exec and needs no network.

Field numbers may move until the first external package. Fixed now: core alone allows or denies; no bytes, keys, cookies, or host paths on the API; per-user revocable grants; key-plus-hash identity; one process runtime; the handshake cannot add calls; storage stays in core; permission ids keep their meaning.

## 4. Database encryption

Nextcloud `config/config.php` stores `dbpassword` and `secret` in the clear so the process can log in. The tables on disk are plaintext. Reset that password and the rows are still there.

Use SQLCipher. Wrap a random database key with Argon2id of the host password, and store salt plus wrapped key in a header file. Read the password from a tty or a systemd credential, lock the key in memory, and wipe the password. The browser must not send it.

Store blobs under object ids with chunked authenticated encryption. Keep file keys only in this database. Disable swap and core dumps.

An offline copy is useless without the host password. A live process, the password holder, a memory dump, and a plaintext export stay exposed.

Password change rewraps the header. Back up with the SQLite backup API and keep the header. Lose the header and the password opens nothing. Restore on an empty machine and read a known file.

Lose the host password and the recovery key together, and every file is gone. At init, show one recovery key that wraps the same database key. Store it off the NAS.

Optional LUKS sits outside core and covers leftovers such as swap. A copy off the mounted tree is plaintext, so LUKS does not replace SQLCipher. Do not encrypt single columns.

## 5. Sharing

Public means anonymous. No account, no MFA, no user row. The token is the identity. Whoever holds the URL holds the grant.

Shares exist on normal folders only.

Public id is `share:<id>`. Use a 32-byte token, store the hash, show it once, place it at `/s/<token>`, and keep it out of logs. Optional Argon2id password, sent in the body. Expiry is required. Read-only GET. No WebDAV. Recheck hash, expiry, epoch, and object on every request. Set `Referrer-Policy: no-referrer`. Audit create, use, and revoke.

User-to-user uses the recipient account and that session. Store a reference to the same object. A copied file is a new object; revoke cannot reach it. No reshare in the POC.

Private objects have no share API. Move them to a normal folder first. A share in place would keep a server file key and would end the lock.

Revoke deletes the row and bumps the epoch. The next request fails. Sent bytes, saved copies, caches, and backups from the open window remain.

File keys stay in SQLCipher. Core checks the ACL, then decrypts. Recipients and plugins get a core response, never the key.

## 6. POC/MVP plan

One host, few accounts. No plugin process before M7.

Cut CalDAV, transcode, search, previews, private shares, anonymous upload, reshare, client-keyed mode, multi-device sync, WASM, and external packages.

M0. UI threat line: trusted admin, untrusted other users, private folder is a session lock. Pass: the UI does not say zero-knowledge or end-to-end.

M1. SQLCipher, recovery key, atomic blobs. Pass: bad password fails; a copied database is unreadable; `kill -9` mid-write leaves one intact object. Needs M0.

M2. Login and normal files, including HTTP range. Pass: 401 without a session; the range matches; a full disk keeps the last good object. Needs M1.

M3. Private step-up and idle lock. Pass: refused, then readable, then locked; DAV stays out. Needs M2.

M4. Normal-folder WebDAV and app passwords with no private access. Pass: a stock client transfers a file; a stale `If-Match` fails. Needs M2.

M5. Reference share and anonymous file link. Pass: revoke fails the next read, including a cookie-less browser; private share errors; a saved download still opens. Needs M2 and M3.

M6. MFA flag in core. Pass: password alone fails; a dead checker fails closed. Needs M2. Do this before any WAN exposure. App passwords then require MFA.

M7. One sandboxed process and the grant table. Pass: it sees a granted id, cannot open the database or the network, and revoke fails the next call. Needs M5.

## 7. Six questions

1. Private folder: server-held key plus step-up, or client-keyed files? Recommend server-held key plus step-up.
2. Step-up: WebAuthn or TOTP, or a separate vault password? Recommend WebAuthn or TOTP.
3. Host-key recovery: one offline recovery key, or none? Recommend one. Loss of both destroys the files.
4. Default allow: status line and scratch only, or a wider set? Recommend status line and scratch only.
5. First plugin process: after M5, or during the file POC? Recommend after M5.
6. Public POC link: one read-only file with required expiry, or folders, writes, and permanent links? Recommend one read-only file with required expiry.

---

## 10. Round 2 - GPT-6 Astra (verbatim)

**Build a server-trusted NAS. Your requested experience fits. Protection against the NAS administrator does not.**

**1. Browser-unlocked private vault**

OneDrive Personal Vault adds identity verification and automatic locking to OneDrive encryption. Microsoft controls the service keys; its service can decrypt, with privileged staff access subject to controls. Therefore, this is **not zero-knowledge**. Passwords and verification codes authorize access; they do not give users exclusive key custody. Microsoft also blocks direct sharing from Personal Vault. ([support.microsoft.com](https://support.microsoft.com/en-us/onedrive/how-onedrive-safeguards-your-data-in-the-cloud?utm_source=openai))

Minimum: separate, server-held random keys for normal and private vaults. Core releases private data after fresh password verification plus WebAuthn. Use a session-specific unlock grant, ten-minute idle timeout, one-hour absolute limit, and immediate logout locking. Stop streams on lock. Apply account/IP throttling and temporary lockout. These are proposed NAS limits.

A password-derived KEK could instead wrap the private key, without server escrow. Use salted Argon2id and retain unwrapped keys only during unlock. This strengthens protection of stolen stored keys, but adds password-loss and unattended-job constraints. It remains vulnerable when the server receives the password. ([rfc-editor.org](https://www.rfc-editor.org/rfc/rfc9106.html?utm_source=openai))

At-rest encryption protects stolen ciphertext without keys. It does not exclude the running core. Malicious JavaScript can steal passwords, plaintext or browser keys. You lose exclusive key custody compared with client-keyed storage. The two honest products are a server-trusted browser vault and a client-keyed vault with an independent client/update trust root. ([cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html))

**2. Plugin permissions**

Make “default allow” a consent-screen default, never a fallback authorization rule. Unknown permissions are denied. ([cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html?utm_source=openai))

| Class | Default |
|---|---|
| Own preferences, bounded scratch space, own job status | Allow |
| File/calendar metadata and content; create/change/delete; sharing; private access; background jobs; network export; identity/audit access | Deny |
| Host administration, raw keys, authentication bypass | Unavailable |

Users approve access to their data. Administrators approve installation, system services and outbound destinations. Installation cannot grant another user’s files. Authentication providers require additional administrator review.

Consent uses trusted core UI: publisher, purpose, selected objects, duration, separate switches and refusal consequences. Explain combined content/export permissions. Plugin UI uses a separate origin.

Define forbidden host access concretely: host `/etc`, `/home`, database/blob paths, `/proc`, `/sys`, disks, GPUs, Docker/D-Bus/SSH-agent sockets, processes and secrets. Permit only isolated runtime files and core-created IPC. No direct network access. Core brokers approved destinations; reject loopback, private-network and metadata endpoints, including redirects. Expose no generic shell/path proxy.

Store consent in core’s encrypted database: user, publisher key, plugin ID, package digest, operations, objects, expiry, approver and revocation epoch. Every call intersects user rights, administrator policy, grants and vault state. Bind authority to the process and authenticated request context. Revocation cancels streams/jobs and invalidates handles. ([cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html?utm_source=openai))

**3. Third-party path**

Before execution, require signed manifest/package, verified publisher/digest, administrator allowlisting, security review and tested Linux confinement. Use separate identities, mount/PID/network namespaces, `no_new_privs`, seccomp and filesystem policy. Apply cgroup CPU/RAM/process/I/O limits plus scratch, request and runtime limits. Refuse startup if required isolation fails. ([docs.kernel.org](https://docs.kernel.org/userspace-api/landlock.html))

Provide an administrator kill-switch and signed package denylist.

Updates requesting new permissions remain inactive pending consent. Preserve previous refusals. Core may rebind unchanged grants to an approved same-publisher update; invalidate old process handles. Publisher changes require fresh trust.

Keep RPC methods, transport and feature boundaries provisional in 0.x; pin compatible builds. Before third-party release, publish v1: compatible fixes use patch versions; compatible additions use minor versions; breaking changes require a major version and migration. Reject unsupported majors. Version stored formats separately. Fix security invariants now, not the wire format. ([semver.org](https://semver.org/))

**4. Database encryption**

Nextcloud’s `config.php` `dbpassword` authenticates the database user. It does not encrypt database contents. ([docs.nextcloud.com](https://docs.nextcloud.com/server/stable/admin_manual/configuration_database/linux_database_configuration.html?utm_source=openai))

Choose **SQLCipher plus separately encrypted blobs**. SQLCipher encrypts database pages and WAL page data; force temporary storage into RAM. It covers metadata without application-level encryption rules for every column. ([zetetic.net](https://www.zetetic.net/sqlcipher/design/?utm_source=openai))

Generate separate random 256-bit root and database keys. Root wraps database/vault keys. Host password plus salted, calibrated Argon2id produces the KEK that wraps root. Store encrypted envelopes, salts and parameters in a protected keyring outside the database. An offline recovery key provides a second root-key wrap. ([rfc-editor.org](https://www.rfc-editor.org/rfc/rfc9106.html?utm_source=openai))

Supply the password through a local console or secret descriptor at startup. Retain keys in core memory. Never store the password in configuration, arguments or environment. No unlock means no service startup.

This protects stolen storage/backups without secrets. It does not protect against live root/core compromise, authorized SQL reads or plaintext output. Disable dumps, protect swap and redact logs. ([cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html))

Back up a consistent database, blobs, keyring and format metadata. Test restore on another host. Password rotation rewraps root; database-key rotation rewrites/rekeys the database with crash-safe activation. Retain recovery material for old backups. A leaked data key requires data re-encryption; password changes are insufficient. **Lost password plus lost recovery key means permanent loss.** ([cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html))

**5. Sharing**

**Public:** no account required. Identity is an unverified bearer of a share token; core uses the share ID as principal. Anonymous does not mean untraceable. Use a random 256-bit token, store its hash, require expiry, offer a separately hashed and rate-limited password, and suppress tokens from logs/referrers. Disable shared caching. ([cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html?utm_source=openai))

**User-to-user:** bind an immutable recipient account ID. Require login and current share/object authorization, including the sharer’s remaining authority. An invitation URL alone grants nothing. MVP grants are read-only; expiry is available. Account authentication replaces a link password.

For both, core decrypts normal files after authorization. Recipients receive bytes, never storage keys. Recommend no direct private-folder shares: after step-up, export an immutable copy under a separate key. Both share types target that copy. Explicitly state that locking the private vault does not retract it.

Audit creation, access, changes and revocation. Disable new access immediately; cancel active transfers within one second. Recheck grants during streams. After restore, invalidate sessions and disable shares pending review. Revocation cannot erase downloaded files, screenshots or delivered buffers.

**6. POC/MVP plan**

Build in this order. Each milestone depends on the previous one. Use one Linux host and two test users.

1. **Storage POC:** SQLCipher, encrypted blobs, keyring, atomic publication. Accept: interrupted writes expose no partial version; restart, range reads and separate-host restore succeed.
2. **Accounts/vaults:** TLS, MFA, permissions, browser unlock, recovery. Accept: cross-user requests fail; locked sessions cannot list/read; wrong-key paths fail closed.
3. **Files/media:** browser file operations, WebDAV, direct playback. Accept: chosen clients pass conditional writes, locks, quota, large transfers and video seeks. DAV credentials cannot unlock private vaults.
4. **Sharing:** both types plus private export. Accept: recipient mismatch fails; expiry/password checks work; revocation stops a running transfer within one second.
5. **CalDAV:** calendar storage, recurrence and sync. Accept: chosen client preserves events across edits, deletions and restart. This completes MVP.
6. **Plugin host:** extract one feature into a first-party process. Accept: permission, escape, crash, hang and update tests preserve core enforcement. Apply section 3 before third-party execution.

Cut transcoding/GPU, offline sync, federation, calendar invitations, marketplace and live plugin upgrades.

**7. Six open questions**

1. **Private-key custody: server-held or password-wrapped?** Recommend server-held for MVP.
2. **Private sharing: live access or exported copy?** Recommend copy only.
3. **Reboot unlock: manual or unattended?** Recommend manual host unlock.
4. **Host recovery: offline recovery key or no recovery?** Recommend an offline key with a restore drill.
5. **User shares: read-only or editable?** Recommend read-only.
6. **CalDAV invitations in MVP?** Recommend no; basic calendar sync first.
tokens used

---

## 11. Corrections to the round 1 answers

1. **Browser unlock means the server holds the key.** OneDrive Personal Vault is a second login in front of keys Microsoft holds. Microsoft can decrypt. Sharing from inside the vault is blocked; the user moves the file out first. This is step-up authentication plus encryption at rest, not zero-knowledge. A browser-unlocked vault and an administrator-proof vault cannot both exist.
2. **"Dangerous deny, other allow" is inverted.** Every data access is dangerous. Default allow is only the status line and a scratch directory. File names, bytes, listings, shares, accounts, sessions, factors, audit, media, network, and process start default to deny. Host operations have no permission bit at all; a manifest that asks for one is invalid.
3. **`nextcloud.conf` is not encryption.** The `config.php` `dbpassword` authenticates the database user and the tables are plaintext. Use SQLCipher. Argon2id of the host password wraps a random database key. Read the password from a tty or a systemd credential, never from a config file.

## 12. Merged POC plan

M0. Threat model and UI wording. Trusted admin, untrusted other users, private folder is a session lock. The UI never says zero-knowledge or end-to-end.

M1. Storage core. SQLCipher, keyring header, Argon2id host password from tty or systemd credential, one recovery key shown at init, chunked AEAD blobs, atomic commit. Pass: wrong password fails; a copied database is unreadable; `kill -9` mid-write leaves one intact object.

M2. Accounts. Password, TOTP, WebAuthn, sessions, app passwords, MFA flag enforced in core. Pass: password alone fails after MFA enrolment; a missing factor checker fails closed.

M3. Normal files. Browser upload, download, list, HTTP range read, quota, locks and `If-Match`. Pass: range matches; full disk keeps the last good object.

M4. Private vault. Server-held per-user key, step-up with password plus 2FA, 20-minute idle lock, explicit lock. No WebDAV, search, transcode, shares, or app passwords for vault objects. Pass: refused, then readable, then locked.

M5. WebDAV on normal folders with app passwords that cannot touch the vault. Pass: stock client transfers a file; a stale `If-Match` fails.

M6. Sharing. User-to-user read-only by recipient account; anonymous public link with a hashed token, required expiry, optional password, read-only, no WebDAV. Vault objects are not shareable in place; export or move to a normal folder first. Pass: revocation fails the next read; a saved download still opens.

M7. CalDAV. Long pole. Sync tokens, recurrence, time zones.

M8. Plugin host. One sandboxed first-party process plus the grant table. Pass: it sees only a granted id, cannot open the database or the network, and revoke fails the next call. Third-party path only after signing, allowlisting, and tested Linux confinement.

## 13. Round 2 open decisions

| # | Decision | Recommended | Status |
|---|---|---|---|
| Q1 | Server-held vault key plus step-up; admin can decrypt; no zero-knowledge claim | Yes | pending |
| Q2 | Unlock: password plus 2FA, 20-minute idle, explicit lock, one host recovery key, manual boot unlock | Yes | pending |
| Q3 | Plugin defaults: status and scratch only; all data deny; host operations have no permission bit | Yes | pending |
| Q4 | Sharing: anonymous public link, user-to-user read-only, vault export first, revocation future-only | Yes | pending |
| Q5 | SQLCipher, Argon2id host password from tty or systemd credential, recovery key, lost both means lost data | Yes | pending |
| Q6 | CalDAV after MVP or inside MVP | After MVP | pending |
| Q7 | Stack: Go for MVP | Go | pending |

---

## 14. Round 2 answers (2026-10-25)

All yes, except Q7: the user asked for all Rust to minimize the resource footprint.

## 15. Round 3 - stack decision (2026-10-25)

### Measured reference (macOS arm64, hello-world only)

Minimal HTTP servers, release builds. macOS, not the target NAS. No TLS and no database.

| Metric | Rust (hyper 1) | Go (net/http) |
|---|---:|---:|
| Binary | 1.15 MiB | 8.04 MiB (no `-s -w`) |
| Idle RSS | 2.6 MiB | 10.2 MiB |
| RSS with 50 idle keep-alive connections | 3.8 MiB | 12.5 MiB |
| RSS after 5,000 requests on 50 threads | 3.9 MiB | 18.2 MiB |

A real server adds SQLCipher, TLS, JSON, and DAV state. Reviewers estimate the real gap at 20-60 MiB. That is 4-12% of 512 MiB, 1-3% of 2 GiB, under 1% of 8 GiB.

### Fact correction

Grok says `dav-server` has no CalDAV and no RFC 6578 REPORT. That is stale. `dav-server` 0.11.0 (2026-02-21) has `caldav` and `carddav` feature flags. The `caldav` module exposes `CalendarQuery`, `TimeRange`, `CalDavReportType`, calendar collection properties, schedule inbox/outbox helpers, and validation through `icalendar`. `carddav` uses `calcard`. Recurrence expansion, VTIMEZONE handling, RFC 6578 sync tokens, and RFC 6638 scheduling remain gaps.

Grok and Astra also disagree on libc. Grok: use `aarch64-unknown-linux-gnu`, skip musl. musl does not reduce running RSS and vendored OpenSSL cross-builds fail. Astra: musl is feasible with a matching compiler, but risky. The plan below uses glibc.

### What both agree on

1. Rust-only core for M0-M6 is sane.
2. The footprint difference is ~20-60 MiB. It matters at 512 MiB, not at 2 GiB or 8 GiB.
3. Page cache, TCP buffers, and per-stream buffers dominate memory, not the language.
4. CalDAV at M7 in Rust is 10-15 engineer-weeks. Scheduling adds 6-10.
5. Rust adds 2-4 weeks for an engineer fluent in both languages, 6-10 if async Rust is new.
6. Go does not remove the protocol work: the Go DAV handler also lacks locks, sync tokens, RRULE expansion, VTIMEZONE, and scheduling.

## 16. Stack and plan deltas

Stack:

- HTTP/TLS: `tokio`, `axum`, `hyper` 1, `tower-http`, `rustls` (ring, not aws-lc-rs).
- DB: `rusqlite` with `bundled-sqlcipher-vendored-openssl`; open with the Argon2id-unwrapped raw key and `kdf_iter=1`; `temp_store=MEMORY`; `spawn_blocking` for all calls.
- AEAD: `chacha20poly1305`, one seal per 64 KiB chunk, AAD = file id + chunk index + version, version in the nonce, `zeroize`.
- Argon2id: 64 MiB, t=3, p=1, boot and step-up only.
- Auth: `webauthn-rs`, `totp-rs`.
- WebDAV: `dav-server` 0.11 behind axum, `DavFileSystem` backed by core.
- Plugin host (M8 only): `tonic` + `prost` on a Unix socket, `SO_PEERCRED` via `rustix`.
- UI: static assets via `rust-embed`, plain HTML/JS. No Node at runtime. This is the one non-Rust part of "all Rust".
- Build: Linux container, `aarch64-unknown-linux-gnu` (or x86_64). Drop musl.

Plan deltas:

- M1: SQLCipher replaces plain SQLite. Add the Argon2id keyring and the raw-key open path.
- M3: axum + rustls; range reads decrypt 64 KiB chunks; cap concurrent range reads at 8.
- M5: dav-server with a core `DavFileSystem`; locks in core.
- M7: CalDAV via dav-server `caldav` plus `icalendar`; budget 10-15 weeks; no scheduling.
- M8: tonic plugin host.
- Acceptance gate: idle RSS <= 64 MiB; RSS with 50 active streams <= 128 MiB; SQLCipher cache 8 MiB; page cache left to the kernel.

## 17. Round 3 open decisions

| # | Decision | Recommended | Status |
|---|---|---|---|
| Q1 | Rust-only core, glibc target, Linux container build, no musl | Yes | pending |
| Q2 | CalDAV at M7 in Rust, 10-15 weeks, no scheduling in v1 | Yes | pending |
| Q3 | Browser UI stays HTML/JS (no Node at runtime); "all Rust" = server only | Yes | pending |
| Q4 | Plugin protocol stays language-neutral (tonic/protobuf); third-party plugins may be Go/Python | Yes | pending |
| Q5 | Memory acceptance gate (idle <= 64 MiB, 50 streams <= 128 MiB) | Yes | pending |
| Q6 | Target box: architecture, RAM, distro | answer needed | pending |

---

## 18. Round 3 answers (2026-10-25)

1. Rust-only core: yes.
2. CalDAV at M7 in Rust: yes.
3. Rust is backend only. Frontend may use any framework. Android client is a target besides the web UI.
4. Plugin protocol language-neutral: yes.
5. Memory is not a hard limit, but smaller is better.
6. Target: Ubuntu 26 amd64, 2 GiB total RAM, already runs WireGuard and nginx. Async Rust preferred.

New requirement: migrate from Nextcloud - settings, files, and other settings. Last milestone. Must be a plugin.

## 19. Round 4 - Grok 4.7 (verbatim)

Chrome for the phone UI, a stock WebDAV app for files, TLS in the nginx already on the box, and the migration plugin at M9. Core cap is 384 MiB. Build `x86_64-unknown-linux-gnu`.

## 1. Android

MVP is Chrome plus Solid Explorer or FolderSync. A home-screen icon is the same site. DAVx5 comes at M7 and syncs calendars only. It does not sync files. No native app. Offline sync stays out.

Vault unlock is core HTML on the NAS origin. App passwords cannot open it. A native app costs four to six months. The vault key stays on the server. A phone copy of the vault is plaintext and breaks the 20-minute lock.

No new route. Expose:

- Auth: password, then TOTP or WebAuthn. Cookie session on the NAS origin. DAV app password only after MFA.
- Vault: password plus 2FA, 20-minute idle lock, explicit lock.
- Bytes: `Range` / `206`, `ETag`, `If-Match`, streaming PUT, quota, atomic commit.
- Shares: the M6 API. File managers will not call it.
- Sync: `PROPFIND` depth 1 plus `ETag`. No file sync-token. No offline queue.

Cost: one week of phone UI, two days with one WebDAV client.

## 2. nginx

Terminate TLS in the current nginx. Drop public rustls. Core listens on `unix:/run/fubaku/core.sock`, mode 660, group `nginx`.

`proxy_pass` that socket. Set `client_max_body_size 0`, `proxy_request_buffering off`, `proxy_buffering off`, `proxy_max_temp_file_size 0`, `proxy_http_version 1.1`, both proxy timeouts `3600s`, `gzip off`, `large_client_header_buffers 4 16k`. Set `Host $host`, `X-Forwarded-For $remote_addr`, and `X-Forwarded-Proto $scheme`, replacing client values. Leave `dav_methods` off. Add no WebSocket headers.

The socket has no peer address. Core trusts those two headers only from this socket. TCP on `127.0.0.1` lets any local user read passwords and files. The socket limits that to root and nginx. The bytes are still plaintext, so a broken nginx sees them. Root can already dump core. SQLCipher still covers a stolen disk. Bind nginx to the WireGuard address until M6. M6 is the gate for a public port.

## 3. Inventory

DAV is per user. An admin token cannot `GET /remote.php/dav/files/{other}/`. Collect one app password per user.

| Item | Verdict | API |
|---|---|---|
| Users | Metadata yes. Password hashes no. Skip a non-database `backend`. | `GET /ocs/v1.php/cloud/users`, `GET /ocs/v1.php/cloud/users/{userid}` |
| Groups | No. This NAS has no group principal. | `GET /ocs/v1.php/cloud/groups` |
| Quota | Yes. | User GET field `quota`; DAV `quota-used-bytes` |
| Files | Current bytes yes. Skip `nc:is-encrypted=1`. Server-side encryption returns plaintext on GET. | `PROPFIND` / `GET /remote.php/dav/files/{user}/` |
| Versions | No. Core keeps no user history. | `PROPFIND /remote.php/dav/versions/{user}/versions/{fileId}` |
| Trash | No. | `PROPFIND /remote.php/dav/trashbin/{user}/trash` |
| Shares | Type 0, permissions exactly 1, item file: yes. Type 3 only for one read-only file that already expires; mint a new token and report the URL. Every other type: no. | `GET /ocs/v2.php/apps/files_sharing/api/v1/shares` |
| Comments | No. | `PROPFIND /remote.php/dav/comments/files/{fileId}` |
| Tags, favourites | No. | `PROPFIND /remote.php/dav/systemtags-relations/files/{fileId}`; property `oc:favorite` |
| Calendars | VEVENT yes, after M7, including RRULE and VTIMEZONE. Inbox, outbox, and VTODO: no. | `GET /remote.php/dav/calendars/{user}/{cal}/?export` |
| Contacts | No. No CardDAV in this plan. | `GET /remote.php/dav/addressbooks/users/{user}/{book}/?export` |
| 2FA secrets | No export. WebAuthn is bound to the old origin. | none |
| App passwords | No. The server stores a hash. | `POST /index.php/login/v2` mints a new secret |
| External storage | Mounts no. Bytes already in the user tree move as files. | `GET /ocs/v2.php/apps/files_external/api/v1/mounts` |
| Server settings, apps | No. | `GET /ocs/v1.php/cloud/apps`, `GET /ocs/v1.php/cloud/capabilities`. `config.php` is not HTTP |

Share types in that skip: 1 group, 4 email, 6 remote, 7 circle, 10 room, plus write bits and folders.

## 4. Plugin

The plugin is an admin HTTP client. Core alone writes blobs. No RPC carries a body, a NAS password, a file key, or a host path.

Core gives the plugin two brokered sockets: one to the pinned Nextcloud origin, one straight to core HTTP. The plugin pipes `GET` into `PUT` in 64 KiB steps. Core seals and commits. The origin grant is HTTPS with no redirect to another host.

Core mints a batch bearer after admin MFA. That bearer can create the batch users and write their files. It is not the browser cookie.

The Nextcloud app password is the one extra secret. The admin types it into core HTML. Core stores it in SQLCipher and writes a scratch file for the job. That file is not an RPC field. Core deletes it when the process exits. Do not log it.

Idempotency key: `nc:{user}:{fileid}:{etag}`, and the same shape for users, shares, and calendars. The core table `migration_map` is the cursor and the replay record. `kill -9` leaves no visible partial object.

Dry-run is the same walk with no PUT. It stores one report. Progress is those rows, on a core HTML page. Rollback deletes accounts and objects that the batch created. A later edit by a user stays, and core reports it.

"Settings" means display name, email, quota, and calendar collections.

## 5. Memory

Idle RSS: 48 MiB goal, 64 MiB gate. Core `memory.max`: 384 MiB. Streams: 4. This replaces the old cap of 8 and the 50-stream test. Per stream: 64 KiB plaintext and 64 KiB ciphertext. `SO_RCVBUF` and `SO_SNDBUF`: 256 KiB. SQLCipher cache: 4 MiB, `mmap_size=0`, `temp_store=MEMORY`. Chunk stays 64 KiB. Argon2id stays 64 MiB, t=3, p=1, one run at a time. tokio workers: 2. Blocking pool: 2. Plugin cap: 64 MiB. nginx: one worker.

Cap that list. Leave page cache and kernel TCP memory to the kernel. Swap stays off, so the cgroup is what saves nginx. Call `posix_fadvise(DONTNEED)` on each imported blob. Keep no plaintext cache in the process.

## 6. Milestones

M0–M8 stay. Android is a test on them.

- M3: Chrome on Android uploads, downloads, and seeks.
- M4: that browser passes step-up, idle lock, and explicit lock.
- M5: Solid Explorer or FolderSync moves one normal file. A stale `If-Match` fails. The vault is absent.
- M7: DAVx5 syncs one calendar.

M9 is last and needs M6, M7, and M8. Pass means: dry-run writes nothing and names every skip; a second apply adds zero objects; `kill -9` mid-PUT stays invisible and resume finishes it; only the legal share is created; one RRULE VEVENT round-trips; rollback removes the batch and keeps an older file; the plugin cannot open the database, the blob volume, or a second origin; the control socket carries no body.

## Questions

1. Android scope is Chrome, one WebDAV app, and DAVx5 for calendars. No native app. No offline store. Recommend yes.
2. TLS ends in the current nginx. Core uses a Unix socket. Recommend yes.
3. Migrate users with new passwords, quota, current files, read-only user file shares, and VEVENTs. Skip the rest of the inventory. Recommend yes.
4. Each Nextcloud user supplies an app password. The admin token only lists users and quotas. Recommend yes.

---

## 20. Round 4 - GPT-6 Astra (verbatim)

**Ship an Android PWA first. Terminate TLS in nginx. Make Nextcloud migration the final milestone. “All settings” needs an explicit mapping contract.**

**1. Android**

MVP: an installable PWA for browsing, upload/download, video seeking, shares, and vault step-up. Cache the application shell only. Exclude offline files, background sync, and automatic camera backup.

Use DAVx5 for normal-folder WebDAV access; it supports file mounts as well as calendar/contact sync. Add CalDAV support at M7. DAV credentials cannot unlock the vault. ([manual.davx5.com](https://manual.davx5.com/introduction.html?utm_source=openai))

Core API must expose:

- Login, MFA challenges, session/device revocation, scoped app passwords.
- Vault unlock, status, explicit lock, and enforced idle expiry.
- `GET/HEAD`, `Range`, ETags, conditional writes.
- Resumable upload creation, offset query, append, and atomic commit.
- Share creation/revocation; paged listings; change cursors and deletion records.

Planning estimates, excluding existing backend work: **PWA 3 engineer-weeks; later Kotlin/Compose online client 8; offline sync another 12.** Offline adds local storage, retry queues, and conflict handling. ([developer.android.com](https://developer.android.com/topic/architecture/data-layer/offline-first?authuser=44&utm_source=openai))

**2. nginx**

Use HTTPS → nginx → HTTP over a permission-restricted Unix socket. Trust forwarded headers only on that ingress socket. Linux socket permissions restrict who can connect. ([man7.org](https://man7.org/linux/man-pages/man7/unix.7.html))

For NAS transfer routes, set:

- `proxy_http_version 1.1`
- `proxy_request_buffering off`
- `proxy_buffering off`
- `proxy_cache off`

This avoids nginx staging whole uploads or responses as plaintext temporary files. ([nginx.org](https://nginx.org/en/docs/http/ngx_http_proxy_module.html?utm_source=openai))

Set `client_max_body_size 0` only on transfer routes; core enforces quota and object limits. Keep metadata requests at 1 MiB. Use 5-second connection and 300-second read/write inactivity timeouts. ([nginx.org](https://nginx.org/en/docs/http/ngx_http_core_module.html))

Overwrite `X-Forwarded-For` with `$remote_addr`; set scheme, port, and validated host. Strip client-supplied forwarding headers. Never trust every loopback caller. ([docs.nextcloud.com](https://docs.nextcloud.com/server/stable/admin_manual/configuration_server/reverse_proxy_configuration.html))

Use polling initially. WebSocket routes later need explicit `Upgrade` and `Connection` forwarding. ([nginx.org](https://nginx.org/en/docs/http/websocket.html))

Threat-model cost: nginx sees credentials and plaintext. Loopback HTTP also exposes traffic to privileged local capture. Accept host trust; prefer the restricted socket.

**3. Nextcloud inventory**

Below, `DAV` means `/remote.php/dav`. “Partial” means export works, but the selected NAS scope cannot reproduce every behavior.

| Data | Migration result and source API |
|---|---|
| Users/groups | **Yes:** OCS Provisioning API, `/ocs/v1.php/cloud/users`, `/groups`, membership endpoints. Map identities; require new passwords. ([docs.nextcloud.com](https://docs.nextcloud.com/server/stable/admin_manual/configuration_user/user_provisioning_api.html)) |
| Quota | **Yes:** Provisioning API user details. Map configured limits; recalculate usage. ([docs.nextcloud.com](https://docs.nextcloud.com/server/stable/admin_manual/configuration_user/instruction_set_for_users.html?utm_source=openai)) |
| Files | **Yes:** WebDAV `PROPFIND/GET`, `DAV/files/{uid}`. Inventory encryption flags and mount ownership first. ([docs.nextcloud.com](https://docs.nextcloud.com/server/stable/developer_manual/client_apis/WebDAV/basic.html?utm_source=openai)) |
| Versions | **Partial:** `PROPFIND/GET`, `DAV/versions/{uid}/versions/{fileid}`. Archive versions plus metadata unless core gains historical-version import. ([docs.nextcloud.com](https://docs.nextcloud.com/server/stable/developer_manual/client_apis/WebDAV/versions.html)) |
| Trash | **Partial:** `PROPFIND/GET`, `DAV/trashbin/{uid}/trash`. Archive content, original paths, deletion times. ([docs.nextcloud.com](https://docs.nextcloud.com/server/stable/developer_manual/client_apis/WebDAV/trashbin.html?utm_source=openai)) |
| User/group/link shares | **Partial:** OCS Share API, `/ocs/v2.php/apps/files_sharing/api/v1/shares`, types `0/1/3`. Recreate supported read-only user shares. Report unsupported group/write shares. Generate new links, expiry, and passwords. ([docs.nextcloud.com](https://docs.nextcloud.com/server/stable/developer_manual/client_apis/OCS/ocs-share-api.html?utm_source=openai)) |
| Comments | **Partial:** Comments DAV `PROPFIND/REPORT`; discover `oc:comments-href`. Preserve author/time as imported metadata or an archive. ([docs.nextcloud.com](https://docs.nextcloud.com/server/stable/developer_manual/client_apis/WebDAV/comments.html)) |
| Tags/favourites | **Yes, with target metadata support:** DAV `systemtags`, `systemtags-relations/files/{id}`, and `oc:favorite`. Preserve visibility rules. ([github.com](https://github.com/nextcloud/server/blob/master/apps/dav/lib/SystemTag/SystemTagsByIdCollection.php)) |
| Calendars | **Yes:** CalDAV discovery, `calendar-query`, `calendar-multiget`, `GET`. Import iCalendar into M7; exclude scheduling behavior. ([raw.githubusercontent.com](https://raw.githubusercontent.com/nextcloud/server/stable33/apps/dav/lib/RootCollection.php)) |
| Contacts | **Partial:** CardDAV discovery, `addressbook-query/multiget`, `GET`. Preserve vCards; functional contact migration requires core CardDAV, currently unplanned. ([raw.githubusercontent.com](https://raw.githubusercontent.com/nextcloud/server/stable33/apps/dav/lib/RootCollection.php)) |
| 2FA secrets | **No supported portable migration:** require new enrolment. Providers are separate authentication implementations. ([docs.nextcloud.com](https://docs.nextcloud.com/server/stable/admin_manual/configuration_user/two_factor-auth.html)) |
| App passwords | **No:** issue new NAS credentials. Nextcloud Login Flow v2 issues source-specific credentials. ([docs.nextcloud.com](https://docs.nextcloud.com/server/stable/developer_manual/client_apis/LoginFlow/index.html?utm_source=openai)) |
| External storage | **Partial:** `files_external` OCS `/api/v1/mounts` inventories mounts; WebDAV copies accessible files. Mount configuration and credentials need separate setup. ([github.com](https://github.com/nextcloud/server/blob/master/apps/files_external/appinfo/routes.php?utm_source=openai)) |
| Server settings/apps | **No direct migration:** OCS `/cloud/apps` and Provisioning `AppConfig` expose inventory/configuration. Map selected equivalents; PHP apps cannot become Rust plugins. ([raw.githubusercontent.com](https://raw.githubusercontent.com/nextcloud/server/stable33/apps/provisioning_api/appinfo/routes.php)) |

“Settings” means explicitly mapped fields. The OCS user-preferences API provides writes/deletes, not a general preferences export. ([docs.nextcloud.com](https://docs.nextcloud.com/server/stable/developer_manual/client_apis/OCS/ocs-user-preferences-api.html?utm_source=openai))

**4. Migration boundary**

The plugin is a scoped admin client of the public core API. Add **bounded source-metadata queries and asynchronous pull-import jobs**. These are core client APIs; plugin RPC remains metadata-only.

Core receives source credentials through trusted UI and stores them encrypted. Plugin receives opaque credential references. Use an admin credential for provisioning and per-user credentials for content: a Nextcloud admin credential does not grant access to every DAV home. ([raw.githubusercontent.com](https://raw.githubusercontent.com/nextcloud/server/master/apps/dav/lib/Files/RootCollection.php))

Core restricts source methods and approved origin/IP/port, verifies TLS, and rejects unapproved redirects. Core fetches, hashes, encrypts, and commits bytes. Plugin gets no host paths, shell, keys, or arbitrary network access.

Persist a run ledger: source instance/user/object/version, destination ID, ETag, digest, and upload checkpoint. Retry with idempotency keys; resume only against unchanged source versions.

Dry-run reports mappings, conflicts, unsupported data, and space requirements. Progress reports committed bytes/items and failures.

Stage imports without shares. Freeze source writes for final comparison and cutover. Rollback removes only unchanged objects created by that run. Never delete source data or overwrite later user edits.

**5. Memory**

Use these **unmeasured acceptance targets**:

- Core idle RSS ≤64 MiB; loaded RSS ≤192 MiB, including one Argon2id job.
- Eight active transfers total; maximum two uploads; migration uses one slot.
- ≤256 KiB application buffers per stream; retain 64 KiB AEAD chunks.
- SQLCipher cache: 8 MiB total across two connections.
- Argon2id: 64 MiB, `t=3`, `p=1`; one active job, four queued.
- Bound DB workers, queues, metadata pages, and connection counts.

Replace the contradictory 50-active-stream target. Leave page-cache reclamation and TCP tuning to the kernel. Start with NAS `MemoryHigh=384M`, `MemoryMax=512M`; these cover more than RSS. ([freedesktop.org](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html))

**6. Milestones and questions**

Keep M0–M6; add nginx deployment at M2 and Android PWA acceptance through M6: interrupted-upload resume, seeking, MFA, vault expiry, share revocation.

Keep M7 CalDAV: DAVx5 recurrence, timezone, edit/delete, restart tests. Keep M8 plugin host: isolation and revocation tests.

M9: native Android online client; process-death resume and credential-revocation tests.

**M10: migration plugin, last.** Require digest/count reconciliation, duplicate-free reruns, crash resume, dry-run accuracy, rollback, and declared losses.

1. Accept PWA for MVP? **Recommend yes.**
2. Allow plaintext on the restricted local socket? **Recommend yes.**
3. Accept archives for unsupported historical/contact data? **Recommend yes; no silent loss.**
4. Which Nextcloud version, enabled apps, and encryption modes exist? **Recommend inventory first, then pin one tested source version.**

No files changed.

---

## 21. Reconciliation and corrections

1. **Android:** Grok is right that DAVx5 is a calendar/contact sync client and does not sync files. Its WebDAV file access is a live mount through Android Files, not offline sync. Astra's "file mounts" and Grok's "does not sync files" are both true.
2. **Nextcloud credentials:** a Nextcloud administrator token cannot read another user's DAV home. Migration needs one credential per user, or direct filesystem access on the Nextcloud host. There is no admin API shortcut.
3. **Migration boundary fork:** Grok has the plugin pipe source bytes into core as an ordinary client. Astra has core fetch bytes and the plugin only schedules. Both keep bytes out of plugin RPC. Grok's version keeps "migration is a plugin" true; Astra's version is thinner on plaintext exposure but moves the import client into core.
4. **Memory:** Grok's caps are the tighter fit for a 2 GiB box. Adopt them with 8 streams.
5. **Ubuntu 26 amd64:** build target is `x86_64-unknown-linux-gnu` in a Linux container. No musl.

## 22. Plan v4

- M0. Threat model and UI wording. Trusted admin, untrusted other users, private folder is a session lock. The UI never says zero-knowledge or end-to-end.
- M1. Storage core. SQLCipher, Argon2id keyring header, recovery key shown once, chunked AEAD (64 KiB), atomic commit. Pass: wrong password fails; a copied database is unreadable; `kill -9` mid-write leaves one intact object.
- M2. Accounts and deployment. Password, TOTP, WebAuthn, sessions, app passwords; nginx terminates TLS; core on a Unix socket; forwarded headers trusted only from that socket; transfer routes unbuffered. Pass: password alone fails after MFA enrolment; a stale header from elsewhere is ignored.
- M3. Normal files. Upload, download, list, HTTP ranges, resumable upload, quota, locks, `If-Match`. Pass: Android Chrome uploads, downloads, and seeks.
- M4. Private vault. Server-held per-user key, step-up, 20-minute idle lock, explicit lock. Pass: Android Chrome passes step-up, idle lock, explicit lock.
- M5. WebDAV on normal folders with app passwords. Pass: a stock Android file manager moves a file; a stale `If-Match` fails; the vault is absent.
- M6. Sharing. User-to-user read-only; anonymous public link with hashed token, required expiry, optional password, no WebDAV. Vault objects are exported or moved first. Pass: revocation fails the next read.
- M7. CalDAV. Pass: DAVx5 syncs one calendar with a recurring event, time zone, edit, and delete.
- M8. Plugin host. One sandboxed first-party process plus the grant table. Pass: it sees only a granted id, cannot open the database or the network, and revoke fails the next call.
- M9. Native Android online client, only if still wanted. No offline store.
- M10. Nextcloud migration plugin, last. Pass: dry-run writes nothing and names every skip; a second apply adds zero objects; `kill -9` mid-PUT resumes; one RRULE VEVENT round-trips; rollback removes the batch and keeps older files; the plugin cannot open the database, the blob volume, or a second origin; the control socket carries no body.

Resource caps: idle RSS <= 64 MiB; cgroup `MemoryHigh` 384 MiB; 8 concurrent streams; 64 KiB chunk and per-stream buffers; SQLCipher cache 4 MiB; tokio workers 2; blocking pool 2; Argon2id 64 MiB with one run at a time; plugin cap 64 MiB; nginx one worker; swap off.

## 23. Round 4 open decisions

| # | Decision | Recommended | Status |
|---|---|---|---|
| Q1 | Android: responsive web + one WebDAV app + DAVx5 for calendars; no native app in MVP | Yes | pending |
| Q2 | nginx terminates TLS; core on Unix socket; no WebSocket; bind nginx to WireGuard until M6 | Yes | pending |
| Q3 | Migration scope: users (new passwords), quota, current files, read-only file shares, VEVENT calendars. Skip the rest | Yes | pending |
| Q4 | Credentials: per-user Nextcloud app passwords, collected through one-time links | Yes | pending |
| Q5 | Bytes path: plugin pipes source GET into core PUT; pinned egress; core seals | Yes | pending |
| Q6 | Resource caps listed above | Yes | pending |

---

## 24. Round 4 answers (2026-10-25)

1. Android scope and details: deferred. Mark as pending confirmation.
2. nginx: yes. Provide an nginx settings guide in the documentation.
3. Migration scope and skip list: yes.
4. Per-user credentials: yes. No mailing. Allow a user master password or an app token.
5. Byte path: plugin pipes `GET` into core `PUT`. Yes.
6. Resource caps: yes, now.

## 25. Round 5 - migration credential flow

Ambiguity to resolve: "allow user master password or app-token access" can mean two things.

- **A. Migration source credentials.** Each Nextcloud user enters their own Nextcloud master password or a Nextcloud app token in the NAS migration page. No email is sent.
- **B. NAS access.** A NAS account logs in with the master password in the browser, or uses an app token for DAV and Android clients.

Fact: when Nextcloud 2FA is enabled, WebDAV and other clients must use an app password. The account master password is rejected for DAV client auth. So for 2FA-protected Nextcloud accounts, only an app token works.

Proposed flow for A:

1. Admin opens the migration page and creates an import batch.
2. Each user opens the batch URL on the NAS, signs in with their NAS account, and enters the source Nextcloud URL, their Nextcloud user name, and either an app token or the master password.
3. Core validates the credential against the pinned source origin, then holds it in memory for that user's run and wipes it afterwards. Nothing is persisted.
4. Users trigger their own import. The admin sees progress and reconciliation. No email is sent.

Open if A is chosen: whether the credential is memory-only, or is encrypted in SQLCipher until the run completes.

## 26. Plan status

Frozen:

- M0-M8, M10 as written in section 22.
- Deployment: nginx terminates TLS, core on a Unix socket, no WebSocket, WireGuard bind until M6. See Appendix A.
- Migration scope and skip list (section 23, Q3).
- Byte path: plugin pipes source `GET` into core `PUT`.
- Resource caps.

Pending:

- Android scope. M9 native client is optional and unconfirmed.
- Migration credential flow (section 25), including the A/B interpretation and credential lifetime.

---

## Appendix A. nginx configuration guide

Ubuntu 26. nginx already on the host. It terminates TLS. Core listens on a Unix socket. The socket is readable and writable only by root and the nginx worker group; mode 0660.

`/etc/systemd/system/fubaku.service` creates the socket directory:

```ini
[Service]
RuntimeDirectory=fubaku
RuntimeDirectoryMode=0755
MemoryHigh=384M
MemoryMax=448M
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/fubaku
```

`/etc/nginx/sites-available/fubaku`:

```nginx
upstream fubaku_core {
    server unix:/run/fubaku/core.sock;
}

server {
    # Bind to the WireGuard address until M6. Do not open a public port before M6.
    listen 10.66.0.1:443 ssl http2;
    server_name nas.example.invalid;

    ssl_certificate     /etc/letsencrypt/live/nas.example.invalid/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/nas.example.invalid/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    add_header Strict-Transport-Security "max-age=31536000" always;

    # Metadata routes: small bodies, normal buffering.
    client_max_body_size 1m;
    proxy_http_version 1.1;
    proxy_set_header Host              $host;
    proxy_set_header X-Forwarded-For   $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Port  $server_port;
    proxy_set_header Connection        "";
    proxy_connect_timeout 5s;
    proxy_read_timeout    300s;
    proxy_send_timeout    300s;

    # Transfer routes: no buffering, no size limit, long timeouts.
    location ~ ^/(api/v1/files|api/v1/uploads|dav|remote.php|s/|download/) {
        client_max_body_size 0;
        proxy_request_buffering off;
        proxy_buffering off;
        proxy_max_temp_file_size 0;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
        proxy_pass http://fubaku_core;
    }

    location / {
        proxy_pass http://fubaku_core;
    }
}
```

Rules:

1. `proxy_request_buffering off` and `proxy_buffering off` stop nginx from writing plaintext uploads and downloads to temporary files. Keep `proxy_max_temp_file_size 0` as a second guard.
2. `client_max_body_size 0` only on transfer routes. Core enforces quota and object limits.
3. nginx sets `Host`, `X-Forwarded-For`, `X-Forwarded-Proto`, and `X-Forwarded-Port`. It replaces client-supplied values. Core trusts those headers only when the request arrives on the Unix socket.
4. No WebSocket headers. The UI polls.
5. Do not set `dav_methods` in nginx. Core handles DAV. nginx passes unknown methods by default.
6. Keep `client_body_temp_path` and `proxy_temp_path` on a volume that is not backed up, or disable temp files as above. A plaintext upload spill must never reach a backup.
7. Socket permissions: `/run/fubaku/core.sock` mode 0660, owner root, group of the nginx worker user. Any local user with that group can reach core. Keep the group empty except nginx.
8. Logs: keep `access_log off` for `/s/` public share routes, or strip the token. A token in a log is a leaked grant.
9. `gzip off` for transfer routes. Compression on ciphertext is wasted CPU and breaks zero-copy.
10. Limit request rate on login and public share routes with `limit_req_zone`, not on transfer routes.

---

## 27. Round 5 answers (2026-10-25)

1. Migration source credentials: agree (A), with B already designed.
2. Credential lifetime: memory-only. Agree.
3. Trigger: self-service, because the project is open source. Provide a guide. **The migration runs from a TUI only, before the NAS service starts.**
4. Android scope: confirm after M6.

## 28. What the TUI decision changes

The service is stopped during migration. That conflicts with three earlier assumptions:

1. **Plugin host.** A process plugin normally runs under the running core. If the service is stopped, either the core runs in maintenance mode (no HTTP listeners) to host the plugin, or migration is not a plugin.
2. **Credential collection.** "Self-service" normally means a web page per user. A stopped service has no web page.
3. **Downtime.** Migration now needs the NAS offline for its duration.

Proposed resolution:

- `sudo fubaku migrate` starts the same core binary in maintenance mode: opens the SQLCipher DB with the host password, loads the bundled migration plugin, runs the TUI, and exits. No HTTP listener, no nginx, no public access.
- Users create Nextcloud app tokens in Nextcloud Settings -> Security. The operator enters each token into the TUI. No email. No user shell access required.
- Dry-run first. Then apply. Resume by re-running. Rollback is a separate `--rollback` pass that removes objects created by that batch.

Open: whether the operator enters every user's credential, or each user runs the TUI locally. Open: whether maintenance-mode core counts as "service started" for the plugin-host rule.

## 29. Round 6 open decisions

| # | Decision | Recommended | Status |
|---|---|---|---|
| Q1 | Who runs the TUI and enters per-user source credentials | Host operator, one session, app tokens collected offline | pending |
| Q2 | Migration in maintenance-mode core as a plugin, or standalone tool | Maintenance-mode core + bundled plugin | pending |
| Q3 | Downtime accepted and enforced: TUI refuses if the service is running | Yes | pending |
| Q4 | TUI unlocks the database with the host password | Yes | pending |
| Q5 | Run window: before first start only, or any maintenance window | Any maintenance window, idempotent reruns | pending |

---

## 30. Round 6 answers (2026-10-25)

1. Operator runs the TUI; one session; per-user source credentials entered by the operator.
2. Maintenance-mode core hosts the migration plugin: yes.
3. Downtime enforced: yes.
4. TUI unlocks the DB with the host password: yes.
5. Any maintenance window, idempotent reruns: yes, **with a conflict check**.

New position from the user: migration is better included in core.

## 31. Correction: migration cannot be a plugin under the existing rules

The earlier boundary rule says no plugin may own the namespace, the keys, the byte path, or an allow/deny result. Migration writes user records, namespace entries, object data, shares, and calendars. That is every core-owned thing at once. A migration plugin would need the one capability class that the boundary forbids.

Adding the maintenance-mode plugin host would add: a plugin host with no server, brokered sockets to a source origin, credential passing across the boundary, and import APIs that only migration uses. All of that to run first-party code that must touch core state anyway.

Correct shape: **migration is a core subsystem behind `fubaku migrate`**, not a plugin. It is an explicit exception to "everything is a plugin", on the same ground as storage: it is the data path and the trust root. The plugin model stays clean; no plugin ever needs an import capability.

Consequences:

- M10 no longer depends on M8. It can run before or after the plugin host.
- The plugin permission model does not cover migration.
- The TUI guide (Appendix B) is for an operator-run core command, not a plugin.

Conflict check, first pass:

- User name already exists at the destination: abort the batch, report.
- Object path exists: compare digest. Same digest: skip, count as migrated. Different digest: report conflict, keep the destination, do not overwrite.
- Source changed since dry-run: ETag differs: refetch that object, or mark it conflicted. Never silently import a stale version.
- Quota insufficient at the destination: skip that user's remaining objects, report.
- Share already present for the same recipient and permission: skip.
- Calendar UID already exists with different content: report, skip. Do not merge silently.

## 32. Round 7 open decisions

| # | Decision | Recommended | Status |
|---|---|---|---|
| Q1 | Migration is core, not a plugin; exception recorded next to storage | Yes | pending |
| Q2 | Source access through HTTP APIs only (OCS, WebDAV, CalDAV), never the source database or filesystem | Yes | pending |
| Q3 | Conflict policy: skip and report by default; `--on-conflict=abort|overwrite` opt-in; never silent overwrite | Yes | pending |

---

## Appendix B. Nextcloud migration guide (draft)

Operator-run. Maintenance mode. Core subsystem, not a plugin.

### Preconditions

1. NAS service stopped: `sudo systemctl stop fubaku`.
2. Host password ready. The TUI unlocks the database with it.
3. Source Nextcloud reachable over HTTPS from the NAS host.
4. One credential per source user. Preferred: a Nextcloud app token (Settings -> Security -> App passwords). Accounts with 2FA must use an app token; the account master password is rejected for DAV clients.
5. Free space at least equal to the source bytes, plus 10%.

### Steps

```sh
sudo fubaku migrate --source https://cloud.example.invalid --dry-run
sudo fubaku migrate --source https://cloud.example.invalid --apply
sudo fubaku migrate --source https://cloud.example.invalid --apply   # resume
sudo fubaku migrate --rollback <batch-id>
```

TUI walk:

1. Unlock the database with the host password.
2. Confirm the source URL and its TLS certificate.
3. List source users (OCS Provisioning API). The operator enters each user's app token.
4. Choose scope: users, quota, files, read-only file shares, VEVENT calendars.
5. Dry-run report: counts, bytes, conflicts, unsupported items, space needed.
6. Confirm apply. Progress per user and per item.
7. Final report: imported, skipped, conflicted, failed, unsupported.

### Conflict rules

See section 31. Default: skip and report. `--on-conflict=abort` stops the batch on the first conflict. `--on-conflict=overwrite` replaces only objects whose path, digest, and source ETag match the dry-run record.

### Safety

- The source is read-only. The migration never writes to Nextcloud. It never stops, configures, or decommissions Nextcloud. The operator decides when to freeze source writes.
- Nextcloud may keep running during migration. The NAS service must be stopped, not Nextcloud. A final incremental apply reconciles objects whose source ETag changed since the dry-run.
- Source credentials stay in memory for the run and are wiped. They are not logged and not persisted.
- Every created object records its batch, source user, source object, source ETag, and digest. Reruns are idempotent.
- `kill -9` leaves no visible partial object. Rerun resumes from the last committed item.
- Rollback deletes only objects and users created by that batch that are unchanged since import. Later edits are kept and reported.
- Logs redact tokens, user names in URLs, and object paths.

### Verification and cutover

1. Rerun the dry-run. It must report zero objects to import and the same skip list.
2. Spot-check: one file per user, one share, one recurring calendar event.
3. Freeze source writes. Run one final apply. Compare counts and total bytes.
4. Start the NAS: `sudo systemctl start fubaku`.

---

## 33. Round 7 answers (2026-10-25)

1. Migration is a core exception: yes.
2. HTTP-only source access: yes, **with a new remark**: the database can be shared with a different user or schema; local PostgreSQL is available and can be used directly.
3. Conflict policy: yes.

## 34. New fork: SQLCipher/SQLite versus local PostgreSQL

The remark in answer 2 reopens the database decision. It can mean two different things, and they have different costs.

**Reading A: the NAS core database moves to the local PostgreSQL instance**, with its own role and schema or database.

**Reading B: migration reads the Nextcloud database directly** instead of using HTTP APIs.

### A. Core database: SQLite + SQLCipher versus PostgreSQL

| | SQLite + SQLCipher (locked) | Local PostgreSQL (new) |
|---|---|---|
| At-rest encryption | Page-level, keyed by the host password through the keyring | SQLCipher does not apply. Needs LUKS/dm-crypt or pgcrypto |
| Extra service | None | PostgreSQL process, shared buffers, another credential |
| Memory on the 2 GiB box | About 10-30 MiB | About 50-150 MiB, less if the instance already runs for Nextcloud |
| Backup | Copy DB, keyring header, blobs | `pg_dump` plus blobs; consistent snapshot across both is harder |
| Coupling | None | Coupled to the Nextcloud-owned instance if shared |
| Crash consistency | WAL, single file, atomic commit | WAL, separate service lifecycle |
| Multi-writer | One process | Roles and schemas, multiple apps |

If A is chosen, these locked items change:

- SQLCipher is dropped. The at-rest story moves to LUKS on the data volume. Without LUKS there is no metadata encryption at rest.
- The 4 MiB SQLCipher cache cap is replaced by PostgreSQL memory tuning.
- The keyring header still wraps file keys and the host password still gates boot, but the database key is no longer SQLCipher's.
- Backup and restore must cover the database and the blobs as one unit.

### B. Migration direct database read

Reading the Nextcloud tables directly gives full fidelity and speed. It also:

- pins one Nextcloud major version and its schema,
- bypasses API semantics for shares, versions, comments, and E2EE,
- requires reading the Nextcloud data directory layout and handling server-side encryption keys,
- breaks the "portable migrator" property.

It is viable only when Nextcloud is stopped and only for one pinned version. It is not the portable migrator described in section 30.

## 35. Round 8 open decisions

| # | Decision | Recommended | Status |
|---|---|---|---|
| Q1 | What the PostgreSQL remark means: core DB change (A), migration direct read (B), or both | Neither; keep SQLCipher and HTTP-only | pending |
| Q2 | If A: accept LUKS for at-rest encryption and the PostgreSQL service dependency | Only with LUKS | pending |
| Q3 | If B: pin one Nextcloud major version and accept schema coupling | No | pending |
| Q4 | After migration, does Nextcloud stay installed and running on this box | answer needed | pending |

---

## 36. Round 8 answers (2026-10-25)

1. PostgreSQL remark withdrawn. SQLCipher/SQLite stays. Source access stays HTTP-only.
4. Do not touch Nextcloud. The operator handles it. The migrator only reads through HTTPS; it never stops, configures, or decommissions Nextcloud. Nextcloud stays installed.

## 37. Frozen plan (2026-10-25)

### Product

Server-trusted tiered NAS. One Ubuntu 26 amd64 host, 2 GiB RAM shared with WireGuard and nginx. nginx terminates TLS. Core speaks HTTP on a Unix socket. No zero-knowledge claim.

### Stack

- Rust. `tokio`, `axum`, `hyper` 1, `tower-http`, `rustls` (ring).
- `rusqlite` with `bundled-sqlcipher-vendored-openssl`. Raw key from Argon2id, `kdf_iter=1`, `temp_store=MEMORY`, `spawn_blocking`.
- `chacha20poly1305`, 64 KiB chunks, AAD = file id + chunk index + version, `zeroize`.
- `argon2` (64 MiB, t=3, p=1), `webauthn-rs`, `totp-rs`.
- `dav-server` 0.11 for WebDAV and CalDAV.
- `tonic` + `prost` for the plugin host at M8.
- Static UI through `rust-embed`. Frontend framework free. No Node at runtime.
- Build target `x86_64-unknown-linux-gnu` in a Linux container. No musl.

### Boundary

- Core owns identity, sessions, MFA enforcement, authz, namespace, versions, keys, bytes, SQLCipher DB, quota, commit, HTTP/TLS ingress, sharing, WebDAV, CalDAV, migration, plugin lifecycle, audit.
- Plugins are control-plane only: auth providers, notifications, backup scheduling, audit export, UI. Process-isolated. Per-user consent. Default allow is the status line and a scratch directory only. Host operations have no permission bit. Third-party plugins only after signing, admin allowlisting, and tested Linux confinement.
- No plugin ever owns the namespace, keys, byte path, or an allow/deny result. Storage and migration are core exceptions on the same rule.
- No bulk bytes through plugin RPC. No plugin-to-plugin calls. No synchronous plugin hook on read, write, seek, authz, or commit.

### Vault

Server-held per-user key wrapped by the host DB key. Step-up with password plus 2FA. 20-minute idle lock, explicit lock. One host recovery key shown once at init. Manual boot unlock with the host password from a tty or systemd credential. Vault objects have no WebDAV, search, transcode, share, or app-password access. Browser access uses the vault page only.

### Sharing

Normal folders only. Anonymous public link: 256-bit token, hash stored, required expiry, optional Argon2id password, read-only, no WebDAV. User-to-user: recipient account, read-only v1, no reshare. Vault items are exported or moved to a normal folder first. Revocation stops future access only.

### Migration

Core subsystem, not a plugin. `sudo fubaku migrate` starts the core in maintenance mode, opens SQLCipher with the host password, runs the TUI. Operator enters one source credential per user (Nextcloud app token, or master password only when 2FA is off). Credentials stay in memory and are wiped. Source reads use OCS Provisioning, WebDAV, and CalDAV only. Dry-run, apply, resume, rollback. Idempotent reruns. Conflict policy: skip and report by default; `--on-conflict=abort|overwrite` opt-in; overwrite only when path, digest, and source ETag match the dry-run record. Nextcloud is never touched.

Migration scope: users with new passwords, quota, current file bytes, read-only file shares, VEVENT calendars. Skipped and reported: versions, trash, comments, tags/favourites, contacts, groups, 2FA secrets, app passwords, external mounts, server apps and settings.

### Milestones

- M0. Threat model and UI wording.
- M1. Storage core: SQLCipher, keyring, recovery key, chunked AEAD, atomic commit, crash test.
- M2. Accounts and deployment: password, TOTP, WebAuthn, sessions, app passwords; nginx TLS; Unix socket; unbuffered transfer routes.
- M3. Normal files: upload, download, list, ranges, resumable upload, quota, locks, `If-Match`.
- M4. Private vault: step-up, idle lock, explicit lock.
- M5. WebDAV on normal folders with app passwords.
- M6. Sharing: user-to-user and anonymous public links.
- M7. CalDAV. 10-15 engineer-weeks.
- M8. Plugin host: one sandboxed first-party process plus the grant table.
- M9. Native Android online client, optional, pending confirmation.
- M10. Nextcloud migration.

### Resource caps

Idle RSS <= 64 MiB. cgroup `MemoryHigh` 384 MiB. 8 concurrent streams. 64 KiB chunk and per-stream buffers. SQLCipher cache 4 MiB. tokio workers 2. Blocking pool 2. Argon2id 64 MiB, one run at a time. Plugin cap 64 MiB. nginx one worker. Swap off.

### Pending

- Android scope. Confirm after M6.
- Implementation start. No code until the user says go.

### Out of scope

Server-side search, previews, thumbnails, transcoding, offline sync, CardDAV and contacts, groups, WASM plugins, musl build, SMTP or mail delivery.

---

## 38. Implementation log: M0 and M1 (2026-10-25)

### M0

`docs/threat-model.md`. Trust boundaries and the wording ban list. The product must not say zero-knowledge or end-to-end. A private folder is a second login in front of a server-held key. The administrator can read data while the service is unlocked.

### M1

Crate at the repository root. Rust 2021. No HTTP, no accounts, no plugins.

Modules:

- `src/header.rs`: keyring header. Argon2id (64 MiB, t=3, p=1) wraps a random root key. A second wrap uses the 256-bit recovery key. Header written by fsync and rename.
- `src/crypto.rs`: XChaCha20-Poly1305. 64 KiB chunks. Nonce = version + chunk index. AAD = object id + version + chunk index. New object key per write.
- `src/store.rs`: SQLCipher open with a raw key (`cipher_kdf_iter = 1`), `temp_store=MEMORY`, `cache_size=-4096`, WAL, `synchronous=FULL`. Blob write: encrypt to a partial file, fsync, rename, fsync directory, then the SQL commit. Orphans are removed on open.
- `src/main.rs`: `init`, `put --from`, `get --id`. Password from a terminal or one stdin line. Never argv, never the environment. `test-crash-put` exists only with the `test-faults` feature.

Tests (`cargo test --features test-faults`): 6 pass.

1. Wrong password returns `BadPassword`.
2. A copied `meta.db` cannot be read without the key; a database without its header returns `BadHeader`.
3. Recovery key opens the store; a 64 KiB + 100 byte payload round-trips across chunks.
4. Flipping one ciphertext byte fails closed with `Corrupt`.
5. Chunk AAD binds the chunk index.
6. `SIGKILL` after the blob is durable and before the SQL commit leaves the previous object readable and the new object `NotFound`.

Smoke test: `init` prints the recovery key once; `put` returns a UUID; `get` returns the original bytes; the blob on disk is ciphertext plus a 4-byte length per chunk.

M1 limits, deliberate:

- No names, no versions, no delete. Object id only.
- No password change (rewrap) yet.
- No quota, no locks, no range reads in the CLI (the store reads whole objects).
- `test-faults` is not for release builds.

Next: M2 (accounts, TOTP, WebAuthn, sessions, app passwords; nginx Unix socket deployment). Not started.

---

## 39. Implementation log: M2 (2026-10-25)

### Built

- `src/accounts.rs`: users, Argon2id password hashes, sessions (SHA-256 of a 32-byte token, 7-day expiry), TOTP secrets, single-use login challenges (5 minutes), app passwords (`yc_` prefix, kind `app`, scope `files`).
- `src/totp.rs`: TOTP from HMAC-SHA1, 6 digits, 30-second step, one step of skew. RFC 6238 vector test passes.
- `src/http.rs`: axum router on a Unix socket (or TCP for tests and local dev). Login, TOTP login, logout, me, whoami, TOTP enrol/activate, app-password create/list/revoke.
- `src/main.rs`: `user add --name`, `serve --socket PATH|--tcp ADDR [--secure-cookie]`.
- `deploy/nginx-fubaku.conf`, `deploy/fubaku.service`, `docs/deployment.md` (nginx guide included).
- `tests/m2_auth.rs`: password alone cannot create a session after MFA; TOTP completes login; app tokens cannot use account endpoints; forwarded headers are ignored on TCP and trusted on the Unix socket.

### Evidence

`cargo test --features test-faults`: 10 pass (6 unit, 1 crash, 3 M2).

End-to-end over a real Unix socket with curl: 401 without a session, login sets a cookie, `/me` works, `/whoami` shows `client_ip=203.0.113.7` from `X-Forwarded-For`, TOTP enrol returns secret and otpauth URL, activate enables MFA, the next login returns `mfa_required`, and app-password creation returns a token once.

### Not done in M2

- **WebAuthn.** TOTP is the only second factor. WebAuthn needs ceremony state, attestation parsing, and a browser test; it is deferred rather than half-built.
- **Login rate limiting.** No lockout, no per-IP throttle yet.
- **CSRF token.** Cookie auth relies on `SameSite=Strict` plus JSON content types.
- **Session binding.** Sessions are not bound to a user agent or IP.
- **TOTP secret storage.** The secret is plaintext inside the SQLCipher database. It is protected at rest by the database key, not by a per-user wrap.

### Disk

`cargo clean -p fubaku` after each milestone. This keeps the vendored SQLCipher and OpenSSL artifacts. `target` went from 682 MiB to 405 MiB. A full `cargo clean` would remove the dependency cache and force a full rebuild.

Next: M3 (normal files: upload, download, list, ranges, resumable upload, quota, locks, `If-Match`). Not started.

---

## 40. Implementation log: M3 (2026-10-25)

### Built

- `src/files.rs`: path normalisation, ETags (SHA-256 of object id + version), `files` table, derived directory listing, quota accounting, locks, resumable upload rows.
- `src/files_api.rs`: `PUT/GET/HEAD/DELETE /api/v1/files`, `GET /api/v1/files/list`, `POST /api/v1/uploads`, `PATCH /api/v1/uploads/{id}`, `POST .../commit`, `DELETE ...`, `POST/DELETE /api/v1/locks`.
- Streaming download: bounded 64 KiB channel, decrypted chunk by chunk, full and partial content.
- Resumable upload: ciphertext-only temp file in `blobs/.uploads/`, fsync per patch, rename plus SQL commit on commit. 64 KiB alignment required except the final chunk.
- Quota: default 1 GiB per user, enforced at single-shot write, upload create, and commit.
- Locks: exact-path, TTL 1..3600 s, required `X-Lock-Token` while a lock is live.

### Evidence

`cargo test --features test-faults`: 13 pass (6 unit, 1 crash, 3 M2, 3 M3).
M3 tests: put/download/range/list/delete; If-Match stale; lock blocks and permits with token; quota 507; resumable upload in two patches with commit and byte-for-byte readback.

### Bug found and fixed

TOTP codes with a leading zero (for example `012345`) failed verification because the test formatted the code as an integer. Verification now accepts 1..6 digits and compares the numeric value. Six consecutive full-suite runs pass after the fix. This was a real login failure, not just a test bug.

### M3 limits, deliberate

- Single-shot `PUT` is capped at 64 MiB. Larger files must use resumable uploads.
- Resumable chunks must be 64 KiB aligned unless the patch is the final one.
- No rename, move, or copy. Directories are derived from file paths; empty directories do not exist yet.
- Locks are exact-path only. No depth or infinity semantics until WebDAV (M5).
- `If-Match` is supported on writes only. No `If-None-Match` and no conditional GET.
- One live version per path. Overwrite deletes the previous blob. No history.
- Range streaming reads records from the start of the blob, but decrypts only the chunks in range.
- Quota has no admin API yet. Default 1 GiB.

---

## 41. Implementation log: M4 (2026-10-25)

### Built

- `vault_keys` table: one random 256-bit key per user, wrapped by the host root key with XChaCha20-Poly1305.
- `vault_files` table: a private namespace, separate from `files`. The normal API rejects `/_vault` and any path under it.
- Per-object keys are derived as HMAC-SHA256(vault key, object id, version). No vault object key is stored in the database.
- `src/vault.rs`: cache of unlocked vault sessions in memory. Token, user, key, last use. Idle timeout 20 minutes, explicit lock, purge on every touch. Restart locks every vault because keys are memory-only.
- `src/vault_api.rs`: `POST /api/v1/vault/unlock`, `POST /api/v1/vault/lock`, `GET /api/v1/vault/status`, `PUT/GET/HEAD/DELETE /api/v1/vault/files`, `GET /api/v1/vault/files/list`.
- Unlock requires a web session (not an app token) and re-checks the account password. When MFA is enabled, a valid TOTP code is also required.
- Quota is shared between normal files and vault files. GC keeps blobs referenced by either table.

### Evidence

`cargo test --features test-faults`: 16 pass (6 unit, 1 crash, 3 M2, 3 M3, 3 M4).

M4 tests: the reserved namespace is rejected through the normal API; vault access without a token returns 401; unlock, put, get, lock, and retry-locked all behave; an app token cannot unlock (403); MFA requires a code (400 without, 401 wrong, 200 correct); idle expiry with a 1-second test timeout returns 401.

### What M4 does not claim

- The vault key is wrapped by the host key. The administrator can decrypt vault data while the service runs. This is a session gate plus encryption at rest, not zero-knowledge.
- Vault uploads are single-shot, capped at 64 MiB. No resumable upload in the vault yet.
- No locks inside the vault.
- No WebDAV or share access. M5 and M6 must keep the `/_vault` namespace out of their routes.
- No vault search or preview, by design.

---

## 42. Implementation log: M5 (2026-10-25)

### Built

- `src/dav.rs`: `GuardedFileSystem<Principal>` for `dav-server` 0.11, backed by the core file tables.
- `DavFile` reads decrypt chunks through `Store::read_range`, now seeked directly to the start chunk. Writes buffer up to 64 MiB and commit on flush: new blob, file row, quota check, old blob removed.
- Directories: `dirs` table for MKCOL and empty collections. Listing merges derived and explicit directories.
- MOVE and COPY for files; MOVE for collections. COPY of a collection is not implemented.
- METADATA: size, modified time, our content ETag. `get_quota` reports used and quota.
- Locks: `MemLs`, in memory only. DAV principal is the account name.
- Auth: HTTP Basic with an app token only. Browser session tokens are rejected. Vault paths return 403.
- Routes: `/dav`, `/dav/`, `/dav/*`.

### Evidence

`cargo test --features test-faults`: 18 pass (6 unit, 1 crash, 3 M2, 3 M3, 3 M4, 2 M5).

M5 tests: 401 without auth, session cookie rejected, PUT 201, GET body, PROPFIND depth 1 and 0, MKCOL plus nested PUT, MOVE then old path 404, vault path 403, DELETE 204, stale If-Match 412, correct If-Match accepted, LOCK returns a token, UNLOCK 204.

### M5 limits, deliberate

- DAV write buffering caps at 64 MiB. Larger uploads must use the resumable API.
- Locks are memory-only. A restart drops them.
- No dead properties (`have_props` is false).
- No partial PUT.
- Collection COPY is not implemented.
- DAV accepts app tokens only, not account passwords.
- The vault namespace is invisible to DAV by design.

---

## 43. Implementation log: M6 (2026-10-25)

### Built

- `shares` table: owner, path, kind (`user`/`public`), recipient, token hash, password hash, expiry, created.
- `src/shares.rs`: token hashing (SHA-256, domain separated), create/get/lookup/delete/list, Kind parsing.
- `src/share_api.rs`: `POST/GET /api/v1/shares`, `GET /api/v1/shares/incoming`, `DELETE /api/v1/shares/{id}`, `GET /api/v1/shared/{id}`, `GET /s/{token}`.
- Reused `files_api::file_response` for public and recipient reads, so Range, ETag, and streaming behave the same as normal downloads.
- Rules enforced: normal files only; vault paths rejected; expiry required (1 second to 365 days); optional share password with Argon2id; `user` shares are read-only and recipient-bound; tokens are shown once and stored as hashes; revoke deletes the row.

### Evidence

`cargo test --features test-faults`: 21 pass (6 unit, 1 crash, 3 M2, 3 M3, 3 M4, 2 M5, 3 M6).

M6 tests: public link download and Range 206; missing expiry 400; wrong token 404; password required 401, wrong 401, correct 200; revoke then 404; user share readable by recipient, not by owner, revocable only by owner; incoming list; vault path rejected; expiry enforced after 1.2 s.

### M6 limits, deliberate

- File shares only. Directory shares are not in this milestone.
- Public links return the raw file, not an HTML page.
- Share passwords are verified on every request with Argon2id. No share-session cache and no rate limit yet.
- A revoke stops future requests. It cannot recall bytes already delivered.
- No reshare. No write access through a share.
- Recipients read through `/api/v1/shared/{id}`. Shares do not appear in their own namespace.
- Vault items must be moved to a normal folder before sharing. There is no vault export API yet, so that is a manual download and upload.
- App tokens cannot create or revoke shares. They can read a share if the token belongs to the recipient.

### Environment note

The development host has podman 6.1.4 and a compose provider. `docs/deployment.md` now documents Linux container builds and tests with podman for `linux/amd64`, which is the actual target.

---

## 44. Implementation log: M7 slice (2026-10-25)

### Built

- `dav-server` now enables the `caldav` feature. `DavMetaData::is_calendar` is implemented from a `calendars` table.
- `dav_props` table plus `have_props`, `patch_props`, `get_props`, `get_prop`. MKCALENDAR works because `set_calendar_properties` writes `supported-calendar-component-set`, which also marks the collection as a calendar.
- `src/caldav_query.rs`: our own calendar-query REPORT. dav-server 0.11 parses the report but does not apply the time-range filter, so the filter is applied here:
  - query parsed with `roxmltree`,
  - each `.ics` file read and DTSTART/DTEND/DURATION extracted from its first VEVENT,
  - overlap test against the requested range,
  - multistatus with `getetag` and `calendar-data`.
- REPORT is intercepted in `dav_route` only for `calendar-query`. `calendar-multiget` still goes to dav-server.

### Evidence

`cargo test --features test-faults`: 22 pass (6 unit, 1 crash, 3 M2, 3 M3, 3 M4, 2 M5, 3 M6, 1 M7).

M7 test: MKCALENDAR 201; PROPFIND shows calendar resourcetype; two events PUT; calendar-query for 2026 returns e1 only, with calendar-data; multiget returns the event body; plain GET works; a plain MKCOL is not a calendar.

### M7 gaps, deliberate and material

- No recurrence expansion. RRULE events appear once, at their first instance. A recurring event that starts before the queried range is missed.
- No VTIMEZONE resolution. TZID values are treated as UTC. Non-UTC calendars filter with an offset error.
- No `sync-collection` / CTag / sync tokens.
- No free-busy report, no scheduling (RFC 6638), no invitations.
- No calendar-home-set discovery beyond dav-server defaults.
- No per-calendar sharing or ACL. A calendar is a normal folder that is marked as a calendar.
- VTODO and VJOURNAL are not filtered; only the first VEVENT is inspected.

The remaining CalDAV work is the 10-15 engineer-week part from the plan. This slice proves the shape, not the schedule.

### Test count note

22 tests total. The M7 test is a slice test, not protocol certification. The plan's DAVx5 acceptance test has not been run.

---

## 45. Implementation log: M7b recurrence, zones, and sync (2026-10-25)

### Built

- Calendar-query now expands DAILY, WEEKLY, MONTHLY, and YEARLY RRULEs with INTERVAL, COUNT, UNTIL, BYDAY (including ordinals), BYMONTHDAY, and BYMONTH. EXDATE, RDATE, and RECURRENCE-ID overrides are applied before overlap selection.
- IANA TZIDs use chrono-tz. Unknown IANA IDs can use embedded VTIMEZONE STANDARD/DAYLIGHT transitions. Unknown zones and unsupported expansion return a resource-level 403 instead of silently using UTC. DTSTART, DTEND, and exception values use their own declared zones. Generated times in a DST gap are skipped without consuming COUNT.
- RFC 6578 sync-collection supports initial listings, incremental updates, and 404 deletion tombstones. Tokens are scoped to owner and calendar, survive restart, and use persistent AUTOINCREMENT sequence values. A seed change gives an empty or re-created calendar a fresh token.
- dav_changes records file changes with SQLite triggers in the same statement transaction as the namespace mutation. PUT, DELETE, MOVE, COPY, and normal file API writes therefore share the same recording path. A fault test proves that a failed change-log insertion rolls back the file metadata change.
- Each sync REPORT reads its token, change list, and member data within one store lock. Requests whose nresults limit cannot hold the response return 507 with number-of-matches-within-limits and no new token. Partial pagination is not implemented.
- PROPFIND still runs through dav-server. Response augmentation supplies explicit sync-token, getctag, and supported-report-set requests, including allprop/include, without dropping ordinary properties or Depth results. The adapter also repairs dav-server 0.11's undeclared C prefix on calendar resourcetype output. calendar-multiget still reaches dav-server.
- chrono-tz is the only new direct dependency. futures-util remains pinned to =0.3.31. Auth, vault, sharing, and plugin-boundary source files are unchanged from the saved baseline.

### Review and evidence

The requested DeepSeek 4.1 Flash and Cursor Grok 4.7 routes produced the recurrence and sync drafts. The Lead reviewed the saved source baseline because this checkout has no Git metadata. Separate standards/spec reviews and a final defect review found issues that were corrected before acceptance: Unicode BYDAY panic, open-ended COUNT expansion, zoned exceptions and DTEND, observance UNTIL, yearly month-day and negative weekday expansion, split sync commits, token validation, truncated sync results, URI encoding, and PROPFIND property/namespace handling. Unrelated formatting changes were removed.

Final `cargo test --features test-faults`: **70 passed, 0 failed, no compiler warnings, three consecutive runs on the final code**. Breakdown: 13 unit, 1 crash, 3 M2, 3 M3, 3 M4, 2 M5, 3 M6, 1 M7, 24 recurrence, 10 independent review regressions, 7 sync. Local-only evidence is under target; it is not a source-control deliverable. `cargo clean -p fubaku` then completed successfully and removed 6.2 GiB of build artifacts.

The Linux/amd64 Rust 1.98 container image was downloaded, but its `rustc -vV` crashed with SIGSEGV under this host's Podman/QEMU emulation before compilation. No Linux test pass is claimed.

### Bounds and remaining acceptance

- Recurrence evaluation is bounded to 100,000 periods and 20,000 candidate instances. An expansion that exceeds the supported bounds fails closed. Embedded VTIMEZONE expansion supports years 1900–2101 and at most 4,000 transitions; dates outside that range fail closed. Floating/DATE values retain the UTC-based policy of this slice.
- This closes the recurrence, TZID, and sync gaps in §44 for the stated M7b subset. It is not full CalDAV certification. Real DAVx5 acceptance, VTODO/VJOURNAL filtering, scheduling, free-busy, invitations, broader discovery, and per-calendar sharing/ACL remain open.

### Next-session handoff

The user requested a new-session handoff on 2026-10-25. [The updated handoff](docs/handoff-2026-10-25.md) contains the final code map, review corrections, local evidence, implementation bounds, remaining acceptance, and old-session goal-tracker failure. It supersedes the old M7b-not-started brief and GPT-6.1 Sol assignment. M7b is complete; no next implementation milestone has been started or authorized by this handoff.


