# NAS idea - review of the earlier design advice

Date: 2026-10-21
Scope: the NAS design discussion only. The PHP / Nextcloud incident is out of scope.
Sources: the earlier assistant answer (in `nas-idea.md`), plus a Grok review that I requested on 2026-10-21.

---

## 1. Verdict

The earlier answer is self-consistent as a privacy product. It is not consistent with your feature list.

Three of your five features cannot run on the server when the server cannot decrypt:

- WebDAV cannot serve plaintext.
- CalDAV cannot read calendar data.
- Video cannot be transcoded or streamed.

The earlier answer moved those features to the client and called the result a "gateway". That is honest in the small print and dishonest in the headline. If you follow it, you do not build a NAS. You build Cryptomator plus a sync engine plus your own client.

That is not automatically wrong. It is a different product than the one you described.

---

## 2. The one decision that controls everything

**Is the host administrator an adversary?**

Your requirement text says: "non user must not be able to decrypt the files".

That sentence is about other users. It does not say "the administrator must not be able to decrypt". The earlier answer asked you a binary question - "admin cannot decrypt, or server decrypts after unlock" - and you answered "private vault is good". That answer is ambiguous, and the earlier question was badly framed.

Two honest modes exist:

| Mode | Who can decrypt | Feature cost |
|---|---|---|
| Server vault (per-user key, server unlocks at login) | The user, and the server while the user is unlocked | None. All five features work. |
| Private vault (client-only keys) | Only devices the user enrolled | No browser access, no standard DAV client without a local gateway, no server transcode, no server search, previews, thumbnails, or free/busy |

A third mode is the only one I would actually ship:

| Mode | Who can decrypt | Feature cost |
|---|---|---|
| Tiered: normal folders + private folders | Depends on the folder | Normal folders get everything. Private folders get client-only access. |

Real products do this. Synology has encrypted shared folders. Nextcloud has end-to-end encryption as an optional app. Neither is fully zero-knowledge, and both keep the feature list.

Do not pick "zero-knowledge everywhere" unless the admin-adversary threat is real. If it is real, a NAS where the admin controls the binaries, the disk, and the update channel is the wrong product for that threat. The earlier answer half-admits this with "use an independently installed client", then ignores the update channel.

---

## 3. Where the earlier answer is right

These points survive review. Keep them.

1. Enforcement lives in the core. A plugin must not be able to open host paths or read another plugin's data.
2. Process isolation is not a sandbox by itself. OS permissions, restricted mounts, and resource limits are required. Correct.
3. Do not invent chunked AEAD. Use a reviewed construction. Correct, and it is the most important sentence in that answer.
4. MFA requirement is enforced by the core and fails closed if the provider is missing. Correct.
5. HTTPS is transport protection, not file encryption. Correct.
6. JavaScript delivered by a hostile server can steal keys at unlock. Correct, and it kills "browser-only private vault".
7. .NET Native AOT cannot load managed assemblies at runtime. Correct.
8. WebDAV and CalDAV need protocol work, not just storage. Correct, and understated.

---

## 4. Errors and contradictions

### E1. Server-side WebDAV and CalDAV cannot exist in a private vault

The earlier answer lists "WebDAV: adapter over the same file API" and "CalDAV: separate calendar model" as server plugins, and later says ordinary DAV clients need a local gateway. Both cannot be true.

With client-side keys, a server DAV plugin gets ciphertext. It can serve that, but no normal client can use it. If it serves plaintext, the vault is broken.

The correct boundary: WebDAV, CalDAV, and the media endpoints are **client-side adapters**, not server plugins. The server keeps a blob API.

### E2. "Media: direct play first" is not possible on encrypted data

A browser `<video>` element cannot play ciphertext. You need one of these:

- a client that decrypts chunks and feeds MSE,
- a local mount that gives a real file path to a normal player,
- or a server that decrypts.

The earlier answer says "direct play first, transcode optional worker" and "transcoding moves to the client". Those statements contradict each other. Direct play of an encrypted file is always a client-decrypt operation.

### E3. The encrypted directory tree is missing

A private vault must hide file names. The earlier answer says "encrypt names", but it keeps SQLite metadata and a filesystem layout, and never says where the encrypted tree lives.

That structure is a shared mutable object across devices. It needs:

- a client-side or client-encrypted index,
- conflict resolution when two devices rename at the same time,
- a merge rule that does not leak through ordering.

The answer has no such component. Without it, the vault cannot list its own files.

### E4. "Per-file key" and "streaming AEAD" are never joined

Random access into an encrypted file needs all of these:

- fixed-size chunks (for example 32 KiB or 1 MiB),
- one AEAD tag per chunk with a nonce from `(file_key, chunk_index)`,
- associated data bound to `file_id`, chunk index, and file version,
- an index of chunk offsets if chunk sizes vary,
- rollback protection.

The earlier answer names streaming AEAD once and never specifies the index or the associated data. Without associated data, the disk owner can swap chunks between files. Without a version, the admin can replay old ciphertext. Both are real attacks against a hostile host.

### E5. "Key shown once" has no path back

The earlier answer correctly says "no recovery if everything is lost". That is honest, but it is not a design. The first user who loses the key will be recovered by a quiet escrow, and the escrow kills the vault.

Decide now:

- Re-show the key after a fresh authentication on an already-enrolled device, or
- rotate to a new key after proving control of another factor, or
- accept that data is destroyed.

Also: do not "show" a key in a browser. A page, an extension, or the clipboard can read it. Offer a file download with a checksum, and require a confirmation that the file was stored.

### E6. MFA is not key custody

The earlier answer treats "unlock methods" as one category. They are three:

1. **Account authentication** - WebAuthn or password plus TOTP. Proves who is talking.
2. **Vault unlock** - a key-encryption key. Unwraps the data key. Never travels to the server in private mode.
3. **Recovery** - a separate secret that re-wraps the data key.

WebAuthn proves a session. It does not unwrap anything. Also, if the recovery-key confirmation is a server round trip, the server sees the key, and the vault rule is already dead.

### E7. The design is distributed, but the answer says "avoid distributed storage"

Client-side keys create offline edits, multi-device state, and key distribution. That is a distributed system with conflict resolution. The earlier answer says "assume one NAS host, avoid distributed storage until required", then requires it in the same document. There is no sync design anywhere.

### E8. The plugin boundary is not priced

A file plugin behind versioned RPC over a Unix socket cannot carry video at line rate. A `PROPFIND` on a directory with 10,000 entries must not become 10,000 RPCs. The earlier answer puts the storage data path behind the boundary and never measures it.

Correct split:

- **Control path**: auth, policy, sharing, quota, notification, backup, audit. These are plugins.
- **Data path**: read, write, seek, stream. This is core, in one address space.

### E9. "Plugins cannot get keys" and "video plugin uses FFmpeg and hardware devices" contradict

Transcoding needs plaintext and `/dev/dri` (or a GPU driver). That is a large hole in the sandbox, and it violates the vault. You cannot have both sentences in one design.

### E10. Small but real

- "WebDAV adapter over the same file API, no separate permission system" ignores dead properties, locks, `ETag`/`If-Match`, `507` quota, and conditional PUT. Each needs storage.
- CalDAV is larger than "a calendar model": sync tokens, free/busy, invites, shared calendars, time zones, recurrence.
- No test plan, no crash-consistency story, no recovery drill.

---

## 5. What is missing and blocks implementation

1. **Threat model in one sentence.** Host admin trusted or not. Everything follows from it.
2. **Device enrollment.** A second device must join without retyping the recovery key and without the server seeing the vault key.
3. **Cryptographic sharing.** Per-recipient or group wraps, re-wrap on removal, and the truth that a stolen device that already holds the vault key keeps every file it cached. Revoking a session does nothing to that key.
4. **Rotation and revocation.** Vault key, file keys, algorithm version. Envelope encryption makes this cheap for file keys, but the design must say it.
5. **Keyring durability.** A versioned, append-only keyring. Data files reference a keyring epoch. A partial keyring write loses data, not just metadata.
6. **Crash consistency.** `fsync` policy, atomic rename, SQLite WAL, and a backup that takes the keyring, the database, and the blobs as one unit.
7. **Rollback protection.** The host can serve older, valid ciphertext. You need a client-side version or a Merkle root.
8. **Sync semantics.** Offline edits, rename detection, conflict copies, clock skew.
9. **DAV edge cases.** Locks, ranges, `If-Match`, `Expect: 100-continue`, large `PROPFIND`, Windows quirks.
10. **Metadata leakage.** File count, sizes, modification times, access patterns, equality of content. Server-side dedupe leaks equality. Say so and forbid it.
11. **Test plan.** Property tests, fuzzing, `kill -9` during write, restore drills, known-answer tests for crypto.
12. **Update channel** for the client. If a hostile admin controls it, the client is not a boundary.
13. **Lost-key flow.** See E5.
14. **Ambiguity to settle:** "site encryption". HTTPS, or something else?

---

## 6. Grok's review (2026-10-21)

I asked Grok for an independent review. Its position, shortened:

- **Two threat models are being merged.** A malicious admin is untrusted to deliver JavaScript but trusted to own the kernel, the binary, the sockets, and the disk. Process isolation does not exist against that admin.
- **Ciphertext-only storage cancels the server features.** "The local gateway is the real product; those three server plugins are fiction."
- **Per-user vault keys cannot express a shared folder.** Sharing needs recipient wraps or a group key, plus re-wrap on revocation.
- **MFA is not key custody.** If recovery-key confirmation is a server round trip, the server sees the key.
- **One key per file is not seekable.** Chunked AEAD, an index, and associated data bound to file identity and chunk index are required, or the disk owner swaps ciphertext.
- **"Everything is a plugin" is false in that document already.** Files are mandatory, and the core owns identity, authz, lifecycle, and dispatch.
- **Cleartext SQLite names and layout contradict the private-vault claim.**
- **The recommended v1:** one process that speaks WebDAV, CalDAV, and HTTP ranges itself; per-user data key; recovery key shown once and stored wrapped on the server; server unwraps into memory after login and serves files, previews, and transcode; chunks so seeks work; **no plugin boundary until a second implementation exists**. "The zero-knowledge rule is what made the design fight its own feature list, and it was not a requirement."
- **Language:** Rust is defensible only if the team already writes it well. Native AOT versus Kotlin/Native is a cold-start argument, and a NAS is a long-running process. The schedule risk is WebDAV locking, CalDAV correctness, and file semantics, not JIT warmup.

My position:

- **Agree** with the contradictions (E1, E2, E4, E6, E8, E10) and with the missing list. Those points are correct and specific.
- **Agree** that v1 must be one process and server-unlocked. Two runtimes and a plugin data path before the product works is how projects die.
- **Disagree that dropping zero-knowledge is the only option.** A tiered vault gives the user the private mode they asked for without deleting CalDAV and media for everyone. The cost is a second, smaller code path, not a second product.
- **Agree** that the language is a cold-start argument. But that also weakens the earlier answer's Rust-first ranking. See section 7.

---

## 7. What I would build

### Shape

```
                +---------------------------+
   browser ---->|  core: auth, policy, DAV  |----> SQLite (metadata)
                |        ranges, transcode  |----> blobs (chunked AEAD)
   client  ---->|  (one process, Rust/Go)   |
                +---------------------------+
                        | control path (gRPC / Unix socket)
                +-------+--------+--------+
                |                |        |
            auth provider   backup job  indexer   <- plugins
```

**Do not put the byte path through a plugin boundary.**

### Tiering

- **Default folders:** server-side keys, per user. The server unwraps after login. All five features work.
- **Private folders:** client-side keys. Only the enrolled client sees plaintext. No server transcode, no browser access, no server search. DAV for these folders runs on the client (`gocryptfs` mount, or Cryptomator).

### Crypto

- Do not design a format. Two options:
  1. **Cryptomator vault format 8.** Fixed-size authenticated chunks, random access, encrypted names, size obfuscation. Their clients can open your vault, so you do not write a client. [Vault format 8](https://cryptomator.org/blog/2021/10/11/vault-format-8/), [vault cryptography](https://docs.cryptomator.org/security/vault/)
  2. **Tink streaming AEAD** for a custom container, with associated data bound to file id, chunk index, and version.
- Reuse is cheaper than invention here, and the user can open the data with an existing tool when your software dies. That last property matters more than any performance gain.

### Server stack

- **Go first.** Not because of speed. Because `emersion/go-webdav` already implements WebDAV and CalDAV servers, and WebDAV/CalDAV correctness is your real schedule risk. [go-webdav](https://github.com/emersion/go-webdav)
- **Rust second.** Use it if you will write the DAV layer yourself, or if you want one codebase with the client crypto. The Rust DAV ecosystem is thinner.
- **SQLite in WAL mode + blobs on a normal filesystem.** Correct call by the earlier answer.
- **Plugins:** `go-plugin` (gRPC) or Extism/WASM for control-plane extensions. Pick one runtime, not two.
- **2FA:** WebAuthn with existing libraries, TOTP fallback, app passwords for DAV clients. Do not build the identity provider; put an OIDC provider in front if you want SSO later.
- **Media:** FFmpeg worker processes with an HLS cache. Not a plugin.

### Order

1. Blob store plus chunked AEAD plus keyring. Prove seek and restart.
2. Auth, per-user keys, WebDAV. One user, one folder.
3. Recovery key, device enrollment, rotation.
4. CalDAV. This is the long pole.
5. Media. Direct play from the server for normal folders.
6. Private folders. Client mount and Cryptomator compatibility.
7. Plugin host for the control path.

### Rough cost

- Tiered design: about 6 to 9 months for one strong engineer to reach something usable for one user.
- Strict zero-knowledge everywhere plus all five features: two years, and the DAV and media parts are still compromised. Do not do this.

---

## 8. Decisions I need from you

1. Is the administrator an adversary? (Tiered, or strict?)
2. Do you need sharing between users in v1? This decides the key hierarchy.
3. Must private files work in a browser? This decides whether you write a client at all.
4. Is server-side transcode acceptable? It requires plaintext on the server, so it forces normal folders for video.
5. Do you accept "feature plugins, but the data path stays in core"? "Everything is a plugin" and "stream video at line rate" do not both hold.
6. What does "site encryption" mean to you, exactly?

---

## 9. Short version

- The earlier answer is a good privacy essay and a bad plan for your feature list.
- Pick the threat model first. Your own requirement says "non user", not "non admin".
- Never put bytes behind a plugin RPC. Features are plugins. The data path is core.
- Do not invent the vault format. Cryptomator v8 or Tink STREAM.
- Go over Rust for the server, for the DAV/CalDAV libraries, not for speed.
- Tiered vault is the only design that keeps all five features and gives you a private mode.
