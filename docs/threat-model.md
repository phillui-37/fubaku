# Threat model and UI wording

Status: M0. This file is the wording the product must keep.

## Trust

The host administrator is trusted. Other users are not. A private folder is a second login in front of a key the server holds. It is not zero-knowledge and it is not end-to-end encryption.

The server can decrypt a user's files after that user unlocks. The host administrator can read process memory, the database, and the disk of a running NAS. Encryption at rest stops a stolen powered-off disk and a copied database. It does not stop the operator of this host.

nginx terminates TLS and can see request bytes. The core trusts `X-Forwarded-*` only on its Unix socket. Public exposure waits until sharing exists. Until then, bind nginx to the WireGuard address.

A plugin is not a trust boundary against the administrator. It is a boundary against plugin code. Plugins do not receive host paths, keys, or the byte path.

## UI wording

Do not write these phrases in the product UI, docs shown to users, or error text:

- zero-knowledge
- end-to-end encryption
- only you can decrypt
- the administrator cannot read your files

Say this instead:

- Files are encrypted at rest.
- The server decrypts a file after you unlock it.
- A private folder locks again after 20 minutes idle, or when you lock it.
- Anyone who controls this host can read data while the service is unlocked.
- If you lose the host password and the recovery key, the files are gone.

The recovery key is shown once, at initialisation. The UI must not offer to show it again.
