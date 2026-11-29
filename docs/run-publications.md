# Release visible records of a run

A custodian with authority to release the included source data chooses the
visible records and the recipient before signing. The receiver's confirmed
memory scope binds its source, workflow, chat, topic, roster epoch and the
provider's complete reader scope. Obtain it from the accepted recipient
assignment. An administrative login, original delivery or historical run
identifier alone supplies no source release.

Provision the custodian's verified public key as standard base64 followed by an
optional newline in `RUN_PUBLICATIONS_DIR/<agent>/issuer.pub`. Mount the
directory read-only in the receiver and keep it outside agent workspaces.
Provision the source-side writer and the receiver with a shared read group.

To issue a release directly, supply the reviewed source export as a canonical
publication payload. The custodian configures a dedicated signing socket
(`ORPHEUS_PUBLICATION_SIGNER_SOCKET`, SSH agent protocol) holding the enrolled
Ed25519 key. Never mount this socket in the receiver or a run sandbox.

    orpheus release-run-publication <agent> < reviewed-publication.json

The command authenticates the source signature, installs the resulting
publication and prints its digest. It also accepts an already signed export
through the following import operation.

The signed payload is the canonical Go `encoding/json.Marshal` serialization
of `runpublication.Publication`. Message IDs, kinds and times must describe the
released records. Sign the ASCII domain `orpheus-visible-run-publication-v1`
followed by LF and the exact payload bytes using the custodian's Ed25519 key.
Submit a JSON envelope with standard base64 strings in `payload` and
`signature` on standard input:

    orpheus accept-run-publication <agent> < signed-envelope.json

The command prints the content digest required by the recipient's policy
service. An identical retry returns the same digest. Each job and target
scope has one immutable release. Withdraw it by removing that release from
the source store. Replacements need their own content-specific registration.
Readers verify the signature, current key and expiry on every page.

For lasting withdrawal, revoke the recipient's Kord grant before removing
the release. A custodian can otherwise reinstall a still-valid signed export.
