# Data Model: Explicit Connections

**Plan**: [plan.md](plan.md)

## The endpoint's options (`config::Options`)

| Field | Before | After |
|---|---|---|
| `table: Table` | the Mainline table, on by default | removed (FR-025) |
| `lookup: Lookup` | the lookup among linked nodes, on by default | removed (R2) |
| `port_mapping: bool` | `true` by default | `false` by default (FR-027) |

The TOML sections `[table]` and `[lookup]` and the key `port_mapping`'s default follow; a file that
still names `[table]` or `[lookup]` is refused as naming an unknown key (005 FR-004).

## The dial

A dial is `(key, locators)`. With at least one locator, it goes as before. With none, it fails with
`Error::NoLocator { key }` at once: no place of the ceiling taken, no packet sent, and no event, since
no peer was reached — the caller has the error, as with any dial the transport could not start.

## What a connection is for (`admission::Purpose`)

`Purpose::Lookup` leaves: a connection is for the application's protocol at a version. The members'
protocol (`specs/007-lookup`, FR-002) brings its own use in the membership-records work.
