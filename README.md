# anti-ad-core

A Rust library for evaluating network requests and cosmetic rules from a local ABP snapshot. The host application supplies trusted request context and decides how to apply the result. An application embedding Secro can use both public APIs through an adapter. The two repositories build independently.

## Network requests

```rust
use anti_ad_core::{AdCore, Decision, Load, ResourceKind, Url};

let rules = AdCore::from_filter_text("||ads.example^$script,third-party").unwrap();
let target = Url::parse("https://ads.example/banner.js").unwrap();
let page = Url::parse("https://shop.example/catalog").unwrap();
let decision = rules.decide(Load {
    url: &target,
    initiator: Some(&page),
    document: Some(&page),
    method: "GET",
    kind: ResourceKind::Script,
});
assert_eq!(decision, Decision::Block);
```

Use the initiator and document URL established by the host. Pass `None` when that context is unavailable. Matching retains paths and query parameters and strips URL credentials and fragments. Evaluate each redirect against the new URL. Use `blocks_canonical_host` for an alias from the same DNS lookup, or `blocks_without_document` for a known worker with no document.

Only `Block` stops a request by default. `Review` carries the resource type and two Boolean signals for an optional second pass. The library permits top-level navigations, local addresses and methods other than GET and HEAD.

## Cosmetic rules

`AdCore::document_cosmetics` selects rules and exceptions for the final document URL. The host can apply the returned CSS selectors and call `DocumentCosmetics::hides_disclosed_card` with the HTML element name and its direct children. Evaluate the card again when the relevant markup changes. The host owns the DOM, rendering and input.

The disclosure matcher recognizes `Advertisement` case-insensitively. A snapshot can supply additional exact labels through its metadata. The following example recognizes a publisher's “Paid placement” label on articles.

```text
! Disclosure-Label: Paid placement
##article:ad-disclosure
```

Labels apply only where the disclosure rule is enabled. Each snapshot accepts up to 32 distinct additional labels of up to 64 UTF-8 bytes each. The [example snapshot](filters/example.txt) uses synthetic hosts. The [policy tests](tests/policy.rs) cover network rules, exceptions and selectors.

## Local snapshots

Pass rule text directly to `AdCore::from_filter_text` or read it with `read_filter_file`. Snapshots are limited to 16 MiB. Activate a new snapshot only after parsing succeeds. An unsupported directive or malformed network exception rejects the snapshot.

The `ad-filter-rules` utility stores the active snapshot in `ad-filters.txt` and the previous validated copy in `ad-filters.previous.txt`. Use `install` with `--sha256 HEX` to verify the source before updating the profile.

```sh
cargo run --locked -p ad-filter-rules -- install "$PROFILE" "$SNAPSHOT"
cargo run --locked -p ad-filter-rules -- status "$PROFILE"
cargo run --locked -p ad-filter-rules -- rollback "$PROFILE"
```

To migrate an older profile, stop its writers and copy its snapshots to a staging directory. In those copies, update the article disclosure selector to `article:ad-disclosure` in both hiding rules (`##`) and exceptions (`#@#`). Install the previous snapshot first, if available, then install the active snapshot. If you pin SHA-256 digests, verify the edits and update the pins for any files that changed.

## Verification

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo bench --locked -p anti-ad-core --bench network
```
