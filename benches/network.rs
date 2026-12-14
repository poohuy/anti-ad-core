//! Offline benchmark for the network layer. URLs are parsed before the timed loop.

use std::fmt::Write;
use std::hint::black_box;
use std::time::Instant;

use anti_ad_core::{AdCore, Decision, Load, ResourceKind};
use url::Url;

const RULES: &str = "\
||delivery.test^$third-party
@@||delivery.test/assets/checkout.js$script,domain=shop.test
||market.test/sponsored/$image,domain=market.test
||install.test/invite/$subdocument
||beacon.test^$ping
||socket.test^$websocket
@@||accessible.test^$document
";

struct Case {
    source: Url,
    target: Url,
    canonical: Option<&'static str>,
    kind: ResourceKind,
    should_block: bool,
}

fn corpus() -> Vec<Case> {
    use ResourceKind::*;
    [
        (
            "shop.test",
            "https://delivery.test/banners/1.jpg",
            Image,
            true,
        ),
        (
            "shop.test",
            "https://delivery.test/assets/checkout.js",
            Script,
            false,
        ),
        (
            "news.test",
            "https://delivery.test/assets/checkout.js",
            Script,
            true,
        ),
        (
            "market.test",
            "https://market.test/sponsored/a.jpg",
            Image,
            true,
        ),
        (
            "market.test",
            "https://market.test/catalog/a.jpg",
            Image,
            false,
        ),
        (
            "market.test",
            "https://market.test/promos/loyalty.jpg",
            Image,
            false,
        ),
        ("shop.test", "https://install.test/invite/app", Frame, true),
        ("shop.test", "https://help.test/install/howto", Frame, false),
        ("news.test", "https://beacon.test/campaign", Ping, true),
        ("news.test", "wss://socket.test/campaign", WebSocket, true),
        ("news.test", "wss://updates.test/events", WebSocket, false),
        (
            "accessible.test",
            "https://delivery.test/accessible-guide.js",
            Script,
            false,
        ),
        ("market.test", "https://market.test/api/cart", Fetch, false),
        (
            "news.test",
            "https://editorial.test/ads/history",
            Image,
            false,
        ),
        (
            "news.test",
            "https://ads.unknown.test/banner.jpg",
            Image,
            true,
        ),
        (
            "market.test",
            "https://market.test/cards/paid-placement",
            Fetch,
            true,
        ),
        (
            "market.test",
            "https://market.test/cards/ordinary-product",
            Fetch,
            false,
        ),
        ("shop.test", "http://127.0.0.1:8081/app", Frame, false),
        (
            "news.test",
            "https://delivery.test/",
            TopLevelDocument,
            false,
        ),
    ]
    .into_iter()
    .map(|(source, target, kind, should_block)| Case {
        source: Url::parse(&format!("https://{source}/home")).unwrap(),
        target: Url::parse(target).unwrap(),
        canonical: None,
        kind,
        should_block,
    })
    .collect()
}

fn decide(core: &AdCore, case: &Case) -> Decision {
    let load = Load {
        url: &case.target,
        initiator: Some(&case.source),
        document: Some(&case.source),
        method: "GET",
        kind: case.kind,
    };
    let original = core.decide(load);
    if !original.blocks_without_fallback()
        && case
            .canonical
            .is_some_and(|name| core.blocks_canonical_host(load, name))
    {
        Decision::Block
    } else {
        original
    }
}

fn measure(name: &str, text: &str, cases: &[Case]) {
    let start = Instant::now();
    let core = AdCore::from_filter_text(text).unwrap();
    let init = start.elapsed();
    let (mut tp, mut fp, mut tn, mut misses) = (0, 0, 0, 0);
    let mut reviews = 0;
    for case in cases {
        let decision = decide(&core, case);
        reviews += usize::from(matches!(decision, Decision::Review(_)));
        match (case.should_block, decision.blocks_without_fallback()) {
            (true, true) => tp += 1,
            (false, true) => fp += 1,
            (false, false) => tn += 1,
            (true, false) => misses += 1,
        }
    }
    let mut batches = Vec::with_capacity(101);
    for batch in 0..105 {
        let start = Instant::now();
        for _ in 0..50 {
            for case in cases {
                black_box(decide(black_box(&core), black_box(case)));
            }
        }
        if batch >= 4 {
            batches.push(start.elapsed().as_nanos() / (50 * cases.len()) as u128);
        }
    }
    batches.sort_unstable();
    println!(
        "{name}: rules={} init_us={} TP={tp} FP={fp} TN={tn} FN={misses} review={reviews} batch_mean_ns_p50={} batch_mean_ns_p95={}",
        core.rule_stats().accepted,
        init.as_micros(),
        batches[50],
        batches[95]
    );
}

fn main() {
    let cases = corpus();
    let mut larger = String::from(RULES);
    for i in 0..4096 {
        writeln!(larger, "||campaign-{i}.test^$third-party").unwrap();
    }
    measure("empty", "", &cases);
    measure("fixture", RULES, &cases);
    measure("fixture+4096", &larger, &cases);
    let delegated: Vec<_> = [
        (
            "shop.test",
            "ad.js",
            "delivery.test",
            ResourceKind::Script,
            true,
        ),
        (
            "shop.test",
            "assets/checkout.js",
            "delivery.test",
            ResourceKind::Script,
            false,
        ),
        (
            "shop.test",
            "keep.js",
            "delivery.test",
            ResourceKind::Script,
            false,
        ),
        (
            "shop.test",
            "cart.js",
            "static.test",
            ResourceKind::Script,
            false,
        ),
        (
            "accessible.test",
            "guide.js",
            "delivery.test",
            ResourceKind::Script,
            false,
        ),
        (
            "news.test",
            "report",
            "beacon.test",
            ResourceKind::Ping,
            true,
        ),
    ]
    .into_iter()
    .map(|(host, path, canonical, kind, should_block)| Case {
        source: Url::parse(&format!("https://{host}/home")).unwrap(),
        target: Url::parse(&format!("https://assets.{host}/{path}")).unwrap(),
        canonical: Some(canonical),
        kind,
        should_block,
    })
    .collect();
    let rules = format!("{RULES}@@||assets.shop.test/keep.js$script\n");
    measure("delegated-names", &rules, &delegated);
    // Synthetic endpoints exercise third-party and same-site requests.
    let mut local_cases = Vec::new();
    for (address, provider) in [
        (
            "https://exchange.example/ads/system/header-bidding.js",
            "https://publisher.exchange.example/",
        ),
        (
            "https://content.delivery.example/banner-loader.js",
            "https://www.delivery.example/",
        ),
    ] {
        for (source, suffix, kind, should_block) in [
            ("https://news.example/", "", ResourceKind::Script, true),
            ("https://news.example/", "?v=1", ResourceKind::Script, true),
            ("https://news.example/", ".map", ResourceKind::Script, false),
            (provider, "", ResourceKind::Script, false),
            (
                "https://news.example/",
                "",
                ResourceKind::TopLevelDocument,
                false,
            ),
        ] {
            local_cases.push(Case {
                source: Url::parse(source).unwrap(),
                target: Url::parse(&format!("{address}{suffix}")).unwrap(),
                canonical: None,
                kind,
                should_block,
            });
        }
    }
    measure(
        "example",
        include_str!("../filters/example.txt"),
        &local_cases,
    );
}
