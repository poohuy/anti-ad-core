use anti_ad_core::{AdCore, AllowReason, Decision, Load, ResourceKind, ReviewEvidence, RuleStats};
use url::Url;

const RULES: &str = r"
[Adblock Plus 2.0]
! local test fixtures
||blocked.invalid^$script,third-party
@@||blocked.invalid/keep.js$script,domain=shop.example
||blocked.invalid/priority.js$script,important
@@||blocked.invalid/priority.js$script
@@||ads.unknown.invalid^$image,domain=shop.example
||assets.invalid^$image,domain=shop.example
||host.invalid/asset|$image
||host.invalid/request?campaign=ad|$image
||rewrite.invalid^$removeparam=tracking
||redirect.invalid^$script,redirect=noopjs
||csp.invalid^$csp=script-src 'none'
shop.example##.ad
||other.invalid^$nonexistent-option
";

fn check(
    core: &AdCore,
    url: &str,
    initiator: Option<&str>,
    method: &str,
    kind: ResourceKind,
) -> Decision {
    let url = Url::parse(url).unwrap();
    let initiator = initiator.map(|url| Url::parse(url).unwrap());
    core.decide(Load {
        url: &url,
        initiator: initiator.as_ref(),
        document: initiator.as_ref(),
        method,
        kind,
    })
}

#[test]
fn example_snapshot_limits_request_and_cosmetic_rules_to_their_scopes() {
    let snapshot = include_str!("../filters/example.txt");
    let core = AdCore::from_filter_text(snapshot).unwrap();
    let stats = core.rule_stats();
    assert_eq!(
        (stats.accepted, stats.unsupported, stats.unparsed),
        (11, 0, 0)
    );
    let generic: Vec<_> = snapshot
        .lines()
        .filter_map(|l| l.strip_prefix("##"))
        .filter(|rule| *rule != "article:ad-disclosure")
        .collect();
    assert_eq!(generic.len(), 2);
    for (host, scoped) in [
        ("mail.example", "mail.example##"),
        ("notmail.example", "notmail.example##"),
        ("shop.example", "shop.example##"),
    ] {
        let mut selectors = generic.clone();
        selectors.extend(snapshot.lines().filter_map(|l| l.strip_prefix(scoped)));
        selectors.sort_unstable();
        assert_eq!(
            core.cosmetic_selectors(&Url::parse(&format!("https://{host}/")).unwrap()),
            Some(selectors.join(","))
        );
    }
    let invite = core
        .cosmetic_selectors(&Url::parse("https://shop.example/offers/").unwrap())
        .unwrap();
    assert!(invite.contains("body:not(.modal-open) div.AppPrompt.app-sheet"));
    let publisher = Some("https://news.example/article");
    for (script, provider) in [
        (
            "https://exchange.example/ads/system/header-bidding.js",
            "https://publisher.exchange.example/",
        ),
        (
            "https://content.delivery.example/banner-loader.js",
            "https://www.delivery.example/",
        ),
    ] {
        for suffix in ["", "?slot=7", "?v=2#part"] {
            let url = format!("{script}{suffix}");
            assert_eq!(
                check(&core, &url, publisher, "GET", ResourceKind::Script),
                Decision::Block
            );
        }
        for (source, method, kind) in [
            (Some(provider), "GET", ResourceKind::Script),
            (None, "GET", ResourceKind::Script),
            (publisher, "POST", ResourceKind::Script),
            (publisher, "GET", ResourceKind::Image),
            (publisher, "GET", ResourceKind::TopLevelDocument),
        ] {
            assert!(!check(&core, script, source, method, kind).blocks_without_fallback());
        }
        for suffix in [".map", "/guide", "-integration.js"] {
            let url = format!("{script}{suffix}");
            assert!(
                !check(&core, &url, publisher, "GET", ResourceKind::Script)
                    .blocks_without_fallback()
            );
        }
    }
    for url in [
        "https://exchange.example/ads/system/context.js",
        "https://exchange.example/ads/system/Header-Bidding.js",
        "https://shop.example/promos/loyalty.js",
        "https://guide.example/article?src=https://content.delivery.example/banner-loader.js",
    ] {
        assert!(
            !check(&core, url, publisher, "GET", ResourceKind::Script).blocks_without_fallback(),
            "{url}"
        );
    }
}

#[test]
fn terminal_dns_names_respect_both_url_exceptions_and_document_context() {
    let core = AdCore::from_filter_text("||paid.example.invalid^$script,third-party\n@@||assets.shop.example/keep.js$script\n@@||paid.example.invalid/allowed.js$script\n@@||shop.example/account$document").unwrap();
    let site = Url::parse("https://shop.example/news").unwrap();
    let account = Url::parse("https://shop.example/account").unwrap();
    let target = Url::parse("https://assets.shop.example/banner.js").unwrap();
    let original_exception = target.join("keep.js").unwrap();
    let alias_exception = target.join("allowed.js").unwrap();
    let load = Load {
        url: &target,
        initiator: Some(&site),
        document: Some(&site),
        method: "GET",
        kind: ResourceKind::Script,
    };
    let alias = "PAID.example.invalid.";
    assert!(!core.decide(load).blocks_without_fallback());
    assert!(core.blocks_canonical_host(load, alias));
    for exempt in [
        Load {
            url: &original_exception,
            ..load
        },
        Load {
            url: &alias_exception,
            ..load
        },
        Load {
            document: Some(&account),
            ..load
        },
        Load {
            document: None,
            ..load
        },
        Load {
            initiator: None,
            ..load
        },
        Load {
            kind: ResourceKind::TopLevelDocument,
            ..load
        },
        Load {
            method: "POST",
            ..load
        },
        Load {
            kind: ResourceKind::Image,
            ..load
        },
    ] {
        assert!(!core.blocks_canonical_host(exempt, alias));
    }
    for invalid in [
        "",
        "assets.shop.example.",
        "paid.example.invalid/path",
        "user@paid.example.invalid",
        "paid..example.invalid",
        "127.0.0.1",
        "-alias.invalid",
        "ad.invalid:443",
    ] {
        assert!(anti_ad_core::canonical_alias("assets.shop.example", invalid).is_none());
    }
}

#[test]
fn respects_rule_type_and_domain_scope() {
    let core = AdCore::from_filter_text(RULES).unwrap();
    let source = Some("https://shop.example/account");
    for (url, kind, expected) in [
        (
            "https://blocked.invalid/app.js",
            ResourceKind::Script,
            Decision::Block,
        ),
        (
            "https://blocked.invalid/app.js",
            ResourceKind::Image,
            Decision::Allow(AllowReason::NoEvidence),
        ),
        (
            "https://assets.invalid/item.png",
            ResourceKind::Image,
            Decision::Block,
        ),
        (
            "https://blocked.invalid/keep.js",
            ResourceKind::Script,
            Decision::Allow(AllowReason::FilterException),
        ),
        (
            "https://blocked.invalid/priority.js",
            ResourceKind::Script,
            Decision::Block,
        ),
        (
            "https://host.invalid/asset#fragment",
            ResourceKind::Image,
            Decision::Block,
        ),
        (
            "https://host.invalid/request?campaign=ad",
            ResourceKind::Image,
            Decision::Block,
        ),
    ] {
        assert_eq!(check(&core, url, source, "GET", kind), expected, "{url}");
    }
    assert_eq!(
        check(
            &core,
            "https://assets.invalid/item.png",
            Some("https://other.example"),
            "GET",
            ResourceKind::Image
        ),
        Decision::Allow(AllowReason::NoEvidence),
    );
}

#[test]
fn defers_third_party_hints_without_blocking() {
    let core = AdCore::from_filter_text(RULES).unwrap();
    let decision = check(
        &core,
        "https://ads.unknown.invalid/advertising/image.png",
        Some("https://news.example"),
        "GET",
        ResourceKind::Image,
    );
    assert_eq!(
        decision,
        Decision::Review(ReviewEvidence {
            kind: ResourceKind::Image,
            advertising_host_label: true,
            advertising_path_segment: true,
        })
    );
    assert!(!decision.blocks_without_fallback());
    assert_eq!(
        check(
            &core,
            "https://ads.unknown.invalid/image.png",
            Some("https://shop.example"),
            "GET",
            ResourceKind::Image
        ),
        Decision::Allow(AllowReason::FilterException),
    );
    for target in [
        "https://assets.example.com/ads/help",
        "https://assets.invalid/downloads/banner.png",
        "https://assets.invalid/help?q=ads",
    ] {
        assert_eq!(
            check(
                &core,
                target,
                Some("https://shop.example.com"),
                "GET",
                ResourceKind::Image
            ),
            Decision::Allow(AllowReason::NoEvidence),
        );
    }
}

#[test]
fn protects_navigation_mutations_and_unknown_context() {
    let core = AdCore::from_filter_text("||blocked.invalid^").unwrap();
    let source = Some("https://shop.example");
    let target = "https://blocked.invalid/checkout";
    assert_eq!(
        check(&core, target, source, "GET", ResourceKind::TopLevelDocument),
        Decision::Allow(AllowReason::TopLevelNavigation)
    );
    assert_eq!(
        check(&core, target, source, "POST", ResourceKind::Fetch),
        Decision::Allow(AllowReason::UnclassifiedMethod)
    );
    assert_eq!(
        check(&core, target, None, "GET", ResourceKind::Script),
        Decision::Allow(AllowReason::MissingInitiator)
    );
    assert_eq!(
        check(
            &core,
            "wss://blocked.invalid/",
            source,
            "GET",
            ResourceKind::Other
        ),
        Decision::Allow(AllowReason::UnsupportedScheme)
    );
    assert_eq!(
        check(&core, target, source, "HEAD", ResourceKind::Image),
        Decision::Block
    );
}

#[test]
fn keeps_local_names_and_ip_literals_without_dns() {
    let core = AdCore::from_filter_text("||localhost^\n||printer.local^\n||192.168.1.5^").unwrap();
    for target in [
        "http://localhost:8080/",
        "https://127.0.0.1/",
        "http://192.168.1.5/",
        "http://[fd00::1]/",
        "http://printer.local./",
        "http://www.localhost/",
        "http://router.home.arpa/",
        "http://home.arpa/",
        "http://intranet/",
    ] {
        assert_eq!(
            check(
                &core,
                target,
                Some("https://shop.example"),
                "GET",
                ResourceKind::Image
            ),
            Decision::Allow(AllowReason::LocalOrLiteralHost),
            "{target}",
        );
    }
}

#[test]
fn skips_unsupported_actions_instead_of_turning_them_into_blocks() {
    let core = AdCore::from_filter_text(RULES).unwrap();
    assert_eq!(
        core.rule_stats(),
        RuleStats {
            accepted: 8,
            unsupported: 4,
            unparsed: 1
        }
    );
    for target in [
        "https://rewrite.invalid/?tracking=x",
        "https://redirect.invalid/",
        "https://csp.invalid/",
    ] {
        assert_eq!(
            check(
                &core,
                target,
                Some("https://shop.example"),
                "GET",
                ResourceKind::Script
            ),
            Decision::Allow(AllowReason::NoEvidence),
        );
    }
}

#[test]
fn excessive_url_length_keeps_request() {
    let core = AdCore::from_filter_text("||blocked.invalid^").unwrap();
    assert_eq!(
        check(
            &core,
            &format!("https://blocked.invalid/{}", "a".repeat(16_384)),
            Some("https://shop.example"),
            "GET",
            ResourceKind::Image
        ),
        Decision::Allow(AllowReason::InputTooLong),
    );
}

#[test]
fn matches_request_fields_without_userinfo_or_ignored_initiator_data() {
    let core = AdCore::from_filter_text("marker-token$image\n||blocked.invalid^$image\n@@|https://shop.example:9443/checkout?q=1|$document").unwrap();
    let source = Url::parse(&format!("https://shop.example/path#{}", "x".repeat(18_000))).unwrap();
    let ordinary_page = Url::parse("https://shop.example/").unwrap();
    let exempt_page = Url::parse("https://user:pass@shop.example:9443/checkout?q=1#step").unwrap();
    for (target, document, expected) in [
        (
            "https://user:marker-token@assets.invalid/pixel",
            &ordinary_page,
            Decision::Allow(AllowReason::NoEvidence),
        ),
        (
            "https://marker-token@assets.invalid/pixel",
            &ordinary_page,
            Decision::Allow(AllowReason::NoEvidence),
        ),
        (
            "https://assets.invalid/pixel?q=marker-token",
            &ordinary_page,
            Decision::Block,
        ),
        (
            "https://blocked.invalid/image",
            &exempt_page,
            Decision::Allow(AllowReason::DocumentException),
        ),
    ] {
        let target = Url::parse(target).unwrap();
        assert_eq!(
            core.decide(Load {
                url: &target,
                initiator: Some(&source),
                document: Some(document),
                method: "GET",
                kind: ResourceKind::Image,
            }),
            expected
        );
    }
}

#[test]
fn engine_can_be_shared_by_browser_threads() {
    fn require_send_sync<T: Send + Sync>() {}
    require_send_sync::<AdCore>();
}

#[test]
fn rejects_snapshot_directives_instead_of_enabling_their_contents() {
    use anti_ad_core::RuleLoadError;
    for (rules, line) in [
        ("\u{feff}!#if false\n||blocked.invalid^\n!#endif", 1),
        (
            "! comment\n  !#include exceptions.txt\n||blocked.invalid^",
            2,
        ),
        ("||blocked.invalid^\n!#endif", 2),
    ] {
        assert_eq!(
            AdCore::from_filter_text(rules).err(),
            Some(RuleLoadError::UnsupportedDirective { line })
        );
    }
}

#[test]
fn rejects_invalid_or_unsupported_exceptions_atomically() {
    use anti_ad_core::RuleLoadError;
    let oversized = format!("@@{}", "x".repeat(4096));
    for exception in [
        "@@||blocked.invalid^$script,nonexistent-option",
        "@@||shop.example^$genericblock",
        "@@||blocked.invalid^$csp",
        "@@||shop.example^$document,domain=previous.example",
        "@@||shop.example^$document,method=post",
        "@@||shop.example^$document,script",
        "@@||shop.example^$document,third-party",
        oversized.as_str(),
    ] {
        let text = format!("||blocked.invalid^$script\n{exception}");
        assert_eq!(
            AdCore::from_filter_text(&text).err(),
            Some(RuleLoadError::UnsupportedException { line: 2 }),
            "{exception:.80}"
        );
    }
}

#[test]
fn document_exception_protects_subresources_only_on_matching_pages() {
    let rules = "||blocked.invalid^$script,important\n@@||shop.example/checkout|$document";
    let core = AdCore::from_filter_text(rules).unwrap();
    let target = Url::parse("https://blocked.invalid/a.js").unwrap();
    let initiator = Url::parse("https://payment.example/iframe").unwrap();
    for (document, expected) in [
        (
            Some("https://shop.example/checkout#step"),
            Decision::Allow(AllowReason::DocumentException),
        ),
        (Some("https://shop.example/catalog"), Decision::Block),
        (Some("https://elsewhere.example/checkout"), Decision::Block),
        (None, Decision::Allow(AllowReason::MissingDocument)),
    ] {
        let document = document.map(|url| Url::parse(url).unwrap());
        let decision = core.decide(Load {
            url: &target,
            initiator: Some(&initiator),
            document: document.as_ref(),
            method: "GET",
            kind: ResourceKind::Script,
        });
        assert_eq!(decision, expected);
    }
    let delegated = Url::parse("https://assets.example/a.js").unwrap();
    let worker_load = Load {
        url: &target,
        initiator: Some(&initiator),
        document: None,
        method: "GET",
        kind: ResourceKind::Script,
    };
    assert!(core.blocks_without_document(worker_load, None));
    assert!(core.blocks_without_document(
        Load {
            url: &delegated,
            ..worker_load
        },
        Some("blocked.invalid")
    ));
    assert!(!core.blocks_without_document(
        Load {
            initiator: None,
            ..worker_load
        },
        None
    ));
}

#[test]
fn badfilter_cancels_a_document_exception() {
    let core = AdCore::from_filter_text(
        "||blocked.invalid^$script\n@@||shop.example^$document\n@@||shop.example^$document,badfilter",
    ).unwrap();
    assert_eq!(
        check(
            &core,
            "https://blocked.invalid/a.js",
            Some("https://shop.example"),
            "GET",
            ResourceKind::Script
        ),
        Decision::Block,
    );
}

#[test]
fn resource_exception_does_not_become_document_exception() {
    let core = AdCore::from_filter_text("||blocked.invalid^$script\n@@||shop.example^").unwrap();
    assert_eq!(
        check(
            &core,
            "https://blocked.invalid/a.js",
            Some("https://shop.example"),
            "GET",
            ResourceKind::Script
        ),
        Decision::Block,
    );
}

#[test]
fn rejects_empty_exceptions_and_document_option_values() {
    use anti_ad_core::RuleLoadError;
    for exception in [
        "@@",
        "@@||",
        "@@|",
        "@@$script",
        "@@||shop.example^$document=unexpected",
        "@@||shop.example^$doc=",
    ] {
        let text = format!("||blocked.invalid^$script\n{exception}");
        assert_eq!(
            AdCore::from_filter_text(&text).err(),
            Some(RuleLoadError::UnsupportedException { line: 2 }),
            "{exception}"
        );
    }
}

#[test]
fn rejects_embedded_bom_and_accepts_single_file_bom() {
    use anti_ad_core::RuleLoadError;
    let text = "! comment\n  \u{feff}!#if false\n||blocked.invalid^$script";
    assert_eq!(
        AdCore::from_filter_text(text).err(),
        Some(RuleLoadError::UnexpectedBom { line: 2 })
    );
    assert!(AdCore::from_filter_text("\u{feff}! comment\n||blocked.invalid^").is_ok());
}

#[test]
fn inactive_document_exceptions_do_not_require_a_document_url() {
    let target = Url::parse("https://blocked.invalid/a.js").unwrap();
    let initiator = Url::parse("https://shop.example/").unwrap();
    let cancelled = "@@||shop.example^$doc,badfilter";
    for exceptions in [
        cancelled.to_owned(),
        format!("@@||shop.example^$document\n{cancelled}"),
        format!("{cancelled}\n@@||shop.example^$document"),
    ] {
        let core =
            AdCore::from_filter_text(&format!("||blocked.invalid^$script\n{exceptions}")).unwrap();
        assert_eq!(
            core.decide(Load {
                url: &target,
                initiator: Some(&initiator),
                document: None,
                method: "GET",
                kind: ResourceKind::Script,
            }),
            Decision::Block
        );
    }
}

#[test]
fn rejects_regex_exceptions_the_engine_cannot_compile() {
    use anti_ad_core::RuleLoadError;
    for bad in [
        "@@//$script",
        "@@/[/$script",
        "@@/blocked\\.invalid(?=/)/$script",
    ] {
        let list = format!("||blocked.invalid^$script\n{bad}");
        assert_eq!(
            AdCore::from_filter_text(&list).err(),
            Some(RuleLoadError::UnsupportedException { line: 2 }),
        );
    }
    let valid = r"||blocked.invalid^$script
@@/blocked\.invalid\/help\.js/$script";
    let core = AdCore::from_filter_text(valid).unwrap();
    assert_eq!(
        check(
            &core,
            "https://blocked.invalid/help.js",
            Some("https://shop.example"),
            "GET",
            ResourceKind::Script,
        ),
        Decision::Allow(AllowReason::FilterException),
    );
}

#[test]
fn rejects_values_on_boolean_options_and_invalid_method_values() {
    use anti_ad_core::RuleLoadError;
    for option in [
        "script=foo",
        "~image=foo",
        "script=",
        "method=get|bogus",
        "domain=",
    ] {
        assert_eq!(
            AdCore::from_filter_text(&format!("@@||blocked.invalid^${option}")).err(),
            Some(RuleLoadError::UnsupportedException { line: 1 }),
            "{option}",
        );
    }
    assert!(
        AdCore::from_filter_text("@@||blocked.invalid^$script,method=GET|HEAD,domain=shop.example")
            .is_ok()
    );
}

#[test]
fn rejects_invisible_prefixes_on_directives_and_exceptions() {
    use anti_ad_core::RuleLoadError;
    for line in [
        "\u{200b}!#if false",
        "\0!#if false",
        "\u{2060}\u{200b} !#include allow.txt",
        "\u{202e}@@||blocked.invalid^$script",
    ] {
        let list = format!("! ordinary comment\n{line}\n||blocked.invalid^$script");
        assert_eq!(
            AdCore::from_filter_text(&list).err(),
            Some(RuleLoadError::InvisibleRulePrefix { line: 2 }),
        );
    }
}

#[test]
fn rejects_exception_scopes_the_matcher_would_drop_or_misread() {
    use anti_ad_core::RuleLoadError;
    for scope in [
        r"domain=~/shop\.example/|~other.example",
        r"from=~/shop\.example/|~other.example",
        r"to=~/shop\.example/|~other.example",
        "~domain=shop.example",
        "~from=shop.example",
        "domain=shop.example|",
        "domain",
        "domain=shop.example,from=other.example",
        "domain=SHOP.example",
        "to=blocked.invalid|com",
    ] {
        let rules = format!("||blocked.invalid^$script\n@@||blocked.invalid^$script,{scope}");
        assert_eq!(
            AdCore::from_filter_text(&rules).err(),
            Some(RuleLoadError::UnsupportedException { line: 2 }),
            "{scope}",
        );
    }
}

#[test]
fn invalid_blocking_scope_is_skipped_and_literal_exclusion_is_honored() {
    let core = AdCore::from_filter_text(
        r"||blocked.invalid^$script,domain=~/shop\.example/|~other.example",
    )
    .unwrap();
    assert_eq!(core.rule_stats().unparsed, 1);
    let core = AdCore::from_filter_text(
        "||blocked.invalid^$script\n@@||blocked.invalid^$script,domain=~shop.example|~other.example",
    ).unwrap();
    for (source, expected) in [
        ("https://shop.example/", Decision::Block),
        (
            "https://elsewhere.example/",
            Decision::Allow(AllowReason::FilterException),
        ),
    ] {
        assert_eq!(
            check(
                &core,
                "https://blocked.invalid/app.js",
                Some(source),
                "GET",
                ResourceKind::Script
            ),
            expected
        );
    }
}

#[test]
fn websocket_rules_match_socket_urls_and_preserve_exceptions() {
    let core = AdCore::from_filter_text(
        "|wss://socket.invalid/ads$websocket\n@@|wss://socket.invalid/ads/keep|$websocket",
    )
    .unwrap();
    let doc = Some("https://shop.example/");
    assert_eq!(
        check(
            &core,
            "wss://socket.invalid/ads/feed",
            doc,
            "GET",
            ResourceKind::WebSocket
        ),
        Decision::Block
    );
    assert_eq!(
        check(
            &core,
            "wss://socket.invalid/ads/keep",
            doc,
            "GET",
            ResourceKind::WebSocket
        ),
        Decision::Allow(AllowReason::FilterException)
    );
    assert!(
        !check(
            &core,
            "ws://socket.invalid/ads/feed",
            doc,
            "GET",
            ResourceKind::WebSocket
        )
        .blocks_without_fallback()
    );
    assert!(
        !check(
            &core,
            "https://socket.invalid/ads/feed",
            doc,
            "GET",
            ResourceKind::Fetch
        )
        .blocks_without_fallback()
    );
}

#[test]
fn document_cosmetic_scope_exceptions_and_safe_selectors() {
    let rules = "shop.example##div.app-invite.open\nshop.example##form.safe-banner\ncheckout.shop.example#@#div.app-invite.open\n#@#form.safe-banner\n@@||shop.example/allowed$document\nshop.example##div.x{color:red}\n";
    let filters = AdCore::from_filter_text(rules).unwrap();
    for (url, expected) in [
        ("https://shop.example/feed", Some("div.app-invite.open")),
        ("https://m.shop.example/feed", Some("div.app-invite.open")),
        ("https://checkout.shop.example/feed", None),
        ("https://shop.example/allowed", None),
        ("https://notshop.example/feed", None),
    ] {
        assert_eq!(
            filters
                .cosmetic_selectors(&Url::parse(url).unwrap())
                .as_deref(),
            expected
        );
    }
    let complex = AdCore::from_filter_text(&format!("{rules}shop.example#@#div:has(a)")).unwrap();
    assert!(
        complex
            .cosmetic_selectors(&Url::parse("https://shop.example/feed").unwrap())
            .is_none()
    );
}

#[test]
fn cosmetic_selector_budget_and_protected_hosts() {
    let site = Url::parse("https://shop.example/").unwrap();
    let mut snapshot = String::from("shop.example##div.app\nshop.local##div.app\n");
    let small = AdCore::from_filter_text(&snapshot).unwrap();
    for other in [
        "file:///shop.example",
        "http://127.0.0.1",
        "http://shop.local",
    ] {
        assert!(
            small
                .cosmetic_selectors(&Url::parse(other).unwrap())
                .is_none()
        );
    }
    for i in 0..1600 {
        use std::fmt::Write;
        writeln!(&mut snapshot, "shop.example##div.sponsored{i}").unwrap();
    }
    assert!(
        AdCore::from_filter_text(&snapshot)
            .unwrap()
            .cosmetic_selectors(&site)
            .is_none()
    );
    let long = format!("{}.shop.example", "a".repeat(64));
    if let Ok(url) = Url::parse(&format!("https://{long}/")) {
        assert!(small.cosmetic_selectors(&url).is_none());
    }
}

#[test]
fn explicit_ad_rules_respect_document_and_selector_exceptions() {
    let semantic =
        r#":is(article,aside,div,section)[itemscope][itemtype~="https://schema.org/WPAdBlock"]"#;
    let snapshot = format!(
        "##{semantic}\ncheckout.shop.example#@#{semantic}\n@@||news.example/feed$document\n##div.featured\n##{semantic},form\n"
    );
    let core = AdCore::from_filter_text(&snapshot).unwrap();
    assert_eq!(core.rule_stats().unsupported, 2);
    for (url, applies) in [
        ("https://new.example/catalog", true),
        ("https://shop.example/catalog", true),
        ("https://m.checkout.shop.example/", false),
        ("https://news.example/feed", false),
        ("https://news.example/other", true),
        ("http://shop.local/", false),
        ("https://home.arpa/", false),
        ("http://127.0.0.1/", false),
        ("file:///catalog", false),
    ] {
        assert_eq!(
            core.cosmetic_selectors(&Url::parse(url).unwrap())
                .as_deref(),
            applies.then_some(semantic),
            "{url}",
        );
    }
    for exception in [format!("#@#{semantic}"), "shop.example#@#div:has(*)".into()] {
        let disabled = AdCore::from_filter_text(&format!("{snapshot}{exception}")).unwrap();
        assert!(
            disabled
                .cosmetic_selectors(&Url::parse("https://shop.example/").unwrap())
                .is_none()
        );
    }
}

#[test]
fn disclosed_card_matching_is_separate_from_the_stylesheet_and_respects_opt_outs() {
    let site = Url::parse("https://shop.example/catalog").unwrap();
    let rules = "##article:ad-disclosure\n";
    let core = AdCore::from_filter_text(rules).unwrap();
    let decision = core.document_cosmetics(&site).unwrap();
    assert!(decision.hide_disclosed_cards);
    assert!(decision.selectors.is_none());
    for disable in [
        "shop.example#@#article:ad-disclosure",
        "#@#article:ad-disclosure",
        "@@||shop.example/catalog$document",
        "shop.example#@#div:has(*)",
    ] {
        let core = AdCore::from_filter_text(&format!("{rules}{disable}")).unwrap();
        assert!(core.document_cosmetics(&site).is_none(), "{disable}");
    }
    for location in [
        "http://[::1]/",
        "https://server.local/",
        "file:///index.html",
    ] {
        assert!(
            core.document_cosmetics(&Url::parse(location).unwrap())
                .is_none()
        );
    }
    let plain = AdCore::from_filter_text("shop.example##div.app").unwrap();
    assert!(
        !plain
            .document_cosmetics(&site)
            .unwrap()
            .hide_disclosed_cards
    );
}

#[test]
fn scoped_cosmetics_never_accept_selector_lists_or_style_declarations() {
    let rules = [
        "shop.example##body:not(.locked) div.banner",
        "shop.example##div.banner a.install",
        "shop.example##body:not(.locked,*) div.banner",
        "shop.example##div.banner a.install,button.buy",
        "shop.example##div.banner a.install{color:red}",
        "shop.example##div.banner form.cart button.buy",
        r#"shop.example##div.banner a.install[href^="https://example.org/?app="]"#,
        r#"shop.example##div.banner a.install[href^="https://example.org.evil.invalid/@else/?app="]"#,
        r#"shop.example##div.banner a.install[href^="https://else@example.org/?app="]"#,
        r#"shop.example##div.banner a.install[href^="https://example.org/?x=foo"],body[bad="]"#,
        "shop.example##div.banner a[href]",
        "shop.example##html:not(.locked) div.banner",
    ];
    let core = AdCore::from_filter_text(&rules.join("\n")).unwrap();
    assert_eq!(core.rule_stats().accepted, 3);
    assert_eq!(core.rule_stats().unsupported, 9);
    assert_eq!(
        core.cosmetic_selectors(&Url::parse("https://shop.example/").unwrap())
            .as_deref(),
        Some(
            r#"body:not(.locked) div.banner,div.banner a.install,div.banner a.install[href^="https://example.org/?app="]"#
        )
    );
}
