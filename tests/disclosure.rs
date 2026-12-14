use anti_ad_core::{AdCore, DisclosureBadge, Url};

fn badge<'a>(label: Option<&'a str>, text: &'a [Option<&'a str>]) -> DisclosureBadge<'a> {
    DisclosureBadge {
        html_local_name: "span",
        data_role: Some("disclosure"),
        aria_label: label,
        child_text: text,
    }
}

#[test]
fn document_policy_and_markup_determine_whether_a_card_is_hidden() {
    let url = Url::parse("https://shop.example/").unwrap();
    let rules = AdCore::from_filter_text("shop.example##article:ad-disclosure").unwrap();
    let policy = rules.document_cosmetics(&url).unwrap();
    let article = Some("article");
    let matches = |e| policy.hides_disclosed_card(article, [Some(e)]);

    assert!(matches(badge(Some(" Advertisement "), &[None])));
    assert!(matches(badge(None, &[Some("Adver"), Some("TISEMENT")])));
    assert!(!matches(badge(
        Some("Store offer"),
        &[Some("Advertisement")]
    )));
    assert!(!matches(badge(Some(""), &[Some("Advertisement")])));
    assert!(!matches(badge(None, &[None, Some("Advertisement")])));
    assert!(!matches(DisclosureBadge {
        data_role: None,
        ..badge(Some("Advertisement"), &[])
    }));
    assert!(!matches(DisclosureBadge {
        html_local_name: "a",
        ..badge(Some("Advertisement"), &[])
    }));
    for tag in [None, Some("section")] {
        assert!(!policy.hides_disclosed_card(tag, [Some(badge(Some("Advertisement"), &[]))]));
    }

    let other_policy = AdCore::from_filter_text("shop.example##div.slot").unwrap();
    assert!(
        !other_policy
            .document_cosmetics(&url)
            .unwrap()
            .hides_disclosed_card(article, [Some(badge(Some("Advertisement"), &[]))])
    );
}

#[test]
fn disclosure_limits_count_all_nodes_and_utf8_bytes() {
    let rules = AdCore::from_filter_text("##article:ad-disclosure").unwrap();
    let url = Url::parse("https://shop.example/").unwrap();
    let policy = rules.document_cosmetics(&url).unwrap();
    let article = Some("article");
    let after = |skip| {
        std::iter::repeat_with(|| None)
            .take(skip)
            .chain([Some(badge(Some("Advertisement"), &[]))])
    };
    assert!(policy.hides_disclosed_card(article, after(63)));
    assert!(!policy.hides_disclosed_card(article, after(64)));

    let mut text = vec![Some(""); 7];
    text.push(Some("Advertisement"));
    assert!(policy.hides_disclosed_card(article, [Some(badge(None, &text))]));
    text.push(Some(""));
    assert!(!policy.hides_disclosed_card(article, [Some(badge(None, &text))]));

    let label = format!("{}Advertisement", "\u{2002}".repeat(17));
    assert!(policy.hides_disclosed_card(article, [Some(badge(Some(&label), &[]))]));
    let oversized = format!(" {label}");
    assert!(!policy.hides_disclosed_card(article, [Some(badge(None, &[Some(&oversized)]))]));
}

#[test]
fn disclosure_labels_belong_to_their_snapshot_and_respect_document_scope() {
    let page = Url::parse("https://shop.example/").unwrap();
    let article = Some("article");
    let rule = "shop.example##article:ad-disclosure";
    let matches = |text: &str, label| {
        AdCore::from_filter_text(text)
            .unwrap()
            .document_cosmetics(&page)
            .unwrap()
            .hides_disclosed_card(article, [Some(badge(Some(label), &[]))])
    };
    let snapshot = format!("! Disclosure-Label: Paid placement\n{rule}");
    assert!(matches(&snapshot, "  Paid placement  "));
    assert!(matches(&snapshot, "ADVERTISEMENT"));
    assert!(!matches(rule, "Paid placement"));
    assert!(!matches(&snapshot, "paid placement"));
    let other = Url::parse("https://other.example/").unwrap();
    assert!(
        AdCore::from_filter_text(&snapshot)
            .unwrap()
            .document_cosmetics(&other)
            .is_none()
    );
    let opted_out = format!("{snapshot}\nshop.example#@#article:ad-disclosure");
    assert!(
        AdCore::from_filter_text(&opted_out)
            .unwrap()
            .document_cosmetics(&page)
            .is_none()
    );
}

#[test]
fn invalid_or_excessive_snapshot_labels_are_rejected() {
    use anti_ad_core::RuleLoadError;
    let label = "é".repeat(32);
    let metadata = format!("! Disclosure-Label: {label}\n");
    assert!(AdCore::from_filter_text(&metadata.repeat(33)).is_ok());
    for value in ["", "in\x01valid", &format!("{label}x")] {
        assert!(matches!(
            AdCore::from_filter_text(&format!("! Disclosure-Label: {value}")),
            Err(RuleLoadError::UnsupportedDirective { line: 1 })
        ));
    }
    let mut labels = String::new();
    for i in 0..32 {
        labels.push_str(&format!("! Disclosure-Label: Label {i}\n"));
    }
    assert!(AdCore::from_filter_text(&labels).is_ok());
    labels.push_str("! Disclosure-Label: Another label");
    assert!(matches!(
        AdCore::from_filter_text(&labels),
        Err(RuleLoadError::TooManyRules)
    ));
}
