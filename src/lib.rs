//! Local request classification. The browser owns enforcement and initiator attribution.
#![doc = include_str!("../README.md")]

mod disclosure;
pub use disclosure::DisclosureBadge;

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::path::Path;
use std::sync::{Arc, LazyLock};

use adblock::Engine;
use adblock::filters::network::{FilterPart, NetworkFilter, NetworkFilterMask as Mask};
use adblock::lists::{FilterSet, ParseOptions, ParsedLine, RuleTypes, parse_filter};
use adblock::request::Request;
pub use url::Url;
use url::{Host, Position};

/// Maximum size of a local rules snapshot, in bytes.
pub const MAX_LIST_BYTES: usize = 16 * 1024 * 1024;
pub const PROFILE_FILTER_FILE: &str = "ad-filters.txt";
const MAX_RULES: usize = 250_000;
const MAX_RULE_BYTES: usize = 4096;
const MAX_URL_BYTES: usize = 16_384;

/// Reads one open regular file, including a size check on the bytes actually read.
pub fn read_filter_file(path: &Path) -> io::Result<String> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_LIST_BYTES as u64 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut snapshot = String::new();
    file.take(MAX_LIST_BYTES as u64 + 1)
        .read_to_string(&mut snapshot)?;
    if snapshot.len() > MAX_LIST_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(snapshot)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceKind {
    TopLevelDocument,
    Frame,
    Script,
    Stylesheet,
    Image,
    Font,
    Media,
    Object,
    Fetch,
    Ping,
    WebSocket,
    Other,
}

impl ResourceKind {
    fn filter_type(self) -> &'static str {
        match self {
            Self::TopLevelDocument => "document",
            Self::Frame => "subdocument",
            Self::Script => "script",
            Self::Stylesheet => "stylesheet",
            Self::Image => "image",
            Self::Font => "font",
            Self::Media => "media",
            Self::Object => "object",
            Self::Fetch => "xmlhttprequest",
            Self::Ping => "ping",
            Self::WebSocket => "websocket",
            Self::Other => "other",
        }
    }
}

#[derive(Clone, Copy)]
pub struct Load<'a> {
    pub url: &'a Url,
    /// Browser-attributed initiating document or worker. A Referer header alone is insufficient.
    pub initiator: Option<&'a Url>,
    /// Browser-attributed document URL used for page-wide exceptions.
    pub document: Option<&'a Url>,
    pub method: &'a str,
    pub kind: ResourceKind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AllowReason {
    TopLevelNavigation,
    UnsupportedScheme,
    UnclassifiedMethod,
    LocalOrLiteralHost,
    MissingInitiator,
    MissingDocument,
    DocumentException,
    InputTooLong,
    UnclassifiableUrl,
    FilterException,
    NoEvidence,
}

/// Coarse evidence suitable for a fallback. Contains no URL, headers, cookies or form data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReviewEvidence {
    pub kind: ResourceKind,
    pub advertising_host_label: bool,
    pub advertising_path_segment: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Allow(AllowReason),
    Block,
    Review(ReviewEvidence),
}

impl Decision {
    /// Only deterministic blocks are enforced when a fallback is unavailable.
    pub fn blocks_without_fallback(self) -> bool {
        matches!(self, Self::Block)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RuleStats {
    pub accepted: usize,
    pub unsupported: usize,
    pub unparsed: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuleLoadError {
    ListTooLarge,
    TooManyRules,
    UnsupportedDirective { line: usize },
    UnexpectedBom { line: usize },
    InvisibleRulePrefix { line: usize },
    UnsupportedException { line: usize },
}

pub struct AdCore {
    engine: Engine,
    document_exceptions: Option<Engine>,
    cosmetic: CosmeticRules,
    stats: RuleStats,
}

/// Cosmetic decisions for the final document, after all exceptions and limits.
pub struct DocumentCosmetics {
    pub selectors: Option<String>,
    pub hide_disclosed_cards: bool,
    disclosure_labels: Arc<[String]>,
}

const DISCLOSED_CARD: &str = "article:ad-disclosure";

/// Local hiding rules with a limited selector grammar and no CSS values.
#[derive(Default)]
struct CosmeticRules {
    hide: HashMap<String, BTreeSet<String>>,
    except: HashMap<String, BTreeSet<String>>,
    disabled: bool,
    disclosure_labels: Arc<[String]>,
}

fn valid_cosmetic_class(class: &str) -> bool {
    class
        .as_bytes()
        .first()
        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        && class
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

fn valid_cosmetic_compound(selector: &str) -> bool {
    // An app link can be specific to one HTTPS host and one query key.
    // Validate the literals before passing the selector to the CSS parser.
    let selector = if let Some((compound, attribute)) = selector.split_once("[href^=\"https://") {
        let Some((authority, key)) = attribute
            .strip_suffix("=\"]")
            .and_then(|s| s.split_once('?'))
        else {
            return false;
        };
        let domain = authority.strip_suffix('/').unwrap_or(authority);
        if !compound.starts_with("a.")
            || !valid_cosmetic_domain(domain)
            || !valid_cosmetic_class(key)
        {
            return false;
        }
        compound
    } else {
        selector
    };
    let mut parts = selector.split('.');
    let tag = parts.next().unwrap_or_default();
    !tag.is_empty()
        && tag.bytes().all(|c| c.is_ascii_lowercase())
        && parts.clone().next().is_some()
        && parts.all(valid_cosmetic_class)
}

fn valid_cosmetic_domain(domain: &str) -> bool {
    domain.len() <= 253
        && domain.contains('.')
        && domain.split('.').all(|label| label.len() <= 63)
        && !domain.contains(['~', '|'])
        && valid_domain_scope(domain)
}

/// Only explicit publisher disclosures may apply on a previously unseen site.
/// Keep this list independent of arbitrary CSS supplied by local snapshots.
fn explicit_ad_selector(selector: &str) -> bool {
    matches!(
        selector,
        r#":is(article,aside,div,section)[itemscope][itemtype~="https://schema.org/WPAdBlock"]"#
            | r#":is(article,aside,div,section)[itemscope][itemtype~="http://schema.org/WPAdBlock"]"#
            | DISCLOSED_CARD
    )
}

impl CosmeticRules {
    fn parse(&mut self, line: &str) -> Option<bool> {
        let exception = line.contains("#@#");
        let (domain, selector) = line.split_once(if exception { "#@#" } else { "##" })?;
        let explicit_ad = explicit_ad_selector(selector);
        let valid_domain =
            ((exception || explicit_ad) && domain.is_empty()) || valid_cosmetic_domain(domain);
        let valid_selector = explicit_ad
            || match selector.split_once(' ') {
                None => valid_cosmetic_compound(selector),
                Some((scope, target)) => {
                    let unlocked_body = scope
                        .strip_prefix("body:not(.")
                        .and_then(|s| s.strip_suffix(')'))
                        .is_some_and(valid_cosmetic_class);
                    (unlocked_body || valid_cosmetic_compound(scope))
                        && valid_cosmetic_compound(target)
                }
            };
        if !valid_domain || !valid_selector {
            self.disabled |= exception;
            return Some(false);
        }
        let rules = if exception {
            &mut self.except
        } else {
            &mut self.hide
        };
        rules
            .entry(domain.to_owned())
            .or_default()
            .insert(selector.to_owned());
        Some(true)
    }

    fn select(&self, host: &str) -> Option<DocumentCosmetics> {
        if self.disabled || self.hide.is_empty() {
            return None;
        }
        let mut domain = host.trim_end_matches('.');
        if domain.len() > 253
            || domain
                .split('.')
                .any(|label| label.is_empty() || label.len() > 63)
        {
            return None;
        }
        let mut domains = Vec::new();
        while let Some((_, parent)) = domain.split_once('.') {
            domains.push(domain);
            domain = parent;
        }
        domains.push("");
        let mut selected = BTreeSet::new();
        let mut bytes = 0usize;
        for selector in domains.iter().filter_map(|d| self.hide.get(*d)).flatten() {
            if domains.iter().copied().any(|scope| {
                self.except
                    .get(scope)
                    .is_some_and(|rules| rules.contains(selector))
            }) {
                continue;
            }
            if selected.insert(selector.as_str()) {
                bytes += selector.len() + 1;
                if bytes > 16_384 {
                    return None;
                }
            }
        }
        if selected.is_empty() {
            return None;
        }
        let hide_disclosed_cards = selected.remove(DISCLOSED_CARD);
        let selectors =
            (!selected.is_empty()).then(|| selected.into_iter().collect::<Vec<_>>().join(","));
        Some(DocumentCosmetics {
            selectors,
            hide_disclosed_cards,
            disclosure_labels: Arc::clone(&self.disclosure_labels),
        })
    }
}

impl AdCore {
    /// Loads a local, preprocessed snapshot in the supported subset of ABP syntax.
    /// A directive or an unsupported exception rejects the entire snapshot.
    pub fn from_filter_text(text: &str) -> Result<Self, RuleLoadError> {
        if text.len() > MAX_LIST_BYTES {
            return Err(RuleLoadError::ListTooLarge);
        }
        let options = ParseOptions {
            rule_types: RuleTypes::NetworkOnly,
            ..ParseOptions::default()
        };
        let mut rules = String::new();
        let mut document_rules = String::new();
        let mut document_ids = HashSet::new();
        let mut disabled_document_ids = HashSet::new();
        let mut stats = RuleStats::default();
        let mut cosmetic = CosmeticRules::default();
        let mut disclosure_labels = BTreeSet::new();
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        for (index, raw) in text.lines().enumerate() {
            let line = raw.trim();
            let line_number = index + 1;
            if line.starts_with('\u{feff}') {
                return Err(RuleLoadError::UnexpectedBom { line: line_number });
            }
            if line.starts_with("!#") {
                return Err(RuleLoadError::UnsupportedDirective { line: line_number });
            }
            if line.starts_with(|c: char| !c.is_ascii() || c.is_ascii_control())
                && hidden_rule_prefix(line)
            {
                return Err(RuleLoadError::InvisibleRulePrefix { line: line_number });
            }
            if let Some(label) = line.strip_prefix("! Disclosure-Label:") {
                let label = label.trim();
                if label.is_empty() || label.len() > 64 || label.chars().any(char::is_control) {
                    return Err(RuleLoadError::UnsupportedDirective { line: line_number });
                }
                disclosure_labels.insert(label.to_owned());
                if disclosure_labels.len() > 32 {
                    return Err(RuleLoadError::TooManyRules);
                }
                continue;
            }
            if line.is_empty() || line.starts_with('!') || line.starts_with("[Adblock") {
                continue;
            }
            if stats.accepted + stats.unsupported + stats.unparsed >= MAX_RULES {
                return Err(RuleLoadError::TooManyRules);
            }
            let is_exception = line.starts_with("@@");
            if line.len() > MAX_RULE_BYTES {
                if is_exception {
                    return Err(RuleLoadError::UnsupportedException { line: line_number });
                }
                cosmetic.disabled |= line.contains("#@#");
                stats.unparsed += 1;
                continue;
            }
            if !line.starts_with(['|', '@', '/'])
                && let Some(accepted) = cosmetic.parse(line)
            {
                if accepted {
                    stats.accepted += 1;
                } else {
                    stats.unsupported += 1;
                }
                continue;
            }
            let options_text = line.rsplit_once('$').map_or("", |(_, options)| options);
            if !valid_domain_options(options_text) {
                if is_exception {
                    return Err(RuleLoadError::UnsupportedException { line: line_number });
                }
                stats.unparsed += 1;
                continue;
            }
            let mut document_exception = false;
            if is_exception {
                for option in options_text.split(',') {
                    let (name, value) = split_option(option);
                    let name = name.trim_start_matches('~');
                    if matches!(name, "all" | "tag")
                        || value.is_some_and(|value| !valid_exception_option_value(name, value))
                    {
                        return Err(RuleLoadError::UnsupportedException { line: line_number });
                    }
                    cosmetic.disabled |= matches!(
                        name,
                        "elemhide" | "ehide" | "generichide" | "ghide" | "specifichide" | "shide"
                    );
                    document_exception |= matches!(name, "document" | "doc");
                }
            }
            match parse_filter(line, false, options) {
                Ok(ParsedLine::Network(rule))
                    if !rule.is_csp()
                        && !rule.is_generic_hide()
                        && !rule.is_redirect()
                        && !rule.is_removeparam()
                        && rule.modifier_option.is_none() =>
                {
                    // A hostname-anchored rule may have an empty path pattern. An
                    // exception with neither a hostname nor a pattern is ambiguous.
                    if is_exception
                        && ((rule.hostname.as_deref().is_none_or(str::is_empty)
                            && matches!(&rule.filter, FilterPart::Empty))
                            || !exception_regex_compiles(&rule))
                    {
                        return Err(RuleLoadError::UnsupportedException { line: line_number });
                    }
                    if document_exception {
                        // This API has a document URL, but not its original navigation
                        // initiator. Reject exceptions whose meaning depends on that context.
                        if !rule.mask.contains(Mask::FROM_DOCUMENT)
                            || rule.mask.intersects(Mask::FROM_NETWORK_TYPES)
                            || !rule.mask.contains(Mask::FIRST_PARTY | Mask::THIRD_PARTY)
                            || rule.mask.intersects(Mask::FROM_ANY_METHODS)
                            || rule.opt_domains.is_some()
                            || rule.opt_not_domains.is_some()
                        {
                            return Err(RuleLoadError::UnsupportedException { line: line_number });
                        }
                        if rule.is_badfilter() {
                            disabled_document_ids.insert(rule.get_id());
                        } else {
                            document_ids.insert(rule.get_id());
                        }
                        document_rules.push_str(line);
                        document_rules.push('\n');
                    } else {
                        rules.push_str(line);
                        rules.push('\n');
                    }
                    stats.accepted += 1;
                }
                _ if is_exception => {
                    return Err(RuleLoadError::UnsupportedException { line: line_number });
                }
                Ok(_) | Err(adblock::lists::FilterParseError::Unsupported) => {
                    stats.unsupported += 1;
                }
                Err(_) => stats.unparsed += 1,
            }
        }
        cosmetic.disclosure_labels = disclosure_labels.into_iter().collect();
        Ok(Self {
            engine: build_engine(rules, options),
            document_exceptions: (!document_ids.is_subset(&disabled_document_ids))
                .then(|| build_engine(document_rules, options)),
            stats,
            cosmetic,
        })
    }

    fn document_exception_reason(&self, document: Option<&Url>) -> Option<AllowReason> {
        let engine = self.document_exceptions.as_ref()?;
        let Some(document) = document.filter(|url| is_http(url)) else {
            return Some(AllowReason::MissingDocument);
        };
        let Some(url) = filter_url(document, Position::AfterQuery) else {
            return Some(AllowReason::InputTooLong);
        };
        let Ok(request) = Request::new(&url, &url, "document", "GET") else {
            return Some(AllowReason::UnclassifiableUrl);
        };
        engine
            .check_network_request_subset(&request, false, true)
            .exception
            .is_some()
            .then_some(AllowReason::DocumentException)
    }

    /// The selector list for a final document URL in this profile's snapshot.
    pub fn cosmetic_selectors(&self, document: &Url) -> Option<String> {
        self.document_cosmetics(document)?.selectors
    }

    pub fn document_cosmetics(&self, document: &Url) -> Option<DocumentCosmetics> {
        if !is_http(document)
            || protected_host(document)
            || self.cosmetic.hide.is_empty()
            || self.document_exception_reason(Some(document)).is_some()
        {
            return None;
        }
        self.cosmetic.select(document.host_str()?)
    }

    pub fn rule_stats(&self) -> RuleStats {
        self.stats
    }

    pub fn decide(&self, load: Load<'_>) -> Decision {
        self.decide_inner(load, false, true)
    }

    /// A known worker has an initiator but no page whose document exceptions can apply.
    pub fn blocks_without_document(&self, load: Load<'_>, canonical: Option<&str>) -> bool {
        match canonical {
            Some(name) => self.blocks_canonical_host_inner(load, name, false),
            None => self
                .decide_inner(load, false, false)
                .blocks_without_fallback(),
        }
    }

    /// Evaluate the terminal name from the same lookup used to connect. Exceptions on
    /// the original URL and document still govern a delegated host.
    pub fn blocks_canonical_host(&self, load: Load<'_>, canonical: &str) -> bool {
        self.blocks_canonical_host_inner(load, canonical, true)
    }

    fn blocks_canonical_host_inner(
        &self,
        load: Load<'_>,
        canonical: &str,
        check_document: bool,
    ) -> bool {
        let Some(name) = load
            .url
            .host_str()
            .and_then(|host| canonical_alias(host, canonical))
        else {
            return false;
        };
        match self.decide_inner(load, true, check_document) {
            Decision::Block => return true,
            Decision::Review(_) | Decision::Allow(AllowReason::NoEvidence) => {}
            Decision::Allow(_) => return false,
        }
        let mut target = load.url.clone();
        target.set_host(Some(name)).is_ok()
            && self
                .decide_inner(
                    Load {
                        url: &target,
                        ..load
                    },
                    false,
                    check_document,
                )
                .blocks_without_fallback()
    }

    fn decide_inner(
        &self,
        load: Load<'_>,
        check_original_exceptions: bool,
        check_document: bool,
    ) -> Decision {
        use AllowReason::*;
        if load.kind == ResourceKind::TopLevelDocument {
            return Decision::Allow(TopLevelNavigation);
        }
        if !is_http(load.url)
            && !(load.kind == ResourceKind::WebSocket && matches!(load.url.scheme(), "ws" | "wss"))
        {
            return Decision::Allow(UnsupportedScheme);
        }
        if !matches!(load.method, "GET" | "HEAD") {
            return Decision::Allow(UnclassifiedMethod);
        }
        if protected_host(load.url) {
            return Decision::Allow(LocalOrLiteralHost);
        }
        let Some(initiator) = load.initiator.filter(|url| is_http(url)) else {
            return Decision::Allow(MissingInitiator);
        };
        if protected_host(initiator) {
            return Decision::Allow(LocalOrLiteralHost);
        }
        let Some(target) = filter_url(load.url, Position::AfterQuery) else {
            return Decision::Allow(InputTooLong);
        };
        let Some(initiator_origin) = filter_url(initiator, Position::AfterPort) else {
            return Decision::Allow(InputTooLong);
        };
        if check_document && let Some(reason) = self.document_exception_reason(load.document) {
            return Decision::Allow(reason);
        }
        // Rules may match query parameters. Fragments never travel on the network.
        let Ok(request) = Request::new(
            &target,
            &initiator_origin,
            load.kind.filter_type(),
            load.method,
        ) else {
            return Decision::Allow(UnclassifiableUrl);
        };
        let review = request
            .is_third_party
            .then(|| review_evidence(load.url, load.kind))
            .flatten();
        let result = self.engine.check_network_request_subset(
            &request,
            false,
            check_original_exceptions || review.is_some(),
        );
        if result.should_block() {
            Decision::Block
        } else if result.exception.is_some() {
            Decision::Allow(FilterException)
        } else if let Some(evidence) = review {
            Decision::Review(evidence)
        } else {
            Decision::Allow(NoEvidence)
        }
    }
}

/// Serialize an HTTP URL for matching without exposing userinfo to filter rules.
fn filter_url(url: &Url, end: Position) -> Option<Cow<'_, str>> {
    let scheme = &url[..Position::BeforeUsername];
    let rest = &url[Position::BeforeHost..end];
    if scheme.len() + rest.len() > MAX_URL_BYTES {
        return None;
    }
    if url.username().is_empty() && url.password().is_none() {
        Some(Cow::Borrowed(&url[..end]))
    } else {
        Some(Cow::Owned([scheme, rest].concat()))
    }
}

fn hidden_rule_prefix(line: &str) -> bool {
    static HIDDEN: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"\A[\p{Default_Ignorable_Code_Point}\p{White_Space}\p{Cc}]+(?:!#|@@)")
            .expect("valid Unicode prefix expression")
    });
    HIDDEN.is_match(line)
}

fn split_option(option: &str) -> (&str, Option<&str>) {
    option
        .split_once('=')
        .map_or((option, None), |(name, value)| (name, Some(value)))
}

fn valid_domain_options(options: &str) -> bool {
    let mut has_source = false;
    let mut has_destination = false;
    for option in options.split(',') {
        let (name, value) = split_option(option);
        let seen = match name {
            "domain" | "from" => &mut has_source,
            "to" => &mut has_destination,
            "~domain" | "~from" | "~to" => return false,
            _ => continue,
        };
        let Some(value) = value else {
            return false;
        };
        if *seen
            || !valid_domain_scope(value)
            // adblock-rust may discard or partially index single-label positive $to
            // entries. This subset requires a literal destination domain there.
            || (name == "to"
                && value.split('|').any(|domain| !domain.starts_with('~') && !domain.contains('.')))
        {
            return false;
        }
        *seen = true;
    }
    true
}

fn valid_domain_scope(value: &str) -> bool {
    value.split('|').all(|part| {
        let domain = part.strip_prefix('~').unwrap_or(part);
        // The matcher hashes these entries verbatim and discards regex domains.
        // Accept canonical literal domains so no constraint disappears in parsing.
        matches!(Host::parse(domain), Ok(Host::Domain(parsed)) if parsed == domain)
            && domain.split('.').all(|label| {
                !label.is_empty()
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
    })
}

fn valid_exception_option_value(name: &str, value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    match name {
        "domain" | "from" | "to" => true,
        "method" => value.split('|').all(|method| {
            let method = method.strip_prefix('~').unwrap_or(method);
            ["get", "head", "post"]
                .iter()
                .any(|allowed| method.eq_ignore_ascii_case(allowed))
        }),
        _ => false,
    }
}

fn exception_regex_compiles(rule: &NetworkFilter<'_>) -> bool {
    if !rule.mask.contains(Mask::IS_COMPLETE_REGEX) {
        return true;
    }
    rule.filter.iter().all(|pattern| {
        let Some(pattern) = pattern
            .strip_prefix('/')
            .and_then(|p| p.strip_suffix('/'))
            .filter(|p| !p.is_empty())
        else {
            return false;
        };
        let pattern = pattern.replace(r"\/", "/").replace(r"\:", ":");
        regex::bytes::RegexBuilder::new(&pattern)
            .unicode(false)
            .build()
            .is_ok()
    })
}

fn build_engine(rules: String, options: ParseOptions) -> Engine {
    let mut set = FilterSet::new(false);
    set.add_filter_list(rules, options);
    Engine::new_with_filter_set(set)
}

fn is_http(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https")
}

/// Validate the resolver's terminal DNS name before saving or evaluating it.
pub fn canonical_alias<'a>(host: &str, canonical: &'a str) -> Option<&'a str> {
    let name = canonical.strip_suffix('.').unwrap_or(canonical);
    (name.len() <= 253
        && name.contains('.')
        && !host.trim_end_matches('.').eq_ignore_ascii_case(name)
        && name.parse::<std::net::IpAddr>().is_err()
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        }))
    .then_some(name)
}

fn protected_host(url: &Url) -> bool {
    let Some(host) = url.domain() else {
        return true;
    };
    let host = host.trim_end_matches('.');
    !host.contains('.')
        || host == "home.arpa"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".home.arpa")
}

fn review_evidence(url: &Url, kind: ResourceKind) -> Option<ReviewEvidence> {
    if !matches!(
        kind,
        ResourceKind::Frame
            | ResourceKind::Script
            | ResourceKind::Image
            | ResourceKind::Fetch
            | ResourceKind::Ping
    ) {
        return None;
    }
    let advertising_host_label = url.domain().is_some_and(|host| {
        host.split('.')
            .any(|label| matches!(label, "ads" | "adserver" | "adservice"))
    });
    let advertising_path_segment = url.path().split('/').any(|segment| {
        ["ads", "advertising", "adserver"]
            .iter()
            .any(|token| segment.eq_ignore_ascii_case(token))
    });
    (advertising_host_label || advertising_path_segment).then_some(ReviewEvidence {
        kind,
        advertising_host_label,
        advertising_path_segment,
    })
}
