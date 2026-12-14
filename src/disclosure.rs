use crate::DocumentCosmetics;

/// Borrowed fields of a direct HTML child of a candidate article.
pub struct DisclosureBadge<'a> {
    pub html_local_name: &'a str,
    pub data_role: Option<&'a str>,
    pub aria_label: Option<&'a str>,
    /// One entry per child node, in DOM order. Only text nodes have a value.
    pub child_text: &'a [Option<&'a str>],
}

fn is_ad_label(text: &str, labels: &[String]) -> bool {
    if text.len() > 64 {
        return false;
    }
    let text = text.trim();
    text.eq_ignore_ascii_case("advertisement") || labels.iter().any(|label| label == text)
}

impl DisclosureBadge<'_> {
    fn is_ad(&self, labels: &[String]) -> bool {
        if !matches!(self.html_local_name, "small" | "span") || self.data_role != Some("disclosure")
        {
            return false;
        }
        if let Some(label) = self.aria_label {
            return is_ad_label(label, labels);
        }
        if self.child_text.len() > 8 {
            return false;
        }
        let mut text = String::new();
        for part in self.child_text {
            let Some(part) = part else { return false };
            if part.len() > 64 - text.len() {
                return false;
            }
            text.push_str(part);
        }
        is_ad_label(&text, labels)
    }
}

impl DocumentCosmetics {
    /// Evaluate a connected element under the rules selected for its document.
    /// Supply a local name only for HTML elements. Yield one entry for each direct
    /// child node in order, using `None` for a non-element or non-HTML child.
    pub fn hides_disclosed_card<'a>(
        &self,
        html_local_name: Option<&str>,
        children: impl IntoIterator<Item = Option<DisclosureBadge<'a>>>,
    ) -> bool {
        self.hide_disclosed_cards
            && html_local_name == Some("article")
            && children
                .into_iter()
                .take(64)
                .flatten()
                .any(|badge| badge.is_ad(&self.disclosure_labels))
    }
}
