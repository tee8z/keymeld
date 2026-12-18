pub mod components;
pub mod fragments;
pub mod layouts;
pub mod pages;

pub use components::{navbar, theme};
pub use layouts::base;

#[cfg(test)]
mod tests {
    use crate::templates::fragments::{
        session_row::{SessionState, SessionType, SessionView},
        AdminStats,
    };
    use crate::templates::layouts::{htmx_fragment, CurrentPage};
    use crate::templates::pages::{
        dashboard_page, enclaves_page, session_detail_page, session_not_found_content,
        sessions::{ParticipantView, SessionDetailView},
        sessions_page, SESSIONS_TITLE,
    };

    const STYLES_CSS: &str = include_str!("../../static/styles.css");

    fn parse_hex(hex: &str) -> [f64; 3] {
        let hex = hex.trim().strip_prefix('#').expect("hex color");
        assert_eq!(hex.len(), 6, "expected 6-digit hex, got #{hex}");
        let ch = |i| f64::from(u8::from_str_radix(&hex[i..i + 2], 16).unwrap()) / 255.0;
        [ch(0), ch(2), ch(4)]
    }

    fn contrast(a: &str, b: &str) -> f64 {
        let lum = |hex: &str| {
            let [r, g, b] = parse_hex(hex).map(|c| {
                if c <= 0.03928 {
                    c / 12.92
                } else {
                    ((c + 0.055) / 1.055).powf(2.4)
                }
            });
            0.2126 * r + 0.7152 * g + 0.0722 * b
        };
        let (la, lb) = (lum(a), lum(b));
        (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
    }

    fn css_var(selector: &str, var_name: &str) -> String {
        let start = STYLES_CSS
            .find(&format!("{selector} {{"))
            .unwrap_or_else(|| panic!("missing selector {selector}"));
        let rest = &STYLES_CSS[start..];
        let close = rest.find('}').expect("closing brace");
        let block = &rest[..close];
        for line in block.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim() == var_name {
                    return v.trim().trim_end_matches(';').to_string();
                }
            }
        }
        panic!("missing {var_name} in {selector}");
    }

    #[test]
    fn css_semantic_pairs_meet_wcag_aa_in_light_and_dark_themes() {
        for selector in [":root", "[data-theme=\"dark\"]"] {
            let surface = css_var(selector, "--km-surface");
            let surface_alt = css_var(selector, "--km-surface-alt");
            let focus = css_var(selector, "--km-focus");

            assert!(
                contrast(&focus, &surface) >= 3.0,
                "{selector} focus ring contrast below 3:1"
            );

            for fg_var in [
                "--km-text",
                "--km-muted",
                "--km-ok-fg",
                "--km-warn-fg",
                "--km-danger-fg",
                "--km-info-fg",
                "--km-link-fg",
            ] {
                let fg = css_var(selector, fg_var);
                let r1 = contrast(&fg, &surface);
                let r2 = contrast(&fg, &surface_alt);
                assert!(
                    r1 >= 4.5 && r2 >= 4.5,
                    "{selector} {fg_var} ({fg}) failed 4.5:1 on surface ({surface}: {r1:.2}) or alt ({surface_alt}: {r2:.2})"
                );
            }

            let accent_bg = css_var(selector, "--km-accent-bg");
            let accent_fg = css_var(selector, "--km-accent-fg");
            assert!(
                contrast(&accent_fg, &accent_bg) >= 4.5,
                "{selector} active nav accent contrast below 4.5:1"
            );

            for tag in [
                "reserved",
                "collecting",
                "active",
                "completed",
                "failed",
                "unknown",
                "keygen",
                "signing",
                "enclave",
            ] {
                let bg = css_var(selector, &format!("--km-tag-{tag}-bg"));
                let fg = css_var(selector, &format!("--km-tag-{tag}-fg"));
                let ratio = contrast(&fg, &bg);
                assert!(
                    ratio >= 4.5,
                    "{selector} tag `{tag}` ({fg} on {bg}) contrast {ratio:.2}:1 < 4.5:1"
                );
            }
        }
    }

    #[test]
    fn pages_are_self_hosted_accessible_and_free_of_inline_handlers() {
        let stats = AdminStats {
            healthy_enclaves: 2,
            total_enclaves: 2,
            active_keygen_sessions: 1,
            active_signing_sessions: 1,
            total_sessions: 2,
        };
        let sessions = vec![SessionView {
            id: "0193a5de-4294-7000-8000-000000000001".into(),
            session_type: SessionType::Signing,
            state: SessionState::Processing,
            participants_registered: 2,
            participants_required: 2,
            enclave_id: Some(1),
            created_at: "2026-12-18 12:00".into(),
            expires_in: Some("5m".into()),
        }];

        for html in [
            dashboard_page(&stats, &sessions, &[]).into_string(),
            sessions_page(&sessions).into_string(),
            enclaves_page(&[]).into_string(),
        ] {
            assert!(
                !html.contains("cdn.jsdelivr.net"),
                "external Bulma CDN left"
            );
            assert!(!html.contains("unpkg.com"), "external HTMX CDN left");
            assert!(html.contains("/static/vendor/bulma/1.0.4/bulma.min.css"));
            assert!(html.contains("/static/vendor/htmx/4.0.0/htmx.min.js"));
            assert!(html.contains("class=\"skip-link\" href=\"#main-content\""));
            assert!(html.contains("<main id=\"main-content\""));
            assert!(html.contains("rel=\"noopener noreferrer\""));
            assert!(html.contains("aria-label=\"KeyMeld on GitHub\""));
            assert!(html.contains("aria-current=\"page\""));
            assert!(!html.contains("onclick="));
        }

        let sessions_html = sessions_page(&sessions).into_string();
        assert!(sessions_html.contains("href=\"/sessions/0193a5de-4294-7000-8000-000000000001\""));

        let detail_html = session_detail_page(&SessionDetailView {
            id: "0193a5de-4294-7000-8000-000000000001".into(),
            session_type: "Signing".into(),
            state: "Distributing".into(),
            state_class: "is-distributing".into(),
            enclave_id: Some(1),
            participants_registered: 1,
            participants_required: 2,
            created_at: "2026-12-18 12:00".into(),
            expires_at: None,
            participants: vec![ParticipantView {
                user_id: "user_abcdef1234567890".into(),
                enclave_id: Some(1),
                approved: true,
            }],
        })
        .into_string();
        assert!(detail_html.contains("for=\"session-id-value\""));
        assert!(detail_html.contains("data-copy=\"user_abcdef1234567890\""));
        assert!(!detail_html.contains("onclick="));

        let oob = htmx_fragment(
            SESSIONS_TITLE,
            CurrentPage::Sessions,
            session_not_found_content("missing-id"),
        )
        .into_string();
        assert!(oob.contains("hx-swap-oob=\"true\""));
        assert!(oob.contains("Session Not Found"));
        assert!(!oob.contains("<!DOCTYPE html>"));
    }
}
