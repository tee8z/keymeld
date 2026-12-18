use maud::{html, Markup};

#[derive(Clone)]
pub struct EnclaveView {
    pub id: u32,
    pub is_healthy: Option<bool>,
    pub public_key: Option<String>,
    pub key_epoch: Option<u64>,
    pub active_sessions: Option<u32>,
    pub observation: Option<crate::enclave::observability::PublicObservation>,
    pub deployment: Option<(String, String)>,
    pub connections: Option<usize>,
    pub in_flight: Option<usize>,
    pub failure_rate: Option<f64>,
    pub relay: (f64, f64),
}

/// Enclave cards grid
pub fn enclave_cards(enclaves: &[EnclaveView]) -> Markup {
    if enclaves.is_empty() {
        return html! {
            div class="box km-empty-state" {
                p class="is-size-5 has-text-weight-semibold" { "No enclaves registered" }
                p { "Configured enclaves will appear here once the gateway connects to them." }
            }
        };
    }

    html! {
        div class="columns is-multiline" {
            @for enclave in enclaves {
                div class="column is-12-mobile is-6-tablet is-4-desktop" {
                    (enclave_card(enclave))
                }
            }
        }
    }
}

/// Single enclave card
pub fn enclave_card(enclave: &EnclaveView) -> Markup {
    let truncated_pubkey = enclave.public_key.as_ref().map(|pk| {
        if pk.len() > 20 {
            format!("{}...{}", &pk[..10], &pk[pk.len() - 10..])
        } else {
            pk.clone()
        }
    });

    let (health_tag_class, health_dot_class, health_label) = match enclave.is_healthy {
        Some(true) => ("tag is-health-ok", "health-indicator is-healthy", "Healthy"),
        Some(false) => (
            "tag is-health-bad",
            "health-indicator is-unhealthy",
            "Unhealthy",
        ),
        None => (
            "tag is-health-unknown",
            "health-indicator is-unknown",
            "Unknown / stale",
        ),
    };

    html! {
        article class="box enclave-card" {
            div class="enclave-header" {
                h3 class="enclave-id mb-0" { "Enclave " (enclave.id) }
                span class=(health_tag_class) {
                    span class=(health_dot_class) aria-hidden="true" {}
                    (health_label)
                }
            }

            div class="columns is-multiline is-mobile mb-0" {
                div class="column is-6 py-1" {
                    div class="info-label" { "Key Epoch" }
                    div class="info-value" {
                        @if let Some(epoch) = enclave.key_epoch {
                            (epoch)
                        } @else {
                            "—"
                        }
                    }
                }
                div class="column is-6 py-1" {
                    div class="info-label" { "Enclave sessions" }
                    div class="info-value" {
                        @if let Some(count) = enclave.active_sessions {
                            (count)
                        } @else {
                            "Unknown"
                        }
                    }
                }
            }

            div class="enclave-meta" {
                @if let Some((component, version)) = &enclave.deployment {
                    p { strong { (component) } " · " code { (version) } }
                    p class="enclave-footnote" { "Deployment configuration; not attested build identity." }
                } @else {
                    p class="enclave-footnote" { "Enclave build is not reported by this deployment." }
                }
                p class="enclave-footnote" {
                    "Sessions reported by the enclave include confidential work; the gateway session list does not."
                }
                p {
                    strong { (format!("{:.0}", enclave.relay.0)) }
                    " confidential responses · "
                    strong { (format!("{:.0}", enclave.relay.1)) }
                    " transport failures"
                }
                p class="enclave-footnote" {
                    "Since gateway startup. An encrypted response can contain a private application error."
                }
            }

            details class="enclave-details" {
                summary { "Connection and observation details" }
                dl class="enclave-dl" {
                    dt { "Connections" }
                    dd { @if let Some(v) = enclave.connections { (v) } @else { "Unknown" } }
                    dt { "Requests in flight" }
                    dd { @if let Some(v) = enclave.in_flight { (v) } @else { "Unknown" } }
                    dt { "Recent transport failure rate" }
                    dd { @if let Some(v) = enclave.failure_rate { (format!("{v:.1}%")) } @else { "Unknown" } }
                    @if let Some(o) = &enclave.observation {
                        dt { "Public info observed (UTC)" }
                        dd {
                            (time::OffsetDateTime::from_unix_timestamp(o.observed_at)
                                .ok()
                                .and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok())
                                .unwrap_or_else(|| "Unknown".into()))
                        }
                        dt { "Uptime at observation" }
                        dd { (o.uptime_seconds) " s" }
                    }
                }
                p class="enclave-footnote" {
                    "For failures, inspect the gateway connection and enclave logs, then the application's entry trace. Transport success does not prove a signing operation succeeded."
                }
            }

            @if let Some(ref pubkey) = enclave.public_key {
                div {
                    div class="info-label" {
                        span { "Public Key" }
                        button type="button"
                               class="button is-small is-light copy-btn"
                               data-copy=(pubkey)
                               data-copy-announce=(format!("Copied Enclave {} public key", enclave.id))
                               aria-label=(format!("Copy full public key for Enclave {}", enclave.id)) {
                            span class="icon is-small" aria-hidden="true" { (copy_icon()) }
                            span data-copy-label { "Copy" }
                        }
                    }
                    div class="info-value" title=(pubkey) {
                        @if let Some(ref truncated) = truncated_pubkey {
                            (truncated)
                        }
                    }
                }
            }
        }
    }
}

fn copy_icon() -> Markup {
    html! {
        svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24"
            fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"
            stroke-linejoin="round" aria-hidden="true" {
            rect x="9" y="9" width="13" height="13" rx="2" ry="2" {}
            path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn missing_enclave_observation_is_unknown_and_relay_response_is_not_signing_success() {
        let view = EnclaveView {
            id: 2,
            is_healthy: None,
            public_key: None,
            key_epoch: None,
            active_sessions: None,
            observation: None,
            deployment: Some(("coordinator-verifier".into(), "2.15.3".into())),
            connections: None,
            in_flight: None,
            failure_rate: None,
            relay: (12.0, 1.0),
        };
        let html = enclave_card(&view).into_string();
        assert!(html.contains("Unknown / stale"));
        assert!(html.contains("is-health-unknown"));
        assert!(html.contains("Enclave sessions</div><div class=\"info-value\">Unknown"));
        assert!(html.contains("12</strong> confidential responses"));
        assert!(html.contains("private application error"));
        assert!(html.contains("not attested build identity"));
    }

    #[test]
    fn enclave_public_key_uses_delegated_copy_not_inline_onclick() {
        let view = EnclaveView {
            id: 1,
            is_healthy: Some(true),
            public_key: Some("02abcdef0123456789abcdef0123456789abcdef".into()),
            key_epoch: Some(7),
            active_sessions: Some(3),
            observation: None,
            deployment: None,
            connections: Some(2),
            in_flight: Some(0),
            failure_rate: Some(0.0),
            relay: (5.0, 0.0),
        };
        let html = enclave_card(&view).into_string();
        assert!(html.contains("data-copy=\"02abcdef0123456789abcdef0123456789abcdef\""));
        assert!(!html.contains("onclick="));
    }

    #[test]
    fn empty_enclave_list_renders_empty_state() {
        let html = enclave_cards(&[]).into_string();
        assert!(html.contains("No enclaves registered"));
    }
}
