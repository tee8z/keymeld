use maud::{html, Markup};

#[derive(Default)]
pub struct AdminStats {
    pub healthy_enclaves: usize,
    pub total_enclaves: usize,
    pub active_keygen_sessions: usize,
    pub active_signing_sessions: usize,
    pub total_sessions: usize,
}

/// Stats cards for the dashboard
pub fn stats_cards(stats: &AdminStats) -> Markup {
    let all_healthy = stats.total_enclaves > 0 && stats.healthy_enclaves == stats.total_enclaves;
    let active_total = stats.active_keygen_sessions + stats.active_signing_sessions;

    html! {
        div class="columns is-multiline" {
            div class="column is-3-desktop is-6-tablet" {
                div class="box stat-card" {
                    div class=(if all_healthy { "stat-value is-ok" } else { "stat-value is-warn" }) {
                        (stats.healthy_enclaves) "/" (stats.total_enclaves)
                    }
                    div class="stat-label" { "Enclaves Healthy" }
                }
            }
            div class="column is-3-desktop is-6-tablet" {
                div class="box stat-card" {
                    div class="stat-value" { (active_total) }
                    div class="stat-label" { "Gateway active sessions" }
                }
            }
            div class="column is-3-desktop is-6-tablet" {
                div class="box stat-card" {
                    div class="stat-value is-info" { (stats.active_keygen_sessions) }
                    div class="stat-label" { "Keygen Sessions" }
                }
            }
            div class="column is-3-desktop is-6-tablet" {
                div class="box stat-card" {
                    div class="stat-value is-link" { (stats.active_signing_sessions) }
                    div class="stat-label" { "Signing Sessions" }
                }
            }
        }
    }
}
