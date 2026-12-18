use maud::{html, Markup};

use crate::templates::{
    fragments::{enclave_cards, sessions_table, AdminStats, EnclaveView, SessionView},
    layouts::{base, CurrentPage, PageConfig},
};

pub const DASHBOARD_TITLE: &str = "KeyMeld Admin - Dashboard";

/// Dashboard page content (for HTMX partial updates)
pub fn dashboard_content(
    stats: &AdminStats,
    recent_sessions: &[SessionView],
    enclaves: &[EnclaveView],
) -> Markup {
    html! {
        // Stats cards with calm auto-refresh
        section aria-label="Gateway statistics" {
            div id="stats-cards"
                data-poll="true"
                hx-get="/fragments/stats"
                hx-trigger="every 5s"
                hx-swap="innerHTML" {
                (crate::templates::fragments::stats_cards(stats))
            }
        }

        // Recent sessions
        section class="mt-5" {
            h2 class="title is-5 mb-2" { "Gateway-managed sessions" }
            p class="km-section-note" {
                "Confidential escrow sessions stay inside enclaves. Use the enclave observations below and the coordinator entry trace for that work."
            }
            (sessions_table(recent_sessions, true))
        }

        // Enclave overview
        section class="mt-5" {
            div class="is-flex is-justify-content-space-between is-align-items-center mb-4" {
                h2 class="title is-5 mb-0" { "Enclave Overview" }
                a href="/enclaves"
                  hx-get="/enclaves"
                  hx-target="#main-content"
                  hx-push-url="true"
                  class="button is-small is-light" {
                    "View All"
                }
            }
            (enclave_cards(enclaves))
        }
    }
}

/// Full dashboard page with layout
pub fn dashboard_page(
    stats: &AdminStats,
    recent_sessions: &[SessionView],
    enclaves: &[EnclaveView],
) -> Markup {
    let config = PageConfig {
        title: DASHBOARD_TITLE,
        current_page: CurrentPage::Dashboard,
    };

    base(&config, dashboard_content(stats, recent_sessions, enclaves))
}
