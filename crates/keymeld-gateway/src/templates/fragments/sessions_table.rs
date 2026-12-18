use maud::{html, Markup};

use super::session_row::{session_row, SessionView};

/// Sessions table fragment with calm 5s polling and persistent refresh target
pub fn sessions_table(sessions: &[SessionView], show_refresh: bool) -> Markup {
    html! {
        div class="box" {
            div class="km-toolbar mb-4" {
                h3 class="title is-5 mb-0" { "Sessions" }

                @if show_refresh {
                    div class="km-toolbar-actions" {
                        span class="km-live-pill" { "Auto-refresh · 5s" }
                        button type="button"
                               class="button is-small is-light refresh-btn"
                               hx-get="/fragments/sessions-rows"
                               hx-target="#sessions-body"
                               hx-swap="innerHTML" {
                            span class="icon is-small" aria-hidden="true" {
                                (refresh_icon())
                            }
                            span { "Refresh" }
                        }
                    }
                }
            }

            div id="sessions-body"
                data-poll="true"
                hx-get="/fragments/sessions-rows"
                hx-trigger="every 5s"
                hx-swap="innerHTML" {
                (sessions_table_rows(sessions))
            }
        }
    }
}

/// Inner sessions content (table or empty state) — swapped by HTMX refresh & polling
pub fn sessions_table_rows(sessions: &[SessionView]) -> Markup {
    if sessions.is_empty() {
        return html! {
            div class="km-empty-state" {
                p class="is-size-5 has-text-weight-semibold" { "No sessions found" }
                p { "Sessions will appear here when created via the API." }
            }
        };
    }

    html! {
        div class="table-container" tabindex="0" role="region" aria-label="Gateway sessions" {
            table class="table is-fullwidth is-striped is-hoverable" {
                thead {
                    tr {
                        th scope="col" { "ID" }
                        th scope="col" { "Type" }
                        th scope="col" { "State" }
                        th scope="col" { "Progress" }
                        th scope="col" class="is-hidden-mobile" { "Enclave" }
                        th scope="col" class="is-hidden-mobile" { "Created" }
                        th scope="col" { "Expires" }
                    }
                }
                tbody id="sessions-tbody" {
                    @for session in sessions {
                        (session_row(session))
                    }
                }
            }
        }
    }
}

fn refresh_icon() -> Markup {
    html! {
        svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24"
            fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"
            stroke-linejoin="round" aria-hidden="true" {
            polyline points="23 4 23 10 17 10" {}
            polyline points="1 20 1 14 7 14" {}
            path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15" {}
        }
    }
}
