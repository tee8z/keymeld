use maud::{html, Markup};

use crate::templates::{
    fragments::{sessions_table, SessionView},
    layouts::{base, CurrentPage, PageConfig},
};

pub const SESSIONS_TITLE: &str = "KeyMeld Admin - Sessions";

/// Sessions page content (for HTMX partial updates)
pub fn sessions_content(sessions: &[SessionView]) -> Markup {
    html! {
        h2 class="title is-4 mb-1" { "All Sessions" }
        p class="km-section-note" {
            "View and monitor gateway-managed keygen and signing sessions"
        }
        (sessions_table(sessions, true))
    }
}

/// Full sessions page with layout
pub fn sessions_page(sessions: &[SessionView]) -> Markup {
    let config = PageConfig {
        title: SESSIONS_TITLE,
        current_page: CurrentPage::Sessions,
    };

    base(&config, sessions_content(sessions))
}

/// Session detail view
#[derive(Clone)]
pub struct SessionDetailView {
    pub id: String,
    pub session_type: String,
    pub state: String,
    pub state_class: String,
    pub enclave_id: Option<u32>,
    pub participants_registered: usize,
    pub participants_required: usize,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub participants: Vec<ParticipantView>,
}

#[derive(Clone)]
pub struct ParticipantView {
    pub user_id: String,
    pub enclave_id: Option<u32>,
    pub approved: bool,
}

pub fn session_detail_title(session_id: &str) -> String {
    format!(
        "KeyMeld Admin - Session {}",
        &session_id[..8.min(session_id.len())]
    )
}

/// Session not found content (returned for invalid or missing session IDs)
pub fn session_not_found_content(session_id: &str) -> Markup {
    html! {
        div class="session-detail-header" {
            a href="/sessions"
              hx-get="/sessions"
              hx-target="#main-content"
              hx-push-url="true"
              class="button is-small back-btn" {
                (back_icon())
                span class="ml-1" { "Back to Sessions" }
            }
            h2 class="title is-4 mb-0" { "Session Not Found" }
        }

        div class="box km-empty-state" role="alert" {
            p class="is-size-5 has-text-weight-semibold" { "Could not find this session" }
            p {
                "No gateway-managed keygen or signing session matches "
                code class="session-id" { (session_id) }
                "."
            }
        }
    }
}

/// Full session not found page with layout
pub fn session_not_found_page(session_id: &str) -> Markup {
    let config = PageConfig {
        title: "KeyMeld Admin - Session Not Found",
        current_page: CurrentPage::Sessions,
    };

    base(&config, session_not_found_content(session_id))
}

/// Session detail page content
pub fn session_detail_content(session: &SessionDetailView) -> Markup {
    let progress = format!(
        "{}/{}",
        session.participants_registered, session.participants_required
    );
    let progress_complete = session.participants_registered >= session.participants_required;

    html! {
        // Back button and title
        div class="session-detail-header" {
            a href="/sessions"
              hx-get="/sessions"
              hx-target="#main-content"
              hx-push-url="true"
              class="button is-small back-btn" {
                (back_icon())
                span class="ml-1" { "Back" }
            }
            h2 class="title is-4 mb-0" { "Session Details" }
        }

        div class="columns" {
            // Session info card
            div class="column is-6" {
                section class="box" {
                    h3 class="title is-6" { "Session Info" }

                    div class="field" {
                        label class="label is-small" for="session-id-value" { "Session ID" }
                        div class="session-id-field" {
                            input id="session-id-value"
                                  class="input is-small"
                                  type="text"
                                  readonly
                                  value=(session.id);
                            button type="button"
                                   class="button is-small is-light copy-btn"
                                   data-copy=(session.id)
                                   data-copy-announce="Copied session ID"
                                   aria-label="Copy session ID" {
                                span class="icon is-small" aria-hidden="true" { (copy_icon()) }
                                span data-copy-label { "Copy" }
                            }
                        }
                    }

                    dl class="session-dl" {
                        div class="session-dl-item" {
                            dt { "Type" }
                            dd {
                                span class=(format!("tag {}", if session.session_type == "Keygen" { "is-keygen" } else { "is-signing" })) {
                                    (session.session_type)
                                }
                            }
                        }
                        div class="session-dl-item" {
                            dt { "State" }
                            dd {
                                span class=(format!("tag {}", session.state_class)) {
                                    (session.state)
                                }
                            }
                        }
                        div class="session-dl-item" {
                            dt { "Progress" }
                            dd {
                                span class=(if progress_complete { "progress-text is-complete" } else { "progress-text" }) {
                                    (progress)
                                    @if progress_complete {
                                        (checkmark_icon())
                                    }
                                }
                            }
                        }
                        div class="session-dl-item" {
                            dt { "Enclave" }
                            dd {
                                @if let Some(enclave_id) = session.enclave_id {
                                    span class="tag is-enclave" { "enc-" (enclave_id) }
                                } @else {
                                    span class="km-muted" { "Not assigned" }
                                }
                            }
                        }
                    }
                }
            }

            // Timeline card
            div class="column is-6" {
                section class="box" {
                    h3 class="title is-6" { "Timeline" }

                    dl class="session-dl" {
                        div class="session-dl-item" {
                            dt { "Created (UTC)" }
                            dd { span class="timestamp" { (session.created_at) } }
                        }

                        @if let Some(ref expires) = session.expires_at {
                            div class="session-dl-item" {
                                dt { "Expires (UTC)" }
                                dd { span class="timestamp" { (expires) } }
                            }
                        }
                    }
                }
            }
        }

        // Participants table
        section class="box mt-4" {
            h3 class="title is-6" { "Participants" }

            @if session.participants.is_empty() {
                p class="km-muted" { "No participants registered yet." }
            } @else {
                div class="table-container" tabindex="0" role="region" aria-label="Session participants" {
                    table class="table is-fullwidth is-striped" {
                        thead {
                            tr {
                                th scope="col" { "User ID" }
                                th scope="col" { "Enclave" }
                                th scope="col" { "Status" }
                            }
                        }
                        tbody {
                            @for participant in &session.participants {
                                tr class="participant-row" {
                                    td {
                                        div class="participant-id-cell" {
                                            code class="session-id" title=(participant.user_id) {
                                                @if participant.user_id.len() > 16 {
                                                    (format!("{}...{}", &participant.user_id[..8], &participant.user_id[participant.user_id.len() - 6..]))
                                                } @else {
                                                    (participant.user_id)
                                                }
                                            }
                                            button type="button"
                                                   class="button is-small is-light copy-btn"
                                                   data-copy=(participant.user_id)
                                                   data-copy-announce="Copied participant user ID"
                                                   aria-label=(format!("Copy full user ID {}", participant.user_id)) {
                                                span class="icon is-small" aria-hidden="true" { (copy_icon()) }
                                                span data-copy-label { "Copy" }
                                            }
                                        }
                                    }
                                    td {
                                        @if let Some(enclave_id) = participant.enclave_id {
                                            span class="tag is-enclave is-small" { "enc-" (enclave_id) }
                                        } @else {
                                            span class="km-muted" { "—" }
                                        }
                                    }
                                    td {
                                        @if participant.approved {
                                            span class="tag is-completed is-small" { "Approved" }
                                        } @else {
                                            span class="tag is-collecting is-small" { "Pending" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Full session detail page with layout
pub fn session_detail_page(session: &SessionDetailView) -> Markup {
    let title = session_detail_title(&session.id);
    let config = PageConfig {
        title: &title,
        current_page: CurrentPage::Sessions,
    };

    base(&config, session_detail_content(session))
}

fn back_icon() -> Markup {
    html! {
        svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24"
            fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"
            stroke-linejoin="round" aria-hidden="true" {
            line x1="19" y1="12" x2="5" y2="12" {}
            polyline points="12 19 5 12 12 5" {}
        }
    }
}

fn checkmark_icon() -> Markup {
    html! {
        svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24"
            fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round"
            stroke-linejoin="round" aria-hidden="true" {
            polyline points="20 6 9 17 4 12" {}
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
