use maud::{html, Markup, PreEscaped, DOCTYPE};

use crate::templates::components::{navbar, theme};

const HTMX_CONFIG: &str = r#"{"mode":"same-origin","includeIndicatorCSS":false}"#;
const BULMA_CSS_URL: &str = "/static/vendor/bulma/1.0.4/bulma.min.css";
const HTMX_JS_URL: &str = "/static/vendor/htmx/4.0.0/htmx.min.js";
const STYLES_CSS_URL: &str = concat!("/static/", env!("KEYMELD_STYLES_FILE"));
pub const APP_JS_URL: &str = concat!("/static/", env!("KEYMELD_APP_JS_FILE"));

/// Built-in UI static assets embedded directly in the gateway binary so
/// hashed JS/CSS bundles and vendored Bulma/HTMX always load without requiring
/// `build.rs` outputs to be shipped alongside the executable.
pub const EMBEDDED_UI_ASSETS: &[(&str, &str, &[u8])] = &[
    (
        BULMA_CSS_URL,
        "text/css; charset=utf-8",
        include_bytes!("../../../static/vendor/bulma/1.0.4/bulma.min.css"),
    ),
    (
        HTMX_JS_URL,
        "text/javascript; charset=utf-8",
        include_bytes!("../../../static/vendor/htmx/4.0.0/htmx.min.js"),
    ),
    (
        STYLES_CSS_URL,
        "text/css; charset=utf-8",
        include_bytes!(concat!(env!("OUT_DIR"), "/styles.min.css")),
    ),
    (
        APP_JS_URL,
        "text/javascript; charset=utf-8",
        include_bytes!(concat!(env!("OUT_DIR"), "/app.min.js")),
    ),
];

pub struct PageConfig<'a> {
    pub title: &'a str,
    pub current_page: CurrentPage,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CurrentPage {
    Dashboard,
    Sessions,
    Enclaves,
}

pub fn base(config: &PageConfig, content: Markup) -> Markup {
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="UTF-8";
                meta name="viewport" content="width=device-width, initial-scale=1.0";
                meta name="htmx-config" content=(HTMX_CONFIG);
                title { (config.title) }
                link rel="stylesheet" href=(BULMA_CSS_URL);
                link rel="stylesheet" href=(STYLES_CSS_URL);
                script src=(HTMX_JS_URL) defer {}
                // Apply saved theme before page renders to prevent flash
                script { (PreEscaped(THEME_INIT_SCRIPT)) }
            }
            body {
                a class="skip-link" href="#main-content" { "Skip to main content" }
                section class="section" {
                    div class="container" {
                        // Header with brand title and actions
                        header class="km-header" {
                            a href="/"
                              hx-get="/"
                              hx-target="#main-content"
                              hx-push-url="true"
                              class="km-brand-link" {
                                h1 class="title is-4 mb-0" { "KeyMeld Admin" }
                            }
                            div class="km-header-actions" {
                                (theme::theme_toggle())
                                a href="/api/v1/docs" class="button is-link is-light is-small" {
                                    "API Docs"
                                }
                                a href="https://github.com/tee8z/keymeld"
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  aria-label="KeyMeld on GitHub"
                                  class="km-github-link" {
                                    (github_icon())
                                }
                            }
                        }

                        // Primary navigation bar
                        (navbar::navbar(config.current_page, false))

                        // Main content area
                        main id="main-content" tabindex="-1" {
                            (content)
                        }
                    }
                }

                // Polite status region for copy & refresh announcements
                div id="km-live-status" class="is-sr-only" role="status" aria-live="polite" aria-atomic="true" {}

                script type="module" src=(APP_JS_URL) {}
            }
        }
    }
}

/// Wrap HTMX main-content fragments with out-of-band navbar + document title updates.
pub fn htmx_fragment(title: &str, current_page: CurrentPage, content: Markup) -> Markup {
    html! {
        (content)
        (navbar::navbar(current_page, true))
        title hx-swap-oob="true" { (title) }
    }
}

/// Script to initialize theme from localStorage before page renders
const THEME_INIT_SCRIPT: &str = r#"
(function() {
    const saved = localStorage.getItem('keymeld-theme');
    if (saved === 'dark' || saved === 'light') {
        document.documentElement.setAttribute('data-theme', saved);
    } else if (window.matchMedia('(prefers-color-scheme: dark)').matches) {
        document.documentElement.setAttribute('data-theme', 'dark');
    } else {
        document.documentElement.setAttribute('data-theme', 'light');
    }
})();
"#;

fn github_icon() -> Markup {
    html! {
        svg height="22" width="22" viewBox="0 0 16 16" version="1.1" aria-hidden="true" {
            path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z" {}
        }
    }
}
