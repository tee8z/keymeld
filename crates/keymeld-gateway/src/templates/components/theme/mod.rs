use maud::{html, Markup};

/// Theme toggle button for dark/light mode
pub fn theme_toggle() -> Markup {
    html! {
        button #theme-toggle
               type="button"
               class="button is-small"
               aria-label="Toggle dark/light mode"
               aria-pressed="false"
               title="Toggle dark/light mode" {
            span #theme-icon-light class="icon" aria-hidden="true" {
                (sun_icon())
            }
            span #theme-icon-dark class="icon" aria-hidden="true" {
                (moon_icon())
            }
        }
    }
}

fn sun_icon() -> Markup {
    html! {
        svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24"
            fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"
            stroke-linejoin="round" aria-hidden="true" {
            circle cx="12" cy="12" r="5" {}
            line x1="12" y1="1" x2="12" y2="3" {}
            line x1="12" y1="21" x2="12" y2="23" {}
            line x1="4.22" y1="4.22" x2="5.64" y2="5.64" {}
            line x1="18.36" y1="18.36" x2="19.78" y2="19.78" {}
            line x1="1" y1="12" x2="3" y2="12" {}
            line x1="21" y1="12" x2="23" y2="12" {}
            line x1="4.22" y1="19.78" x2="5.64" y2="18.36" {}
            line x1="18.36" y1="5.64" x2="19.78" y2="4.22" {}
        }
    }
}

fn moon_icon() -> Markup {
    html! {
        svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24"
            fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"
            stroke-linejoin="round" aria-hidden="true" {
            path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" {}
        }
    }
}
