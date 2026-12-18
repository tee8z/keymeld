mod dashboard;
mod enclaves;
pub mod sessions;

pub use dashboard::{dashboard_content, dashboard_page, DASHBOARD_TITLE};
pub use enclaves::{enclaves_content, enclaves_page, ENCLAVES_TITLE};
pub use sessions::{
    session_detail_content, session_detail_page, session_detail_title, session_not_found_content,
    session_not_found_page, sessions_content, sessions_page, SESSIONS_TITLE,
};
