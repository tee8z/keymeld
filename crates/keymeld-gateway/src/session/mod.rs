pub mod keygen;
pub mod signing;
pub mod types;
pub mod validation;

use std::fmt;

pub use keygen::{
    KeygenCollectingParticipants, KeygenCompleted, KeygenFailed, KeygenSessionStatus,
};
pub use keymeld_core::protocol::{KeygenStatusKind, SigningStatusKind};
use serde::{Deserialize, Serialize};
pub use signing::{
    SigningCollectingParticipants, SigningCompleted, SigningDistributingNonces, SigningFailed,
    SigningFinalizingSignature, SigningInitializingSession, SigningSessionStatus,
};
pub use types::ParticipantData;
use utoipa::ToSchema;
pub use validation::*;

use crate::{enclave::EnclaveManager, Advanceable, KeyMeldError};

#[derive(Clone, Serialize, Deserialize, ToSchema)]
#[serde(tag = "type", content = "detail", rename_all = "snake_case")]
pub enum Session {
    Keygen(KeygenSessionStatus),
    Signing(SigningSessionStatus),
}

impl AsRef<str> for Session {
    fn as_ref(&self) -> &str {
        match self {
            Session::Keygen(keygen) => keygen.as_ref(),
            Session::Signing(signing) => signing.as_ref(),
        }
    }
}

impl Session {
    pub fn kind(&self) -> SessionKind {
        self.into()
    }

    pub fn active_keygen_states() -> Vec<KeygenStatusKind> {
        KeygenSessionStatus::active_states()
    }

    pub fn active_signing_states() -> Vec<SigningStatusKind> {
        SigningSessionStatus::active_states()
    }
}

impl From<&Session> for SessionKind {
    fn from(value: &Session) -> Self {
        match value {
            Session::Keygen(_) => SessionKind::Keygen,
            Session::Signing(_) => SessionKind::Signing,
        }
    }
}

#[async_trait::async_trait]
impl Advanceable<Session> for Session {
    async fn process(self, enclave_manager: &EnclaveManager) -> Result<Session, KeyMeldError> {
        match self {
            Session::Keygen(keygen) => keygen.process(enclave_manager).await.map(Session::Keygen),
            Session::Signing(signing) => {
                signing.process(enclave_manager).await.map(Session::Signing)
            }
        }
    }
}

#[derive(Clone, Copy, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SessionKind {
    Keygen,
    Signing,
}

impl fmt::Display for SessionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SessionKind::Keygen => write!(f, "keygen"),
            SessionKind::Signing => write!(f, "signing"),
        }
    }
}

impl sqlx::Type<sqlx::Sqlite> for SessionKind {
    fn type_info() -> sqlx::sqlite::SqliteTypeInfo {
        <String as sqlx::Type<sqlx::Sqlite>>::type_info()
    }
}

impl sqlx::Encode<'_, sqlx::Sqlite> for SessionKind {
    fn encode_by_ref(
        &self,
        args: &mut sqlx::sqlite::SqliteArgumentsBuffer,
    ) -> Result<sqlx::encode::IsNull, Box<dyn std::error::Error + Send + Sync>> {
        let value = match self {
            SessionKind::Keygen => "keygen",
            SessionKind::Signing => "signing",
        };
        <&str as sqlx::Encode<sqlx::Sqlite>>::encode_by_ref(&value, args)
    }
}

impl sqlx::Decode<'_, sqlx::Sqlite> for SessionKind {
    fn decode(value: sqlx::sqlite::SqliteValueRef<'_>) -> Result<Self, sqlx::error::BoxDynError> {
        let s = <String as sqlx::Decode<sqlx::Sqlite>>::decode(value)?;
        match s.as_str() {
            "keygen" => Ok(SessionKind::Keygen),
            "signing" => Ok(SessionKind::Signing),
            _ => Err(format!("Unknown session kind: {}", s).into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keymeld_core::identifiers::SessionId;
    use std::collections::BTreeMap;

    #[test]
    fn session_as_ref_and_active_states_delegate_to_variants() {
        let keygen = Session::Keygen(KeygenSessionStatus::Failed(KeygenFailed {
            keygen_session_id: SessionId::new_v7(),
            coordinator_pubkey: None,
            coordinator_encrypted_private_key: None,
            session_public_key: None,
            coordinator_enclave_id: None,
            expected_participants: vec![],
            registered_participants: BTreeMap::new(),
            created_at: 0,
            failed_at: 0,
            error: "boom".into(),
            failed_due_to_enclave_restart: None,
        }));
        assert_eq!(keygen.as_ref(), "failed");

        let signing = Session::Signing(SigningSessionStatus::Failed(SigningFailed {
            signing_session_id: SessionId::new_v7(),
            keygen_session_id: SessionId::new_v7(),
            expected_participants: vec![],
            registered_participants: BTreeMap::new(),
            coordinator_encrypted_private_key: None,
            created_at: 0,
            expires_at: 0,
            error: "boom".into(),
            inherited_enclave_epochs: BTreeMap::new(),
        }));
        assert_eq!(signing.as_ref(), "failed");

        let active_kg = Session::active_keygen_states();
        assert!(!active_kg.is_empty());
        assert_eq!(
            format!("{active_kg:?}"),
            format!("{:?}", KeygenSessionStatus::active_states())
        );

        let active_sg = Session::active_signing_states();
        assert!(!active_sg.is_empty());
        assert_eq!(
            format!("{active_sg:?}"),
            format!("{:?}", SigningSessionStatus::active_states())
        );
    }

    #[tokio::test]
    async fn session_kind_sqlite_decode_roundtrips_keygen_and_signing() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();

        let kg: SessionKind = sqlx::query_scalar("SELECT 'keygen'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(matches!(kg, SessionKind::Keygen));

        let sg: SessionKind = sqlx::query_scalar("SELECT 'signing'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(matches!(sg, SessionKind::Signing));

        let bad = sqlx::query_scalar::<_, SessionKind>("SELECT 'unknown'")
            .fetch_one(&pool)
            .await;
        assert!(bad.is_err());
    }
}
