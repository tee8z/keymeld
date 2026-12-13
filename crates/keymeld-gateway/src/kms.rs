use anyhow::Result;
use aws_config::BehaviorVersion;
use aws_sdk_kms::Client as KmsClient;
use keymeld_core::protocol::{ConfigureCommand, SystemCommand};
use keymeld_core::{
    identifiers::EnclaveId,
    protocol::{Command, EnclaveCommand, EnclaveOutcome, SystemOutcome},
};
use tracing::{info, warn};

use crate::{config::KmsConfig, database::Database};

pub async fn init_kms_client(config: &KmsConfig) -> Result<Option<KmsClient>> {
    if !config.enabled {
        info!("KMS is disabled in configuration");
        return Ok(None);
    }

    info!("Initializing KMS client...");

    let aws_config = if let Some(endpoint_url) = &config.endpoint_url {
        info!("Using custom KMS endpoint: {}", endpoint_url);
        aws_config::defaults(BehaviorVersion::latest())
            .endpoint_url(endpoint_url)
            .load()
            .await
    } else {
        info!("Using default AWS KMS endpoint");
        aws_config::defaults(BehaviorVersion::latest()).load().await
    };

    let kms_client = KmsClient::new(&aws_config);

    info!(
        "KMS client initialized (key_id: {}, local: {})",
        config.key_id,
        config.is_local_kms()
    );

    Ok(Some(kms_client))
}

pub async fn configure_enclave_with_kms(
    enclave_id: EnclaveId,
    client: &crate::enclave::channel::AuthenticatedEnclaveClient,
    db: &Database,
    kms_config: &KmsConfig,
) -> Result<()> {
    info!("Configuring enclave {} with KMS", enclave_id);

    let kms_endpoint = kms_config
        .endpoint_url
        .clone()
        .unwrap_or_else(|| "aws-kms".to_string());
    let kms_key_id = kms_config.key_id.clone();

    let existing_keys = db.get_enclave_master_key(enclave_id).await?;

    // A gateway can restart while its enclaves remain alive. Configuration is
    // immutable per enclave boot; inspect the authenticated identity first.
    let public_info = client
        .send_command(Command::new(EnclaveCommand::System(SystemCommand::GetPublicInfo)).into())
        .await?;
    if let EnclaveOutcome::System(SystemOutcome::PublicInfo(info)) = public_info.response.response {
        if !info.public_key.is_empty() {
            anyhow::ensure!(existing_keys.as_ref().is_some_and(|keys| keys.kms_key_id == kms_key_id),
                "Live enclave has no matching persisted key hierarchy; restart it with the intended archived state");
            info!(
                "Enclave {} is already configured; retaining its authenticated live identity",
                enclave_id
            );
            return Ok(());
        }
    } else {
        anyhow::bail!("Cannot inspect authenticated enclave identity before configuration");
    }

    let (encrypted_dek, encrypted_private_key, key_epoch) = if let Some(keys) = existing_keys {
        if keys.kms_key_id != kms_key_id {
            warn!(
                "KMS key rotation detected for enclave {}: old_key={}, new_key={}",
                enclave_id, keys.kms_key_id, kms_key_id
            );
            info!(
                "Performing key rotation for enclave {} (current epoch: {})",
                enclave_id, keys.key_epoch
            );
            (None, None, Some(keys.key_epoch as u64))
        } else {
            info!(
                "Found existing keys for enclave {} (epoch: {}), performing restart initialization",
                enclave_id, keys.key_epoch
            );
            (
                Some(keys.kms_encrypted_dek),
                Some(keys.encrypted_private_key),
                Some(keys.key_epoch as u64),
            )
        }
    } else {
        info!(
            "No existing keys found for enclave {}, performing first-boot initialization",
            enclave_id
        );
        (None, None, None)
    };

    let configure_cmd = ConfigureCommand {
        enclave_id,
        key_epoch,
        kms_endpoint: Some(kms_endpoint),
        kms_key_id: Some(kms_key_id.clone()),
        encrypted_dek,
        encrypted_private_key,
    };

    let command = Command::new(EnclaveCommand::System(SystemCommand::Configure(
        configure_cmd,
    )));

    let response = client.send_command(command.into()).await?;

    match response.response.response {
        EnclaveOutcome::System(SystemOutcome::Configured(configured_response)) => {
            // Enclave returned encrypted keys - store them if newly generated
            if configured_response.newly_generated {
                info!(
                    "Enclave {} generated new keys, storing encrypted keys in database",
                    enclave_id
                );
                db.store_enclave_master_key(
                    enclave_id,
                    &configured_response.encrypted_dek,
                    &configured_response.encrypted_private_key,
                    &kms_key_id,
                )
                .await?;
                info!(
                    "Stored encrypted master keys for enclave {} (public_key: {})",
                    enclave_id,
                    hex::encode(
                        &configured_response.public_key
                            [..8.min(configured_response.public_key.len())]
                    )
                );
            } else {
                info!(
                    "Enclave {} restored existing keys (public_key: {})",
                    enclave_id,
                    hex::encode(
                        &configured_response.public_key
                            [..8.min(configured_response.public_key.len())]
                    )
                );
            }
            Ok(())
        }
        EnclaveOutcome::System(SystemOutcome::Success) => {
            // Simple epoch sync without KMS - no keys to store
            info!("Enclave {} configured successfully (no KMS)", enclave_id);
            Ok(())
        }
        other => {
            warn!(
                "Unexpected response from enclave {} during KMS configuration: {:?}",
                enclave_id, other
            );
            Err(anyhow::anyhow!(
                "Unexpected response from enclave during KMS configuration: {:?}",
                other
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_kms_disabled() {
        let config = KmsConfig {
            enabled: false,
            endpoint_url: None,
            key_id: "test-key".to_string(),
        };

        let result = init_kms_client(&config).await.unwrap();
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn test_kms_enabled_with_endpoint() {
        let config = KmsConfig {
            enabled: true,
            endpoint_url: Some("http://localhost:4566".to_string()),
            key_id: "arn:aws:kms:us-west-2:123456789012:key/test".to_string(),
        };

        let result = init_kms_client(&config).await;
        assert!(result.is_ok());
        assert!(result.unwrap().is_some());
    }

    #[tokio::test]
    async fn configure_enclave_with_kms_handles_first_boot_live_restart_and_rotation() {
        use crate::{
            config::DatabaseConfig,
            enclave::channel::{AuthenticatedEnclaveClient, ChannelCredentials},
        };
        use keymeld_core::{
            enclave_channel::{ChannelChallenge, ChannelRequest, ChannelResponse, SignedOutcome},
            managed_socket::{
                config::TimeoutConfig, create_server_handler, transport::SocketConnector,
                RequestRateTracker, ServerCommandHandler,
            },
            protocol::{ConfiguredResponse, Outcome, PublicInfoResponse},
        };
        use std::{
            future::Future,
            pin::Pin,
            sync::{atomic::AtomicU32, Arc, Mutex},
        };

        struct MockEnclave {
            enclave_id: EnclaveId,
            enclave_secret: [u8; 32],
            live_public_key: Mutex<String>,
            recorded_configures: Mutex<Vec<ConfigureCommand>>,
        }

        impl ServerCommandHandler<ChannelRequest, ChannelResponse> for MockEnclave {
            fn handle_command(
                &self,
                request: ChannelRequest,
            ) -> Pin<Box<dyn Future<Output = anyhow::Result<ChannelResponse>> + Send + '_>>
            {
                Box::pin(async move {
                    let sk = secp256k1::SecretKey::from_byte_array(self.enclave_secret)?;
                    let pk =
                        secp256k1::PublicKey::from_secret_key(&secp256k1::Secp256k1::new(), &sk);
                    match request {
                        ChannelRequest::Challenge { .. } => {
                            Ok(ChannelResponse::Challenge(Box::new(ChannelChallenge {
                                enclave_id: self.enclave_id,
                                boot_id: [7; 32],
                                public_key: pk.serialize().to_vec(),
                                attestation: None,
                            })))
                        }
                        ChannelRequest::Execute(signed) => {
                            let response = match &signed.command.command {
                                EnclaveCommand::System(SystemCommand::GetPublicInfo) => {
                                    let current_pk = self.live_public_key.lock().unwrap().clone();
                                    EnclaveOutcome::System(SystemOutcome::PublicInfo(
                                        PublicInfoResponse {
                                            authorization_protocol_version: 1,
                                            public_key: current_pk,
                                            attestation_document: None,
                                            active_sessions: 0,
                                            uptime_seconds: 1,
                                            key_epoch: 1,
                                            key_generation_time: 1,
                                        },
                                    ))
                                }
                                EnclaveCommand::System(SystemCommand::Configure(cmd)) => {
                                    self.recorded_configures.lock().unwrap().push(cmd.clone());
                                    let newly_generated = cmd.encrypted_dek.is_none();
                                    EnclaveOutcome::System(SystemOutcome::Configured(
                                        ConfiguredResponse {
                                            encrypted_dek: vec![0x11; 16],
                                            encrypted_private_key: vec![0x22; 32],
                                            public_key: pk.serialize().to_vec(),
                                            newly_generated,
                                        },
                                    ))
                                }
                                other => anyhow::bail!("unexpected command: {other:?}"),
                            };
                            let outcome = Outcome::new(signed.command.clone(), response);
                            let signed_outcome =
                                SignedOutcome::sign(&signed, outcome, &self.enclave_secret)?;
                            Ok(ChannelResponse::Executed(Box::new(signed_outcome)))
                        }
                    }
                })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let db = Database::new(&DatabaseConfig {
            path: dir.path().join("kms.sqlite").to_string_lossy().into_owned(),
            max_connections: 5,
            connection_timeout_secs: 5,
            idle_timeout_secs: Some(60),
            enable_wal_mode: Some(true),
        })
        .await
        .unwrap();

        let enclave_id = EnclaveId::new(1);
        let mock = Arc::new(MockEnclave {
            enclave_id,
            enclave_secret: [5; 32],
            live_public_key: Mutex::new(String::new()),
            recorded_configures: Mutex::new(Vec::new()),
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handler = mock.clone();
        let server = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let conn = create_server_handler(handler.clone(), Arc::new(AtomicU32::new(0)));
                tokio::spawn(async move {
                    let _ = conn
                        .handle(
                            stream,
                            Arc::new(RequestRateTracker::new()),
                            TimeoutConfig::default(),
                        )
                        .await;
                });
            }
        });

        let creds =
            Arc::new(ChannelCredentials::dangerous_trust_unattested_enclaves([6; 32]).unwrap());
        let client = AuthenticatedEnclaveClient::new(
            enclave_id,
            SocketConnector::tcp("127.0.0.1", port),
            &TimeoutConfig::default(),
            creds,
        );

        let kms_v1 = KmsConfig {
            enabled: true,
            endpoint_url: Some("http://localhost:4566".to_string()),
            key_id: "kms-key-v1".to_string(),
        };

        // 1. Live enclave already configured without persisted DB keys must fail.
        *mock.live_public_key.lock().unwrap() = "02abcdef".to_string();
        assert!(
            configure_enclave_with_kms(enclave_id, &client, &db, &kms_v1)
                .await
                .is_err()
        );

        // 2. First boot (empty live_public_key) configures enclave and stores master key in DB.
        *mock.live_public_key.lock().unwrap() = String::new();
        configure_enclave_with_kms(enclave_id, &client, &db, &kms_v1)
            .await
            .unwrap();
        let stored = db
            .get_enclave_master_key(enclave_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.kms_key_id, "kms-key-v1");
        assert_eq!(mock.recorded_configures.lock().unwrap().len(), 1);
        assert!(mock.recorded_configures.lock().unwrap()[0]
            .encrypted_dek
            .is_none());

        // 3. Restart with SAME kms_key_id passes existing encrypted_dek & encrypted_private_key.
        configure_enclave_with_kms(enclave_id, &client, &db, &kms_v1)
            .await
            .unwrap();
        {
            let recorded = mock.recorded_configures.lock().unwrap();
            assert_eq!(recorded.len(), 2);
            assert!(recorded[1].encrypted_dek.is_some());
            assert!(recorded[1].encrypted_private_key.is_some());
        }

        // 4. Key rotation (DIFFERENT kms_key_id) clears encrypted_dek & encrypted_private_key.
        let kms_v2 = KmsConfig {
            enabled: true,
            endpoint_url: Some("http://localhost:4566".to_string()),
            key_id: "kms-key-v2".to_string(),
        };
        configure_enclave_with_kms(enclave_id, &client, &db, &kms_v2)
            .await
            .unwrap();
        {
            let recorded = mock.recorded_configures.lock().unwrap();
            assert_eq!(recorded.len(), 3);
            assert!(recorded[2].encrypted_dek.is_none());
            assert!(recorded[2].encrypted_private_key.is_none());
        }
        let rotated = db
            .get_enclave_master_key(enclave_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rotated.kms_key_id, "kms-key-v2");

        server.abort();
    }
}
