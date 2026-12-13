//! Property-based tests for `keymeld-gateway` configuration and rate-limit
//! validation invariants.

use keymeld_gateway::config::{Config, EnclaveInfo, Environment, GatewayLimits, RateLimitConfig};
use proptest::prelude::*;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

fn valid_header_name_strategy() -> impl Strategy<Value = String> {
    "[a-z][a-z0-9-]{1,24}"
}

fn ipv4_strategy() -> impl Strategy<Value = IpAddr> {
    (any::<u8>(), any::<u8>(), any::<u8>(), any::<u8>())
        .prop_map(|(a, b, c, d)| IpAddr::V4(Ipv4Addr::new(a, b, c, d)))
}

proptest! {
    #[test]
    fn rate_limit_config_validate_matches_exact_invariants(
        per_ip_burst in 0u32..=1000u32,
        per_ip_requests_per_second in 0u32..=1000u32,
        global_burst in 0u32..=5000u32,
        global_requests_per_second in 0u32..=5000u32,
        max_tracked_ips in 0usize..=10000usize,
        proxies in prop::collection::vec(ipv4_strategy(), 0..=3),
        header in prop::option::of(valid_header_name_strategy()),
    ) {
        let cfg = RateLimitConfig {
            per_ip_burst,
            per_ip_requests_per_second,
            global_burst,
            global_requests_per_second,
            max_tracked_ips,
            trusted_proxy_ips: proxies.clone(),
            client_ip_header: header.clone(),
        };

        let positive = per_ip_burst > 0
            && per_ip_requests_per_second > 0
            && global_burst > 0
            && global_requests_per_second > 0
            && max_tracked_ips > 0;
        let proxy_paired = proxies.is_empty() == header.is_none();

        prop_assert_eq!(cfg.validate().is_ok(), positive && proxy_paired);
    }

    #[test]
    fn rate_limit_config_rejects_invalid_header_names(
        proxy in ipv4_strategy(),
        bad_header in "[a-z]{0,8}[ \t\r\n:/@?={}][a-z]{0,8}",
    ) {
        let cfg = RateLimitConfig {
            trusted_proxy_ips: vec![proxy],
            client_ip_header: Some(bad_header),
            ..RateLimitConfig::default()
        };
        prop_assert!(cfg.validate().is_err());
    }

    #[test]
    fn gateway_limits_validate_requires_all_positive(
        default_max_signing_sessions in 0u32..=1000u32,
        max_request_size_bytes in 0usize..=10_000_000usize,
        request_timeout_secs in 0u64..=3600u64,
    ) {
        let limits = GatewayLimits {
            default_max_signing_sessions,
            max_request_size_bytes,
            request_timeout_secs,
        };
        let expected_ok = default_max_signing_sessions > 0
            && max_request_size_bytes > 0
            && request_timeout_secs > 0;
        prop_assert_eq!(limits.validate().is_ok(), expected_ok);
    }

    #[test]
    fn config_validate_enforces_production_and_security_invariants(
        is_prod in any::<bool>(),
        port in prop_oneof![Just(0u16), Just(3000u16), Just(8090u16), 1024u16..=65535u16],
        max_connections in 0u32..=64u32,
        connection_timeout_secs in prop_oneof![Just(0u64), 1u64..=300u64, Just(u64::MAX)],
        cids in prop::collection::vec(10u32..=20u32, 0..=4),
        kms_enabled in any::<bool>(),
        kms_key_empty in any::<bool>(),
        require_tls in any::<bool>(),
        allow_insecure in any::<bool>(),
        enable_attestation in any::<bool>(),
        strict_validation in any::<bool>(),
    ) {
        let env = if is_prod {
            Environment::Production
        } else {
            Environment::Development
        };
        let mut cfg = Config::default_for_environment(env);
        cfg.server.port = port;
        cfg.database.max_connections = max_connections;
        cfg.database.connection_timeout_secs = connection_timeout_secs;
        cfg.enclaves.enclaves = cids
            .iter()
            .enumerate()
            .map(|(i, &cid)| EnclaveInfo {
                id: i as u32,
                cid,
                port: 5000 + i as u32,
                transport: Default::default(),
                tcp_host: None,
            })
            .collect();
        cfg.kms.enabled = kms_enabled;
        cfg.kms.key_id = if kms_key_empty {
            String::new()
        } else {
            "alias/keymeld".to_string()
        };
        cfg.security.require_tls = require_tls;
        cfg.security.allow_insecure_connections = allow_insecure;
        cfg.security.enable_attestation = enable_attestation;
        cfg.security.strict_validation = strict_validation;

        let unique_cids = cids.iter().copied().collect::<BTreeSet<_>>().len() == cids.len();
        let timeout_ok = connection_timeout_secs > 0
            && std::time::Instant::now()
                .checked_add(std::time::Duration::from_secs(connection_timeout_secs))
                .is_some();
        let common_ok = port > 0
            && max_connections > 0
            && timeout_ok
            && !cids.is_empty()
            && (!kms_enabled || !kms_key_empty)
            && !(require_tls && allow_insecure);
        let prod_ok = !is_prod
            || (enable_attestation
                && strict_validation
                && !allow_insecure
                && port != 8090
                && port != 3000
                && unique_cids);

        prop_assert_eq!(cfg.validate().is_ok(), common_ok && prod_ok);
    }

    #[test]
    fn config_validate_cors_origins_accepts_exact_and_rejects_paths_or_wildcards(
        scheme in prop_oneof![Just("https"), Just("http")],
        host in "[a-z][a-z0-9-]{1,16}\\.[a-z]{2,6}",
        port in prop::option::of(1u16..=65535u16),
        bad_suffix in prop_oneof![Just("/path"), Just("/"), Just("#frag")],
    ) {
        let valid_origin = match port {
            Some(p) => format!("{scheme}://{host}:{p}"),
            None => format!("{scheme}://{host}"),
        };

        let mut ok_cfg = Config::default_for_environment(Environment::Development);
        ok_cfg.server.cors_allowed_origins = vec![valid_origin.clone()];
        prop_assert!(ok_cfg.validate().is_ok());

        let mut bad_cfg = Config::default_for_environment(Environment::Development);
        bad_cfg.server.cors_allowed_origins = vec![format!("{valid_origin}{bad_suffix}")];
        prop_assert!(bad_cfg.validate().is_err());

        let mut wildcard_cfg = Config::default_for_environment(Environment::Development);
        wildcard_cfg.server.cors_allowed_origins = vec![format!("{scheme}://*.{host}")];
        prop_assert!(wildcard_cfg.validate().is_err());
    }
}
