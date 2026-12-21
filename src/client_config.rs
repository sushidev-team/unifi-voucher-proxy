//! The small, versioned configuration a client is allowed to read about itself.
//! UI choices never grant rights; scopes and request policy remain authoritative.

use std::collections::HashSet;

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::config::{Config, Scope};
use crate::error::{ProxyError, ProxyResult};
use crate::policy::{Ceilings, CreateVoucherRequest};
use crate::state::Caller;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct ClientProfile {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub interface: Interface,
    #[serde(default)]
    pub default_site: Option<String>,
    #[serde(default)]
    pub language: Option<String>,
    /// False restricts creation to the numerical parameters of a listed preset.
    /// A guest's name is still free text; it is not part of the preset match.
    #[serde(default = "yes")]
    pub allow_custom_vouchers: bool,
    #[serde(default)]
    pub voucher_presets: Vec<VoucherPreset>,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Interface {
    #[default]
    Standard,
    Reception,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VoucherPreset {
    pub label: String,
    pub minutes: u64,
    #[serde(default = "one")]
    pub guests: u32,
    #[serde(default = "one")]
    pub count: u32,
}

fn one() -> u32 {
    1
}

impl VoucherPreset {
    fn request(&self) -> CreateVoucherRequest {
        CreateVoucherRequest {
            name: self.label.clone(),
            count: self.count,
            time_limit_minutes: self.minutes,
            authorized_guest_limit: self.guests,
            data_usage_limit_m_bytes: None,
            rx_rate_limit_kbps: None,
            tx_rate_limit_kbps: None,
        }
    }

    fn matches(&self, req: &CreateVoucherRequest) -> bool {
        self.minutes == req.time_limit_minutes
            && self.guests == req.authorized_guest_limit
            && self.count == req.count
            && req.data_usage_limit_m_bytes.is_none()
            && req.rx_rate_limit_kbps.is_none()
            && req.tx_rate_limit_kbps.is_none()
    }
}

// Stored language IDs in the WiFi Vouchers client. The unqualified
// Portuguese and Chinese codes mean Brazilian and Simplified respectively.
const CLIENT_LANGUAGES: &[&str] = &[
    "en", "de", "fr", "it", "es", "pt", "pt-PT", "bg", "cs", "da", "et", "el", "ga", "hr", "lv",
    "lt", "hu", "mt", "nl", "pl", "ro", "sk", "sl", "fi", "sv", "ja", "zh", "zh-TW",
];

pub fn validate_profiles(cfg: &Config) -> Result<()> {
    let mut ids = HashSet::new();
    for profile in &cfg.client_profiles {
        if profile.id.is_empty()
            || profile.id.len() > 64
            || !profile
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            bail!("client profile id must be 1–64 letters, digits, hyphens or underscores");
        }
        if !ids.insert(&profile.id) {
            bail!("duplicate client profile id '{}'", profile.id);
        }
        if profile.name.trim().is_empty() || profile.name.chars().count() > 128 {
            bail!(
                "client profile '{}' needs a name of 1–128 characters",
                profile.id
            );
        }
        if profile
            .language
            .as_deref()
            .is_some_and(|l| !CLIENT_LANGUAGES.contains(&l))
        {
            bail!(
                "client profile '{}' has an unsupported client language",
                profile.id
            );
        }
        if profile.default_site.as_deref().is_some_and(|s| {
            s.is_empty()
                || s.len() > 128
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        }) {
            bail!(
                "client profile '{}' has an invalid default site",
                profile.id
            );
        }
        if profile.voucher_presets.len() > 6
            || (!profile.allow_custom_vouchers && profile.voucher_presets.is_empty())
        {
            bail!(
                "client profile '{}' needs 1–6 presets when custom vouchers are disabled",
                profile.id
            );
        }
        let mut labels = HashSet::new();
        for preset in &profile.voucher_presets {
            if !labels.insert(preset.label.trim().to_lowercase()) {
                bail!(
                    "client profile '{}' has duplicate preset labels",
                    profile.id
                );
            }
            preset
                .request()
                .enforce(Ceilings {
                    max_vouchers: 100,
                    max_validity_minutes: 1_000_000,
                })
                .map_err(|_| {
                    anyhow::anyhow!("client profile '{}' has an invalid preset", profile.id)
                })?;
        }
    }
    let mut token_names = HashSet::new();
    for token in &cfg.tokens {
        if !token_names.insert(&token.name) {
            bail!("duplicate token name '{}'", token.name);
        }
        let Some(id) = &token.client_profile else {
            continue;
        };
        let profile = cfg
            .client_profiles
            .iter()
            .find(|p| &p.id == id)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "token '{}' references unknown client profile '{id}'",
                    token.name
                )
            })?;
        if profile
            .default_site
            .as_ref()
            .is_some_and(|site| !token.allows_site(site))
        {
            bail!(
                "token '{}' cannot access its client profile's default site",
                token.name
            );
        }
        if token.has_scope(Scope::VouchersCreate) {
            for preset in &profile.voucher_presets {
                preset
                    .request()
                    .enforce(Ceilings {
                        max_vouchers: token.effective_max_vouchers(&cfg.limits),
                        max_validity_minutes: token.effective_max_validity(&cfg.limits),
                    })
                    .map_err(|_| {
                        anyhow::anyhow!(
                            "client profile '{id}' has a preset exceeding token '{}' limits",
                            token.name
                        )
                    })?;
            }
        }
    }
    Ok(())
}

impl Caller {
    pub fn enforce_client_policy(&self, request: &CreateVoucherRequest) -> ProxyResult<()> {
        if let Some(profile) = &self.client_profile {
            if !profile.allow_custom_vouchers
                && !profile.voucher_presets.iter().any(|p| p.matches(request))
            {
                return Err(ProxyError::Forbidden(
                    "this token may only issue its configured voucher presets".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn client_configuration(&self) -> Value {
        let mut value = json!({
            "service": "unifi-voucher-proxy", "schemaVersion": 1,
            "managed": self.client_profile.is_some(),
            "profile": self.client_profile.as_ref().map(|p| json!({
                "id": p.id, "name": p.name, "interface": p.interface,
                "defaultSite": p.default_site, "language": p.language,
                "allowCustomVouchers": p.allow_custom_vouchers, "voucherPresets": p.voucher_presets,
            })),
            "permissions": { "sites": self.token.sites, "scopes": self.token.scopes },
            "limits": { "maxVouchersPerRequest": self.ceilings.max_vouchers,
                "maxValidityMinutes": self.ceilings.max_validity_minutes },
        });
        // Hash only the client-facing contract, never deployment secrets or other profiles.
        value["revision"] = json!(hex::encode(Sha256::digest(value.to_string().as_bytes())));
        value
    }
}
