//! Compare a renewal with the signature iOS reports for the installed bundle.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::SystemTime;

use plist::{Dictionary, Value};

use crate::profile::{PhoneProfile, SigningCertificate};

pub const APP_GROUPS: &str = "com.apple.security.application-groups";
pub const MEMORY_LIMIT: &str = "com.apple.developer.kernel.increased-memory-limit";
const APP_ID: &str = "application-identifier";
const TEAM_ID: &str = "com.apple.developer.team-identifier";

pub type InstalledApps = HashMap<String, Value>;

pub struct ProfileStatus<'a> {
    pub bundle: &'a str,
    pub latest: Option<&'a PhoneProfile>,
    pub requirements: Result<SigningRequirements<'a>, &'static str>,
    pub compatible_until: Option<SystemTime>,
    pub status: &'static str,
    pub latest_issue: Option<String>,
}

pub fn assess_profiles<'a>(
    profiles: &'a [PhoneProfile],
    backups: &'a [PhoneProfile],
    apps: Option<&'a InstalledApps>,
    team: &'a str,
    udid: Option<&'a str>,
    now: SystemTime,
) -> Vec<ProfileStatus<'a>> {
    let mine = profiles
        .iter()
        .filter(|p| p.team_id.as_deref() == Some(team));
    let mut latest_by_bundle: BTreeMap<_, _> = crate::profile::latest_by_bundle(mine.clone())
        .into_iter()
        .filter_map(|p| Some((p.bundle_id.as_deref()?, Some(p))))
        .collect();
    if let Some(apps) = apps {
        for (lookup_id, record) in apps {
            let Some((prefix, bundle)) = record
                .as_dictionary()
                .and_then(|app| app.get("Entitlements"))
                .and_then(Value::as_dictionary)
                .and_then(|claims| {
                    let (prefix, bundle) = claims.get(APP_ID)?.as_string()?.split_once('.')?;
                    let signed_team = claims
                        .get(TEAM_ID)
                        .and_then(Value::as_string)
                        .unwrap_or(prefix);
                    (signed_team == team && !bundle.is_empty() && !bundle.contains('*'))
                        .then_some((prefix, bundle))
                })
            else {
                continue;
            };
            if !prefix.is_empty()
                && (lookup_id == bundle
                    || lookup_id == crate::profile::profile_app_id(bundle, team))
            {
                latest_by_bundle.entry(bundle).or_insert(None);
            }
        }
    }
    latest_by_bundle
        .into_iter()
        .map(|(bundle, latest)| {
            let mut same_bundle = mine
                .clone()
                .filter(|p| p.bundle_id.as_deref() == Some(bundle));
            let requirements = (|| {
                let udid = udid.ok_or("The iPhone's device identifier could not be read.")?;
                let apps = apps
                    .ok_or("Installed app signing metadata could not be read from the iPhone.")?;
                SigningRequirements::for_bundle(
                    same_bundle.clone().chain(backups),
                    apps,
                    team,
                    bundle,
                    udid,
                )
            })();
            let (compatible_until, status, latest_issue) = match &requirements {
                Ok(requirements) => {
                    let compatible_until = same_bundle
                        .clone()
                        .filter_map(|profile| requirements.compatible_until(profile, now).ok())
                        .max();
                    let latest_issue =
                        latest.and_then(|profile| requirements.check_new(profile, now).err());
                    let status = if !requirements.from_signature {
                        "profile_only"
                    } else if compatible_until.is_some_and(|expiry| expiry > now) {
                        "compatible"
                    } else if compatible_until.is_some() {
                        "expired"
                    } else if requirements.has_certificate_reference()
                        || same_bundle.all(|p| !requirements.missing(p).is_empty())
                    {
                        "no_match"
                    } else {
                        "unknown"
                    };
                    (compatible_until, status, latest_issue)
                }
                Err(reason) => (None, "unknown", Some((*reason).into())),
            };
            ProfileStatus {
                bundle,
                latest,
                requirements,
                compatible_until,
                status,
                latest_issue,
            }
        })
        .collect()
}

pub fn installed_contains(apps: &InstalledApps, bundle: &str, team: &str) -> bool {
    apps.contains_key(bundle) || apps.contains_key(crate::profile::profile_app_id(bundle, team))
}

fn app_record<'a>(apps: &'a InstalledApps, bundle: &str, team: &str) -> Option<&'a Dictionary> {
    if let Some(value) = apps.get(bundle) {
        return value.as_dictionary();
    }
    // Some InstallationProxy responses use an unsuffixed lookup key. The
    // entitlement still needs to name the exact signed bundle.
    let app = apps
        .get(crate::profile::profile_app_id(bundle, team))?
        .as_dictionary()?;
    app.get("Entitlements")?
        .as_dictionary()?
        .get(APP_ID)?
        .as_string()?
        .split_once('.')
        .filter(|(_, id)| *id == bundle)?;
    Some(app)
}

pub struct SigningRequirements<'a> {
    team: &'a str,
    bundle: &'a str,
    udid: &'a str,
    entitlements: Vec<&'a Dictionary>,
    certificates: Vec<&'a SigningCertificate>,
    pub from_signature: bool,
}

impl<'a> SigningRequirements<'a> {
    pub fn for_bundle(
        profiles: impl IntoIterator<Item = &'a PhoneProfile>,
        apps: &'a InstalledApps,
        team: &'a str,
        bundle: &'a str,
        udid: &'a str,
    ) -> Result<Self, &'static str> {
        let history: Vec<_> = profiles
            .into_iter()
            .filter(|p| {
                p.team_id.as_deref() == Some(team)
                    && p.bundle_id.as_deref() == Some(bundle)
                    && device_allowed(p, udid)
            })
            .collect();
        let app = app_record(apps, bundle, team);
        let signature = app
            .and_then(|app| app.get("Entitlements"))
            .and_then(Value::as_dictionary);
        if let Some(claims) = signature {
            let signed_bundle = claims
                .get(APP_ID)
                .and_then(Value::as_string)
                .and_then(|id| id.split_once('.'))
                .map(|(_, bundle)| bundle);
            let signed_team = claims.get(TEAM_ID).and_then(Value::as_string);
            if signed_bundle != Some(bundle) || signed_team.is_some_and(|id| id != team) {
                return Err("Installed signing identity does not match the team and Bundle ID.");
            }
        } else if installed_contains(apps, bundle, team) {
            return Err("InstallationProxy did not return the app's signed entitlements.");
        }

        // Extension records may not be exposed by InstallationProxy. Keep
        // every authorization in the exact bundle's previous profiles.
        let entitlements = match signature {
            Some(claims) => vec![claims],
            None if !history.is_empty() => {
                history.iter().map(|p| &p.signing.entitlements).collect()
            }
            None => return Err("No previous signing profile was available for this iPhone."),
        };
        let signer_name = app
            .and_then(|app| app.get("SignerIdentity"))
            .and_then(Value::as_string)
            .filter(|name| {
                [
                    "Apple Development: ",
                    "iPhone Developer: ",
                    "Apple Distribution: ",
                    "iPhone Distribution: ",
                ]
                .iter()
                .any(|prefix| name.starts_with(prefix))
            });
        let mut certificates: Vec<&SigningCertificate> = Vec::new();
        for profile in history {
            let compatible = signature.is_none_or(|claims| {
                missing_entitlements(&profile.signing.entitlements, claims).is_empty()
            });
            for cert in &profile.signing.certificates {
                let plausible_signer = match signer_name {
                    Some(name) => cert.common_name.as_deref() == Some(name),
                    None => compatible,
                };
                if plausible_signer && !certificates.iter().any(|known| known.der == cert.der) {
                    certificates.push(cert);
                }
            }
        }

        Ok(Self {
            team,
            bundle,
            udid,
            entitlements,
            certificates,
            from_signature: signature.is_some(),
        })
    }

    pub fn has_certificate_reference(&self) -> bool {
        !self.certificates.is_empty()
    }

    /// Keep expired matches for the dashboard. Renewal also requires a future expiry.
    pub fn compatible_until(
        &self,
        profile: &PhoneProfile,
        now: SystemTime,
    ) -> Result<SystemTime, String> {
        let missing = self.missing(profile);
        if !missing.is_empty() {
            return Err(format!(
                "Missing or incompatible entitlements: {}",
                missing.join(", ")
            ));
        }
        self.check_identity_and_certs(profile, now)
    }

    pub fn check_new(&self, profile: &PhoneProfile, now: SystemTime) -> Result<SystemTime, String> {
        require_future(self.compatible_until(profile, now)?, now)
    }

    pub fn missing(&self, profile: &PhoneProfile) -> Vec<&str> {
        self.entitlements
            .iter()
            .flat_map(|requirements| {
                missing_entitlements(&profile.signing.entitlements, requirements)
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    fn check_identity_and_certs(
        &self,
        profile: &PhoneProfile,
        now: SystemTime,
    ) -> Result<SystemTime, String> {
        if profile.team_id.as_deref() != Some(self.team)
            || profile.bundle_id.as_deref() != Some(self.bundle)
        {
            return Err(
                "Profile Team ID or exact Bundle ID does not match the installed bundle.".into(),
            );
        }
        if !device_allowed(profile, self.udid) {
            return Err("The profile does not authorize this iPhone.".into());
        }
        let expires: SystemTime = profile.expires.ok_or("Profile expiry is missing.")?.into();
        if !self.has_certificate_reference() {
            return Err(
                "No signing-certificate reference for the installed bundle was available.".into(),
            );
        }
        // InstallationProxy doesn't expose the certificate DER. Require the new
        // allowlist to cover every possible signer in the reference profiles.
        if self.certificates.iter().any(|cert| {
            cert.not_before > now
                || !profile
                    .signing
                    .certificates
                    .iter()
                    .any(|candidate| candidate.der == cert.der)
        }) {
            return Err(
                "The profile does not authorize the existing signing certificate(s).".into(),
            );
        }
        Ok(self
            .certificates
            .iter()
            .map(|cert| cert.not_after)
            .fold(expires, SystemTime::min))
    }

    pub fn repair_plan(
        &self,
        issued: &PhoneProfile,
        now: SystemTime,
    ) -> Result<RepairPlan, String> {
        require_future(self.check_identity_and_certs(issued, now)?, now)?;
        let missing = self.missing(issued);
        if missing
            .iter()
            .any(|key| !matches!(*key, APP_GROUPS | MEMORY_LIMIT))
        {
            return Err(format!(
                "Missing or incompatible entitlements: {}",
                missing.join(", ")
            ));
        }
        let groups = if missing.contains(&APP_GROUPS) {
            // Apple replaces the app's group assignment set. Retain the exact
            // group identifiers already included in the newly issued profile.
            let mut groups = app_group_ids(&issued.signing.entitlements)?;
            for claims in &self.entitlements {
                groups.extend(app_group_ids(claims)?);
            }
            groups.into_iter().map(str::to_owned).collect()
        } else {
            Vec::new()
        };
        let memory = missing.contains(&MEMORY_LIMIT);
        if memory
            && self
                .entitlements
                .iter()
                .filter_map(|d| d.get(MEMORY_LIMIT))
                .any(|value| value.as_boolean() != Some(true))
        {
            return Err(
                "The signed increased-memory-limit value cannot be restored safely.".into(),
            );
        }
        Ok(RepairPlan { groups, memory })
    }
}

#[derive(Debug)]
pub struct RepairPlan {
    pub groups: Vec<String>,
    pub memory: bool,
}

impl RepairPlan {
    pub fn needed(&self) -> bool {
        self.memory || !self.groups.is_empty()
    }

    pub fn verify_preserved(
        &self,
        first: &PhoneProfile,
        updated: &PhoneProfile,
    ) -> Result<(), String> {
        let allowed = &updated.signing.entitlements;
        let mut lost = missing_entitlements(allowed, &first.signing.entitlements);
        if self.memory {
            lost.retain(|key| *key != MEMORY_LIMIT);
        }
        if lost.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "Reissued profile lost existing entitlements: {}",
                lost.join(", ")
            ))
        }
    }
}

fn device_allowed(profile: &PhoneProfile, udid: &str) -> bool {
    profile.signing.all_devices
        || profile
            .signing
            .devices
            .iter()
            .any(|id| id.eq_ignore_ascii_case(udid))
}

fn require_future(expires: SystemTime, now: SystemTime) -> Result<SystemTime, String> {
    if expires <= now {
        Err("The provisioning profile or existing signing certificate has expired.".into())
    } else {
        Ok(expires)
    }
}

fn app_group_ids(entitlements: &Dictionary) -> Result<BTreeSet<&str>, String> {
    let Some(value) = entitlements.get(APP_GROUPS) else {
        return Ok(BTreeSet::new());
    };
    value
        .as_array()
        .ok_or("The App Groups entitlement is not an array.")?
        .iter()
        .map(|value| {
            value
                .as_string()
                .filter(|id| id.starts_with("group.") && id.len() > 6 && !id.contains('*'))
                .ok_or_else(|| {
                    "The App Groups entitlement has an invalid group identifier.".to_owned()
                })
        })
        .collect()
}

fn missing_entitlements<'a>(allowed: &Dictionary, claims: &'a Dictionary) -> Vec<&'a str> {
    claims
        .iter()
        .filter(|(key, claim)| {
            !allowed
                .get(key)
                .is_some_and(|value| allows_value(key, value, claim))
        })
        .map(|(key, _)| key.as_str())
        .collect()
}

fn allows_value(key: &str, allowed: &Value, claim: &Value) -> bool {
    match (allowed, claim) {
        (Value::Array(allowed), Value::Array(claims)) => claims
            .iter()
            .all(|claim| allowed.iter().any(|value| allows_value(key, value, claim))),
        (Value::Dictionary(allowed), Value::Dictionary(claims)) => {
            missing_entitlements(allowed, claims).is_empty()
        }
        (Value::String(allowed), Value::String(claim))
            if matches!(
                key,
                "keychain-access-groups"
                    | "com.apple.developer.icloud-container-identifiers"
                    | "com.apple.developer.ubiquity-container-identifiers"
                    | "com.apple.developer.ubiquity-kvstore-identifier"
                    | "com.apple.developer.pass-type-identifiers"
            ) =>
        {
            allowed == claim
                || allowed
                    .strip_suffix('*')
                    .is_some_and(|prefix| claim.starts_with(prefix))
        }
        _ => allowed == claim,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::ProfileSigning;
    use std::time::{Duration, UNIX_EPOCH};

    const TEAM: &str = "ABCDE12345";
    const DEVICE: &str = "test-iphone";
    const LIVE: &str = "com.kdt.livecontainer.ABCDE12345";
    const YOUTUBE: &str = "com.google.ios.youtube.ABCDE12345";
    const GROUP: &str = "group.example.shared.ABCDE12345";
    const SIGNER: &str = "Apple Development: Example User";
    const KEYCHAIN: &str = "keychain-access-groups";

    fn date(day: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs((20_000 + day) * 86_400)
    }

    fn claims(bundle: &str, groups: &[&str], memory: Option<bool>) -> Dictionary {
        let mut claims = Dictionary::new();
        claims.insert(APP_ID.into(), format!("{TEAM}.{bundle}").into());
        claims.insert(TEAM_ID.into(), TEAM.into());
        claims.insert(
            KEYCHAIN.into(),
            Value::Array(vec![format!("{TEAM}.shared").into()]),
        );
        if !groups.is_empty() {
            claims.insert(
                APP_GROUPS.into(),
                Value::Array(groups.iter().copied().map(Value::from).collect()),
            );
        }
        if let Some(memory) = memory {
            claims.insert(MEMORY_LIMIT.into(), memory.into());
        }
        claims
    }

    fn installed(bundle: &str, claims: Dictionary) -> (String, Value) {
        let mut record = Dictionary::new();
        record.insert("Entitlements".into(), Value::Dictionary(claims));
        record.insert("SignerIdentity".into(), SIGNER.into());
        (bundle.into(), Value::Dictionary(record))
    }

    fn profile(uuid: &str, bundle: &str, day: u64, entitlements: Dictionary) -> PhoneProfile {
        PhoneProfile {
            uuid: uuid.into(),
            name: "Development".into(),
            team_id: Some(TEAM.into()),
            bundle_id: Some(bundle.into()),
            expires: Some(date(day).into()),
            signing: ProfileSigning {
                entitlements,
                certificates: vec![SigningCertificate {
                    der: vec![1, 2, 3],
                    common_name: Some(SIGNER.into()),
                    not_before: date(0),
                    not_after: date(365),
                }],
                devices: vec![DEVICE.into()],
                all_devices: false,
            },
        }
    }

    #[test]
    fn newer_incomplete_livecontainer_and_youtube_profiles_never_extend_effective_expiry() {
        let app = claims(LIVE, &[GROUP], Some(true));
        let profiles = [
            profile("working", LIVE, 7, app.clone()),
            profile(
                "missing-memory-and-group",
                LIVE,
                10,
                claims(LIVE, &[], None),
            ),
            profile("missing-group", YOUTUBE, 10, claims(YOUTUBE, &[], None)),
        ];
        let apps = InstalledApps::from([
            installed(LIVE, app),
            installed(YOUTUBE, claims(YOUTUBE, &[GROUP], None)),
        ]);
        let assessed = assess_profiles(&profiles, &[], Some(&apps), TEAM, Some(DEVICE), date(3));
        let live = assessed.iter().find(|item| item.bundle == LIVE).unwrap();
        assert_eq!(live.latest.unwrap().uuid, "missing-memory-and-group");
        assert_eq!(live.compatible_until, Some(date(7)));
        assert_eq!(live.status, "compatible");
        let reason = live.latest_issue.as_deref().unwrap();
        assert!(reason.contains(APP_GROUPS) && reason.contains(MEMORY_LIMIT));
        let youtube = assessed.iter().find(|item| item.bundle == YOUTUBE).unwrap();
        assert_eq!(youtube.latest.unwrap().uuid, "missing-group");
        assert_eq!(youtube.compatible_until, None);
        assert_eq!(youtube.status, "no_match");
        assert!(youtube
            .latest_issue
            .as_deref()
            .unwrap()
            .contains(APP_GROUPS));
    }

    #[test]
    fn repair_carries_forward_existing_groups_and_requires_the_exact_signed_values() {
        let groups = [GROUP, "group.example.other.ABCDE12345"];
        let signed = claims(LIVE, &groups, Some(true));
        let apps = InstalledApps::from([installed(LIVE, signed.clone())]);
        let original = profile("original", LIVE, 7, signed);
        let requirements =
            SigningRequirements::for_bundle([&original], &apps, TEAM, LIVE, DEVICE).unwrap();
        let additional_group = "group.example.portal.ABCDE12345";
        let mut issued = profile(
            "first",
            LIVE,
            10,
            claims(LIVE, &[groups[0], additional_group], Some(false)),
        );
        issued
            .signing
            .entitlements
            .insert("other.capability".into(), true.into());
        assert!(requirements.check_new(&issued, date(3)).is_err());
        let plan = requirements.repair_plan(&issued, date(3)).unwrap();
        assert!(plan.memory);
        assert_eq!(plan.groups, [groups[1], additional_group, groups[0]]);

        let mut repaired = profile(
            "repaired",
            LIVE,
            10,
            claims(LIVE, &[groups[1], additional_group, groups[0]], Some(true)),
        );
        repaired.signing.entitlements.insert(
            KEYCHAIN.into(),
            Value::Array(vec![format!("{TEAM}.*").into()]),
        );
        assert_eq!(
            requirements.check_new(&repaired, date(3)).unwrap(),
            date(10)
        );
        assert!(plan.verify_preserved(&issued, &repaired).is_err());
        repaired
            .signing
            .entitlements
            .insert("other.capability".into(), true.into());
        assert!(plan.verify_preserved(&issued, &repaired).is_ok());

        let wildcard = profile(
            "wildcard",
            LIVE,
            10,
            claims(LIVE, &["group.example.*"], Some(true)),
        );
        assert!(requirements
            .check_new(&wildcard, date(3))
            .unwrap_err()
            .contains(APP_GROUPS));
        assert!(requirements.repair_plan(&wildcard, date(3)).is_err());
    }

    #[test]
    fn candidate_requires_exact_signing_certificate_device_team_and_bundle() {
        let signed = claims(LIVE, &[GROUP], Some(true));
        let apps = InstalledApps::from([installed(LIVE, signed.clone())]);
        let original = profile("original", LIVE, 7, signed.clone());
        let requirements =
            SigningRequirements::for_bundle([&original], &apps, TEAM, LIVE, DEVICE).unwrap();
        let mut candidate = profile("new", LIVE, 10, signed);
        candidate.signing.certificates[0].der = vec![7];
        assert!(requirements
            .repair_plan(&candidate, date(3))
            .unwrap_err()
            .contains("certificate"));

        candidate.signing.certificates[0].der = vec![1, 2, 3];
        candidate.signing.devices = vec!["some-other-iphone".into()];
        assert!(requirements
            .check_new(&candidate, date(3))
            .unwrap_err()
            .contains("this iPhone"));

        candidate.signing.devices = vec![DEVICE.to_uppercase()];
        candidate.bundle_id = Some(YOUTUBE.into());
        assert!(requirements
            .check_new(&candidate, date(3))
            .unwrap_err()
            .contains("Bundle ID"));
        candidate.bundle_id = Some(LIVE.into());
        candidate.team_id = Some("OTHER".into());
        assert!(requirements
            .check_new(&candidate, date(3))
            .unwrap_err()
            .contains("Team ID"));
        candidate.team_id = Some(TEAM.into());
        candidate
            .signing
            .entitlements
            .insert(APP_ID.into(), format!("OTHER.{LIVE}").into());
        assert!(requirements
            .check_new(&candidate, date(3))
            .unwrap_err()
            .contains(APP_ID));
        assert!(requirements.repair_plan(&candidate, date(3)).is_err());
    }

    #[test]
    fn expired_signer_cannot_be_replaced_and_backup_does_not_count_as_installed() {
        let signed = claims(YOUTUBE, &[GROUP], None);
        let apps = InstalledApps::from([installed(YOUTUBE, signed.clone())]);
        let mut original = profile("old", YOUTUBE, 7, signed.clone());
        original.signing.certificates[0].not_after = date(5);
        let backups = [original];
        let assessed = assess_profiles(&[], &backups, Some(&apps), TEAM, Some(DEVICE), date(4));
        assert_eq!(assessed[0].status, "no_match");
        assert!(assessed[0].latest.is_none());
        let requirements = assessed[0].requirements.as_ref().unwrap();
        let candidate = profile("new", YOUTUBE, 10, signed);
        assert_eq!(
            requirements.check_new(&candidate, date(4)).unwrap(),
            date(5)
        );
        assert!(requirements
            .check_new(&candidate, date(6))
            .unwrap_err()
            .contains("expired"));
    }

    #[test]
    fn unavailable_signing_metadata_cannot_make_the_latest_profile_effective() {
        let profiles = [profile(
            "unverified",
            LIVE,
            7,
            claims(LIVE, &[GROUP], Some(true)),
        )];
        let assessment = assess_profiles(&profiles, &[], None, TEAM, Some(DEVICE), date(3));
        assert_eq!(assessment[0].status, "unknown");
        assert_eq!(assessment[0].compatible_until, None);
        assert!(assessment[0].requirements.is_err());
    }

    #[test]
    fn extension_without_metadata_keeps_all_known_groups_and_memory_permissions() {
        let extension = "com.kdt.livecontainer.ABCDE12345.LiveProcess.ABCDE12345";
        let profiles = [
            profile(
                "original",
                extension,
                7,
                claims(extension, &[GROUP], Some(true)),
            ),
            profile("incomplete", extension, 10, claims(extension, &[], None)),
        ];
        let apps = InstalledApps::from([installed(LIVE, claims(LIVE, &[GROUP], Some(true)))]);
        let assessment = assess_profiles(&profiles, &[], Some(&apps), TEAM, Some(DEVICE), date(3));
        let extension = assessment
            .iter()
            .find(|item| item.bundle == extension)
            .unwrap();
        assert_eq!(extension.status, "profile_only");
        assert_eq!(extension.compatible_until, Some(date(7)));
        let requirements = extension.requirements.as_ref().unwrap();
        assert!(requirements.check_new(&profiles[1], date(3)).is_err());
    }
}
