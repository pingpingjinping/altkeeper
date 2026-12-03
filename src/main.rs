//! altkeeper: rinnova via Wi-Fi i profili di provisioning delle app installate
//! con un Apple ID gratuito, senza computer collegato e senza VPN.
//!
//!   altkeeper phone [--phone ip:porta]            legge i profili dal telefono
//!   altkeeper pair-usb [file]                     crea il pairing remoto via USB
//!   altkeeper login <apple-id>                    accede e salva l'account
//!   altkeeper apps                                elenca App ID e scadenze
//!   altkeeper renew [--phone ip:porta] [--dry-run] [--force] [--min-days N] [--bundle ID] [--installed-only] [--register-missing-app-ids]
//!   altkeeper profile-remove <uuid> [--phone ip:porta]   toglie un profilo (ne salva prima una copia)
//!   altkeeper profile-restore <file> [--phone ip:porta]  rimette un profilo salvato
//!   altkeeper serve [--bind ip:porta] [--pin PIN] [--dir cartella] [--phone ip:porta]
//!                    [--altserver] [--altserver-port N] [--dns-domain D --dns-address IP]
//!                                                  interfaccia web (stato, rinnovo, accesso Apple ID)
//!   altkeeper altserver [--port N] [--dir cartella] [--phone ip:porta]
//!                    [--dns-domain D --dns-address IP [--dns-port N]]
//!                                                  fa da AltServer per AltStore (Refresh All e installazioni)
//!
//! Se non indichi il telefono (`--phone` o ALTKEEPER_PHONE) lo cerca in rete via Bonjour.
//!
//! Con `--dns-domain` pubblica AltServer anche come record DNS normali, così AltStore lo trova
//! da fuori casa attraverso una VPN (iOS non manda Bonjour multicast nei tunnel, le query DNS sì).

mod altserver;
mod apple;
mod dnssd;
mod env;
mod fsperm;
mod i18n;
mod install_archive;
mod log;
mod phone;
mod profile;
mod profile_compat;
mod renewal_wait;
mod terminal;
mod web;
mod anisette_server;

use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, SystemTime};

use phone::dbg;

const PAIRING_FILE: &str = "rp-pairing.plist";

/// Yes is opt-in: empty or unrecognized responses must never save a password.
fn save_password_confirmed(answer: &str) -> bool {
    matches!(
        answer.trim().to_lowercase().as_str(),
        "s" | "si" | "sì" | "y" | "yes"
    )
}


const USAGE: &str = "uso: altkeeper <phone|pair-usb|login|apps|renew|profile-remove|\
                     profile-restore|serve|altserver|version> [opzioni]";
const USAGE_EN: &str = "usage: altkeeper <phone|pair-usb|login|apps|renew|profile-remove|\
                     profile-restore|serve|altserver|version> [options]";

/// Dove `profile-remove` tiene la copia dei profili tolti dal telefono.
const SAVED_DIR: &str = "profili-salvati";

/// Indirizzo del servizio `_remotepairing._tcp` dell'iPhone (di solito porta 49152):
/// da `--phone ip:porta` oppure dalla variabile d'ambiente ALTKEEPER_PHONE. Se manca non è
/// un errore: il telefono si cerca in rete.
fn phone_addr(opt: Option<String>) -> Result<Option<SocketAddr>, String> {
    opt.or_else(|| env::var("PHONE"))
        .filter(|s| !s.trim().is_empty())
        .map(|s| {
            s.trim()
                .parse()
                .map_err(|e| crate::tr!(format!("indirizzo del telefono non valido: {e}"), format!("invalid phone address: {e}")))
        })
        .transpose()
}

/// Porta su cui ascolta AltServer: `--altserver-port`/`--port`, altrimenti 49500.
fn altserver_port(opt: Option<String>) -> Result<u16, String> {
    opt.map(|v| v.parse::<u16>().map_err(|e| crate::tr!(format!("porta non valida: {e}"), format!("invalid port: {e}"))))
        .transpose()
        .map(|p| p.unwrap_or(49500))
}

/// Legge una rete nella forma `10.7.0.0/24`.
fn parse_cidr(s: &str) -> Result<(std::net::Ipv4Addr, u8), String> {
    let (ip, bits) = s
        .split_once('/')
        .ok_or_else(|| crate::tr!(format!("--dns-clients {s}: manca la lunghezza, per esempio 10.7.0.0/24"), format!("--dns-clients {s}: prefix length missing, e.g. 10.7.0.0/24")))?;
    let ip = ip.parse().map_err(|e| crate::tr!(format!("--dns-clients: indirizzo non valido: {e}"), format!("--dns-clients: invalid address: {e}")))?;
    let bits: u8 = bits.parse().map_err(|e| crate::tr!(format!("--dns-clients: /{bits} non valido: {e}"), format!("--dns-clients: invalid /{bits}: {e}")))?;
    if bits > 32 {
        return Err(crate::tr!(format!("--dns-clients: /{bits} non esiste, il massimo è /32"), format!("--dns-clients: /{bits} is invalid (maximum /32)")));
    }
    Ok((ip, bits))
}

/// Avvia, se richiesto, il server DNS che pubblica AltServer come record normali (DNS-SD
/// unicast). Serve per farsi trovare da AltStore quando il telefono non è sulla rete di casa:
/// iOS non manda le richieste Bonjour multicast dentro le VPN, ma le query DNS sì.
fn start_dnssd(opt: impl Fn(&str) -> Option<String>, altserver_port: u16) -> Result<(), String> {
    let Some(domain) = opt("--dns-domain") else { return Ok(()) };
    let address: std::net::Ipv4Addr = opt("--dns-address")
        .ok_or(crate::tr!(
            "--dns-domain vuole anche --dns-address <ip>: l'indirizzo a cui il telefono si collega, di solito quello della VPN di questa macchina",
            "--dns-domain requires --dns-address <ip>: the address the phone connects to, usually this machine's VPN address"
        ))?
        .parse()
        .map_err(|e| crate::tr!(format!("--dns-address non valido: {e}"), format!("invalid --dns-address: {e}")))?;
    let port: u16 = match opt("--dns-port") {
        Some(p) => p.parse().map_err(|e| crate::tr!(format!("--dns-port non valido: {e}"), format!("invalid --dns-port: {e}")))?,
        None => 5533,
    };
    // Da dove arrivano i client: serve perché iOS scopre il dominio chiedendo del "rovescio"
    // del proprio indirizzo. Se non si indica, si assume la /24 dell'indirizzo pubblicato.
    let clients = match opt("--dns-clients") {
        Some(cidr) => parse_cidr(&cidr)?,
        None => (address, 24),
    };
    let zone = dnssd::Zone::new(
        &domain,
        &altserver::instance_name(),
        &altserver::id()?,
        altserver_port,
        address,
        clients,
    );
    dnssd::start(zone, SocketAddr::from(([0, 0, 0, 0], port)))?;
    Ok(())
}

/// Si collega al telefono, all'indirizzo indicato o a quello trovato in rete.
async fn open_phone(
    addr: Option<SocketAddr>,
    say: &mut dyn FnMut(&str),
) -> Result<phone::PhoneLink, String> {
    open_phone_with_route(addr, say).await.map(|(_, link)| link)
}

async fn open_phone_with_route(
    addr: Option<SocketAddr>,
    say: &mut dyn FnMut(&str),
) -> Result<(phone::Via, phone::PhoneLink), String> {
    let (found, link) = phone::connect_auto(addr, PAIRING_FILE, &mut *say).await?;
    if found == phone::Via::Usb {
        say(crate::tr!("Collegato via USB", "Connected via USB"));
    } else if addr.map(phone::Via::Wifi) != Some(found) {
        say(&crate::tr!(format!("Telefono trovato a {found}"), format!("Found phone at {found}")));
    }
    Ok((found, link))
}

/// Legge e interpreta tutti i profili presenti sul telefono.
async fn phone_profiles(
    link: &mut phone::PhoneLink,
) -> Result<Vec<profile::PhoneProfile>, String> {
    let raw = link.profiles().await?;
    Ok(raw.iter().filter_map(|r| profile::parse(r)).collect())
}

fn profile_line(p: &profile::PhoneProfile) -> String {
    let expiry = p.expires_text();
    let days = p.days_left().map(|d| d.to_string()).unwrap_or("?".into());
    crate::tr!(
        format!("   {}  [{}]  scade {expiry} ({days} giorni)", p.name, p.uuid),
        format!("   {}  [{}]  expires {expiry} ({days} days)", p.name, p.uuid),
    )
}

fn print_profile(p: &profile::PhoneProfile) {
    println!("{}", profile_line(p));
}

async fn cmd_phone(addr: Option<SocketAddr>) -> Result<(), String> {
    let mut link = open_phone(addr, &mut |s| println!("{s}")).await?;
    let profiles = phone_profiles(&mut link).await?;
    println!("{}", crate::tr!(format!("{} profili installati sul telefono:", profiles.len()), format!("{} profiles installed on the phone:", profiles.len())));
    profiles.iter().for_each(print_profile);
    Ok(())
}

async fn cmd_login(apple_id: Option<String>) -> Result<(), String> {
    let apple_id = apple_id.ok_or(crate::tr!("uso: altkeeper login <apple-id>", "usage: altkeeper login <apple-id>"))?;
    let password = rpassword::prompt_password(crate::tr!(format!("Password di {apple_id}: "), format!("Password for {apple_id}: ")))
        .map_err(dbg)?;
    let password = password.trim().to_string();
    if password.is_empty() {
        return Err(crate::tr!("password vuota", "empty password").into());
    }

    apple::set_interactive(true);
    let mut sess = apple::open_session(Path::new("."), &apple_id, &password).await?;
    let team = apple::pick_team(&mut sess, None, true).await?;
    println!("{}", crate::tr!(
        format!("Accesso riuscito. Team: {} ({})", team.name.as_deref().unwrap_or("<senza nome>"), team.team_id),
        format!("Signed in successfully. Team: {} ({})", team.name.as_deref().unwrap_or("<unnamed>"), team.team_id)
    ));

    let answer = match terminal::prompt_line(crate::tr!(
        "Salvare la password su questo server per i rinnovi automatici (file riservato a root)? [s/N] ",
        "Save the password on this server for automatic renewals (restricted file)? [y/N] ",
    )) {
        Ok(answer) => answer,
        // A noninteractive session may still save the account without its password.
        // EOF must never be interpreted as approval to store credentials.
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => String::new(),
        Err(e) => return Err(dbg(e)),
    };
    let save = save_password_confirmed(&answer);

    apple::save_account(
        Path::new("."),
        &apple::Account {
            apple_id,
            password: if save { password } else { String::new() },
            team_id: Some(team.team_id),
        },
    )?;
    println!("{}", crate::tr!("Account salvato in account.json (permessi 600).", "Account saved to account.json (restricted permissions)."));
    Ok(())
}

async fn cmd_apps() -> Result<(), String> {
    let acc = apple::load_account(Path::new("."))?;
    apple::set_interactive(false);
    let mut sess = apple::open_session(Path::new("."), &acc.apple_id, &acc.password).await?;
    let team = apple::pick_team(&mut sess, acc.team_id.as_deref(), false).await?;
    let ids = apple::app_ids(&mut sess, &team).await?;
    println!("Team {}: {} App ID", team.team_id, ids.len());
    for a in &ids {
        let exp = a
            .expiration_date
            .map(|d| d.to_xml_format())
            .unwrap_or_else(|| "-".into());
        println!("{}", crate::tr!(format!("   {}  ({})  scade {}", a.identifier, a.name, exp), format!("   {}  ({})  expires {}", a.identifier, a.name, exp)));
    }
    Ok(())
}

async fn cmd_renew(
    addr: Option<SocketAddr>,
    dry_run: bool,
    force: bool,
    min_days: i64,
    bundle_filter: Option<&str>,
    installed_only: bool,
    register_missing_app_ids: bool,
    wait_control: Option<&renewal_wait::Control>,
    tfa: Option<std::sync::Arc<apple::TfaChannel>>,
    say: &mut dyn FnMut(&str),
) -> Result<(), String> {
    let acc = apple::load_account(Path::new("."))?;
    let team_id = acc.team_id.clone().ok_or("team not saved: sign in again")?;

    // Keep AltStore installs and refreshes from changing the device's signing
    // state between the compatibility check and profile installation.
    let _phone_guard = altserver::phone_lock();
    say("Connecting to the phone...");
    let (route, mut link) = open_phone_with_route(addr, &mut *say).await?;
    let standalone_control = renewal_wait::Control::default();
    let wait_control = wait_control.unwrap_or(&standalone_control);
    let profiles = phone_profiles(&mut link).await?;
    let mine = profiles
        .iter()
        .filter(|p| p.team_id.as_deref() == Some(team_id.as_str()))
        .count();
    say(&format!(
        "{} profiles on the phone, {} for team {team_id}",
        profiles.len(),
        mine
    ));
    let installed = match phone::with_timeout("Installed app lookup", Duration::from_secs(30), link.installed_apps()).await {
        Ok(apps) => {
            say(&format!("Detected {} installed user apps on the iPhone.", apps.len()));
            Some(apps)
        }
        Err(err) => {
            say(&format!("WARNING: installed-app lookup failed: {err}"));
            if installed_only {
                say("FALLBACK: checking ALL known profiles for this Apple team, regardless of expiry.");
            }
            None
        }
    };
    let fallback_renew_all = installed_only && installed.is_none();
    let udid = match link.provisioning_udid().await {
        Ok(udid) => Some(udid),
        Err(error) => {
            say(&format!("WARNING: could not read the iPhone's device identifier: {error}"));
            None
        }
    };
    let backups = profile::saved_backups(Path::new(SAVED_DIR), &team_id);
    let now = SystemTime::now();
    let assessments = profile_compat::assess_profiles(
        &profiles, &backups, installed.as_ref(), &team_id, udid.as_deref(), now,
    );
    let bundles: Vec<_> = assessments.iter().map(|p| p.bundle).collect();
    // Use the shortest remaining lifetime in each app/extension group, so an
    // expiring extension triggers renewal for all related profiles.
    let mut group_days = std::collections::HashMap::new();
    for p in &assessments {
        let root = profile::group_root(p.bundle, &bundles, &team_id);
        let days = p.compatible_until.map_or(-1, |expiry| profile::days_until(expiry, now));
        group_days.entry(root).and_modify(|left: &mut i64| *left = (*left).min(days)).or_insert(days);
    }

    // Si decide cosa rinnovare prima di parlare con Apple: se niente è in scadenza non si
    // accede affatto (meno login, meno rischio che Apple limiti le richieste).
    let mut due = Vec::new();
    let mut rejected = Vec::new();
    let mut requested_found = false;
    for p in &assessments {
        let bundle = p.bundle;
        let root = profile::group_root(bundle, &bundles, &team_id);
        if let Some(selected) = bundle_filter {
            if selected != root { continue; }
            requested_found = true;
        }
        if installed_only && installed.as_ref().is_some_and(|apps| {
            !profile_compat::installed_contains(apps, root, &team_id)
                && !profile_compat::installed_contains(apps, bundle, &team_id)
        }) {
            say(&format!("   {bundle}: host app not installed, skipping"));
            continue;
        }
        let profile_status = match p.compatible_until {
            None => "no verified compatible profile on the iPhone".to_owned(),
            Some(expiry) if expiry <= now => "compatible profile has expired".to_owned(),
            Some(expiry) => format!(
                "compatible profile expires in {} days",
                profile::days_until(expiry, now),
            ),
        };
        if !force && !fallback_renew_all && group_days[root] > min_days {
            say(&format!("   {bundle}: {profile_status}, no renewal needed"));
            continue;
        }
        match &p.requirements {
            Ok(requirements) if requirements.has_certificate_reference() => {
                due.push((bundle, profile_status, requirements));
            }
            Ok(_) => reject_profile(bundle,
                p.latest_issue.clone().map_or(
                    "No signing-certificate reference for the installed bundle was available.".into(),
                    |reason| format!("{reason} (no signing-certificate reference available)"),
                ),
                &mut rejected, say),
            Err(error) => reject_profile(bundle, (*error).into(), &mut rejected, say),
        }
    }
    if bundle_filter.is_some() && !requested_found {
        return Err("Selected app has no provisioning profile for the configured Apple team.".into());
    }
    if due.is_empty() {
        renewal_completion(&[], &rejected, 0)?;
        say("Nothing to renew: skipping Apple sign-in.");
        return Ok(());
    }

    say("Signing in to Apple...");
    // Keep CLI renewal noninteractive. Web jobs share the existing verification
    // channel used by browser sign-in and IPA installation.
    let mut sess = if let Some(channel) = tfa {
        say("Apple may request two-factor authentication; enter the code in the web dashboard.");
        apple::open_session_web(Path::new("."), &acc.apple_id, &acc.password, channel).await?
    } else {
        apple::set_interactive(false);
        apple::open_session(Path::new("."), &acc.apple_id, &acc.password).await?
    };
    let team = apple::pick_team(&mut sess, Some(&team_id), false).await?;
    let (ids, mut available_quantity) = apple::app_ids_with_quota(&mut sess, &team).await?;
    match available_quantity {
        Some(n) => say(&format!("Apple reports {n} remaining App ID registration slot(s).")),
        None => say("Apple did not report remaining App ID registration slots."),
    }

    let mut done = 0;
    let mut missing_app_ids = Vec::new();
    for (bundle, profile_status, requirements) in due {
        let app = if let Some(existing) = ids.iter().find(|a| a.identifier == bundle) {
            existing.clone()
        } else if register_missing_app_ids && apple::quota_exhausted(available_quantity) {
            // Avoid futile Apple developer-service requests once the free-team quota
            // is exhausted. Keep other registered apps renewing normally.
            say(&format!("   {bundle}: no App ID and Apple reports no registration quota remaining; skipping"));
            say(&format!("MISSING_APP_ID {bundle}"));
            missing_app_ids.push(bundle);
            continue;
        } else if register_missing_app_ids && dry_run {
            say(&format!("   {bundle}: {profile_status}, WOULD REGISTER missing App ID (dry run)"));
            // Simulate the quota consumption so previews of several missing IDs
            // cannot promise more registrations than Apple currently allows.
            if let Some(n) = available_quantity.as_mut() {
                *n = n.saturating_sub(1);
            }
            continue;
        } else if register_missing_app_ids {
            // The candidate comes only from a profile belonging to the configured
            // team, rather than from user input or stale Apple account data.
            say(&format!("   {bundle}: App ID missing on Apple; attempting registration..."));
            match apple::register_renewal_app_id(&mut sess, &team, bundle).await {
                Ok(created) if created.identifier == bundle => {
                    if let Some(n) = available_quantity.as_mut() {
                        *n = n.saturating_sub(1);
                    }
                    say(&format!("   {bundle}: App ID registered successfully"));
                    created
                }
                Ok(_) => {
                    say(&format!("   {bundle}: Apple returned a different App ID, skipping"));
                    say(&format!("MISSING_APP_ID {bundle}"));
                    missing_app_ids.push(bundle);
                    continue;
                }
                Err(error) => {
                    say(&format!("   {bundle}: App ID registration failed: {error}"));
                    say(&format!("MISSING_APP_ID {bundle}"));
                    missing_app_ids.push(bundle);
                    continue;
                }
            }
        } else {
            say(&format!("   {bundle}: no matching App ID on Apple, skipping"));
            say(&format!("MISSING_APP_ID {bundle}"));
            missing_app_ids.push(bundle);
            continue;
        };
        if dry_run {
            say(&format!("   {bundle}: {profile_status}, WOULD RENEW (dry run)"));
            continue;
        }
        say(&format!("   {bundle}: {profile_status}, downloading a new profile..."));
        let (bytes, expected, expiry) = match apple::prepare_renewal_profile(&mut sess, &team, &app, requirements, say).await {
            Ok(result) => result,
            Err(error) => {
                reject_profile(bundle, error, &mut rejected, say);
                continue;
            }
        };
        say(&format!("      new compatible profile expires {}", plist::Date::from(expiry).to_xml_format()));
        let mut first_link = Some(link);
        let completion = renewal_wait::await_install(
            || {
                let existing = first_link.take();
                let profile_bytes = bytes.clone();
                async move {
                    let mut request_link = match existing {
                        Some(link) => link,
                        None => phone::reconnect(route, PAIRING_FILE).await
                            .map_err(renewal_wait::AttemptError::Retryable)?,
                    };
                    request_link.install_renewal_profile(profile_bytes).await?;
                    Ok(request_link)
                }
            },
            || phone::probe_profile(route, PAIRING_FILE, &expected.uuid, &team_id),
            wait_control,
            renewal_wait::Policy::default(),
            |reason| match reason {
                renewal_wait::WaitReason::NoResponse => say("WAITING_FOR_PHONE No install response after 60 seconds. Keeping the request pending; unlock the iPhone and keep it awake. Waiting stops if the phone disconnects."),
                renewal_wait::WaitReason::SocketTimeout(error) => say(&format!("WAITING_FOR_PHONE Install socket timed out ({error}). Reconnecting to verify the downloaded profile; waiting while the iPhone remains reachable. Unlock it and keep it awake.")),
            },
        ).await.map_err(|e| format!("Profile install: {e}"))?;
        link = match completion {
            renewal_wait::Completion::Acknowledged(link) => link,
            renewal_wait::Completion::Verified => {
                say("      New profile verified on the iPhone despite a missing install response.");
                // An unanswered or failed stream has already been discarded.
                phone::reconnect(route, PAIRING_FILE).await?
            }
        };
        let installed_profiles = phone::with_timeout("Installed profile verification",
            Duration::from_secs(15), phone_profiles(&mut link)).await?;
        let verified = installed_profiles.iter()
            .find(|p| p.uuid.eq_ignore_ascii_case(&expected.uuid))
            .ok_or_else(|| "The new profile UUID was not found on the iPhone after installation.".to_owned())
            .and_then(|p| requirements.check_new(p, SystemTime::now()));
        if let Err(error) = verified {
            reject_profile(bundle, error, &mut rejected, say);
            continue;
        }
        say("      installed on the phone");
        say(&format!("RENEWED {bundle}"));
        done += 1;
    }

    if !dry_run && done > 0 {
        say("Final check on the phone:");
        let after = phone_profiles(&mut link).await?;
        for p in after.iter().filter(|p| p.team_id.as_deref() == Some(team_id.as_str())) {
            say(&profile_line(p));
        }
    }
    renewal_completion(&missing_app_ids, &rejected, done)
}

fn reject_profile<'a>(
    bundle: &'a str, error: String, rejected: &mut Vec<(&'a str, String)>,
    say: &mut dyn FnMut(&str),
) {
    say(&format!("   {bundle}: profile rejected ({error})"));
    say(&format!("PROFILE_REJECTED {bundle}"));
    rejected.push((bundle, error));
}

/// A skipped due profile is still an incomplete renewal, even if other apps
/// succeeded. Keep processing known IDs, then propagate failure to CLI/web
/// callers so scheduled retries and the final failure notification still run.
fn renewal_completion(missing_app_ids: &[&str], rejected: &[(&str, String)], renewed: usize) -> Result<(), String> {
    if missing_app_ids.is_empty() && rejected.is_empty() {
        return Ok(());
    }
    let mut details = Vec::new();
    if !missing_app_ids.is_empty() {
        details.push(format!("{} due profile(s) have no matching App ID on Apple ({})",
            missing_app_ids.len(), missing_app_ids.join(", ")));
    }
    if !rejected.is_empty() {
        details.push(format!("{} rejected ({})", rejected.len(), rejected.iter()
            .map(|(bundle, reason)| format!("{bundle}: {reason}")).collect::<Vec<_>>().join(", ")));
    }
    Err(format!("Renewal incomplete: {renewed} renewed. {}", details.join(". ")))
}

/// Toglie dal telefono il profilo con questo UUID, dopo averne salvato e riletto una copia in
/// `profili-salvati/` (si rimette con `profile-restore`). Serve a capire se iOS accetta i
/// profili nuovi per un'app installata con quello originale.
/// Validate an exact UUID, back up its original bytes, then remove only that profile.
/// The web endpoint also restricts deletion to the configured Apple team.
async fn remove_profile_with_backup(
    link: &mut phone::PhoneLink,
    uuid: &str,
    required_team: Option<&str>,
) -> Result<profile::PhoneProfile, String> {
    if uuid.is_empty() || uuid.len() > 64 || !uuid.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        return Err("Invalid profile UUID.".into());
    }
    let raw = link.profiles().await?;
    let (found, parsed) = raw
        .iter()
        .find_map(|r| {
            profile::parse(r)
                .filter(|p| p.uuid.eq_ignore_ascii_case(uuid))
                .map(|p| (r, p))
        })
        .ok_or("Profile not found on the iPhone.")?;
    if let Some(team) = required_team {
        if parsed.team_id.as_deref() != Some(team) || parsed.bundle_id.is_none() {
            return Err("Refusing to remove a profile outside your Apple team.".into());
        }
    }

    std::fs::create_dir_all(SAVED_DIR).map_err(dbg)?;
    fsperm::restrict_dir(Path::new(SAVED_DIR)).map_err(dbg)?;
    let path = Path::new(SAVED_DIR).join(format!("{}.mobileprovision", parsed.uuid));
    fsperm::write_private(&path, found).map_err(dbg)?;
    if std::fs::read(&path).map_err(dbg)? != *found {
        return Err("Profile backup verification failed; nothing was removed.".into());
    }
    link.remove_profile(&parsed.uuid).await?;
    Ok(parsed)
}

async fn cmd_profile_remove(addr: Option<SocketAddr>, uuid: Option<String>) -> Result<(), String> {
    let uuid = uuid.ok_or(crate::tr!("uso: altkeeper profile-remove <uuid>", "usage: altkeeper profile-remove <uuid>"))?;
    let mut link = open_phone(addr, &mut |s| println!("{s}")).await?;
    let parsed = remove_profile_with_backup(&mut link, &uuid, None).await?;
    println!("{}", crate::tr!(
        format!("Tolto dal telefono: {} [{}] (copia in {})", parsed.name, parsed.uuid, SAVED_DIR),
        format!("Removed from the phone: {} [{}] (backup in {})", parsed.name, parsed.uuid, SAVED_DIR)
    ));
    Ok(())
}

/// Rimette sul telefono un profilo salvato da `profile-remove`.
async fn cmd_profile_restore(addr: Option<SocketAddr>, file: Option<String>) -> Result<(), String> {
    let file = file.ok_or(crate::tr!("uso: altkeeper profile-restore <file>", "usage: altkeeper profile-restore <file>"))?;
    let bytes = std::fs::read(&file).map_err(dbg)?;
    let parsed = profile::parse(&bytes).ok_or(crate::tr!("il file non è un profilo valido", "the file is not a valid provisioning profile"))?;
    let mut link = open_phone(addr, &mut |s| println!("{s}")).await?;
    link.install_profile(bytes).await?;
    println!("{}", crate::tr!(format!("Rimesso sul telefono: {}  [{}]", parsed.name, parsed.uuid), format!("Restored on the phone: {}  [{}]", parsed.name, parsed.uuid)));
    Ok(())
}

/// Aspetta la richiesta di chiusura del sistema: SIGTERM su Unix (`docker stop`, systemd),
/// chiusura della finestra o spegnimento su Windows. Ctrl-C è gestito a parte.
#[cfg(unix)]
async fn terminated() {
    use tokio::signal::unix::{signal, SignalKind};
    match signal(SignalKind::terminate()) {
        Ok(mut term) => {
            term.recv().await;
        }
        Err(_) => std::future::pending::<()>().await,
    }
}

#[cfg(windows)]
async fn terminated() {
    use tokio::signal::windows::{ctrl_close, ctrl_shutdown};
    let (Ok(mut close), Ok(mut shutdown)) = (ctrl_close(), ctrl_shutdown()) else {
        return std::future::pending::<()>().await;
    };
    tokio::select! {
        _ = close.recv() => {}
        _ = shutdown.recv() => {}
    }
}

#[cfg(not(any(unix, windows)))]
async fn terminated() {
    std::future::pending::<()>().await
}

fn main() -> Result<(), String> {
    // Il future di `run()` è grande in debug: su Windows lo stack di main è di 1 MB e
    // andrebbe in overflow, quindi il runtime gira su un thread con 16 MiB di stack.
    std::thread::Builder::new()
        .name("altkeeper-main".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(|| -> Result<(), String> {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?
                .block_on(run())
        })
        .map_err(|e| e.to_string())?
        .join()
        .unwrap_or_else(|_| Err("main thread panicked".to_string()))
}

async fn run() -> Result<(), String> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();
    isideload::init().map_err(dbg)?;
    // RUST_LOG=debug mostra i messaggi delle librerie. Attenzione: a livello debug
    // idevice stampa anche le chiavi del pairing: non usarlo su log condivisi.
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return Err(crate::tr!(USAGE, USAGE_EN).into());
    }
    let cmd = args.remove(0);
    if cmd == "__anisette-local-worker" {
        if args.iter().any(|arg| arg == "--supervised") {
            // Parent holds stdin open; EOF also stops the native worker after an abrupt parent exit.
            std::thread::spawn(|| {
                let _ = std::io::copy(&mut std::io::stdin(), &mut std::io::sink());
                std::process::exit(0);
            });
        }
        anisette_server::serve_default(std::env::current_dir().map_err(dbg)?).await;
        return match anisette_server::local_status() {
            anisette_server::LocalStatus::Unavailable(reason) => Err(reason),
            _ => Ok(()),
        };
    }
    let flag = |name: &str| args.iter().any(|a| a == name);
    let opt = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };

    // A command-level --help must not try to authenticate or access a device.
    if matches!(cmd.as_str(), "help" | "--help" | "-h") || flag("--help") || flag("-h") {
        println!("{}", crate::tr!(USAGE, USAGE_EN));
        return Ok(());
    }

    match cmd.as_str() {
        "version" | "--version" | "-V" => {
            println!("altkeeper {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "phone" => cmd_phone(phone_addr(opt("--phone"))?).await,
        "pair-usb" => {
            let out = args.first().cloned().unwrap_or_else(|| PAIRING_FILE.into());
            phone::pair_usb(&out).await?;
            println!("{}", crate::tr!(format!("pairing remoto creato e salvato in {out}"), format!("Remote pairing created and saved to {out}")));
            Ok(())
        }
        "login" => cmd_login(args.first().cloned()).await,
        "apps" => cmd_apps().await,
        "renew" => {
            let min_days = opt("--min-days")
                .map(|v| v.parse::<i64>().map_err(|e| crate::tr!(format!("--min-days non valido: {e}"), format!("invalid --min-days: {e}"))))
                .transpose()?
                .unwrap_or(3);
            let bundle = opt("--bundle");
            let force = flag("--force");
            // Default CLI renewal (e.g. cron) and web "due" use installed-only.
            // Explicit --force without --installed-only retains manual override behavior.
            let installed_only = flag("--installed-only") || (!force && bundle.is_none());
            cmd_renew(
                phone_addr(opt("--phone"))?,
                flag("--dry-run"),
                force,
                min_days,
                bundle.as_deref(),
                installed_only,
                flag("--register-missing-app-ids"),
                None,
                None,
                &mut |s| println!("{s}"),
            )
            .await
        }
        "serve" => {
            let bind: SocketAddr = opt("--bind")
                .unwrap_or_else(|| "127.0.0.1:8787".into())
                .parse()
                .map_err(|e| crate::tr!(format!("--bind non valido (serve ip:porta): {e}"), format!("invalid --bind (expected ip:port): {e}")))?;
            // Meglio la variabile d'ambiente: un PIN sulla riga di comando si vede con `ps`.
            let pin = opt("--pin")
                .or_else(|| env::var("WEB_PIN"))
                .filter(|p| !p.is_empty());
            if let Some(dir) = opt("--dir") {
                std::env::set_current_dir(&dir).map_err(|e| crate::tr!(format!("--dir {dir}: {e}"), format!("--dir {dir}: {e}")))?;
            }
            let phone = phone_addr(opt("--phone"))?;
            web::check_options(bind, &pin)?;
            log::init(Path::new("."));
            apple::anisette_url(env::var("ANISETTE_URL").as_deref())?;
            if apple::anisette_choice(Path::new("."))?.url == apple::LOCAL_ANISETTE_URL {
                anisette_server::ensure_started(Path::new("."))?;
            }
            if flag("--altserver") {
                let port = altserver::start(altserver_port(opt("--altserver-port"))?, phone)?;
                start_dnssd(&opt, port)?;
            } else if opt("--dns-domain").is_some() {
                return Err(crate::tr!("--dns-domain serve solo insieme a --altserver", "--dns-domain requires --altserver").into());
            }
            web::serve(bind, pin, phone).await
        }
        "altserver" => {
            if let Some(dir) = opt("--dir") {
                std::env::set_current_dir(&dir).map_err(|e| crate::tr!(format!("--dir {dir}: {e}"), format!("--dir {dir}: {e}")))?;
            }
            log::init(Path::new("."));
            apple::anisette_url(env::var("ANISETTE_URL").as_deref())?;
            if apple::anisette_choice(Path::new("."))?.url == apple::LOCAL_ANISETTE_URL {
                anisette_server::ensure_started(Path::new("."))?;
            }
            let port = altserver::start(altserver_port(opt("--port"))?, phone_addr(opt("--phone"))?)?;
            start_dnssd(&opt, port)?;
            log::line(crate::tr!("AltServer attivo. Ctrl-C per fermarlo.", "AltServer running. Press Ctrl-C to stop."));
            tokio::select! {
                r = tokio::signal::ctrl_c() => r.map_err(dbg)?,
                _ = terminated() => {}
            }
            altserver::stop();
            Ok(())
        }
        "profile-remove" => {
            cmd_profile_remove(phone_addr(opt("--phone"))?, args.first().cloned()).await
        }
        "profile-restore" => {
            cmd_profile_restore(phone_addr(opt("--phone"))?, args.first().cloned()).await
        }
        _ => Err(crate::tr!(USAGE, USAGE_EN).into()),
    }
}

#[cfg(test)]
mod cli_tests {
    use super::save_password_confirmed;

    #[test]
    fn missing_due_app_ids_cannot_report_success() {
        let missing = ["com.example.app.TEAM", "com.example.app.TEAM.extension"];
        let error = super::renewal_completion(&missing, &[], 0).unwrap_err();
        assert!(error.contains("2 due profile(s)"));
        assert!(error.contains("0 renewed"));
        for bundle in missing { assert!(error.contains(bundle)); }
        let partial = super::renewal_completion(&missing[..1], &[], 2).unwrap_err();
        assert!(partial.contains("2 renewed"));
    }

    #[test]
    fn successful_and_no_op_renewals_remain_successful() {
        assert!(super::renewal_completion(&[], &[], 0).is_ok());
        assert!(super::renewal_completion(&[], &[], 3).is_ok());
    }

    #[test]
    fn confirmation_accepts_italian_and_english_yes() {
        for yes in ["s", "S", "si", "SÌ", "y", "Y", "yes", "YES", " yes\r\n"] {
            assert!(save_password_confirmed(yes), "{yes:?}");
        }
    }

    #[test]
    fn confirmation_never_saves_on_negative_or_missing_input() {
        for no in ["", "\r\n", " ", "n", "N", "no", "NO", "unknown"] {
            assert!(!save_password_confirmed(no), "{no:?}");
        }
    }
}


