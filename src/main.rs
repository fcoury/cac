use std::ffi::OsString;
use std::fs;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const STATE_FILE: &str = "state.json";

#[derive(Debug, Parser)]
#[command(
    name = "cac",
    about = "Switch between saved Codex CLI authenticated users"
)]
struct Cli {
    /// Codex home to manage. Defaults to CODEX_HOME, then ~/.codex.
    #[arg(long, global = true)]
    codex_home: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Save the current Codex login as a named profile.
    Save {
        name: String,

        /// Replace an existing profile.
        #[arg(long)]
        force: bool,
    },

    /// Switch Codex CLI to a saved profile.
    Use {
        name: String,

        /// Allow replacing an unmanaged current auth.json.
        #[arg(long)]
        discard_current: bool,
    },

    /// List saved profiles.
    List,

    /// Show the active profile or unmanaged auth status.
    Status,

    /// Remove a saved profile.
    Remove {
        name: String,

        /// Allow removing the active profile metadata.
        #[arg(long)]
        force: bool,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    run(cli)
}

fn run(cli: Cli) -> Result<()> {
    let codex_home = resolve_codex_home(cli.codex_home)?;
    ensure_file_backed_auth(&codex_home)?;
    let store = Store::new(codex_home);

    match cli.command {
        Command::Save { name, force } => store.save(&ProfileName::parse(name)?, force),
        Command::Use {
            name,
            discard_current,
        } => store.use_profile(&ProfileName::parse(name)?, discard_current),
        Command::List => store.list(),
        Command::Status => store.status(),
        Command::Remove { name, force } => store.remove(&ProfileName::parse(name)?, force),
    }
}

fn resolve_codex_home(explicit: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return Ok(path);
    }

    if let Some(path) = std::env::var_os("CODEX_HOME").filter(|value| !value.is_empty()) {
        return Ok(PathBuf::from(path));
    }

    let home = dirs::home_dir().context("failed to resolve home directory")?;
    Ok(home.join(".codex"))
}

fn ensure_file_backed_auth(codex_home: &Path) -> Result<()> {
    let config_path = codex_home.join("config.toml");
    let Ok(contents) = fs::read_to_string(&config_path) else {
        return Ok(());
    };

    let config: toml::Value = contents
        .parse()
        .with_context(|| format!("failed to parse {}", config_path.display()))?;
    let Some(mode) = config
        .get("cli_auth_credentials_store")
        .and_then(toml::Value::as_str)
    else {
        return Ok(());
    };

    if mode.eq_ignore_ascii_case("file") {
        return Ok(());
    }

    bail!(
        "cac v1 only supports file-backed Codex auth; {} sets cli_auth_credentials_store={mode:?}",
        config_path.display()
    );
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProfileName(String);

impl ProfileName {
    fn parse(name: String) -> Result<Self> {
        if name.is_empty() || name.len() > 64 {
            bail!("profile names must be 1 to 64 characters long");
        }
        if !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            bail!("profile names may only contain letters, numbers, '.', '_', and '-'");
        }
        Ok(Self(name))
    }

    fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug)]
struct Store {
    codex_home: PathBuf,
    cac_home: PathBuf,
    profiles_home: PathBuf,
}

impl Store {
    fn new(codex_home: PathBuf) -> Self {
        let cac_home = codex_home.join("cac");
        let profiles_home = cac_home.join("profiles");
        Self {
            codex_home,
            cac_home,
            profiles_home,
        }
    }

    fn save(&self, name: &ProfileName, force: bool) -> Result<()> {
        let auth = self.read_current_auth()?.with_context(|| {
            format!(
                "no active Codex auth found at {}; run codex login first",
                self.auth_path().display()
            )
        })?;
        self.ensure_dirs()?;

        let auth_path = self.profile_auth_path(name);
        if auth_path.exists() && !force {
            bail!(
                "profile {:?} already exists; pass --force to replace it",
                name.as_str()
            );
        }

        let now = Utc::now();
        let created_at = self
            .read_profile_meta(name)
            .ok()
            .flatten()
            .map_or(now, |meta| meta.created_at);
        self.write_profile(name, &auth, created_at, now)?;
        self.write_state(&State {
            active_profile: Some(name.as_str().to_owned()),
            active_fingerprint: Some(fingerprint(&auth)),
            updated_at: now,
        })?;

        println!("saved current Codex auth as {}", name.as_str());
        Ok(())
    }

    fn use_profile(&self, name: &ProfileName, discard_current: bool) -> Result<()> {
        let target = self
            .read_profile_auth(name)?
            .with_context(|| format!("profile {:?} does not exist", name.as_str()))?;
        let state = self.read_state()?.unwrap_or_default();
        let current = self.read_current_auth()?;
        let current_fingerprint = current.as_deref().map(fingerprint);

        if self.current_auth_is_unmanaged(&state, current_fingerprint.as_deref())
            && !discard_current
        {
            bail!("current auth.json is not managed by cac; pass --discard-current to replace it");
        }

        let now = Utc::now();
        if let (Some(active), Some(current_auth)) = (&state.active_profile, &current)
            && active != name.as_str()
        {
            let active_name = ProfileName::parse(active.clone())?;
            if self.profile_auth_path(&active_name).exists() {
                let created_at = self
                    .read_profile_meta(&active_name)?
                    .map_or(now, |meta| meta.created_at);
                self.write_profile(&active_name, current_auth, created_at, now)?;
            }
        }

        self.write_current_auth(&target)?;
        self.write_state(&State {
            active_profile: Some(name.as_str().to_owned()),
            active_fingerprint: Some(fingerprint(&target)),
            updated_at: now,
        })?;

        println!("switched Codex auth to {}", name.as_str());
        println!("already-running Codex TUI/app-server sessions may need restart or reload");
        Ok(())
    }

    fn list(&self) -> Result<()> {
        let state = self.read_state()?.unwrap_or_default();
        let metas = self.profile_metas()?;

        if metas.is_empty() {
            println!("no saved profiles");
            return Ok(());
        }

        for (name, meta) in metas {
            let marker = if state.active_profile.as_deref() == Some(name.as_str()) {
                "*"
            } else {
                " "
            };
            println!(
                "{marker} {:<24} {:<10} {}",
                name,
                meta.auth_mode_label(),
                meta.display_identity()
            );
        }
        Ok(())
    }

    fn status(&self) -> Result<()> {
        let state = self.read_state()?.unwrap_or_default();
        let current = self.read_current_auth()?;
        let Some(current) = current else {
            println!("not logged in");
            return Ok(());
        };

        let current_fingerprint = fingerprint(&current);
        if let Some(active) = state.active_profile
            && state.active_fingerprint.as_deref() == Some(current_fingerprint.as_str())
        {
            let name = ProfileName::parse(active)?;
            let identity = self
                .read_profile_meta(&name)?
                .map(|meta| meta.display_identity())
                .unwrap_or_else(|| "unknown identity".to_owned());
            println!("active profile: {} ({identity})", name.as_str());
            return Ok(());
        }

        let meta = profile_meta_from_auth("<current>", &current, Utc::now(), Utc::now())?;
        println!("unmanaged auth: {}", meta.display_identity());
        Ok(())
    }

    fn remove(&self, name: &ProfileName, force: bool) -> Result<()> {
        let state = self.read_state()?.unwrap_or_default();
        if state.active_profile.as_deref() == Some(name.as_str()) && !force {
            bail!(
                "profile {:?} is active; pass --force to remove its saved copy",
                name.as_str()
            );
        }

        let mut removed = false;
        for path in [self.profile_auth_path(name), self.profile_meta_path(name)] {
            match fs::remove_file(&path) {
                Ok(()) => removed = true,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(err)
                        .with_context(|| format!("failed to remove {}", path.display()));
                }
            }
        }

        if state.active_profile.as_deref() == Some(name.as_str()) {
            self.write_state(&State {
                active_profile: None,
                active_fingerprint: None,
                updated_at: Utc::now(),
            })?;
        }

        if removed {
            println!("removed profile {}", name.as_str());
        } else {
            println!("profile {} did not exist", name.as_str());
        }
        Ok(())
    }

    fn current_auth_is_unmanaged(&self, state: &State, current_fingerprint: Option<&str>) -> bool {
        if current_fingerprint.is_none() {
            return false;
        }

        let Some(active) = &state.active_profile else {
            return true;
        };

        let Ok(active_name) = ProfileName::parse(active.clone()) else {
            return true;
        };

        !self.profile_auth_path(&active_name).exists()
    }

    fn profile_metas(&self) -> Result<Vec<(String, ProfileMeta)>> {
        let mut metas = Vec::new();
        match fs::read_dir(&self.profiles_home) {
            Ok(entries) => {
                for entry in entries {
                    let entry = entry?;
                    let path = entry.path();
                    if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
                        continue;
                    }
                    let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) else {
                        continue;
                    };
                    let Some(name) = stem.strip_suffix(".meta") else {
                        continue;
                    };
                    let bytes = fs::read(&path)
                        .with_context(|| format!("failed to read {}", path.display()))?;
                    let meta: ProfileMeta = serde_json::from_slice(&bytes)
                        .with_context(|| format!("failed to parse {}", path.display()))?;
                    metas.push((name.to_owned(), meta));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err).context("failed to list profiles"),
        }
        metas.sort_by(|(left, _), (right, _)| left.cmp(right));
        Ok(metas)
    }

    fn ensure_dirs(&self) -> Result<()> {
        create_private_dir(&self.cac_home)?;
        create_private_dir(&self.profiles_home)?;
        Ok(())
    }

    fn write_profile(
        &self,
        name: &ProfileName,
        auth: &[u8],
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    ) -> Result<()> {
        self.ensure_dirs()?;
        let meta = profile_meta_from_auth(name.as_str(), auth, created_at, updated_at)?;
        write_private_atomic(&self.profile_auth_path(name), auth)?;
        write_json_atomic(&self.profile_meta_path(name), &meta)?;
        Ok(())
    }

    fn read_current_auth(&self) -> Result<Option<Vec<u8>>> {
        read_optional(&self.auth_path())
    }

    fn write_current_auth(&self, auth: &[u8]) -> Result<()> {
        if let Some(parent) = self.auth_path().parent() {
            create_private_dir(parent)?;
        }
        write_private_atomic(&self.auth_path(), auth)
    }

    fn read_profile_auth(&self, name: &ProfileName) -> Result<Option<Vec<u8>>> {
        read_optional(&self.profile_auth_path(name))
    }

    fn read_profile_meta(&self, name: &ProfileName) -> Result<Option<ProfileMeta>> {
        let Some(bytes) = read_optional(&self.profile_meta_path(name))? else {
            return Ok(None);
        };
        serde_json::from_slice(&bytes).context("failed to parse profile metadata")
    }

    fn read_state(&self) -> Result<Option<State>> {
        let Some(bytes) = read_optional(&self.state_path())? else {
            return Ok(None);
        };
        serde_json::from_slice(&bytes).context("failed to parse cac state")
    }

    fn write_state(&self, state: &State) -> Result<()> {
        self.ensure_dirs()?;
        write_json_atomic(&self.state_path(), state)
    }

    fn auth_path(&self) -> PathBuf {
        self.codex_home.join("auth.json")
    }

    fn state_path(&self) -> PathBuf {
        self.cac_home.join(STATE_FILE)
    }

    fn profile_auth_path(&self, name: &ProfileName) -> PathBuf {
        self.profiles_home
            .join(format!("{}.auth.json", name.as_str()))
    }

    fn profile_meta_path(&self, name: &ProfileName) -> PathBuf {
        self.profiles_home
            .join(format!("{}.meta.json", name.as_str()))
    }
}

#[derive(Debug, Default, Deserialize, Serialize)]
struct State {
    active_profile: Option<String>,
    active_fingerprint: Option<String>,
    updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize, Serialize)]
struct ProfileMeta {
    name: String,
    auth_mode: AuthMode,
    email: Option<String>,
    account_id: Option<String>,
    user_id: Option<String>,
    plan: Option<String>,
    fingerprint: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl ProfileMeta {
    fn auth_mode_label(&self) -> &'static str {
        match self.auth_mode {
            AuthMode::ChatGpt => "chatgpt",
            AuthMode::ApiKey => "api-key",
            AuthMode::AgentIdentity => "agent",
            AuthMode::Unknown => "unknown",
        }
    }

    fn display_identity(&self) -> String {
        self.email
            .as_deref()
            .or(self.account_id.as_deref())
            .or(self.user_id.as_deref())
            .unwrap_or("unknown identity")
            .to_owned()
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum AuthMode {
    ChatGpt,
    ApiKey,
    AgentIdentity,
    Unknown,
}

fn profile_meta_from_auth(
    name: &str,
    auth: &[u8],
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
) -> Result<ProfileMeta> {
    let value: Value = serde_json::from_slice(auth).context("failed to parse auth.json")?;
    let tokens = value.get("tokens");
    let id_claims = tokens
        .and_then(|tokens| tokens.get("id_token"))
        .and_then(|id_token| id_token.get("raw_jwt").or(Some(id_token)))
        .and_then(Value::as_str)
        .and_then(decode_jwt_payload);

    let auth_mode = if value
        .get("agent_identity")
        .and_then(Value::as_str)
        .is_some()
    {
        AuthMode::AgentIdentity
    } else if tokens.is_some() {
        AuthMode::ChatGpt
    } else if value
        .get("OPENAI_API_KEY")
        .and_then(Value::as_str)
        .is_some()
    {
        AuthMode::ApiKey
    } else {
        AuthMode::Unknown
    };

    let auth_claims = id_claims
        .as_ref()
        .and_then(|claims| claims.get("https://api.openai.com/auth"));
    let profile_claims = id_claims
        .as_ref()
        .and_then(|claims| claims.get("https://api.openai.com/profile"));

    Ok(ProfileMeta {
        name: name.to_owned(),
        auth_mode,
        email: string_claim(id_claims.as_ref(), "email")
            .or_else(|| string_claim(profile_claims, "email")),
        account_id: tokens
            .and_then(|tokens| tokens.get("account_id"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| string_claim(auth_claims, "chatgpt_account_id")),
        user_id: string_claim(auth_claims, "chatgpt_user_id")
            .or_else(|| string_claim(auth_claims, "user_id")),
        plan: string_claim(auth_claims, "chatgpt_plan_type"),
        fingerprint: fingerprint(auth),
        created_at,
        updated_at,
    })
}

fn string_claim(value: Option<&Value>, key: &str) -> Option<String> {
    value
        .and_then(|value| value.get(key))
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn decode_jwt_payload(jwt: &str) -> Option<Value> {
    let payload = jwt.split('.').nth(1)?;
    let decoded = URL_SAFE_NO_PAD.decode(payload).ok()?;
    serde_json::from_slice(&decoded).ok()
}

fn fingerprint(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    format!("{digest:x}")
}

fn read_optional(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("failed to read {}", path.display())),
    }
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(value)?;
    write_private_atomic(path, &bytes)
}

fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("path has no parent: {}", path.display()))?;
    create_private_dir(parent)?;

    let tmp_path = temp_path_for(path);
    let write_result = (|| -> Result<()> {
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp_path)
            .with_context(|| format!("failed to create {}", tmp_path.display()))?;
        file.write_all(bytes)
            .with_context(|| format!("failed to write {}", tmp_path.display()))?;
        file.flush()
            .with_context(|| format!("failed to flush {}", tmp_path.display()))?;
        file.sync_all()
            .with_context(|| format!("failed to sync {}", tmp_path.display()))?;
        fs::rename(&tmp_path, path)
            .with_context(|| format!("failed to replace {}", path.display()))?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_result
}

fn temp_path_for(path: &Path) -> PathBuf {
    let mut tmp = OsString::from(".");
    tmp.push(
        path.file_name()
            .unwrap_or_else(|| std::ffi::OsStr::new("tmp")),
    );
    tmp.push(".");
    tmp.push(std::process::id().to_string());
    tmp.push(".tmp");
    path.with_file_name(tmp)
}

fn create_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path).with_context(|| format!("failed to create {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("failed to set permissions on {}", path.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use tempfile::TempDir;

    fn fake_jwt(payload: &Value) -> String {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#);
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
        format!("{header}.{payload}.sig")
    }

    fn chatgpt_auth(email: &str, refresh: &str) -> Vec<u8> {
        let jwt = fake_jwt(&serde_json::json!({
            "email": email,
            "https://api.openai.com/auth": {
                "chatgpt_plan_type": "pro",
                "chatgpt_user_id": "user-123",
                "chatgpt_account_id": "account-456"
            }
        }));
        serde_json::to_vec_pretty(&serde_json::json!({
            "auth_mode": "chatgpt",
            "tokens": {
                "id_token": jwt,
                "access_token": "access",
                "refresh_token": refresh,
                "account_id": "account-456"
            },
            "last_refresh": "2026-06-06T00:00:00Z"
        }))
        .unwrap()
    }

    fn store_in(temp: &TempDir) -> Store {
        Store::new(temp.path().to_path_buf())
    }

    #[test]
    fn validates_profile_names() {
        assert!(ProfileName::parse("work_1.prod".to_owned()).is_ok());
        assert!(ProfileName::parse(String::new()).is_err());
        assert!(ProfileName::parse("../secret".to_owned()).is_err());
        assert!(ProfileName::parse("name with spaces".to_owned()).is_err());
        assert!(ProfileName::parse("a".repeat(65)).is_err());
    }

    #[test]
    fn extracts_metadata_from_id_token() {
        let auth = chatgpt_auth("a@example.com", "refresh");
        let meta = profile_meta_from_auth("main", &auth, Utc::now(), Utc::now()).unwrap();

        assert_eq!(meta.email.as_deref(), Some("a@example.com"));
        assert_eq!(meta.plan.as_deref(), Some("pro"));
        assert_eq!(meta.user_id.as_deref(), Some("user-123"));
        assert_eq!(meta.account_id.as_deref(), Some("account-456"));
        assert!(matches!(meta.auth_mode, AuthMode::ChatGpt));
    }

    #[test]
    fn api_key_metadata_stays_redacted() {
        let auth = br#"{"auth_mode":"api-key","OPENAI_API_KEY":"sk-secret"}"#;
        let meta = profile_meta_from_auth("api", auth, Utc::now(), Utc::now()).unwrap();

        assert!(matches!(meta.auth_mode, AuthMode::ApiKey));
        assert_eq!(meta.display_identity(), "unknown identity");
        let meta_json = serde_json::to_string(&meta).unwrap();
        assert!(!meta_json.contains("sk-secret"));
    }

    #[test]
    fn save_creates_profile_and_state() {
        let temp = TempDir::new().unwrap();
        let store = store_in(&temp);
        let auth = chatgpt_auth("a@example.com", "refresh-1");
        fs::write(store.auth_path(), &auth).unwrap();
        let name = ProfileName::parse("main".to_owned()).unwrap();

        store.save(&name, false).unwrap();

        assert_eq!(fs::read(store.profile_auth_path(&name)).unwrap(), auth);
        assert!(store.profile_meta_path(&name).exists());
        let state = store.read_state().unwrap().unwrap();
        assert_eq!(state.active_profile.as_deref(), Some("main"));
    }

    #[test]
    fn use_switches_auth_and_preserves_previous_profile() {
        let temp = TempDir::new().unwrap();
        let store = store_in(&temp);
        let main = ProfileName::parse("main".to_owned()).unwrap();
        let other = ProfileName::parse("other".to_owned()).unwrap();

        let main_auth = chatgpt_auth("main@example.com", "refresh-1");
        fs::write(store.auth_path(), &main_auth).unwrap();
        store.save(&main, false).unwrap();

        let other_auth = chatgpt_auth("other@example.com", "refresh-2");
        fs::write(store.auth_path(), &other_auth).unwrap();
        store.save(&other, false).unwrap();

        let refreshed_main = chatgpt_auth("main@example.com", "refresh-new");
        fs::write(store.auth_path(), &refreshed_main).unwrap();
        store
            .write_state(&State {
                active_profile: Some("main".to_owned()),
                active_fingerprint: Some(fingerprint(&main_auth)),
                updated_at: Utc::now(),
            })
            .unwrap();

        store.use_profile(&other, false).unwrap();

        assert_eq!(fs::read(store.auth_path()).unwrap(), other_auth);
        assert_eq!(
            fs::read(store.profile_auth_path(&main)).unwrap(),
            refreshed_main
        );
    }

    #[test]
    fn use_refuses_unmanaged_current_auth_without_discard() {
        let temp = TempDir::new().unwrap();
        let store = store_in(&temp);
        let profile = ProfileName::parse("profile".to_owned()).unwrap();
        let profile_auth = chatgpt_auth("profile@example.com", "refresh-1");
        store
            .write_profile(&profile, &profile_auth, Utc::now(), Utc::now())
            .unwrap();
        fs::write(
            store.auth_path(),
            chatgpt_auth("other@example.com", "refresh-2"),
        )
        .unwrap();

        let err = store.use_profile(&profile, false).unwrap_err();
        assert!(err.to_string().contains("not managed by cac"));
        store.use_profile(&profile, true).unwrap();
    }

    #[test]
    fn remove_refuses_active_profile_without_force() {
        let temp = TempDir::new().unwrap();
        let store = store_in(&temp);
        let name = ProfileName::parse("main".to_owned()).unwrap();
        fs::write(store.auth_path(), chatgpt_auth("a@example.com", "refresh")).unwrap();
        store.save(&name, false).unwrap();

        let err = store.remove(&name, false).unwrap_err();
        assert!(err.to_string().contains("is active"));
        store.remove(&name, true).unwrap();
    }

    #[test]
    fn non_file_credential_store_is_rejected() {
        let temp = TempDir::new().unwrap();
        fs::write(
            temp.path().join("config.toml"),
            r#"cli_auth_credentials_store = "keyring""#,
        )
        .unwrap();

        let err = ensure_file_backed_auth(temp.path()).unwrap_err();
        assert!(err.to_string().contains("only supports file-backed"));
    }
}
