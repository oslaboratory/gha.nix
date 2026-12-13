//! Nix configuration and post-build-hook registration owned by one action run.

use std::fmt::Write as _;
use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::Context as _;
use serde::{Deserialize, Serialize};
use tokio::fs::{self, File};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::Command;
use tokio::time::{sleep, timeout};

use crate::daemon::events::EventSourceKind;
use crate::github::{append_workflow_file, env_value};

use super::inputs::{Niks3Config, StartInputs, workflow_path};
use super::{open_regular_file, replace_file, scrub_child_env};

const CUSTOM_CONF: &str = "/etc/nix/nix.custom.conf";
const CONFIG_BYTES: u64 = 1024 * 1024;
const CONFIG_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const CONFIG_LOCK_RETRY: Duration = Duration::from_millis(25);
const SUDO_TIMEOUT: Duration = Duration::from_secs(15);
// Cold runners immediately after nix-installer can take more than 15s to
// restart nix-daemon.service while Determinate Nix finishes initial startup.
const RESTART_TIMEOUT: Duration = Duration::from_secs(60);

fn default_true() -> bool {
    true
}

#[derive(Deserialize, Serialize)]
pub(super) struct Registration {
    user_conf: PathBuf,
    marker: String,
    #[serde(default = "default_true")]
    cache_registered: bool,
    hook: Option<HookScope>,
    system_otlp: bool,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
enum HookScope {
    Client,
    Determinate,
}

enum ConfigFile {
    User,
    Determinate,
}

enum ConfigChange<'a> {
    Add(&'a str),
    Remove,
}

impl Registration {
    fn plan(
        inputs: &StartInputs,
        binary: &Path,
        port: Option<u16>,
        event_source: EventSourceKind,
        user_conf: PathBuf,
    ) -> anyhow::Result<Option<(Self, Option<String>)>> {
        let gha_hook = inputs.cache_mode.allows_write() && event_source == EventSourceKind::Hook;
        let is_determinate =
            inputs.is_determinate || event_source == EventSourceKind::DeterminateSse;
        let built = match &inputs.niks3 {
            Some(Niks3Config::Built { bin_dir, socket }) => {
                Some((bin_dir.as_path(), socket.as_path()))
            }
            Some(Niks3Config::Delta(_)) | None => None,
        };
        let script = hook_script(
            gha_hook.then_some((binary, inputs.state_file.as_path())),
            built,
        )?;
        let cache_registered = inputs.cache_mode.allows_read() && port.is_some();
        let system_otlp = is_determinate && inputs.otel.is_some() && port.is_some();
        if !cache_registered && script.is_none() && !system_otlp {
            return Ok(None);
        }
        let registration = Self {
            user_conf,
            marker: data_encoding::HEXLOWER.encode(&rand::random::<[u8; 16]>()),
            cache_registered,
            hook: script.as_ref().map(|_| {
                if is_determinate {
                    HookScope::Determinate
                } else {
                    HookScope::Client
                }
            }),
            system_otlp,
        };
        Ok(Some((registration, script)))
    }

    pub(super) async fn install(
        inputs: &StartInputs,
        binary: &Path,
        port: Option<u16>,
        event_source: EventSourceKind,
    ) -> anyhow::Result<()> {
        let home = std::env::var_os("HOME").context("HOME is not set")?;
        let user_conf = std::path::absolute(Path::new(&home).join(".config/nix/nix.conf"))?;
        let Some((registration, script)) =
            Self::plan(inputs, binary, port, event_source, user_conf)?
        else {
            return Ok(());
        };
        let public_key = if registration.cache_registered {
            inputs
                .sign_key
                .as_deref()
                .map(crate::daemon::signing_public_key)
                .transpose()?
        } else {
            None
        };
        registration.save()?;
        if let Some(port) = port.filter(|_| registration.cache_registered) {
            registration
                .register_cache(port, public_key.as_deref())
                .await?;
        }
        if let Some(script) = script {
            registration.register_hook(&script).await?;
        }
        registration.register_system_config(port).await?;
        Ok(())
    }
    fn save(&self) -> anyhow::Result<()> {
        append_workflow_file(
            "GITHUB_STATE",
            &[format!("nix_registration={}", serde_json::to_string(self)?)],
        )
    }

    pub(super) async fn undo_saved() -> anyhow::Result<()> {
        let Some(saved) = env_value("STATE_nix_registration") else {
            return Ok(());
        };
        let registration: Self =
            serde_json::from_str(&saved).context("reading Nix registration")?;
        anyhow::ensure!(
            registration.marker.len() == 32
                && registration
                    .marker
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit()),
            "invalid Nix registration marker"
        );
        let cache = registration.unregister_cache().await;
        let system = registration.unregister_system_config().await;
        let hook = registration.unregister_hook().await;
        combine_cleanup(combine_cleanup(cache, system), hook)
    }

    async fn register_cache(&self, port: u16, public_key: Option<&str>) -> anyhow::Result<()> {
        let trusted = if public_key.is_some() {
            ""
        } else {
            "?trusted=1"
        };
        let mut settings =
            format!("extra-substituters = http://127.0.0.1:{port}/{trusted}\nfallback = true\n");
        if let Some(key) = public_key {
            anyhow::ensure!(
                key.bytes()
                    .all(|byte| byte.is_ascii_graphic() && byte != b'#'),
                "invalid Nix cache public key"
            );
            writeln!(settings, "extra-trusted-public-keys = {key}")?;
        }
        self.update_config(ConfigFile::User, ConfigChange::Add(&settings))
            .await?;
        Ok(())
    }

    async fn unregister_cache(&self) -> anyhow::Result<()> {
        if !self.cache_registered {
            return Ok(());
        }
        self.update_config(ConfigFile::User, ConfigChange::Remove)
            .await?;
        Ok(())
    }

    async fn register_hook(&self, script: &str) -> anyhow::Result<()> {
        let hook_path = self.hook_path();
        write_system_file(&hook_path, script.as_bytes(), 0o755).await?;
        let override_block = self.block(&format!("post-build-hook = {hook_path}\n"));
        // Niks3 registers its hook in NIX_USER_CONF_FILES. NIX_CONFIG is
        // read last, so a trusted client uses the composed hook instead.
        let mut config = nix_config()?;
        config.push_str(&override_block);
        export_nix_config(&config)
    }

    async fn unregister_hook(&self) -> anyhow::Result<()> {
        if self.hook.is_none() {
            return Ok(());
        }
        let client = (|| {
            let config = nix_config()?;
            if let Some(updated) = self.without_block(config.as_bytes())? {
                export_nix_config(std::str::from_utf8(&updated)?)?;
            }
            Ok::<(), anyhow::Error>(())
        })();
        let remove = sudo(&["rm", "-f", &self.hook_path()]).await;
        combine_cleanup(client, remove)
    }

    fn uses_system_config(&self) -> bool {
        self.system_otlp || matches!(self.hook, Some(HookScope::Determinate))
    }

    async fn register_system_config(&self, port: Option<u16>) -> anyhow::Result<()> {
        if !self.uses_system_config() {
            return Ok(());
        }
        let mut config = String::new();
        if matches!(self.hook, Some(HookScope::Determinate)) {
            writeln!(config, "post-build-hook = {}", self.hook_path())?;
        }
        if self.system_otlp {
            let port = port.context("system OTLP registration requires a daemon port")?;
            writeln!(
                config,
                "otlp = true\notlp-endpoint = http://127.0.0.1:{port}\notlp-compression = gzip"
            )?;
        }
        self.update_config(ConfigFile::Determinate, ConfigChange::Add(&config))
            .await?;
        restart_determinate().await
    }

    async fn unregister_system_config(&self) -> anyhow::Result<()> {
        if self.uses_system_config()
            && self
                .update_config(ConfigFile::Determinate, ConfigChange::Remove)
                .await?
        {
            restart_determinate().await?;
        }
        Ok(())
    }

    async fn update_config(
        &self,
        target: ConfigFile,
        change: ConfigChange<'_>,
    ) -> anyhow::Result<bool> {
        let (path, default_mode) = match target {
            ConfigFile::User => (self.user_conf.as_path(), 0o600),
            ConfigFile::Determinate => (Path::new(CUSTOM_CONF), 0o644),
        };
        let parent = path
            .parent()
            .context("Nix configuration has no parent directory")?;
        if matches!(target, ConfigFile::User) && matches!(change, ConfigChange::Add(_)) {
            fs::create_dir_all(parent).await?;
        }
        let directory = match File::open(parent).await {
            Ok(directory) => directory.into_std().await,
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    && matches!(change, ConfigChange::Remove) =>
            {
                return Ok(false);
            }
            Err(error) => return Err(error).context("opening Nix configuration directory"),
        };
        // The directory inode remains stable across renames of the config file.
        lock_config_directory(&directory).await?;
        let (mut contents, mode) = read_conf(path, default_mode).await?;
        match change {
            ConfigChange::Add(settings) => {
                contents.extend_from_slice(self.block(settings).as_bytes());
            }
            ConfigChange::Remove => {
                let Some(updated) = self.without_block(&contents)? else {
                    return Ok(false);
                };
                contents = updated;
            }
        }
        anyhow::ensure!(
            contents.len() as u64 <= CONFIG_BYTES,
            "Nix configuration exceeds 1 MiB"
        );
        match target {
            ConfigFile::User => {
                replace_file(path, &contents, mode)
                    .await
                    .context("replacing user nix.conf")?;
            }
            ConfigFile::Determinate => {
                write_system_file(CUSTOM_CONF, &contents, mode).await?;
            }
        }
        Ok(true)
    }

    fn hook_path(&self) -> String {
        format!("/etc/nix/gha-nix-cache-hook-{}", self.marker)
    }

    fn begin_marker(&self) -> String {
        format!("\n# gha-nix-cache {} begin\n", self.marker)
    }

    fn end_marker(&self) -> String {
        format!("# gha-nix-cache {} end\n", self.marker)
    }

    fn block(&self, settings: &str) -> String {
        format!("{}{settings}{}", self.begin_marker(), self.end_marker())
    }

    fn without_block(&self, config: &[u8]) -> anyhow::Result<Option<Vec<u8>>> {
        let begin = self.begin_marker();
        let end = self.end_marker();
        let Some(start) = config
            .windows(begin.len())
            .position(|bytes| bytes == begin.as_bytes())
        else {
            return Ok(None);
        };
        let body = start + begin.len();
        let end_offset = config[body..]
            .windows(end.len())
            .position(|bytes| bytes == end.as_bytes())
            .context("Nix configuration block has no closing marker")?;
        let after = body + end_offset + end.len();
        let join_lines = start > 0
            && after < config.len()
            && config[start - 1] != b'\n'
            && config[after] != b'\n';
        let mut updated =
            Vec::with_capacity(config.len() - (after - start) + usize::from(join_lines));
        updated.extend_from_slice(&config[..start]);
        if join_lines {
            updated.push(b'\n');
        }
        updated.extend_from_slice(&config[after..]);
        Ok(Some(updated))
    }
}

fn hook_script(
    gha: Option<(&Path, &Path)>,
    built: Option<(&Path, &Path)>,
) -> anyhow::Result<Option<String>> {
    if gha.is_none() && built.is_none() {
        return Ok(None);
    }
    let mut script = "#!/bin/sh\n".to_owned();
    if let Some((binary, state_file)) = gha {
        let binary = shell_quote(binary)?;
        let state_file = shell_quote(state_file)?;
        if built.is_none() {
            writeln!(script, "exec {binary} hook --state-file {state_file}")?;
        } else {
            writeln!(
                script,
                "{binary} hook --state-file {state_file}\ngha_status=$?"
            )?;
        }
    }
    if let Some((bin_dir, socket)) = built {
        let binary = shell_quote(&bin_dir.join("niks3-hook"))?;
        let socket = shell_quote(socket)?;
        if gha.is_some() {
            writeln!(script, "{binary} send --socket {socket}\nniks3_status=$?")?;
            script.push_str(concat!(
                "if [ \"$gha_status\" -ne 0 ]; then exit \"$gha_status\"; fi\n",
                "exit \"$niks3_status\"\n",
            ));
        } else {
            writeln!(script, "exec {binary} send --socket {socket}")?;
        }
    }
    Ok(Some(script))
}

fn shell_quote(path: &Path) -> anyhow::Result<String> {
    Ok(format!("'{}'", workflow_path(path)?.replace('\'', "'\\''")))
}

async fn lock_config_directory(directory: &std::fs::File) -> anyhow::Result<()> {
    timeout(CONFIG_LOCK_TIMEOUT, async {
        loop {
            match directory.try_lock() {
                Ok(()) => return Ok(()),
                Err(std::fs::TryLockError::WouldBlock) => sleep(CONFIG_LOCK_RETRY).await,
                Err(error) => return Err(error).context("locking Nix configuration directory"),
            }
        }
    })
    .await
    .context("waiting for Nix configuration lock timed out")?
}

async fn read_conf(path: &Path, default_mode: u32) -> anyhow::Result<(Vec<u8>, u32)> {
    let (file, metadata) = match open_regular_file(path).await {
        Ok(opened) => opened,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok((Vec::new(), default_mode));
        }
        Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
    };
    let mut bytes = Vec::new();
    file.take(CONFIG_BYTES + 1).read_to_end(&mut bytes).await?;
    anyhow::ensure!(
        bytes.len() as u64 <= CONFIG_BYTES,
        "Nix configuration exceeds 1 MiB"
    );
    Ok((bytes, metadata.permissions().mode() & 0o777))
}

fn combine_cleanup(first: anyhow::Result<()>, second: anyhow::Result<()>) -> anyhow::Result<()> {
    match (first, second) {
        (Ok(()), result) | (result, Ok(())) => result,
        (Err(first), Err(second)) => anyhow::bail!("{first:#}; {second:#}"),
    }
}

fn nix_config() -> anyhow::Result<String> {
    match std::env::var("NIX_CONFIG") {
        Ok(config) => Ok(config),
        Err(std::env::VarError::NotPresent) => Ok(String::new()),
        Err(error) => Err(error).context("reading NIX_CONFIG"),
    }
}

fn export_nix_config(config: &str) -> anyhow::Result<()> {
    let delimiter = (0..100)
        .map(|attempt| format!("GHA_NIX_CACHE_CONFIG_{attempt}"))
        .find(|delimiter| !config.lines().any(|line| line == delimiter))
        .context("no available GITHUB_ENV record delimiter")?;
    append_workflow_file(
        "GITHUB_ENV",
        &[
            format!("NIX_CONFIG<<{delimiter}"),
            config.to_owned(),
            delimiter,
        ],
    )
}

pub(super) async fn sudo(args: &[&str]) -> anyhow::Result<()> {
    sudo_with_timeout(args, SUDO_TIMEOUT).await
}

async fn sudo_with_timeout(args: &[&str], deadline: Duration) -> anyhow::Result<()> {
    let status = timeout(
        deadline,
        scrub_child_env(&mut Command::new("sudo"))
            .arg("-n")
            .args(args)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .status(),
    )
    .await
    .context("sudo command timed out")??;
    anyhow::ensure!(status.success(), "sudo {} exited with {status}", args[0]);
    Ok(())
}

async fn write_system_file(path: &str, bytes: &[u8], mode: u32) -> anyhow::Result<()> {
    // An early pipe EOF must not publish a partially written configuration.
    const INSTALL: &str = "\
set -eu
PATH=/usr/bin:/bin
export PATH
temporary=$(mktemp \"$1.XXXXXXXX\")
trap 'rm -f \"$temporary\"' EXIT
cat >\"$temporary\"
size=$(wc -c <\"$temporary\")
test \"$((size + 0))\" -eq \"$3\"
chmod \"$2\" \"$temporary\"
mv -f \"$temporary\" \"$1\"
trap - EXIT";
    timeout(SUDO_TIMEOUT, async {
        let mut child = scrub_child_env(&mut Command::new("sudo"))
            .args(["-n", "/bin/sh", "-c", INSTALL, "install-nix-file", path])
            .arg(format!("{mode:04o}"))
            .arg(bytes.len().to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let mut stdin = child.stdin.take().context("sudo stdin is missing")?;
        let wrote = stdin.write_all(bytes).await;
        drop(stdin);
        let status = child.wait().await?;
        anyhow::ensure!(status.success(), "sudo could not replace {path}: {status}");
        wrote.context("writing system Nix file")
    })
    .await
    .context("replacing system Nix file timed out")?
}

async fn restart_determinate() -> anyhow::Result<()> {
    let args = if cfg!(target_os = "macos") {
        [
            "launchctl",
            "kickstart",
            "-k",
            "system/systems.determinate.nix-daemon",
        ]
        .as_slice()
    } else {
        ["systemctl", "restart", "nix-daemon.service"].as_slice()
    };
    sudo_with_timeout(args, RESTART_TIMEOUT)
        .await
        .context("restarting Determinate Nix after a configuration change")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removing_registration_preserves_the_other_job_and_an_unterminated_setting() {
        let registration = Registration {
            user_conf: PathBuf::new(),
            marker: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            cache_registered: true,
            hook: None,
            system_otlp: false,
        };
        let original = "extra-trusted-public-keys = existing:key";
        let next = "# another job\nfallback = false\n";
        let config = format!(
            "{original}{}{next}",
            registration.block("fallback = true\n")
        );
        assert_eq!(
            registration
                .without_block(config.as_bytes())
                .unwrap()
                .unwrap(),
            format!("{original}\n{next}").as_bytes()
        );
    }

    #[tokio::test]
    async fn concurrent_user_registrations_publish_complete_files_without_losing_settings() {
        use tokio::io::AsyncReadExt as _;

        let dir = tempfile::tempdir().unwrap();
        let user_conf = dir.path().join("nix.conf");
        let original = "extra-experimental-features = flakes\n";
        fs::write(&user_conf, original).await.unwrap();
        fs::set_permissions(&user_conf, std::fs::Permissions::from_mode(0o640))
            .await
            .unwrap();
        let mut previous = File::open(&user_conf).await.unwrap();
        let a = Registration {
            user_conf: user_conf.clone(),
            marker: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            cache_registered: true,
            hook: None,
            system_otlp: false,
        };
        let b = Registration {
            user_conf: user_conf.clone(),
            marker: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
            cache_registered: true,
            hook: None,
            system_otlp: false,
        };
        tokio::try_join!(a.register_cache(43001, None), b.register_cache(43002, None)).unwrap();
        let mut prior_contents = String::new();
        previous.read_to_string(&mut prior_contents).await.unwrap();
        assert_eq!(prior_contents, original);
        let registered = fs::read_to_string(&user_conf).await.unwrap();
        assert!(registered.starts_with(original));
        assert!(registered.contains("http://127.0.0.1:43001"));
        assert!(registered.contains("http://127.0.0.1:43002"));
        assert_eq!(
            fs::metadata(&user_conf).await.unwrap().permissions().mode() & 0o777,
            0o640
        );
        tokio::try_join!(a.unregister_cache(), b.unregister_cache()).unwrap();
        assert_eq!(fs::read_to_string(&user_conf).await.unwrap(), original);
    }

    #[test]
    fn determinate_built_hook_invokes_niks3_with_the_quoted_socket() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::TempDir::new().unwrap();
        let bin_dir = dir.path().join("it's a binary directory");
        std::fs::create_dir(&bin_dir).unwrap();
        let hook = bin_dir.join("niks3-hook");
        std::fs::write(&hook, "printf '%s\\n' \"$@\"\n").unwrap();
        std::fs::set_permissions(hook, std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = dir.path().join("it's a socket");
        let script = hook_script(None, Some((&bin_dir, &socket)))
            .unwrap()
            .unwrap();
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(script)
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(
            output.stdout,
            format!("send\n--socket\n{}\n", socket.display()).as_bytes()
        );
    }

    #[test]
    fn registration_plan_respects_cache_mode_niks3_and_otlp_coexistence() {
        let dir = tempfile::TempDir::new().unwrap();
        let binary = dir.path().join("gha-nix-cache");
        let state_file = dir.path().join("state.json");
        let bin_dir = dir.path().join("niks3-bin");
        let socket = dir.path().join("niks3.sock");
        let base_inputs = |cache_mode, niks3, has_otel: bool| StartInputs {
            state_file: state_file.clone(),
            sign_key: None,
            cache_mode,
            passive_retention_days: 0,
            passive_cleanup: false,
            is_determinate: true,
            niks3,
            otel: has_otel.then(|| super::super::inputs::StartOtel {
                sample_rate: 1.0,
                context: crate::otel::TraceContext::random(),
                check_run_id: None,
                job_start_ns: 0,
            }),
        };

        // Read mode without niks3 built hook or OTLP: registers substituter only, no system config restart.
        let read_only = base_inputs(crate::daemon::CacheMode::Read, None, false);
        let (reg, script) = Registration::plan(
            &read_only,
            &binary,
            Some(40001),
            EventSourceKind::Disabled,
            dir.path().join("nix.conf"),
        )
        .unwrap()
        .unwrap();
        assert!(reg.cache_registered);
        assert!(script.is_none());
        assert!(!reg.uses_system_config());

        // Read mode with niks3 built hook: registers substituter + niks3-only hook, no GHA hook.
        let read_with_niks3 = base_inputs(
            crate::daemon::CacheMode::Read,
            Some(Niks3Config::Built {
                bin_dir: bin_dir.clone(),
                socket: socket.clone(),
            }),
            false,
        );
        let (reg, script) = Registration::plan(
            &read_with_niks3,
            &binary,
            Some(40002),
            EventSourceKind::Disabled,
            dir.path().join("nix.conf"),
        )
        .unwrap()
        .unwrap();
        assert!(reg.cache_registered);
        assert!(reg.uses_system_config());
        let script = script.unwrap();
        assert!(script.contains("niks3-hook"));
        assert!(!script.contains(" hook --state-file"));

        // None mode without niks3 built hook or OTLP: no registration at all.
        let none_bare = base_inputs(crate::daemon::CacheMode::None, None, false);
        assert!(
            Registration::plan(
                &none_bare,
                &binary,
                None,
                EventSourceKind::Disabled,
                dir.path().join("nix.conf"),
            )
            .unwrap()
            .is_none()
        );

        // None mode with OTLP: no substituter, no hook, only system OTLP config.
        let none_otel = base_inputs(crate::daemon::CacheMode::None, None, true);
        let (reg, script) = Registration::plan(
            &none_otel,
            &binary,
            Some(40003),
            EventSourceKind::Disabled,
            dir.path().join("nix.conf"),
        )
        .unwrap()
        .unwrap();
        assert!(!reg.cache_registered);
        assert!(script.is_none());
        assert!(reg.system_otlp);
        assert!(reg.uses_system_config());

        // Write-only mode with Hook event source: no substituter, GHA hook installed.
        let write_only = base_inputs(crate::daemon::CacheMode::WriteOnly, None, false);
        let (reg, script) = Registration::plan(
            &write_only,
            &binary,
            Some(40004),
            EventSourceKind::Hook,
            dir.path().join("nix.conf"),
        )
        .unwrap()
        .unwrap();
        assert!(!reg.cache_registered);
        assert!(reg.uses_system_config());
        assert!(script.unwrap().contains(" hook --state-file"));
    }
}
