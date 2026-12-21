//! Opt-in login for the current account only. The executable never receives
//! credentials (or any user-supplied arguments) on its command line.
use anyhow::{Context, Result};

#[cfg(target_os = "macos")]
fn path() -> Result<std::path::PathBuf> {
    Ok(dirs::home_dir()
        .context("Kein Benutzerverzeichnis.")?
        .join("Library/LaunchAgents")
        .join(format!("{}.plist", crate::ID)))
}

#[cfg(target_os = "macos")]
pub fn enabled() -> Result<bool> {
    Ok(path()?.try_exists()?)
}

#[cfg(target_os = "macos")]
pub fn set(enable: bool) -> Result<()> {
    use std::{fs, os::unix::fs::OpenOptionsExt};
    let path = path()?;
    if !enable {
        if enabled()? {
            fs::remove_file(path)?;
        }
        return Ok(());
    }
    let exe = std::env::current_exe()?;
    let mut agent = plist::Dictionary::new();
    agent.insert("Label".into(), crate::ID.into());
    agent.insert("RunAtLoad".into(), true.into());
    agent.insert(
        "ProgramArguments".into(),
        plist::Value::Array(vec![
            exe.to_str().context("Ungültiger Programmpfad.")?.into(),
            "--service".into(),
        ]),
    );
    fs::create_dir_all(path.parent().unwrap())?;
    let file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&path)?;
    if let Err(e) = plist::to_writer_xml(file, &agent) {
        let _ = fs::remove_file(path);
        return Err(e.into());
    }
    Ok(())
}

#[cfg(windows)]
const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

#[cfg(windows)]
pub fn enabled() -> Result<bool> {
    Ok(windows_registry::CURRENT_USER
        .open(RUN)
        .and_then(|k| k.get_string(crate::ID))
        .is_ok())
}

#[cfg(windows)]
pub fn set(enable: bool) -> Result<()> {
    let run = windows_registry::CURRENT_USER.create(RUN)?;
    if enable {
        let exe = std::env::current_exe()?;
        let path = exe.to_str().context("Ungültiger Programmpfad.")?;
        run.set_string(crate::ID, format!(r#""{path}" --service"#))?;
    } else if enabled()? {
        run.remove_value(crate::ID)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn path() -> Result<std::path::PathBuf> {
    Ok(dirs::config_dir()
        .context("Kein Benutzerverzeichnis.")?
        .join("autostart")
        .join(format!("{}.desktop", crate::ID)))
}

#[cfg(target_os = "linux")]
pub fn enabled() -> Result<bool> {
    Ok(path()?.try_exists()?)
}

#[cfg(target_os = "linux")]
pub fn set(enable: bool) -> Result<()> {
    use std::{fs, io::Write, os::unix::fs::OpenOptionsExt};
    let path = path()?;
    if !enable {
        if enabled()? {
            fs::remove_file(path)?;
        }
        return Ok(());
    }
    let exe = match std::env::var_os("APPIMAGE") {
        Some(path) => std::path::PathBuf::from(path),
        None => std::env::current_exe()?,
    };
    let exe = exe.to_str().context("Ungültiger Programmpfad.")?;
    anyhow::ensure!(
        exe.starts_with('/') && !exe.contains(['\n', '\r', '"', '\\', '$', '`', '%']),
        "Ungültiger Programmpfad."
    );
    fs::create_dir_all(path.parent().unwrap())?;
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&path)?;
    if let Err(e) = writeln!(
        file,
        "[Desktop Entry]\nType=Application\nName=UniFi Proxy Server\nExec=\"{exe}\" --service\nTerminal=false"
    ) {
        let _ = fs::remove_file(path);
        return Err(e.into());
    }
    Ok(())
}
