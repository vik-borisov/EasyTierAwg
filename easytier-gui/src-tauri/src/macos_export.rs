use objc2::MainThreadMarker;
use objc2_app_kit::{NSModalResponseCancel, NSModalResponseOK, NSSavePanel};
use objc2_foundation::NSString;
use std::ffi::{CStr, OsStr};
use std::io::{self, Write};
use std::os::unix::{ffi::OsStrExt, fs::MetadataExt, process::CommandExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use uuid::Uuid;

const WRITE_EXPORT: &str = "--write-exported-config";

#[tauri::command]
pub(crate) async fn save_exported_config(
    window: tauri::Window,
    instance_id: Uuid,
    toml: String,
) -> Result<(), String> {
    let (send, receive) = tokio::sync::oneshot::channel();
    window
        .run_on_main_thread(move || {
            let _ = send.send(select_destination(instance_id));
        })
        .map_err(|err| err.to_string())?;
    let Some(destination) = receive.await.map_err(|err| err.to_string())?? else {
        return Ok(());
    };

    tokio::task::spawn_blocking(move || write_as_console_user(&destination, &toml))
        .await
        .map_err(|err| err.to_string())?
        .map_err(|err| err.to_string())
}

fn select_destination(instance_id: Uuid) -> Result<Option<PathBuf>, String> {
    let main_thread = MainThreadMarker::new().ok_or("Could not open the save dialog")?;
    let panel = NSSavePanel::savePanel(main_thread);
    panel.setNameFieldStringValue(&NSString::from_str(&format!("{instance_id}.toml")));
    match panel.runModal() {
        response if response == NSModalResponseCancel => Ok(None),
        response if response == NSModalResponseOK => {
            let url = panel
                .URL()
                .ok_or("The save dialog returned no destination")?;
            // The URL owns the filesystem representation until it is dropped.
            let path = unsafe { CStr::from_ptr(url.fileSystemRepresentation().as_ptr()) };
            Ok(Some(PathBuf::from(OsStr::from_bytes(path.to_bytes()))))
        }
        _ => Err("Could not open the save dialog".into()),
    }
}

fn write_as_console_user(destination: &Path, toml: &str) -> io::Result<()> {
    // The GUI runs with administrative privileges, but an export belongs to the desktop user.
    let console = std::fs::metadata("/dev/console")?;
    if console.uid() == 0 {
        return Err(io::Error::other("No logged-in macOS desktop user"));
    }
    let mut child = Command::new(std::env::current_exe()?)
        .arg(WRITE_EXPORT)
        .arg(destination)
        .arg(toml.len().to_string())
        .uid(console.uid())
        .gid(console.gid())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let write_result = child
        .stdin
        .take()
        .expect("export writer stdin is piped")
        .write_all(toml.as_bytes());
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        ));
    }
    write_result
}

pub fn run_export_writer() -> Option<ExitCode> {
    let mut args = std::env::args_os().skip(1);
    if args.next()?.as_os_str() != WRITE_EXPORT {
        return None;
    }

    let path = args.next();
    let expected_bytes = args.next().and_then(|arg| arg.to_str()?.parse().ok());
    let result = match (path, expected_bytes, args.next()) {
        (Some(path), Some(expected_bytes), None) if Path::new(&path).is_absolute() => {
            write_export(Path::new(&path), expected_bytes)
        }
        _ => Err(io::Error::other("Invalid export writer arguments")),
    };
    Some(match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Could not save TOML: {err}");
            ExitCode::FAILURE
        }
    })
}

fn write_export(destination: &Path, expected_bytes: u64) -> io::Result<()> {
    let directory = destination
        .parent()
        .ok_or_else(|| io::Error::other("Invalid export destination"))?;
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    let written = io::copy(&mut io::stdin().lock(), &mut file)?;
    if written != expected_bytes {
        return Err(io::Error::other("The complete TOML was not received"));
    }
    file.as_file().sync_all()?;
    file.persist(destination)?;
    Ok(())
}
