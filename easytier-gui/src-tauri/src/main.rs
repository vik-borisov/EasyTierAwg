#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() -> std::process::ExitCode {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg.to_string_lossy().starts_with("--mcp="))
    {
        return app_lib::run_gui();
    }
    if std::env::args().count() > 1 {
        app_lib::run_cli()
    } else {
        app_lib::run_gui()
    }
}
