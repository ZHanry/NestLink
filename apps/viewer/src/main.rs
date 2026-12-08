#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use clap::Parser;
    use nestlink_desktop::viewer::Session;
    use nestlink_local_ipc::maintenance::{DesktopLease, InstallationStartup, ViewerInstance};
    use std::{io, num::NonZeroU64, path::PathBuf};

    #[derive(Parser)]
    #[command(version, about = "NestLink native session viewer")]
    struct Args {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long, required_unless_present = "native_file_selector")]
        session: Option<String>,
        #[arg(long, required_unless_present = "native_file_selector")]
        connection_generation: Option<NonZeroU64>,
        #[arg(long, required_unless_present = "native_file_selector")]
        ui_generation: Option<NonZeroU64>,
        #[arg(long, required_unless_present = "native_file_selector")]
        runtime: Option<String>,
        #[arg(long, hide = true, value_parser = ["file", "folder"])]
        native_file_selector: Option<String>,
    }

    let args = Args::parse();
    if !args.state_dir.is_absolute() {
        return Err(io::Error::other("state-dir must be absolute").into());
    }
    let startup = InstallationStartup::acquire(&std::env::current_exe()?)?;
    let directory = startup.state_directory(&args.state_dir)?;
    let _desktop = DesktopLease::acquire(&directory)?;
    drop(startup);
    nestlink_desktop::picker::configure_maintenance_directory(&directory)?;
    if let Some(kind) = args.native_file_selector {
        std::process::exit(nestlink_desktop::picker::run_selector(&kind));
    }
    let (Some(request_id), Some(connection_generation), Some(ui_generation), Some(runtime)) = (
        args.session,
        args.connection_generation,
        args.ui_generation,
        args.runtime,
    ) else {
        return Err(io::Error::other("session launch details are missing").into());
    };
    if !nestlink_protocol::valid_id(&request_id) || !nestlink_protocol::valid_id(&runtime) {
        return Err(io::Error::other("invalid session launch details").into());
    }
    let _viewer = ViewerInstance::acquire(&directory)?;
    nestlink_desktop::viewer::run(
        directory,
        Session {
            request_id,
            connection_generation: connection_generation.get(),
            ui_generation: ui_generation.get(),
            runtime,
        },
    )
}

#[cfg(not(windows))]
fn main() {
    eprintln!("NestLink Viewer is built for Windows.");
}
