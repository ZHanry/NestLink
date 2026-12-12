//! The tunnel client has no desktop, remote-input or network membership commands.
mod wizard;

use clap::Parser;
use nestlink_auth::{Secret, random_bytes, random_id};
use nestlink_identity::InstallationIdentity;
use nestlink_platform_security::{self as security, read_private};
use nestlink_protocol::{NodeRole, api::ServiceCreate, services::SERVICE_APPROVAL_LIFETIME_MS};
use nestlink_sdk::{
    DeviceIdentity, Sdk,
    services::{LocalServiceTargetConsent, ServiceHostWait},
};
use std::{
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use zeroize::Zeroizing;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[derive(Parser)]
#[command(version, about = "NestLink · 新增穿透 / Add a tunnel")]
struct Args {
    /// HTTPS console origin, not the address of an edge node.
    #[arg(long)]
    server: String,
    #[arg(long)]
    username: String,
    /// Owner-only UTF-8 file (0600). Never put the password in argv.
    #[arg(long)]
    password_file: PathBuf,
    /// A dedicated, private client directory, separate from the daemon.
    #[arg(long)]
    state_dir: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result {
    let args = Args::parse();
    let mut sdk = Sdk::connect_origin(&args.server, false).await?;
    let bytes = read_private(&args.password_file, 1026)?;
    let password = std::str::from_utf8(&bytes)?.trim_end_matches(['\r', '\n']);
    sdk.login(args.username, Secret::from_text(password.into()), None)
        .await?;
    drop(bytes);
    let outcome = run(&sdk, args.state_dir).await;
    let logout = sdk.logout().await;
    outcome?;
    Ok(logout?)
}

fn installation(base: &Path, deployment: &str, account: &str) -> Result<DeviceIdentity> {
    // Keep identities separate even when several deployments share this machine.
    if !base.is_absolute()
        || ![deployment, account]
            .into_iter()
            .all(nestlink_protocol::valid_id)
    {
        return Err("Invalid state path or account scope".into());
    }
    let directory = base.join(format!("{deployment}-{account}"));
    for path in [base, &directory] {
        if path.try_exists()? {
            security::check_private_directory(path)?;
        } else {
            security::new_private_directory(path)?;
        }
    }
    let key = directory.join("device.key");
    let id = directory.join("device.id");
    if !key.try_exists()? && !id.try_exists()? {
        security::create_key(&key, &Zeroizing::new(random_bytes::<32>()))?;
        security::create_private(&id, random_id().as_bytes())?;
    }
    let device_id = std::str::from_utf8(&read_private(&id, 36)?)?.to_owned();
    if !nestlink_protocol::valid_id(&device_id) {
        return Err("Invalid local device record".into());
    }
    let mut seed = security::load_key(&key)?;
    Ok(DeviceIdentity {
        device_id,
        identity: InstallationIdentity::from_seed_zeroizing(&mut seed),
    })
}

async fn run(sdk: &Sdk, base: Option<PathBuf>) -> Result {
    let principal = sdk.principal().ok_or("Sign in required")?;
    let base = base
        .or_else(|| {
            std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".nestlink-tunnel"))
        })
        .ok_or("Choose --state-dir")?;
    let host = Arc::new(installation(
        &base,
        &sdk.health().deployment_id,
        &principal.account_id,
    )?);
    let devices = sdk.devices().await?;
    let existing = devices.iter().find(|row| row.device.id == host.device_id);
    if existing.is_some_and(|row| row.revoked || row.device.platform != "linux-tui") {
        return Err("This installation is revoked or not a tunnel client".into());
    }
    println!(
        "\nNestLink  ·  新增穿透                    1 / 3  入口\n{}\n",
        sdk.management_origin()
    );
    if principal.is_admin {
        for row in sdk
            .nodes()
            .await?
            .into_iter()
            .filter(|row| !row.revoked && row.node.roles.contains(&(NodeRole::NodeEdge as i32)))
        {
            println!("  {}  {}", row.node.id, row.node.name.escape_default());
        }
    }
    let Some(plan) = wizard::read(&host.device_id)? else {
        println!("已取消，未发布。");
        return Ok(());
    };
    if existing.is_none() {
        sdk.enroll(
            &host,
            "Linux · NestLink Tunnel".into(),
            "linux-tui".into(),
            vec!["tunnel".into()],
            "direct_only".into(),
        )
        .await?;
    }
    let request = ServiceCreate {
        id: random_id(),
        definition: plan.definition,
    };
    let view = sdk.create_service(&request).await?;
    if view.definition != request.definition || view.id != request.id {
        return Err("The server returned a different tunnel; target not approved".into());
    }
    println!(
        "配置已保存：{}。若发布失败，请在管理端检查此记录。",
        view.id
    );
    let consent = LocalServiceTargetConsent::from_local_choice(&view, plan.backend, plan.target)?;
    let deadline =
        tokio::time::Instant::now() + Duration::from_millis(SERVICE_APPROVAL_LIFETIME_MS);
    let approved = sdk
        .approve_service_target(&host, &consent, SERVICE_APPROVAL_LIFETIME_MS)
        .await?;
    let mut owner = sdk.start_service_host(host, consent).await?;
    println!("本机已接入 · 最长 1 小时 · Ctrl+C 停止。请从获准来源验证入口。");
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let stopped = loop {
        tokio::select! {
            signal = tokio::signal::ctrl_c() => break signal,
            _ = tokio::time::sleep_until(deadline) => break Ok(()),
            _ = tick.tick() => if owner.cleanup_pending() || owner.publication_id().is_err() {
                break Err(io::Error::other("Publication ended or authorization expired"));
            },
        }
    };
    owner.stop();
    let withdrawn = sdk
        .stop_service_publication(&view.id, approved.revision)
        .await;
    loop {
        match owner.wait_stopped(Duration::from_secs(5)).await {
            ServiceHostWait::CleanupPending { .. } => eprintln!("正在关闭连接…"),
            ServiceHostWait::Stopped(report) if report.failed => {
                return Err("Runtime cleanup failed".into());
            }
            ServiceHostWait::Stopped(_) => break,
        }
    }
    stopped?;
    withdrawn?;
    println!("穿透已停止。配置保留在管理端。");
    Ok(())
}
