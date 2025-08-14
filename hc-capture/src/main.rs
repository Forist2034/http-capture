use std::{
    io::Write,
    os::{fd::AsFd, unix::process::CommandExt},
    process::Stdio,
    time::SystemTime,
};

use anyhow::{Context, Result};
use chrono::Datelike;
use clap::Parser;
use hc_core::{
    INFO_FILE, MITMDUMP_DATA_FILE, MITMDUMP_LOG_FILE, MITMDUMP_VERSION_FILE, SSL_KEY_FILE,
};
use rustix::fs::{AtFlags, Mode, OFlags};

#[derive(Debug, clap::Subcommand)]
enum Command {
    Capture,
    Run {
        program: String,
        #[arg(last = true)]
        args: Vec<String>,
    },
}
#[derive(Debug, clap::Parser)]
struct Cli {
    #[arg(long)]
    mitm_config_dir: Option<String>,
    #[arg(long)]
    root: String,
    #[command(subcommand)]
    cmd: Command,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    let start_time = SystemTime::now();
    let id = uuid::Uuid::new_v7({
        let ts = start_time.duration_since(SystemTime::UNIX_EPOCH).unwrap();
        uuid::Timestamp::from_unix(
            uuid::timestamp::context::NoContext,
            ts.as_secs(),
            ts.subsec_nanos(),
        )
    });
    let dir = std::path::Path::new(&cli.root).join({
        let date = chrono::DateTime::<chrono::Utc>::from(start_time);
        format!("{}/{:02}/{:02}/{id}", date.year(), date.month(), date.day())
    });
    println!("capture dir: {}", dir.display());
    std::fs::create_dir_all(&dir).context("failed to create record dir")?;
    let dir_fd = rustix::fs::open(
        &dir,
        OFlags::PATH | OFlags::CLOEXEC | OFlags::DIRECTORY,
        Mode::all(),
    )
    .context("failed to open directory")?;

    ctrlc::set_handler(|| {}).context("failed to set ctrlc handler")?;

    {
        let ret = std::process::Command::new("mitmdump")
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::from(
                rustix::fs::openat(
                    dir_fd.as_fd(),
                    MITMDUMP_VERSION_FILE.c_path,
                    OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY,
                    Mode::RUSR,
                )
                .context("failed to create mitmdump version file")?,
            ))
            .status()
            .context("failed to get mitmdump version")?;
        if !ret.success() {
            anyhow::bail!("mitmdump --version returned: {:?}", ret.code());
        }
    }

    let mut cmd = std::process::Command::new("mitmdump");
    if let Some(d) = &cli.mitm_config_dir {
        cmd.arg("--set").arg(format!("confdir={d}"));
    }
    cmd.current_dir(&dir)
        .env("MITMPROXY_SSLKEYLOGFILE", SSL_KEY_FILE.path)
        .args(["-w", MITMDUMP_DATA_FILE.path])
        .stdout(Stdio::from(std::fs::File::from(
            rustix::fs::openat(
                dir_fd.as_fd(),
                MITMDUMP_LOG_FILE.c_path,
                OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY,
                Mode::RUSR,
            )
            .context("failed to create log file")?,
        )));
    unsafe {
        cmd.pre_exec(|| {
            rustix::process::umask(
                const {
                    Mode::RWXG
                        .union(Mode::RWXO)
                        .union(Mode::WUSR)
                        .union(Mode::XUSR)
                },
            );
            Ok(())
        })
    };

    match cli.cmd {
        Command::Capture => {
            let stat = cmd.status().context("failed to start mitmproxy")?;
            if !stat.success() {
                eprintln!("mitmproxy returned: {:?}", stat.code());
            }
        }
        Command::Run { program, args } => {
            let mut mitm = cmd.spawn().context("failed to start mitmproxy")?;
            let mut proc = std::process::Command::new(&program);

            if let Some(d) = &cli.mitm_config_dir {
                let p = std::path::Path::new(d.as_str()).join("mitmproxy-ca.pem");
                while !p.exists() {
                    std::thread::sleep(std::time::Duration::from_millis(500));
                    if let Some(s) = mitm.try_wait().context("failed to wait for mitmproxy")? {
                        anyhow::bail!("mitmdump exited with: {s:?}");
                    }
                }

                proc.env("HC_MITMPROXY_CONFDIR", d.as_str());
            }

            let proc = proc.args(args).status().context("failed to run program")?;
            if !proc.success() {
                eprintln!("{program:?} returned: {:?}", proc.code());
            }
            mitm.kill().context("failed to stop mitmproxy")?;
            let stat = mitm.wait().context("failed to wait mitmproxy")?;
            if !stat.success() {
                eprintln!("mitmproxy returned {:?}", stat.code());
            }
        }
    }

    let end_time = SystemTime::now();

    let info = serde_json::to_vec(&hc_core::Info {
        id,
        start_time,
        end_time,
    })
    .unwrap();

    std::fs::File::from(
        rustix::fs::openat(
            dir_fd.as_fd(),
            INFO_FILE.c_path,
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY,
            Mode::RUSR,
        )
        .context("failed to create info file")?,
    )
    .write_all(&info)
    .context("failed to write info file")?;

    rustix::fs::chmodat(
        dir_fd,
        c".",
        const { Mode::RUSR.union(Mode::XUSR) },
        AtFlags::empty(),
    )
    .context("failed to set capture dir permission")?;

    Ok(())
}
