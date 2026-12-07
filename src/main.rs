use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use aes_steganography::{Cover, stego};
use clap::{Args, Parser, Subcommand};
use zeroize::Zeroizing;

/// Environment variable read instead of prompting for the password.
const PASSWORD_ENV: &str = "STEGO_PASSWORD";

/// Hide password-encrypted data in PNG images.
///
/// The password is prompted for, or read from STEGO_PASSWORD when set
/// (for scripts; it may be visible to other processes).
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Encrypt a message or file and hide it in a PNG image.
    Hide {
        /// Cover image (PNG).
        #[arg(short, long)]
        input: PathBuf,
        /// Where to write the stego image (must be .png).
        #[arg(short, long)]
        output: PathBuf,
        #[command(flatten)]
        source: Source,
    },
    /// Read and decrypt hidden data from a PNG image.
    Reveal {
        /// Stego image (PNG).
        #[arg(short, long)]
        input: PathBuf,
        /// Write the data to this file instead of stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Show how many bytes an image can hold, after encryption overhead.
    Capacity {
        /// Image (PNG).
        input: PathBuf,
    },
}

#[derive(Args)]
#[group(required = true, multiple = false)]
struct Source {
    /// Text to hide.
    #[arg(short, long)]
    message: Option<String>,
    /// File to hide ("-" reads stdin).
    #[arg(short, long)]
    file: Option<PathBuf>,
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    match cli.command {
        Command::Hide {
            input,
            output,
            source,
        } => {
            let data = match (source.message, source.file) {
                (Some(message), _) => message.into_bytes(),
                (_, Some(path)) if path.as_os_str() == "-" => {
                    let mut buf = Vec::new();
                    std::io::stdin().read_to_end(&mut buf)?;
                    buf
                }
                (_, Some(path)) => std::fs::read(path)?,
                (None, None) => unreachable!("clap requires one source"),
            };
            let mut cover = Cover::load(&input)?;
            let capacity = stego::encrypted_capacity(&cover);
            if data.len() > capacity {
                return Err(format!(
                    "message is {} bytes but the image only holds {capacity}",
                    data.len()
                )
                .into());
            }
            let password = password(true)?;
            let changed =
                stego::hide_encrypted(&mut cover, password.as_bytes(), &data, &mut rand::rng())?;
            cover.save(&output)?;
            eprintln!(
                "hid {} bytes, changed {changed} of {} color values",
                data.len(),
                cover.capacity_bits()
            );
        }
        Command::Reveal { input, output } => {
            let cover = Cover::load(&input)?;
            let password = password(false)?;
            let data = stego::reveal_encrypted(&cover, password.as_bytes())?;
            match output {
                Some(path) => std::fs::write(path, &data[..])?,
                None => std::io::stdout().write_all(&data)?,
            }
        }
        Command::Capacity { input } => {
            let cover = Cover::load(&input)?;
            println!(
                "{}x{}: {} bytes",
                cover.width,
                cover.height,
                stego::encrypted_capacity(&cover)
            );
        }
    }
    Ok(())
}

/// Reads the password from [`PASSWORD_ENV`], or prompts for it (twice when
/// `confirm`, so a typo can't lock the data away).
fn password(confirm: bool) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    if let Ok(password) = std::env::var(PASSWORD_ENV) {
        return Ok(Zeroizing::new(password));
    }
    let password = Zeroizing::new(rpassword::prompt_password("Password: ")?);
    if password.is_empty() {
        return Err("password must not be empty".into());
    }
    if confirm {
        let again = Zeroizing::new(rpassword::prompt_password("Repeat password: ")?);
        if *again != *password {
            return Err("passwords do not match".into());
        }
    }
    Ok(password)
}
