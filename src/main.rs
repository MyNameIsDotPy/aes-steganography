use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use aes_steganography::{Cover, stego};
use clap::{Args, Parser, Subcommand};

/// Hide data in PNG images (unencrypted for now).
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Hide a message or file in a PNG image.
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
    /// Read hidden data from a PNG image.
    Reveal {
        /// Stego image (PNG).
        #[arg(short, long)]
        input: PathBuf,
        /// Write the data to this file instead of stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Show how many bytes an image can hold.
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
            let changed = stego::hide(&mut cover, &data, &mut rand::rng())?;
            cover.save(&output)?;
            eprintln!(
                "hid {} bytes, changed {changed} of {} color values",
                data.len(),
                cover.capacity_bits()
            );
        }
        Command::Reveal { input, output } => {
            let data = stego::reveal(&Cover::load(&input)?)?;
            match output {
                Some(path) => std::fs::write(path, data)?,
                None => std::io::stdout().write_all(&data)?,
            }
        }
        Command::Capacity { input } => {
            let cover = Cover::load(&input)?;
            println!(
                "{}x{}: {} bytes",
                cover.width,
                cover.height,
                (cover.capacity_bits() / 8).saturating_sub(4)
            );
        }
    }
    Ok(())
}
