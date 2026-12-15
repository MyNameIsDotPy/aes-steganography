use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use aes_steganography::analysis;
use aes_steganography::lab::{self, Method};
use aes_steganography::visualize::{self, Channel};
use aes_steganography::{Cover, stego};
use clap::{Args, Parser, Subcommand, ValueEnum};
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
        /// How to hide the data. Only `ours` (format v1) can be revealed;
        /// the others exist to compare against it with diff, lsb-plane and
        /// analyze.
        #[arg(long, value_enum, default_value_t = MethodArg::Ours)]
        method: MethodArg,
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
    /// Draw which color values hiding changed, comparing cover and stego.
    ///
    /// Changes are drawn over a dimmed gray copy of the cover. With
    /// `--channel all`, each changed channel lights up in its own color.
    /// With a single channel, +1 changes are amber and -1 changes sky blue.
    /// Pink marks values that changed by more than 1 (wrong cover).
    Diff {
        /// Original cover image (PNG).
        #[arg(short, long)]
        original: PathBuf,
        /// Stego image made from it (PNG).
        #[arg(short, long)]
        stego: PathBuf,
        /// Where to write the picture (must be .png).
        #[arg(short = 'O', long)]
        output: PathBuf,
        /// Which channel to show.
        #[arg(short, long, value_enum, default_value_t = ChannelArg::All)]
        channel: ChannelArg,
        /// Blow each pixel up to an N x N block, to see small images.
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=64))]
        scale: u32,
    },
    /// Draw the least significant bits of an image.
    ///
    /// White where the LSB is 1, black where it is 0. Natural structure
    /// shows as bands; data written in order shows as a block of noise.
    LsbPlane {
        /// Image (PNG).
        #[arg(short, long)]
        input: PathBuf,
        /// Where to write the picture (must be .png).
        #[arg(short = 'O', long)]
        output: PathBuf,
        /// Which channel to show (`all` colors each channel's bit).
        #[arg(short, long, value_enum, default_value_t = ChannelArg::G)]
        channel: ChannelArg,
        /// Blow each pixel up to an N x N block, to see small images.
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=64))]
        scale: u32,
    },
    /// Run the chi-square attack (Westfeld-Pfitzmann) on an image.
    ///
    /// Looks at the first part of the image, where a naive detector looks
    /// for sequentially embedded data. A probability close to 1 means
    /// LSB-replaced data is likely there.
    Analyze {
        /// Image (PNG).
        input: PathBuf,
        /// Fraction of the color values to test, from the top of the image.
        #[arg(long, default_value_t = 0.1, value_parser = parse_fraction)]
        fraction: f64,
    },
    /// Show how many bytes an image can hold, after the 49-byte overhead.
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

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum MethodArg {
    /// Plaintext, in order from the first pixel, LSB replacement.
    Classic,
    /// AES-256-GCM, but in order from the first pixel, LSB replacement.
    SequentialAes,
    /// AES-256-GCM, dispersed by the key, LSB replacement.
    DispersedReplace,
    /// Plaintext, dispersed by the key, LSB matching.
    DispersedPlain,
    /// Format v1: AES-256-GCM, dispersed, LSB matching, masked header.
    Ours,
}

impl From<MethodArg> for Method {
    fn from(arg: MethodArg) -> Self {
        match arg {
            MethodArg::Classic => Method::Classic,
            MethodArg::SequentialAes => Method::SequentialAes,
            MethodArg::DispersedReplace => Method::DispersedReplace,
            MethodArg::DispersedPlain => Method::DispersedPlain,
            MethodArg::Ours => Method::Ours,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum ChannelArg {
    All,
    R,
    G,
    B,
}

impl From<ChannelArg> for Channel {
    fn from(arg: ChannelArg) -> Self {
        match arg {
            ChannelArg::All => Channel::All,
            ChannelArg::R => Channel::Red,
            ChannelArg::G => Channel::Green,
            ChannelArg::B => Channel::Blue,
        }
    }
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
            method,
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
            let capacity = stego::capacity(&cover);
            if data.len() > capacity {
                return Err(format!(
                    "message is {} bytes but the image only holds {capacity}",
                    data.len()
                )
                .into());
            }
            let password = password(true)?;
            let changed = if method == MethodArg::Ours {
                stego::hide(&mut cover, password.as_bytes(), &data, &mut rand::rng())?
            } else {
                let out = lab::run(
                    method.into(),
                    &cover,
                    password.as_bytes(),
                    &data,
                    &mut rand::rng(),
                )?;
                cover = out.stego;
                eprintln!("note: this method is for comparison only; `reveal` can't read it back");
                out.changed
            };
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
            let data = stego::reveal(&cover, password.as_bytes())?;
            match output {
                Some(path) => std::fs::write(path, &data[..])?,
                None => std::io::stdout().write_all(&data)?,
            }
        }
        Command::Diff {
            original,
            stego,
            output,
            channel,
            scale,
        } => {
            let original = Cover::load(&original)?;
            let stego = Cover::load(&stego)?;
            let (picture, stats) = visualize::diff_map(&original, &stego, channel.into(), scale)?;
            picture.save(&output)?;

            let total_values = original.rgb.len();
            let pct = |n: usize| 100.0 * n as f64 / total_values.max(1) as f64;
            eprintln!(
                "changed {} of {total_values} color values ({:.2}%)",
                stats.total(),
                pct(stats.total())
            );
            eprintln!(
                "  per channel: R {}  G {}  B {}",
                stats.changed[0], stats.changed[1], stats.changed[2]
            );
            eprintln!(
                "  direction:   +1 {}  -1 {}  other {}",
                stats.plus_one, stats.minus_one, stats.other
            );
            if let Some(last) = stats.last_changed {
                let row = last / 3 / original.width.max(1) as usize;
                eprintln!(
                    "  changes end at value {last} (row {} of {}, {:.2}% of the image)",
                    row + 1,
                    original.height,
                    pct(last + 1)
                );
            }
            eprintln!(
                "  PSNR:        {:.2} dB",
                analysis::psnr(&original, &stego)?
            );
        }
        Command::LsbPlane {
            input,
            output,
            channel,
            scale,
        } => {
            visualize::lsb_plane(&Cover::load(&input)?, channel.into(), scale)?.save(&output)?;
        }
        Command::Analyze { input, fraction } => {
            let cover = Cover::load(&input)?;
            let n = (cover.rgb.len() as f64 * fraction).ceil() as usize;
            let sample = &cover.rgb[..n.min(cover.rgb.len())];
            println!(
                "chi-square over the first {:.0}% ({n} values):",
                fraction * 100.0
            );
            let all = analysis::chi_square(sample.iter().copied());
            println!("  all channels  p = {:.4}", all.probability);
            for (name, c) in [("R", 0), ("G", 1), ("B", 2)] {
                let result = analysis::chi_square(sample.iter().skip(c).step_by(3).copied());
                println!("  {name}             p = {:.4}", result.probability);
            }
        }
        Command::Capacity { input } => {
            let cover = Cover::load(&input)?;
            println!(
                "{}x{}: {} bytes",
                cover.width,
                cover.height,
                stego::capacity(&cover)
            );
        }
    }
    Ok(())
}

fn parse_fraction(s: &str) -> Result<f64, String> {
    match s.parse::<f64>() {
        Ok(f) if f > 0.0 && f <= 1.0 => Ok(f),
        _ => Err("must be a number in (0, 1]".into()),
    }
}

/// Reads the password from [`PASSWORD_ENV`], or prompts for it (twice when
/// `confirm`, so a typo can't lock the data away).
fn password(confirm: bool) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    if let Ok(password) = std::env::var(PASSWORD_ENV) {
        let password = Zeroizing::new(password);
        if password.is_empty() {
            return Err(format!("{PASSWORD_ENV} must not be empty").into());
        }
        return Ok(password);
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
