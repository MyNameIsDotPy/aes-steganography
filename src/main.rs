use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use aes_steganography::analysis;
use aes_steganography::demo::{self, Mode};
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
    /// [Demo] Hide a message with the chosen mode and send it over TCP.
    Send {
        /// Cover image (PNG).
        #[arg(short, long)]
        input: PathBuf,
        /// Where to send it, `IP:PORT` (the relay, or the receiver directly).
        #[arg(short, long)]
        to: String,
        /// How to hide it.
        #[arg(long, value_enum, default_value_t = ModeArg::Ours)]
        mode: ModeArg,
        /// Also keep a copy of the stego image here (.png).
        #[arg(long)]
        save: Option<PathBuf>,
        #[command(flatten)]
        source: Source,
    },
    /// [Demo] Wait for images and reveal them with the password.
    Receive {
        /// Address to listen on.
        #[arg(short, long, default_value = "0.0.0.0:9000")]
        listen: String,
        /// Where to keep the received images.
        #[arg(long, default_value = "recibidas")]
        out_dir: PathBuf,
    },
    /// [Demo] The compromised node: keeps a copy of each image, analyses it
    /// and forwards it.
    Relay {
        /// Address to listen on (the sender sends here).
        #[arg(short, long, default_value = "0.0.0.0:9000")]
        listen: String,
        /// The receiver, `IP:PORT`.
        #[arg(short, long)]
        forward: String,
        /// Where to keep the intercepted images and their LSB planes.
        #[arg(long, default_value = "interceptadas")]
        out_dir: PathBuf,
        /// Passwords to try, one per line (dictionary attack).
        #[arg(short, long)]
        wordlist: Option<PathBuf>,
        /// Flip the LSB of this share of the values before forwarding
        /// (an active attacker), e.g. 0.01.
        #[arg(long, value_parser = parse_fraction)]
        tamper: Option<f64>,
    },
    /// [Demo] Analyse an intercepted image without the password.
    Spy {
        /// Image (PNG).
        input: PathBuf,
        /// Passwords to try, one per line (dictionary attack).
        #[arg(short, long)]
        wordlist: Option<PathBuf>,
        /// Also draw its LSB plane here (.png).
        #[arg(long)]
        lsb: Option<PathBuf>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum ModeArg {
    /// No encryption, no permutation (classic LSB).
    Plain,
    /// AES-256-GCM written in order, no permutation.
    Sequential,
    /// Format v1: AES-256-GCM + permutation + LSB matching.
    Ours,
}

impl From<ModeArg> for Mode {
    fn from(arg: ModeArg) -> Self {
        match arg {
            ModeArg::Plain => Mode::Plain,
            ModeArg::Sequential => Mode::Sequential,
            ModeArg::Ours => Mode::Ours,
        }
    }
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
        } => {
            let data = source.read()?;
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
            let changed = stego::hide(&mut cover, password.as_bytes(), &data, &mut rand::rng())?;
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
        Command::Send {
            input,
            to,
            mode,
            save,
            source,
        } => {
            let mode = Mode::from(mode);
            let data = source.read()?;
            let mut cover = Cover::load(&input)?;
            let password = if mode.needs_password() {
                password(true)?
            } else {
                Zeroizing::new(String::new())
            };
            let changed = demo::hide(
                mode,
                &mut cover,
                password.as_bytes(),
                &data,
                &mut rand::rng(),
            )?;
            if let Some(path) = save {
                cover.save(&path)?;
            }
            let png = cover.to_png()?;
            let mut stream = TcpStream::connect(&to)?;
            demo::write_frame(&mut stream, mode, &png)?;
            println!("[emisor] modo: {} — {}", mode.name(), mode.describe());
            println!(
                "[emisor] {} bytes ocultos, {changed} valores de color cambiados",
                data.len()
            );
            println!("[emisor] imagen de {} KiB enviada a {to}", png.len() / 1024);
        }
        Command::Receive { listen, out_dir } => {
            let password = password(false)?;
            std::fs::create_dir_all(&out_dir)?;
            let listener = TcpListener::bind(&listen)?;
            println!("[receptor] escuchando en {listen}");
            for (n, stream) in listener.incoming().enumerate() {
                if let Err(err) = receive_one(stream?, n + 1, &out_dir, &password) {
                    eprintln!("[receptor] error: {err}");
                }
            }
        }
        Command::Relay {
            listen,
            forward,
            out_dir,
            wordlist,
            tamper,
        } => {
            let guesses = read_wordlist(wordlist.as_deref())?;
            std::fs::create_dir_all(&out_dir)?;
            let listener = TcpListener::bind(&listen)?;
            println!("[espía] nodo intermedio en {listen}, reenvía a {forward}");
            if let Some(rate) = tamper {
                println!(
                    "[espía] modo activo: altera el {:.2} % de los LSB antes de reenviar",
                    rate * 100.0
                );
            }
            for (n, stream) in listener.incoming().enumerate() {
                if let Err(err) = relay_one(stream?, n + 1, &forward, &out_dir, &guesses, tamper) {
                    eprintln!("[espía] error: {err}");
                }
            }
        }
        Command::Spy {
            input,
            wordlist,
            lsb,
        } => {
            let cover = Cover::load(&input)?;
            let guesses = read_wordlist(wordlist.as_deref())?;
            print_report(&demo::spy(&cover, &guesses));
            if let Some(path) = lsb {
                visualize::lsb_plane(&cover, Channel::Green, 1)?.save(&path)?;
                println!("[espía] plano LSB guardado en {}", path.display());
            }
        }
    }
    Ok(())
}

type AnyResult<T> = Result<T, Box<dyn std::error::Error>>;

impl Source {
    fn read(self) -> AnyResult<Vec<u8>> {
        Ok(match (self.message, self.file) {
            (Some(message), _) => message.into_bytes(),
            (_, Some(path)) if path.as_os_str() == "-" => {
                let mut buf = Vec::new();
                std::io::stdin().read_to_end(&mut buf)?;
                buf
            }
            (_, Some(path)) => std::fs::read(path)?,
            (None, None) => unreachable!("clap requires one source"),
        })
    }
}

fn receive_one(mut stream: TcpStream, n: usize, out_dir: &Path, password: &str) -> AnyResult<()> {
    let from = stream.peer_addr()?;
    let (mode, png) = demo::read_frame(&mut stream)?;
    let path = out_dir.join(format!("recibida_{n}_{}.png", mode.name()));
    std::fs::write(&path, &png)?;
    println!(
        "\n[receptor] #{n} desde {from}: modo {} ({})",
        mode.name(),
        mode.describe()
    );
    println!("[receptor] guardada en {}", path.display());
    let cover = Cover::decode(&png, u32::MAX)?;
    match demo::reveal(mode, &cover, password.as_bytes()) {
        Ok(data) => println!("[receptor] mensaje: {}", preview(&data)),
        Err(_) => println!("[receptor] NO se pudo leer: contraseña incorrecta o imagen alterada"),
    }
    Ok(())
}

fn relay_one(
    mut stream: TcpStream,
    n: usize,
    forward: &str,
    out_dir: &Path,
    guesses: &[String],
    tamper: Option<f64>,
) -> AnyResult<()> {
    let from = stream.peer_addr()?;
    let (mode, png) = demo::read_frame(&mut stream)?;
    let base = out_dir.join(format!("interceptada_{n}"));
    let copy = base.with_extension("png");
    std::fs::write(&copy, &png)?;
    let mut cover = Cover::decode(&png, u32::MAX)?;

    println!("\n================ imagen #{n} interceptada ================");
    println!(
        "[espía] de {from}, {} KiB, copia en {}",
        png.len() / 1024,
        copy.display()
    );
    println!(
        "[espía] (la trama dice modo «{}»; el análisis NO lo usa, solo mira los píxeles)",
        mode.name()
    );
    print_report(&demo::spy(&cover, guesses));
    let plane = out_dir.join(format!("interceptada_{n}_lsb.png"));
    visualize::lsb_plane(&cover, Channel::Green, 1)?.save(&plane)?;
    println!("[espía] plano LSB en {}", plane.display());

    let png = match tamper {
        Some(rate) => {
            let flipped = demo::tamper(&mut cover, rate, &mut rand::rng());
            println!("[espía] imagen ALTERADA: {flipped} LSB invertidos antes de reenviar");
            cover.to_png()?
        }
        None => png,
    };
    let mut out = TcpStream::connect(forward)?;
    demo::write_frame(&mut out, mode, &png)?;
    println!("[espía] reenviada a {forward}");
    Ok(())
}

fn print_report(r: &demo::Report) {
    let yes_no = |b: bool| if b { "SÍ" } else { "no" };
    println!("[espía] --- análisis sin contraseña ---");
    match &r.plain_text {
        Some(text) => println!(
            "[espía] lectura directa de los LSB en orden: «{}»",
            preview(text)
        ),
        None => println!("[espía] lectura directa de los LSB en orden: nada legible"),
    }
    println!(
        "[espía] chi-cuadrado (primer 10 %):       p = {:.3}  detectado: {}",
        r.chi_square,
        yes_no(r.chi_square > demo::CHI_DETECTED)
    );
    println!(
        "[espía] RS (fracción con bits reemplazados): {:.3}  detectado: {}",
        r.rs,
        yes_no(r.rs > demo::RS_DETECTED)
    );
    if r.tried > 0 {
        match &r.cracked {
            Some((password, mode, data)) => println!(
                "[espía] diccionario: contraseña «{password}» encontrada ({}): «{}»",
                mode.name(),
                preview(data)
            ),
            None => println!(
                "[espía] diccionario: {} contraseñas probadas, ninguna sirve",
                r.tried
            ),
        }
    }
    let verdict = if r.plain_text.is_some() {
        "MENSAJE LEÍDO: sin cifrado no hay secreto"
    } else if r.cracked.is_some() {
        "MENSAJE LEÍDO: la contraseña era débil"
    } else if r.detected() {
        "hay datos ocultos, pero cifrados: no se pueden leer"
    } else {
        "no se detecta nada: la imagen parece limpia"
    };
    println!("[espía] VEREDICTO: {verdict}");
}

fn read_wordlist(path: Option<&Path>) -> AnyResult<Vec<String>> {
    let Some(path) = path else {
        return Ok(Vec::new());
    };
    Ok(std::fs::read_to_string(path)?
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect())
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

/// The message as text, cut to its first 160 characters when longer.
fn preview(data: &[u8]) -> String {
    const SHOWN: usize = 160;
    let text = String::from_utf8_lossy(data);
    if text.chars().count() <= SHOWN {
        return text.into_owned();
    }
    let head: String = text.chars().take(SHOWN).collect();
    format!("{head}… ({} bytes en total)", data.len())
}
