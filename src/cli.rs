use crate::cert_bundle::CertBundleConfig;
use crate::errors::{ErrorCategory, WowPatcherError};
use crate::keys::KeyConfig;
use crate::patch_group::parse_patch_groups;
use crate::portal_domain::PortalDomain;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "wow-patcher",
    about = "Modifies WoW binary to enable connecting to private servers",
    long_about = "wow-patcher is a binary patcher for World of Warcraft retail clients that enables
connections to TrinityCore-based private servers.

This tool modifies your WoW executable by:
  • Removing Battle.net portal connections
  • Replacing RSA authentication keys where the legacy modulus exists
  • Updating Ed25519 cryptographic keys
  • Rewriting NGDP version/CDN endpoints

Modern classic builds no longer embed the legacy RSA modulus (1.15.9+, 1.60.x,
2.5.6+, 5.5.4+) or the certificate bundle (1.15.8+, 1.60.x, 2.5.6+, 5.5.3+).
There the patcher applies the portal, Ed25519, and NGDP rewrites and skips the
missing groups.

The patched client will only work with TrinityCore servers that use valid TLS
certificates and hostname-based connections (not IP addresses).",
    version
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,

    /// Path to your WoW executable (auto-detected on macOS)
    #[arg(short = 'l', long = "warcraft-exe", value_name = "FILE", global = true)]
    pub location: Option<String>,

    /// Output filename for the patched WoW executable
    #[arg(
        short = 'o',
        long = "output-file",
        value_name = "FILE",
        default_value = "Arctium",
        global = true
    )]
    pub output: Option<String>,

    /// Preview changes without modifying any files
    #[arg(short = 'n', long = "dry-run", default_value_t = false, global = true)]
    pub dry_run: bool,

    /// Remove macOS code signing (required for patched executable to run on macOS)
    #[arg(
        short = 's',
        long = "strip-binary-codesign",
        default_value_t = true,
        global = true
    )]
    pub sign: bool,

    /// Enable verbose output
    #[arg(short = 'v', long, default_value_t = false, global = true)]
    pub verbose: bool,

    /// Custom RSA modulus file (256 bytes binary)
    #[arg(long = "rsa-file", value_name = "FILE", global = true)]
    pub rsa_file: Option<String>,

    /// Custom RSA modulus as hex string (512 hex characters)
    #[arg(long = "rsa-hex", value_name = "HEX", global = true)]
    pub rsa_hex: Option<String>,

    /// Custom Ed25519 public key file (32 bytes binary)
    #[arg(long = "ed25519-file", value_name = "FILE", global = true)]
    pub ed25519_file: Option<String>,

    /// Custom Ed25519 public key as hex string (64 hex characters)
    #[arg(long = "ed25519-hex", value_name = "HEX", global = true)]
    pub ed25519_hex: Option<String>,

    /// Custom version URL for CDN redirection
    #[arg(long = "version-url", value_name = "URL", global = true)]
    pub version_url: Option<String>,

    /// Custom CDNs URL for CDN redirection
    #[arg(long = "cdns-url", value_name = "URL", global = true)]
    pub cdns_url: Option<String>,

    /// Override the public BGS portal domain rewritten into the binary.
    ///
    /// The patcher rewrites the BGS Aurora-RPC portal hostname suffix
    /// `.actual.battle.net` to `.actual.<domain>`. The default
    /// `wowemu.dev` is byte-identical in length to `battle.net` so no
    /// NUL padding is needed. Shorter domains (max 10 bytes total)
    /// work via NUL-padding.
    ///
    /// Scope: this flag controls ONLY the BGS portal suffix. The
    /// cert-bundle download URL has its own `--cert-bundle-url` flag,
    /// and the cosmetic `nydus.battle.net` URLs (driver-unsupported,
    /// trial-restriction, gametime, checkout, checkoutnav) are NOT
    /// rewritten by the current patcher.
    ///
    /// Use this for local testing with a domain you control via
    /// `/etc/hosts` (e.g. `bgs.corp`). Falls back to the
    /// `WOW_BGS_PORTAL_DOMAIN` env var if the flag is not set.
    #[arg(
        long = "bgs-portal-domain",
        value_name = "DOMAIN",
        env = "WOW_BGS_PORTAL_DOMAIN",
        global = true
    )]
    pub portal_domain: Option<String>,

    /// Inject a custom signed cert bundle (≤ 32761 bytes).
    ///
    /// The file's bytes replace the embedded cert bundle in `.rdata`
    /// of clients that ship with one (1.14.0/.1/.2, 2.5.3). For
    /// clients without an embedded bundle (1.13.2, 1.15.2, 3.4.3,
    /// 4.4.2, and the modern classic builds 1.15.8+, 1.60.x, 2.5.6+,
    /// 5.5.3+), this flag has no effect at the embedded-slot site; pair
    /// with `--cert-bundle-url` to redirect the download URL to a host
    /// you control instead.
    ///
    /// The bundle must be signed by a key whose modulus matches the
    /// one rewritten via `--rsa-file` / `--rsa-hex`.
    #[arg(long = "cert-bundle", value_name = "FILE", global = true)]
    pub cert_bundle: Option<String>,

    /// Override the cert-bundle download URL (≤ 59 bytes).
    ///
    /// Replaces the literal `http://nydus.battle.net/Bnet/zxx/client/bgs-key-fingerprint`
    /// in builds that have it as a flat string (1.13.2, 1.14.x, 2.5.3).
    /// Modern classic builds (1.15.8+, 1.60.x, 2.5.6+, 5.5.3+) do not carry it.
    /// Use this when you want the patched client to fetch its bundle
    /// from a URL you control (e.g. a different host than the BGS
    /// portal hostname controlled by `--bgs-portal-domain`).
    #[arg(long = "cert-bundle-url", value_name = "URL", global = true)]
    pub cert_bundle_url: Option<String>,

    /// Comma-separated list of patch groups to apply.
    ///
    /// Valid groups: all, rsa, ed25519, portal, version, cdns,
    /// cert-bundle, cert-bundle-url.
    ///
    /// Default: all (every group). Use this to select a subset, e.g.
    /// `--patches version,cdns` to only rewrite version and CDN URLs.
    #[arg(
        long = "patches",
        value_name = "GROUPS",
        default_value = "all",
        global = true
    )]
    pub patches: String,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Print version information
    Version {
        /// Show detailed version information
        #[arg(short = 'd', long = "detailed")]
        detailed: bool,
    },
    /// Dump decrypted .text section from Arxan-protected client (Windows/Wine only)
    ///
    /// Launches the WoW client suspended, waits for Arxan TransformIT to
    /// decrypt the .text section, then reads decrypted bytes from process
    /// memory and saves to a raw binary file. The dump can be loaded into
    /// a disassembler to replace the encrypted .text section.
    DumpText {
        /// Output file for the raw .text dump
        #[arg(short = 'o', long, default_value = "text_dump.bin")]
        output: String,

        /// Seconds to wait for Arxan decryption (0 = auto-detect)
        #[arg(short = 'w', long, default_value_t = 0)]
        wait: u64,
    },

    /// Dump one or more PE sections from a running Arxan-protected client.
    ///
    /// Extends dump-text to arbitrary sections (.text, .data, .rdata, .pdata).
    /// Useful for recovering runtime-populated data like opcode handler
    /// tables, Aurora service dispatch tables, and Arxan-resolved IAT
    /// function pointers that live in .data and are zeroed in the static PE.
    ///
    /// For .data recovery, use --post-decrypt-wait to let C++ static
    /// initializers and the Arxan bootstrap finish populating globals
    /// before the snapshot.
    DumpSections {
        /// Sections to dump, as comma-separated pairs `section:output_path`.
        /// Example: `--targets .text:text.bin,.data:data.bin`
        #[arg(short = 't', long, value_name = "TARGETS")]
        targets: String,

        /// Seconds to wait for Arxan decryption (0 = auto-detect)
        #[arg(short = 'w', long, default_value_t = 0)]
        wait: u64,

        /// Additional seconds to wait after decryption completes, to let
        /// C++ static init and startup code populate .data. Recommended
        /// value for .data dumps: 10-30 seconds.
        #[arg(long = "post-decrypt-wait", default_value_t = 0)]
        post_decrypt_wait: u64,
    },

    /// Launch with a runtime strategy selected from the executable's file version.
    ///
    /// Retail 12.x and later use the new strategy; verified recipes cover
    /// 12.0.7.68887, 12.1.0.69587 and 12.1.5.70961, requiring --server-cert and Windows x64.
    /// Documented older version families use the existing runtime strategy.
    Launch {
        /// Seconds to wait for decryption in the older strategy (0 = auto-detect).
        #[arg(short = 'w', long, default_value_t = 0)]
        wait: u64,

        /// Enable optional older certificate patches; incompatible with 1.13.x.
        #[arg(long = "legacy-cert-mode", default_value_t = false)]
        legacy_cert_mode: bool,

        /// Public PEM server certificate, required by the new retail strategy.
        #[arg(long, value_name = "FILE")]
        server_cert: Option<PathBuf>,

        /// Retail portal suffix; an empty string uses the configured portal verbatim.
        #[arg(long, allow_hyphen_values = true)]
        portal_suffix: Option<String>,

        /// Retail configuration filename under WTF (default: Config.wtf).
        #[arg(long)]
        config: Option<String>,

        /// Retail timeout per startup phase in seconds (default: 30).
        #[arg(long, value_parser = clap::value_parser!(u64).range(3..=300))]
        timeout: Option<u64>,
    },
}

pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Some(Commands::Version { detailed }) => {
            if detailed {
                println!("{}", crate::version::detailed_info());
            } else {
                println!("{}", crate::version::info());
            }
            Ok(())
        }
        Some(Commands::DumpText { output, wait: _ }) => {
            let location = cli
                .location
                .unwrap_or_else(crate::platform::find_warcraft_client_executable);

            if location.is_empty() {
                return Err("No WoW executable specified. Use -l flag to specify the path.".into());
            }

            #[cfg(target_os = "windows")]
            {
                crate::cmd::dump::win::dump_text_section(&location, &output, 0, cli.verbose)?;
                Ok(())
            }
            #[cfg(not(target_os = "windows"))]
            {
                let _ = (&location, &output);
                Err("dump-text requires Windows (or Wine). Cross-compile with: cargo build --target x86_64-pc-windows-gnu".into())
            }
        }
        Some(Commands::DumpSections {
            targets,
            wait,
            post_decrypt_wait,
        }) => {
            let location = cli
                .location
                .unwrap_or_else(crate::platform::find_warcraft_client_executable);

            if location.is_empty() {
                return Err("No WoW executable specified. Use -l flag to specify the path.".into());
            }

            // Parse `name:path,name:path` into (name, path) pairs
            let parsed: Result<Vec<(String, String)>, String> = targets
                .split(',')
                .map(|entry| {
                    let (name, path) = entry.split_once(':').ok_or_else(|| {
                        format!("Bad --targets entry '{entry}': expected 'section:path'")
                    })?;
                    Ok((name.trim().to_string(), path.trim().to_string()))
                })
                .collect();
            let parsed = parsed?;

            if parsed.is_empty() {
                return Err("--targets must specify at least one section:path pair".into());
            }

            #[cfg(target_os = "windows")]
            {
                crate::cmd::dump::win::dump_sections(
                    &location,
                    &parsed,
                    wait,
                    post_decrypt_wait,
                    cli.verbose,
                )?;
                Ok(())
            }
            #[cfg(not(target_os = "windows"))]
            {
                let _ = (&location, &parsed, wait, post_decrypt_wait);
                Err("dump-sections requires Windows (or Wine). Cross-compile with: cargo build --target x86_64-pc-windows-gnu".into())
            }
        }
        Some(Commands::Launch {
            wait,
            legacy_cert_mode,
            server_cert,
            portal_suffix,
            config,
            timeout,
        }) => {
            use crate::cmd::launch_strategy::{
                LaunchStrategy, select_strategy, validate_retail_recipe,
            };

            let location = cli
                .location
                .unwrap_or_else(crate::platform::find_warcraft_client_executable);
            if location.is_empty() {
                return Err("No WoW executable specified. Use -l flag to specify the path.".into());
            }
            let version = crate::platform::extract_version(std::path::Path::new(&location))
                .ok_or("Cannot read the executable's file version; no launch strategy selected and no process started")?;
            let strategy = select_strategy(version)?;
            if cli.verbose {
                println!("Detected client version: {version}; launch strategy: {strategy:?}");
            }

            match strategy {
                LaunchStrategy::Retail => {
                    validate_retail_recipe(version)?;
                    if legacy_cert_mode
                        || wait != 0
                        || cli.rsa_file.is_some()
                        || cli.rsa_hex.is_some()
                        || cli.portal_domain.is_some()
                        || cli.cert_bundle.is_some()
                        || cli.cert_bundle_url.is_some()
                        || cli.cdns_url.is_some()
                        || cli.patches != "all"
                    {
                        return Err("The retail strategy accepts Ed25519 keys, --version-url and --portal-suffix; legacy certificate, wait, RSA, bundle, domain, CDN and patch-group options do not apply".into());
                    }
                    if server_cert.is_none() {
                        return Err("The retail strategy requires --server-cert FILE (public PEM certificate); no process started".into());
                    }
                }
                LaunchStrategy::Legacy => {
                    if server_cert.is_some()
                        || portal_suffix.is_some()
                        || config.is_some()
                        || timeout.is_some()
                    {
                        return Err("--server-cert, --portal-suffix, --config and --timeout require the retail strategy".into());
                    }
                    if legacy_cert_mode && (version.major, version.minor) == (1, 13) {
                        return Err(
                            "--legacy-cert-mode is incompatible with 1.13.x; no process started"
                                .into(),
                        );
                    }
                    if cli.dry_run {
                        return Err("Runtime --dry-run is implemented only for the retail strategy; no process started".into());
                    }
                }
            }

            let mut key_config = KeyConfig::default();
            if cli.rsa_file.is_some() && cli.rsa_hex.is_some() {
                return Err("Cannot specify both --rsa-file and --rsa-hex at the same time".into());
            }
            if cli.ed25519_file.is_some() && cli.ed25519_hex.is_some() {
                return Err(
                    "Cannot specify both --ed25519-file and --ed25519-hex at the same time".into(),
                );
            }
            if let Some(p) = &cli.rsa_file {
                key_config = key_config.with_rsa_from_file(p)?;
            } else if let Some(h) = &cli.rsa_hex {
                key_config = key_config.with_rsa_from_hex(h)?;
            }
            if let Some(p) = &cli.ed25519_file {
                key_config = key_config.with_ed25519_from_file(p)?;
            } else if let Some(h) = &cli.ed25519_hex {
                key_config = key_config.with_ed25519_from_hex(h)?;
            }

            match strategy {
                LaunchStrategy::Retail => {
                    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
                    {
                        crate::cmd::retail::run(crate::cmd::retail::Options {
                            executable: location.into(),
                            server_cert: server_cert.ok_or("Missing --server-cert")?,
                            portal_suffix,
                            config: config.unwrap_or_else(|| "Config.wtf".to_string()),
                            version_url: cli.version_url,
                            ed25519: key_config.ed25519_public_key().to_vec(),
                            timeout: std::time::Duration::from_secs(timeout.unwrap_or(30)),
                            dry_run: cli.dry_run,
                            verbose: cli.verbose,
                        })
                    }
                    #[cfg(not(all(target_os = "windows", target_arch = "x86_64")))]
                    {
                        Err("The retail strategy requires a Windows x64 patcher executable".into())
                    }
                }
                LaunchStrategy::Legacy => {
                    let portal_domain = match &cli.portal_domain {
                        Some(d) => PortalDomain::parse(d)?,
                        None => PortalDomain::default(),
                    };
                    let mut cert_bundle = CertBundleConfig::default();
                    if let Some(path) = &cli.cert_bundle {
                        cert_bundle = cert_bundle.with_bundle_from_file(path)?;
                    }
                    if let Some(url) = &cli.cert_bundle_url {
                        cert_bundle = cert_bundle.with_download_url(url)?;
                    }
                    #[cfg(target_os = "windows")]
                    {
                        crate::cmd::launch::win::launch_and_patch(
                            crate::cmd::launch::win::LaunchOptions {
                                exe_path: &location,
                                key_config: &key_config,
                                portal_domain: &portal_domain,
                                cert_bundle: &cert_bundle,
                                legacy_cert_mode,
                                wait_seconds: wait,
                                verbose: cli.verbose,
                            },
                        )
                    }
                    #[cfg(not(target_os = "windows"))]
                    {
                        let _ = (&key_config, &portal_domain, &cert_bundle);
                        Err("launch requires Windows (or Wine). Cross-compile with: cargo build --target x86_64-pc-windows-gnu".into())
                    }
                }
            }
        }
        None => {
            // Default behavior - patch the file
            let location = cli
                .location
                .unwrap_or_else(crate::platform::find_warcraft_client_executable);

            if location.is_empty() {
                return Err("No WoW executable specified. Use -l flag to specify the path.".into());
            }

            // Build key configuration from CLI arguments
            let mut key_config = KeyConfig::default();

            // Check for conflicting RSA arguments
            if cli.rsa_file.is_some() && cli.rsa_hex.is_some() {
                return Err("Cannot specify both --rsa-file and --rsa-hex at the same time".into());
            }

            // Check for conflicting Ed25519 arguments
            if cli.ed25519_file.is_some() && cli.ed25519_hex.is_some() {
                return Err(
                    "Cannot specify both --ed25519-file and --ed25519-hex at the same time".into(),
                );
            }

            // Load RSA modulus from file or hex
            if let Some(rsa_file) = &cli.rsa_file {
                key_config = key_config.with_rsa_from_file(rsa_file)?;
            } else if let Some(rsa_hex) = &cli.rsa_hex {
                key_config = key_config.with_rsa_from_hex(rsa_hex)?;
            }

            // Load Ed25519 key from file or hex
            if let Some(ed25519_file) = &cli.ed25519_file {
                key_config = key_config.with_ed25519_from_file(ed25519_file)?;
            } else if let Some(ed25519_hex) = &cli.ed25519_hex {
                key_config = key_config.with_ed25519_from_hex(ed25519_hex)?;
            }

            // Validate URL parameters
            if let Some(version_url) = &cli.version_url {
                if !version_url.starts_with("http://") && !version_url.starts_with("https://") {
                    return Err("Version URL must start with http:// or https://".into());
                }
                if version_url.len() > 512 {
                    return Err("Version URL too long (max 512 characters)".into());
                }
            }

            if let Some(cdns_url) = &cli.cdns_url {
                if !cdns_url.starts_with("http://") && !cdns_url.starts_with("https://") {
                    return Err("CDNs URL must start with http:// or https://".into());
                }
                if cdns_url.len() > 512 {
                    return Err("CDNs URL too long (max 512 characters)".into());
                }
            }

            if cli.verbose && !key_config.is_trinity_core() {
                println!("Using custom server keys: {}", key_config.display_info());
            }

            if cli.verbose && (cli.version_url.is_some() || cli.cdns_url.is_some()) {
                println!("Using custom CDN URLs:");
                if let Some(version_url) = &cli.version_url {
                    println!("  Version URL: {}", version_url);
                }
                if let Some(cdns_url) = &cli.cdns_url {
                    println!("  CDNs URL: {}", cdns_url);
                }
            }

            // Resolve the portal domain (CLI flag or env, falling back to the public default).
            let portal_domain = match &cli.portal_domain {
                Some(d) => PortalDomain::parse(d)?,
                None => PortalDomain::default(),
            };
            if cli.verbose {
                println!("BGS portal domain: {}", portal_domain.as_str());
            }

            // Resolve cert-bundle overrides (both optional, both validated).
            let mut cert_bundle = CertBundleConfig::default();
            if let Some(path) = &cli.cert_bundle {
                cert_bundle = cert_bundle.with_bundle_from_file(path)?;
                if cli.verbose {
                    println!(
                        "Cert bundle: {} ({} bytes)",
                        path,
                        cert_bundle.bundle_bytes().map(|b| b.len()).unwrap_or(0)
                    );
                }
            }
            if let Some(url) = &cli.cert_bundle_url {
                cert_bundle = cert_bundle.with_download_url(url)?;
                if cli.verbose {
                    println!("Cert bundle URL: {}", url);
                }
            }

            // Parse patch groups
            let patches = parse_patch_groups(&cli.patches)
                .map_err(|e| WowPatcherError::new(ErrorCategory::ValidationError, e))?;

            let input_path = PathBuf::from(&location);
            let output_path = PathBuf::from(cli.output.unwrap_or_else(|| "Arctium".to_string()));

            crate::cmd::execute::execute_patch(
                &input_path,
                &output_path,
                key_config,
                cli.version_url.as_deref(),
                cli.cdns_url.as_deref(),
                portal_domain,
                cert_bundle,
                patches,
                cli.dry_run,
                cli.sign,
                cli.verbose,
            )?;

            Ok(())
        }
    }
}
