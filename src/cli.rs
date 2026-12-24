use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};

use daypack::cnb::{self, CliBuildOverrides};
use daypack::{
    BuildOptions, BuildPhaseTimings, BuildReport, ContainerStdio, CreatorLiteOptions, CreatorMode,
    Daypack, DaypackError, InspectReport, LayerBacking, LayerOutcome, PodmanRuntime,
    ResolvedCreator, ShareMode, Store, creator, default_creator_image,
};

#[derive(Debug, Parser)]
#[command(
    name = "daypack",
    version,
    about = "CNB dev inner-loop platform with shared OCI /layers"
)]
struct Cli {
    /// Project workspace directory (defaults to current working directory).
    #[arg(short = 'w', long, global = true, default_value = ".")]
    workspace: PathBuf,

    /// Root daypack state directory (defaults to DAYPACK_DATA_DIR, $XDG_DATA_HOME/daypack, or ~/.local/share/daypack).
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run CNB build phases (analyze -> detect -> restore -> build -> export) for this workspace.
    Build(BuildArgs),
    /// Launch an interactive shell inside the built dev environment via /cnb/lifecycle/launcher.
    Shell,
    /// Execute a command inside the built dev environment via /cnb/lifecycle/launcher.
    Exec(ExecArgs),
    /// Inspect the resolved build output (manifest.toml, buildpacks, and launch layers).
    Inspect,
    /// Remove per-project state under projects/<hash>/ without touching /workspace or shared/.
    Clean(CleanArgs),
    /// In-container orchestrator running detect -> restore -> build (invoked by `daypack build`).
    CreatorLite(CreatorLiteArgs),
}

#[derive(Debug, Args)]
struct BuildArgs {
    /// Override builder / base container image (precedence: CLI > project.toml > default).
    #[arg(long)]
    builder: Option<String>,

    /// Buildpack path (`./bp`, `file://...`) or builder ID (`id[@version]`, `urn:cnb:builder:id`).
    #[arg(short = 'b', long = "buildpack")]
    buildpacks: Vec<String>,

    /// Build-time environment variable (`KEY=VALUE`) written to /platform/env.
    #[arg(short = 'e', long = "env", value_parser = parse_env_pair)]
    env: Vec<(String, String)>,

    /// Layer sharing strategy for `daypack_share = true` layers (default: bind).
    #[arg(long, value_enum, default_value_t = ShareMode::Bind)]
    share_mode: ShareMode,

    /// Suppress live `detector` and `builder` logs unless a phase fails.
    #[arg(short = 'q', long)]
    quiet: bool,

    /// Run `detector` and `builder` in separate containers with host-side `restore` [env: DAYPACK_NO_CREATOR].
    #[arg(long, conflicts_with_all = ["creator_image", "creator_bin"])]
    no_creator: bool,

    #[arg(
        long,
        conflicts_with_all = ["no_creator", "creator_bin"],
        help = creator_image_help()
    )]
    creator_image: Option<String>,

    /// Explicit Linux ELF `daypack` binary path bind-mounted RO at `/cnb/daypack` for `creator-lite` [env: DAYPACK_CREATOR_BIN].
    #[arg(long, conflicts_with_all = ["no_creator", "creator_image"])]
    creator_bin: Option<PathBuf>,
}

fn creator_image_help() -> String {
    match default_creator_image() {
        Some(img) => format!(
            "OCI image containing Linux `/daypack` for `creator-lite` (mounted RO at /cnb/daypack-bin; non-Linux release default: {img}) [env: DAYPACK_CREATOR_IMAGE]"
        ),
        None => "OCI image containing Linux `/daypack` for `creator-lite` (mounted RO at /cnb/daypack-bin) [env: DAYPACK_CREATOR_IMAGE]"
            .to_string(),
    }
}

fn parse_env_bool(name: &str, raw: &str) -> Result<bool, DaypackError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "0" | "false" | "no" | "off" => Ok(false),
        "1" | "true" | "yes" | "on" => Ok(true),
        other => Err(DaypackError::InvalidConfig(format!(
            "invalid boolean `{other}` for {name} (expected 1/true/yes/on or 0/false/no/off)"
        ))),
    }
}

fn resolve_cli_creator_mode(args: &BuildArgs) -> Result<CreatorMode, DaypackError> {
    let env_no_creator = std::env::var("DAYPACK_NO_CREATOR").ok();
    let env_creator_image = std::env::var("DAYPACK_CREATOR_IMAGE").ok();
    let env_creator_bin = std::env::var_os("DAYPACK_CREATOR_BIN");
    resolve_cli_creator_mode_with_env(
        args,
        env_no_creator.as_deref(),
        env_creator_image.as_deref(),
        env_creator_bin.as_deref(),
    )
}

fn resolve_cli_creator_mode_with_env(
    args: &BuildArgs,
    env_no_creator: Option<&str>,
    env_creator_image: Option<&str>,
    env_creator_bin: Option<&std::ffi::OsStr>,
) -> Result<CreatorMode, DaypackError> {
    // Explicit CLI flags always override exported environment variables.
    if args.no_creator {
        return Ok(CreatorMode::Disabled);
    }
    if let Some(image) = &args.creator_image {
        return Ok(CreatorMode::Image(image.clone()));
    }
    if let Some(bin) = &args.creator_bin {
        return Ok(CreatorMode::Binary(bin.clone()));
    }

    let no_creator = match env_no_creator {
        Some(raw) => parse_env_bool("DAYPACK_NO_CREATOR", raw)?,
        None => false,
    };
    let creator_image = env_creator_image.map(str::trim).filter(|s| !s.is_empty());
    let creator_bin = env_creator_bin.filter(|s| !s.is_empty()).map(PathBuf::from);

    let mut active: Vec<(&'static str, CreatorMode)> = Vec::new();
    if no_creator {
        active.push(("DAYPACK_NO_CREATOR", CreatorMode::Disabled));
    }
    if let Some(image) = creator_image {
        active.push((
            "DAYPACK_CREATOR_IMAGE",
            CreatorMode::Image(image.to_string()),
        ));
    }
    if let Some(bin) = creator_bin {
        active.push(("DAYPACK_CREATOR_BIN", CreatorMode::Binary(bin)));
    }

    if active.len() > 1 {
        let names: Vec<&str> = active.iter().map(|(n, _)| *n).collect();
        return Err(DaypackError::InvalidConfig(format!(
            "conflicting creator environment variables set ({}); unset all but one or override via CLI flags",
            names.join(", ")
        )));
    }

    Ok(active
        .into_iter()
        .next()
        .map(|(_, mode)| mode)
        .unwrap_or(CreatorMode::Default))
}

#[derive(Debug, Args)]
struct ExecArgs {
    /// Command and arguments to run inside the container.
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    command: Vec<String>,
}

#[derive(Debug, Args)]
struct CleanArgs {
    /// Also delete the isolated per-project $HOME directory.
    #[arg(long)]
    include_home: bool,
}

#[derive(Debug, Args)]
struct CreatorLiteArgs {
    /// Path to CNB /layers directory.
    #[arg(long, env = "CNB_LAYERS_DIR", default_value = "/layers")]
    layers: PathBuf,

    /// Optional read-only CNB cache directory containing `shared-layers.toml` and `sboms/`.
    #[arg(long, env = "CNB_CACHE_DIR")]
    cache_dir: Option<PathBuf>,

    /// Path to unmodified CNB `detector` binary.
    #[arg(long, default_value = "/cnb/lifecycle/detector")]
    detector: PathBuf,

    /// Path to unmodified CNB `builder` binary.
    #[arg(long, default_value = "/cnb/lifecycle/builder")]
    builder: PathBuf,
}

fn parse_env_pair(raw: &str) -> Result<(String, String), String> {
    let Some((k, v)) = raw.split_once('=') else {
        return Err(format!("expected KEY=VALUE, got `{raw}`"));
    };
    cnb::validate_env_name(k).map_err(|err| err.to_string())?;
    Ok((k.to_string(), v.to_string()))
}

pub fn run() -> ExitCode {
    let cli = Cli::parse();
    match execute(cli) {
        Ok(code) => {
            let status = if code < 0 {
                1
            } else {
                u8::try_from(code).unwrap_or(1)
            };
            ExitCode::from(status)
        }
        Err(err) => {
            eprintln!("daypack error: {err}");
            ExitCode::from(1)
        }
    }
}

fn build_platform(data_dir: Option<PathBuf>) -> Result<Daypack<PodmanRuntime>, DaypackError> {
    let dir = match data_dir {
        Some(dir) => dir,
        None => Store::default_data_dir()?,
    };
    Ok(Daypack::new(Store::new(dir), PodmanRuntime::new()))
}

fn execute(cli: Cli) -> Result<i32, DaypackError> {
    match cli.command {
        Command::CreatorLite(args) => {
            let outcome = creator::run_creator_lite(&CreatorLiteOptions {
                layers_dir: args.layers,
                cache_dir: args.cache_dir,
                detector_path: args.detector,
                builder_path: args.builder,
            })?;
            Ok(match outcome {
                creator::CreatorLiteOutcome::Completed => 0,
                creator::CreatorLiteOutcome::NeedsHydration => creator::HYDRATION_EXIT_CODE,
            })
        }
        Command::Build(args) => {
            let daypack = build_platform(cli.data_dir)?;
            let creator_mode = resolve_cli_creator_mode(&args)?;
            let env: BTreeMap<String, String> = args.env.into_iter().collect();
            let report = daypack.build(&BuildOptions {
                workspace: cli.workspace,
                overrides: CliBuildOverrides {
                    builder: args.builder,
                    buildpacks: args.buildpacks,
                    env,
                },
                share_mode: args.share_mode,
                quiet: args.quiet,
                creator_mode,
            })?;
            print_build_report(&report);
            Ok(0)
        }
        Command::Shell => build_platform(cli.data_dir)?.shell(&cli.workspace),
        Command::Exec(args) => build_platform(cli.data_dir)?.exec(
            &cli.workspace,
            &args.command,
            ContainerStdio::Interactive,
        ),
        Command::Inspect => {
            let report = build_platform(cli.data_dir)?.inspect(&cli.workspace)?;
            print_inspect_report(&report);
            Ok(0)
        }
        Command::Clean(args) => {
            let removed = build_platform(cli.data_dir)?.clean(&cli.workspace, args.include_home)?;
            println!("cleaned project state: {}", removed.display());
            Ok(0)
        }
    }
}

fn print_build_report(report: &BuildReport) {
    println!("daypack build complete");
    println!("  project:    {}", report.project_dir.display());
    println!("  image:      {}", report.manifest.image);
    match &report.creator {
        ResolvedCreator::Binary(path) => println!("  creator:    binary ({})", path.display()),
        ResolvedCreator::Image(image) => println!("  creator:    image ({image})"),
        ResolvedCreator::Disabled => println!("  creator:    disabled (--no-creator)"),
    }
    println!("  share-mode: {}", report.manifest.share_mode);
    match &report.timings.execution {
        BuildPhaseTimings::CreatorLite(creator_lite) => println!(
            "  timings:    analyze={:.1}ms creator-lite={:.1}ms export={:.1}ms total={:.1}ms",
            report.timings.analyze.as_secs_f64() * 1000.0,
            creator_lite.as_secs_f64() * 1000.0,
            report.timings.export.as_secs_f64() * 1000.0,
            report.timings.total.as_secs_f64() * 1000.0,
        ),
        BuildPhaseTimings::CreatorLiteHydrated {
            detect_restore,
            hydrate,
            build,
        } => println!(
            "  timings:    analyze={:.1}ms detect+restore={:.1}ms hydrate={:.1}ms build={:.1}ms export={:.1}ms total={:.1}ms",
            report.timings.analyze.as_secs_f64() * 1000.0,
            detect_restore.as_secs_f64() * 1000.0,
            hydrate.as_secs_f64() * 1000.0,
            build.as_secs_f64() * 1000.0,
            report.timings.export.as_secs_f64() * 1000.0,
            report.timings.total.as_secs_f64() * 1000.0,
        ),
        BuildPhaseTimings::Phased {
            detect,
            restore,
            build,
        } => println!(
            "  timings:    analyze={:.1}ms detect={:.1}ms restore={:.1}ms build={:.1}ms export={:.1}ms total={:.1}ms",
            report.timings.analyze.as_secs_f64() * 1000.0,
            detect.as_secs_f64() * 1000.0,
            restore.as_secs_f64() * 1000.0,
            build.as_secs_f64() * 1000.0,
            report.timings.export.as_secs_f64() * 1000.0,
            report.timings.total.as_secs_f64() * 1000.0,
        ),
    }
    if report.layers.is_empty() {
        println!("  layers:     (none)");
    } else {
        println!("  layers:");
        for layer in &report.layers {
            let outcome = match layer.outcome {
                LayerOutcome::Reused => "reused",
                LayerOutcome::Built => "built",
            };
            let suffix = if layer.launch { "" } else { ", cache-only" };
            println!(
                "    - {}/{} [{outcome}{suffix}] ({})",
                layer.buildpack,
                layer.layer,
                format_backing(&layer.backing),
            );
        }
    }
}

fn print_inspect_report(report: &InspectReport) {
    println!("workspace:  {}", report.manifest.workspace.display());
    println!("project:    {}", report.project_dir.display());
    println!("image:      {}", report.manifest.image);
    println!("share-mode: {}", report.manifest.share_mode);

    if report.buildpacks.is_empty() {
        println!("buildpacks: (none)");
    } else {
        println!("buildpacks:");
        for bp in &report.buildpacks {
            println!(
                "  - {}@{} (api={})",
                bp.id,
                bp.version,
                bp.api.as_deref().unwrap_or("unknown")
            );
        }
    }

    if report.manifest.layers.is_empty() {
        println!("layers:     (none)");
    } else {
        println!("layers:");
        for layer in &report.manifest.layers {
            println!(
                "  - {}/{} ({})",
                layer.buildpack,
                layer.layer,
                format_backing(&layer.backing),
            );
        }
    }
}

fn format_backing(backing: &LayerBacking) -> String {
    match backing {
        LayerBacking::Local { path } => format!("local: {}", path.display()),
        LayerBacking::Bind { digest, path } => {
            format!(
                "shared:bind {} -> {}",
                &digest[..digest.len().min(12)],
                path.display()
            )
        }
        LayerBacking::Image { digest, reference } => {
            format!(
                "shared:image {} -> {reference}",
                &digest[..digest.len().min(12)]
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_build(args: &[&str]) -> Result<BuildArgs, clap::Error> {
        let mut argv = vec!["daypack", "build"];
        argv.extend_from_slice(args);
        let cli = Cli::try_parse_from(argv)?;
        match cli.command {
            Command::Build(build_args) => Ok(build_args),
            other => panic!("expected Build subcommand, got {other:?}"),
        }
    }

    #[test]
    fn build_creator_flags_parse_and_enforce_mutual_exclusion() {
        let default_args = parse_build(&[]).unwrap();
        assert_eq!(
            resolve_cli_creator_mode_with_env(&default_args, None, None, None).unwrap(),
            CreatorMode::Default
        );

        let disabled_args = parse_build(&["--no-creator"]).unwrap();
        assert_eq!(
            resolve_cli_creator_mode_with_env(&disabled_args, None, None, None).unwrap(),
            CreatorMode::Disabled
        );

        let image_args = parse_build(&["--creator-image", "ghcr.io/hone/daypack:v0.1.0"]).unwrap();
        assert_eq!(
            resolve_cli_creator_mode_with_env(&image_args, None, None, None).unwrap(),
            CreatorMode::Image("ghcr.io/hone/daypack:v0.1.0".to_string())
        );

        let bin_args = parse_build(&["--creator-bin", "/tmp/daypack"]).unwrap();
        assert_eq!(
            resolve_cli_creator_mode_with_env(&bin_args, None, None, None).unwrap(),
            CreatorMode::Binary(PathBuf::from("/tmp/daypack"))
        );

        // Mutually exclusive CLI combinations must fail clap parsing.
        assert!(parse_build(&["--no-creator", "--creator-image", "img:1"]).is_err());
        assert!(parse_build(&["--no-creator", "--creator-bin", "/tmp/bin"]).is_err());
        assert!(parse_build(&["--creator-image", "img:1", "--creator-bin", "/tmp/bin"]).is_err());
    }

    #[test]
    fn creator_env_vars_support_boolish_values_ignore_empty_and_yield_to_cli_flags() {
        use std::ffi::OsStr;

        let empty_args = parse_build(&[]).unwrap();

        // DAYPACK_NO_CREATOR accepts boolish truthy and falsey values.
        for truthy in ["1", "true", "TRUE", "yes", "on"] {
            assert_eq!(
                resolve_cli_creator_mode_with_env(&empty_args, Some(truthy), None, None).unwrap(),
                CreatorMode::Disabled
            );
        }
        for falsey in ["", "0", "false", "no", "off"] {
            assert_eq!(
                resolve_cli_creator_mode_with_env(&empty_args, Some(falsey), None, None).unwrap(),
                CreatorMode::Default
            );
        }
        assert!(matches!(
            resolve_cli_creator_mode_with_env(&empty_args, Some("maybe"), None, None),
            Err(DaypackError::InvalidConfig(_))
        ));

        // Empty DAYPACK_CREATOR_BIN / DAYPACK_CREATOR_IMAGE are ignored.
        assert_eq!(
            resolve_cli_creator_mode_with_env(&empty_args, None, Some("  "), Some(OsStr::new("")))
                .unwrap(),
            CreatorMode::Default
        );

        // Falsey DAYPACK_NO_CREATOR=0 does not conflict with DAYPACK_CREATOR_IMAGE.
        assert_eq!(
            resolve_cli_creator_mode_with_env(&empty_args, Some("0"), Some("img:1"), None).unwrap(),
            CreatorMode::Image("img:1".to_string())
        );

        // Multiple active env vars return InvalidConfig.
        assert!(matches!(
            resolve_cli_creator_mode_with_env(&empty_args, Some("1"), Some("img:1"), None),
            Err(DaypackError::InvalidConfig(_))
        ));
        assert!(matches!(
            resolve_cli_creator_mode_with_env(
                &empty_args,
                None,
                Some("img:1"),
                Some(OsStr::new("/tmp/daypack"))
            ),
            Err(DaypackError::InvalidConfig(_))
        ));

        // Explicit CLI flags override any exported env vars without conflict.
        let cli_no_creator = parse_build(&["--no-creator"]).unwrap();
        assert_eq!(
            resolve_cli_creator_mode_with_env(
                &cli_no_creator,
                None,
                Some("img:1"),
                Some(OsStr::new("/tmp/daypack"))
            )
            .unwrap(),
            CreatorMode::Disabled
        );
        let cli_image = parse_build(&["--creator-image", "cli:2"]).unwrap();
        assert_eq!(
            resolve_cli_creator_mode_with_env(&cli_image, Some("false"), None, None).unwrap(),
            CreatorMode::Image("cli:2".to_string())
        );
    }
}
