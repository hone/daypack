use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};

use daypack::cnb::{self, CliBuildOverrides};
use daypack::{
    BuildOptions, BuildReport, ContainerStdio, CreatorLiteOptions, Daypack, DaypackError,
    InspectReport, LayerBacking, LayerOutcome, PodmanRuntime, ShareMode, Store, creator,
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
            creator::run_creator_lite(&CreatorLiteOptions {
                layers_dir: args.layers,
                cache_dir: args.cache_dir,
                detector_path: args.detector,
                builder_path: args.builder,
            })?;
            Ok(0)
        }
        Command::Build(args) => {
            let daypack = build_platform(cli.data_dir)?;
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
    println!("  share-mode: {}", report.manifest.share_mode);
    println!(
        "  timings:    analyze={:.1}ms creator-lite={:.1}ms export={:.1}ms total={:.1}ms",
        report.timings.analyze.as_secs_f64() * 1000.0,
        report.timings.creator_lite.as_secs_f64() * 1000.0,
        report.timings.export.as_secs_f64() * 1000.0,
        report.timings.total.as_secs_f64() * 1000.0,
    );
    if report.layers.is_empty() {
        println!("  layers:     (none)");
    } else {
        println!("  layers:");
        for layer in &report.layers {
            let outcome = match layer.outcome {
                LayerOutcome::Reused => "reused",
                LayerOutcome::Built => "built",
            };
            println!(
                "    - {}/{} [{}] ({})",
                layer.buildpack,
                layer.layer,
                outcome,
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
