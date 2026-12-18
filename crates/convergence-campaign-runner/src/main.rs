use std::ffi::OsString;
use std::path::PathBuf;
use std::process::{ExitCode, Stdio};

use clap::{Parser, Subcommand};
use convergence_campaign_runner::{
    CampaignLaneConfigV1, CampaignLaneObservationV1, CampaignLaneV1, ConvergenceEvidenceBundleV1,
    DistributedBackendV1, INFRASTRUCTURE_COMMAND_TIMEOUT, assemble_release_evidence,
    build_execution_plan, collect_lane_observation, evidence_bundle_base_dir, load_manifest,
    materialize_release_campaign, observe_lane_step, run_manifest, validate_scenario_bytes,
    verify_manifest_inputs, write_lane_observation_private,
};
use tokio::process::Command;
use tokio::time::timeout;

#[derive(Debug, Parser)]
#[command(name = "cgka-distributed-campaign")]
#[command(about = "Run versioned container convergence campaigns")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Validate the manifest and pinned scenario bytes without side effects.
    Validate {
        manifest: PathBuf,
        /// Require at least two participant builds and effective container images.
        #[arg(long)]
        require_mixed_builds: bool,
    },
    /// Print or privately write the exact argv execution plan.
    Plan {
        manifest: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Check that the selected container runtime is executable.
    Doctor { manifest: PathBuf },
    /// Execute the campaign and write owner-only reports under output_dir.
    Run { manifest: PathBuf },
    /// Write the shared mixed-build release scenario and manifest privately.
    MaterializeReleaseCampaign {
        #[arg(long)]
        output_dir: PathBuf,
        #[arg(long)]
        current_revision: String,
        #[arg(long)]
        current_image: String,
        #[arg(long)]
        baseline_revision: String,
        #[arg(long)]
        baseline_image: String,
    },
    /// Print or privately write the reviewed policy for an execution lane.
    Lane {
        lane: CampaignLaneV1,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Fail when observed campaign usage exceeds the selected lane budget.
    CheckBudget {
        lane: CampaignLaneV1,
        observation: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Run one trusted workflow command and privately record its resource and retry evidence.
    ObserveStep {
        #[arg(long)]
        name: String,
        #[arg(long)]
        output: PathBuf,
        #[arg(required = true, num_args = 1.., trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<OsString>,
    },
    /// Aggregate measured workflow steps and retained artifact roots into one budget observation.
    CollectObservation {
        #[arg(long)]
        step_dir: PathBuf,
        #[arg(long, required = true)]
        artifact_root: Vec<PathBuf>,
        #[arg(long, required = true)]
        disk_root: Vec<PathBuf>,
        #[arg(long)]
        campaign_manifest: Vec<PathBuf>,
        #[arg(long)]
        output: PathBuf,
    },
    /// Validate that an evidence bundle contains every required assurance section.
    CheckEvidence { bundle: PathBuf },
    /// Assemble a completed mixed-build run into a byte-verified evidence bundle.
    AssembleReleaseEvidence {
        #[arg(long)]
        claim: PathBuf,
        #[arg(long)]
        source_revision: String,
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        observation: PathBuf,
        #[arg(long)]
        budget: PathBuf,
        #[arg(long)]
        step_dir: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("distributed campaign failed: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Validate {
            manifest,
            require_mixed_builds,
        } => {
            let manifest = load_manifest(&manifest)?;
            if require_mixed_builds {
                manifest.validate_mixed_builds()?;
            }
            let scenario = verify_manifest_inputs(&manifest)?;
            validate_scenario_bytes(&manifest, &scenario)?;
            println!("valid {}", manifest.campaign_id);
        }
        Commands::Plan { manifest, output } => {
            let manifest = load_manifest(&manifest)?;
            let scenario = verify_manifest_inputs(&manifest)?;
            validate_scenario_bytes(&manifest, &scenario)?;
            let bytes = serde_json::to_vec_pretty(&build_execution_plan(&manifest)?)?;
            if let Some(path) = output {
                fs_private::write_private(&path, &bytes)?;
            } else {
                println!("{}", String::from_utf8(bytes)?);
            }
        }
        Commands::Doctor { manifest } => {
            let manifest = load_manifest(&manifest)?;
            let scenario = verify_manifest_inputs(&manifest)?;
            validate_scenario_bytes(&manifest, &scenario)?;
            let DistributedBackendV1::Container(container) = &manifest.backend;
            let program = PathBuf::from(container.runtime.executable());
            let mut command = Command::new(program);
            command
                .arg("--version")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            let status = timeout(INFRASTRUCTURE_COMMAND_TIMEOUT, command.status())
                .await
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "backend version probe timed out",
                    )
                })??;
            if !status.success() {
                return Err("selected execution backend failed its version probe".into());
            }
            println!("backend-ready {}", manifest.campaign_id);
        }
        Commands::Run { manifest } => {
            let manifest = load_manifest(&manifest)?;
            let receipt = run_manifest(&manifest).await?;
            if !receipt.completed {
                return Err("campaign did not complete; inspect private run artifacts".into());
            }
            println!("completed {}", receipt.campaign_id);
        }
        Commands::MaterializeReleaseCampaign {
            output_dir,
            current_revision,
            current_image,
            baseline_revision,
            baseline_image,
        } => {
            let manifest = materialize_release_campaign(
                &output_dir,
                &current_revision,
                &current_image,
                &baseline_revision,
                &baseline_image,
            )?;
            println!("release-manifest {}", manifest.display());
        }
        Commands::Lane { lane, output } => {
            let config = CampaignLaneConfigV1::builtin(lane);
            let bytes = serde_json::to_vec_pretty(&config)?;
            if let Some(path) = output {
                fs_private::write_private(&path, &bytes)?;
            } else {
                println!("{}", String::from_utf8(bytes)?);
            }
        }
        Commands::CheckBudget {
            lane,
            observation,
            output,
        } => {
            let observed: CampaignLaneObservationV1 =
                serde_json::from_slice(&std::fs::read(observation)?)?;
            let evaluation = CampaignLaneConfigV1::builtin(lane).evaluate(observed);
            let bytes = serde_json::to_vec_pretty(&evaluation)?;
            if let Some(path) = output {
                fs_private::write_private(&path, &bytes)?;
            } else {
                println!("{}", String::from_utf8(bytes)?);
            }
            if !evaluation.passed {
                return Err("campaign exceeded its reviewed lane budget".into());
            }
        }
        Commands::ObserveStep {
            name,
            output,
            command,
        } => {
            let observation = observe_lane_step(name, &command)?;
            observation.write_private(&output)?;
            println!("lane-step-observation {}", output.display());
            if !observation.succeeded() {
                return Err("observed lane step failed".into());
            }
        }
        Commands::CollectObservation {
            step_dir,
            artifact_root,
            disk_root,
            campaign_manifest,
            output,
        } => {
            let collected = collect_lane_observation(
                &step_dir,
                &artifact_root,
                &disk_root,
                &campaign_manifest,
            )?;
            write_lane_observation_private(&collected.observation, &output)?;
            println!("lane-observation {}", output.display());
            if !collected.failed_steps.is_empty() {
                return Err(format!(
                    "observed lane steps failed: {}",
                    collected.failed_steps.join(",")
                )
                .into());
            }
        }
        Commands::CheckEvidence {
            bundle: bundle_path,
        } => {
            let base_dir = evidence_bundle_base_dir(&bundle_path);
            let bundle: ConvergenceEvidenceBundleV1 =
                serde_json::from_slice(&std::fs::read(&bundle_path)?)?;
            bundle.validate_artifacts(base_dir)?;
            println!("valid-evidence {}", bundle.source_revision);
        }
        Commands::AssembleReleaseEvidence {
            claim,
            source_revision,
            manifest,
            observation,
            budget,
            step_dir,
            output,
        } => {
            let bundle = assemble_release_evidence(
                &claim,
                &source_revision,
                &manifest,
                &observation,
                &budget,
                &step_dir,
                &output,
            )?;
            println!(
                "release-evidence {} {}",
                bundle.source_revision,
                output.display()
            );
        }
    }
    Ok(())
}
