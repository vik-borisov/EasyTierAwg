# Validate a prior Mobile artifact before downloading or executing any of its contents.
require "json"
require "open3"
require "yaml"

module RoutingApk
  WORKFLOW = ".github/workflows/mobile.yml"
  ARTIFACT = "easytier-mobile-android-x86_64"
  BUILD_STEPS = ["Build AWG APK", "Verify and collect AWG APK", "Archive artifact"].freeze

  def self.command(*args)
    out, _err, status = Open3.capture3(*args)
    raise "Failed to verify source with #{args.first}." unless status.success?
    out
  end

  def self.api(path, list = nil)
    return JSON.parse(command("gh", "api", path)) unless list
    JSON.parse(command("gh", "api", "--paginate", "--slurp", path)).flat_map { |page| page.fetch(list) }
  end

  def self.check_run(run, repo, branch)
    unless run["repository"]&.fetch("full_name", nil) == repo &&
           run["head_repository"]&.fetch("full_name", nil) == repo &&
           run["head_branch"] == branch && run["event"] == "workflow_dispatch" &&
           run["path"] == WORKFLOW && run["status"] == "completed" &&
           %w[success failure].include?(run["conclusion"]) && /\A[0-9a-f]{40}\z/.match?(run["head_sha"])
      raise "Expected a completed manual Mobile run from this repository and branch."
    end
  end

  def self.build_definition(yaml)
    doc = YAML.safe_load(yaml)
    jobs = doc.fetch("jobs")
    [doc["env"], doc["defaults"], jobs.fetch("build-mobile"), jobs.fetch("pre_job").fetch("outputs").fetch("full_build")]
  end

  def self.check_changes(paths, old_workflow, current_workflow)
    unless paths.all? { |p| p.start_with?(".github/android-vpn-test/") || p == WORKFLOW || p.match?(%r{\A\.github/CI[^/]*\.md\z}) }
      raise "Production sources, dependencies or build inputs changed. Run a full Mobile build."
    end
    if build_definition(old_workflow) != build_definition(current_workflow)
      raise "The Mobile APK build definition changed. Run a full Mobile build."
    end
  end

  def self.pick_artifact(jobs, artifacts, run_id, sha)
    built = jobs.any? do |job|
      next false unless job["name"] == "build-mobile (x86_64)" && job["conclusion"] == "success"
      successful = job.fetch("steps").select { |step| step["conclusion"] == "success" }.map { |step| step["name"] }
      (BUILD_STEPS - successful).empty?
    end
    raise "The x86_64 packaging job and its verification must have succeeded." unless built
    found = artifacts.select { |a| a["name"] == ARTIFACT && a["expired"] == false }
    raise "Expected one available standard x86_64 APK artifact." unless found.length == 1
    art = found.first
    unless art.dig("workflow_run", "id").to_s == run_id && art.dig("workflow_run", "head_sha") == sha &&
           art["id"].is_a?(Integer) && art["id"].positive? && /\Asha256:[0-9a-f]{64}\z/.match?(art["digest"])
      raise "Artifact origin or SHA-256 digest could not be verified."
    end
    art
  end

  def self.run
    id = ENV.fetch("SOURCE_RUN")
    repo = ENV.fetch("GITHUB_REPOSITORY")
    branch = ENV.fetch("GITHUB_REF_NAME")
    unless ENV["ROUTING_TEST"] == "true" && ENV["GITHUB_EVENT_NAME"] == "workflow_dispatch" &&
           ENV["GITHUB_REF_TYPE"] == "branch" && !%w[main develop].include?(branch) && !branch.start_with?("releases/") &&
           /\A[1-9][0-9]*\z/.match?(id) && id != ENV.fetch("GITHUB_RUN_ID")
      raise "APK reuse requires routing_test on a feature branch and a prior numeric Mobile run ID."
    end
    root = "repos/#{repo}/actions/runs/#{id}"
    run = api(root)
    check_run(run, repo, branch)
    sha, head = run.fetch("head_sha"), ENV.fetch("GITHUB_SHA")
    command("git", "merge-base", "--is-ancestor", sha, head)
    paths = command("git", "diff", "--no-renames", "--name-only", "-z", sha, head, "--").split("\0")
    check_changes(paths, command("git", "show", "#{sha}:#{WORKFLOW}"), command("git", "show", "#{head}:#{WORKFLOW}"))
    jobs = api("#{root}/jobs?filter=all&per_page=100", "jobs")
    artifacts = api("#{root}/artifacts?per_page=100", "artifacts")
    artifact = pick_artifact(jobs, artifacts, id, sha)
    File.open(ENV.fetch("GITHUB_OUTPUT"), "a") do |out|
      out.puts "id=#{artifact.fetch('id')}", "digest=#{artifact.fetch('digest').delete_prefix('sha256:')}"
    end
    puts "Verified x86_64 artifact #{artifact.fetch('id')} from Mobile run #{id} at #{sha}."
  end
end

RoutingApk.run if __FILE__ == $PROGRAM_NAME
