require "minitest/autorun"
require_relative "reuse_apk"

class RoutingApkTest < Minitest::Test
  REPO = "example/EasyTierAwg"
  BRANCH = "feat/routing"
  SHA = "a" * 40
  WORKFLOW = <<~YAML
    env: {BUILD_MODE: release}
    jobs:
      pre_job: {outputs: {full_build: full}}
      build-mobile:
        steps:
          - run: build
      test-emulator-routing:
        steps:
          - run: smoke
  YAML

  def test_provenance_requires_a_manual_build_on_the_same_repository_and_branch
    repository = {"full_name" => REPO}
    run = {"head_repository" => repository, "repository" => repository, "head_branch" => BRANCH,
           "event" => "workflow_dispatch", "path" => RoutingApk::WORKFLOW, "status" => "completed",
           "conclusion" => "failure", "head_sha" => SHA}
    RoutingApk.check_run(run, REPO, BRANCH) # A later emulator failure is allowed.
    {"head_branch" => "other", "head_repository" => {"full_name" => "fork/project"}, "event" => "pull_request",
     "path" => ".github/workflows/other.yml", "status" => "in_progress", "head_sha" => "main"}.each do |key, value|
      assert_raises(RuntimeError) { RoutingApk.check_run(run.merge(key => value), REPO, BRANCH) }
    end
  end

  def test_only_test_changes_and_equivalent_apk_builds_qualify
    permitted = [".github/android-vpn-test/controller.py", ".github/CI.zh-CN.md", RoutingApk::WORKFLOW]
    RoutingApk.check_changes(permitted, WORKFLOW, WORKFLOW.sub("run: smoke", "run: new-smoke"))
    assert_raises(RuntimeError) { RoutingApk.check_changes(permitted + ["pnpm-lock.yaml"], WORKFLOW, WORKFLOW) }
    assert_raises(RuntimeError) { RoutingApk.check_changes(permitted, WORKFLOW, WORKFLOW.sub("run: build", "run: debug")) }
    assert_raises(RuntimeError) { RoutingApk.check_changes(permitted, WORKFLOW, WORKFLOW.sub("release", "debug")) }
  end

  def test_selects_an_immutable_artifact_from_a_verified_x86_job
    steps = RoutingApk::BUILD_STEPS.map { |name| {"name" => name, "conclusion" => "success"} }
    jobs = [{"name" => "build-mobile (x86_64)", "conclusion" => "success", "steps" => steps}]
    artifact = {"name" => RoutingApk::ARTIFACT, "id" => 12, "expired" => false, "digest" => "sha256:" + "1" * 64,
                "workflow_run" => {"id" => 9, "head_sha" => SHA}}
    assert_equal 12, RoutingApk.pick_artifact(jobs, [artifact], "9", SHA).fetch("id")
    assert_raises(RuntimeError) { RoutingApk.pick_artifact([], [artifact], "9", SHA) }
    assert_raises(RuntimeError) { RoutingApk.pick_artifact(jobs, [artifact, artifact], "9", SHA) }
    assert_raises(RuntimeError) { RoutingApk.pick_artifact(jobs, [artifact], "10", SHA) }
    assert_raises(RuntimeError) { RoutingApk.pick_artifact(jobs, [artifact.merge("expired" => true)], "9", SHA) }
    assert_raises(RuntimeError) { RoutingApk.pick_artifact(jobs, [artifact.merge("digest" => "")], "9", SHA) }
    assert_raises(RuntimeError) { RoutingApk.pick_artifact([jobs.first.merge("steps" => [])], [artifact], "9", SHA) }
  end
end
