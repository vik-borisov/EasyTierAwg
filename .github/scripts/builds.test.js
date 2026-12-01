const assert = require('node:assert/strict');
const { test } = require('node:test');
const dispatch = require('./nightly-build.js');
const validate = require('./validate-release-builds.js');

const context = { repo: { owner: 'EasyTier', repo: 'EasyTier' } };
const core = { info() {} };
const workflows = ['core.yml', 'gui.yml', 'mobile.yml', 'test.yml'];

function nightly(branches, successfulRuns = {}) {
  const f = { dispatched: [], retried: [], responses: {}, inspected: [], sleeps: 0 };
  const github = {
    paginate: async () => branches,
    rest: {
      repos: { listBranches() {} },
      actions: {
        async listWorkflowRuns(request) {
          assert.equal(request.event, 'workflow_dispatch');
          assert.equal(request.status, 'success');
          const sha = successfulRuns[`${request.branch}/${request.workflow_id}`];
          return { data: { workflow_runs: sha ? [{ head_sha: sha }] : [] } };
        },
        async createWorkflowDispatch(request) {
          assert.equal(request.headers['X-GitHub-Api-Version'], '2026-03-10');
          f.dispatched.push(request);
          return { data: { workflow_run_id: f.dispatched.length, html_url: `run/${f.dispatched.length}` } };
        },
        async getWorkflowRun({ run_id }) {
          const workflow = f.dispatched[run_id - 1].workflow_id;
          f.inspected.push({ workflow, dispatched: f.dispatched.length });
          return { data: {
            head_sha: branches.find(branch => branch.name === 'main').commit.sha,
            status: 'completed', conclusion: 'success', run_attempt: 1,
            ...f.responses[workflow]?.shift(),
          } };
        },
        async reRunWorkflowFailedJobs({ run_id }) {
          f.retried.push(run_id);
        },
      },
    },
  };
  f.run = () => dispatch({ github, context, core, sleep: async delay => {
    assert.equal(delay, 60_000);
    assert.ok(++f.sleeps < 10, 'nightly should eventually finish');
  } });
  return f;
}

test('first nightly builds every workflow on an existing main branch', async () => {
  const f = nightly([{ name: 'main', commit: { sha: 'new' } }]);
  assert.equal(await f.run(), 'new');
  assert.deepEqual(f.dispatched.map(run => run.workflow_id), workflows);
  assert.ok(f.dispatched.every(run => run.ref === 'main'));
  assert.deepEqual(f.dispatched[0].inputs, { sign_windows: false });
  assert.ok(f.dispatched.slice(1).every(run => !run.inputs));
  assert.deepEqual(f.inspected.map(run => run.workflow), workflows);
  assert.ok(f.inspected.every(run => run.dispatched === workflows.length));
});

test('unchanged branches skip builds and unmonitored branches are ignored', async () => {
  const successfulRuns = Object.fromEntries(workflows.map(workflow => [`main/${workflow}`, 'same']));
  const f = nightly([
    { name: 'main', commit: { sha: 'same' } },
    { name: 'feature', commit: { sha: 'new' } },
  ], successfulRuns);
  assert.equal(await f.run(), 'same');
  assert.deepEqual(f.dispatched, []);
  assert.equal(f.sleeps, 0);
});

test('nightly retries a failed component using its last successful commit', async () => {
  const successfulRuns = Object.fromEntries(workflows.map(workflow => [`main/${workflow}`, 'new']));
  successfulRuns['main/gui.yml'] = 'old';
  const f = nightly([{ name: 'main', commit: { sha: 'new' } }], successfulRuns);
  assert.equal(await f.run(), 'new');
  assert.deepEqual(f.dispatched.map(run => run.workflow_id), ['gui.yml']);
});

test('nightly only builds main even when other branches exist', async () => {
  const f = nightly([
    { name: 'main', commit: { sha: 'new' } },
    { name: 'develop', commit: { sha: 'new' } },
    { name: 'feature', commit: { sha: 'new' } },
  ]);
  await f.run();
  assert.deepEqual(f.dispatched.map(run => run.workflow_id), workflows);
  assert.ok(f.dispatched.every(run => run.ref === 'main'));
});

test('nightly waits for every dispatched build before allowing publication', async () => {
  const f = nightly([{ name: 'main', commit: { sha: 'new' } }]);
  f.responses['core.yml'] = [{ status: 'queued' }, { status: 'in_progress' }, {}];
  f.responses['test.yml'] = [{ status: 'in_progress' }, {}];
  assert.equal(await f.run(), 'new');
  assert.equal(f.sleeps, 2);
  assert.deepEqual(f.inspected.map(run => run.workflow), [
    ...workflows, 'core.yml', 'test.yml', 'core.yml',
  ]);
});

test('nightly retries failed jobs once and waits for the new attempt', async () => {
  const f = nightly([{ name: 'main', commit: { sha: 'new' } }]);
  f.responses['gui.yml'] = [
    { conclusion: 'failure' },
    { conclusion: 'failure' }, // The API still returns the first attempt.
    { status: 'in_progress', run_attempt: 2 },
    { run_attempt: 2 },
  ];
  assert.equal(await f.run(), 'new');
  assert.deepEqual(f.retried, [2]);
  assert.equal(f.sleeps, 3);
});

test('nightly fails instead of publishing if a retried build fails again', async () => {
  const f = nightly([{ name: 'main', commit: { sha: 'new' } }]);
  f.responses['mobile.yml'] = [{ conclusion: 'failure' }, { conclusion: 'failure', run_attempt: 2 }];
  await assert.rejects(f.run(), /mobile.yml: run 3 finished with failure/);
  assert.deepEqual(f.retried, [3]);
});

test('nightly does not retry cancelled or timed-out builds', async () => {
  for (const conclusion of ['cancelled', 'timed_out']) {
    const f = nightly([{ name: 'main', commit: { sha: 'new' } }]);
    f.responses['test.yml'] = [{ conclusion }];
    await assert.rejects(f.run(), new RegExp(`test.yml: run 4 finished with ${conclusion}`));
    assert.deepEqual(f.retried, []);
  }
});

test('nightly rejects a dispatch that races with a new main commit', async () => {
  const f = nightly([{ name: 'main', commit: { sha: 'new' } }]);
  f.responses['gui.yml'] = [{ head_sha: 'newer', status: 'queued' }];
  await assert.rejects(f.run(), /main changed while dispatching/);
  assert.deepEqual(f.retried, []);
});

process.env.CORE_RUN_ID = '1';
process.env.GUI_RUN_ID = '2';
process.env.MOBILE_RUN_ID = '3';
process.env.TEST_RUN_ID = '4';
process.env.RELEASE_VERSION = 'v2.7.1-awg.1';

const versionSha = 'a'.repeat(40);

function releaseRuns() {
  return workflows.map(workflow => ({
    path: `.github/workflows/${workflow}`,
    status: 'completed',
    conclusion: 'success',
    event: 'workflow_dispatch',
    head_branch: 'main',
    head_sha: versionSha,
    head_repository: { full_name: 'EasyTier/EasyTier' },
    repository: { full_name: 'EasyTier/EasyTier' },
  }));
}

function versionRelease(runs = releaseRuns(), options = {}) {
  const f = { release: options.release, uploaded: [], deleted: [], created: [], updated: [] };
  const names = ['easytier-linux-x86_64', 'easytier-gui-linux-x86_64', 'easytier-mobile-android-aarch64'];
  const jobs = options.jobs || [{ name: 'Linux tests with AWG', status: 'completed', conclusion: 'success' }];
  const actions = {
    listWorkflowRunArtifacts() {},
    listJobsForWorkflowRun() {},
    async getWorkflowRun({ run_id }) {
      return { data: runs[run_id - 1] };
    },
  };
  const github = {
    async paginate(method, request) {
      if (method === actions.listJobsForWorkflowRun) {
        assert.equal(request.run_id, 4);
        assert.equal(request.filter, 'all');
        return jobs;
      }
      if (method === actions.listWorkflowRunArtifacts) {
        return options.artifacts || [{ id: request.run_id, name: names[request.run_id - 1], expired: false }];
      }
      if (request.release_id) return options.previousAssets || [];
      return f.release ? [f.release] : [];
    },
    rest: {
      actions,
      git: {
        async getRef() {
          if (!options.tag) throw Object.assign(new Error('No tag'), { status: 404 });
          return { data: { object: options.tag } };
        },
        async getTag() {
          return { data: { object: options.tagTarget } };
        },
      },
      repos: {
        listReleases() {},
        listReleaseAssets() {},
        async createRelease(request) {
          f.created.push(request);
          f.release = { ...request, id: 99, html_url: 'draft/99' };
          return { data: f.release };
        },
        async uploadReleaseAsset(request) {
          f.uploaded.push(request.name);
          if (f.failUpload) {
            f.failUpload = false;
            throw new Error('Upload interrupted');
          }
        },
        async deleteReleaseAsset(request) { f.deleted.push(request.asset_id); },
        async updateRelease(request) { f.updated.push(request); },
      },
    },
  };
  f.validate = () => validate({ github, context, core });
  f.publish = (build, directory) => validate.publishDraft({ github, context, core, build, directory });
  return f;
}

test('release accepts successful full builds from one commit', async () => {
  const build = await versionRelease().validate();
  assert.equal(build.sha, versionSha);
  assert.equal(build.version, 'v2.7.1-awg.1');
  assert.deepEqual(build.runs, { core: 1, gui: 2, mobile: 3, test: 4 });
  assert.deepEqual(build.artifacts.core, [{ id: 1, name: 'easytier-linux-x86_64' }]);
  assert.deepEqual(Object.keys(build.artifacts), ['core', 'gui', 'mobile']);
});

test('release accepts full builds triggered by a release branch push', async () => {
  const runs = releaseRuns();
  for (const run of runs) {
    run.event = 'push';
    run.head_branch = 'releases/2.7';
  }
  await versionRelease(runs).validate();
});

test('release rejects PR builds and regular branch pushes', async () => {
  for (const event of ['pull_request', 'push']) {
    const runs = releaseRuns();
    runs[0].event = event;
    await assert.rejects(versionRelease(runs).validate(), /successful full build/);
  }
});

test('release rejects failed and cancelled builds', async () => {
  for (const conclusion of ['failure', 'cancelled']) {
    const runs = releaseRuns();
    runs[1].conclusion = conclusion;
    await assert.rejects(versionRelease(runs).validate(), /successful full build/);
  }
});

test('release rejects run IDs from the wrong workflow', async () => {
  const runs = releaseRuns();
  runs[1].path = runs[0].path;
  await assert.rejects(versionRelease(runs).validate(), /successful full build/);
});

test('release rejects builds from different commits', async () => {
  const runs = releaseRuns();
  runs[2].head_sha = 'b'.repeat(40);
  await assert.rejects(versionRelease(runs).validate(), /same commit/);
});

test('release requires successful Test from the exact build commit', async () => {
  const failed = releaseRuns();
  failed[3].conclusion = 'failure';
  await assert.rejects(versionRelease(failed).validate(), /successful full build/);
  const stale = releaseRuns();
  stale[3].head_sha = 'b'.repeat(40);
  await assert.rejects(versionRelease(stale).validate(), /same commit/);
});

test('release rejects full Test runs without successful Linux AWG tests', async () => {
  for (const [name, conclusion] of [['Linux tests', 'success'], ['Linux tests with AWG', 'skipped']]) {
    const jobs = [{ name, status: 'completed', conclusion }];
    await assert.rejects(versionRelease(undefined, { jobs }).validate(), /must include successful Linux tests with AWG/);
  }
});

test('release rejects builds from another repository and unfinished runs', async () => {
  const foreign = releaseRuns();
  foreign[0].head_repository.full_name = 'other/EasyTier';
  await assert.rejects(versionRelease(foreign).validate(), /from this repository/);
  const unfinished = releaseRuns();
  unfinished[0].status = 'in_progress';
  await assert.rejects(versionRelease(unfinished).validate(), /successful full build/);
});

test('release requires safe fork versions and valid run IDs', async () => {
  const originalVersion = process.env.RELEASE_VERSION;
  const originalId = process.env.CORE_RUN_ID;
  try {
    for (const version of ['v2.7.1', 'nightly', '../v2.7.1-awg', 'v2.7.1-awg/next', '']) {
      process.env.RELEASE_VERSION = version;
      await assert.rejects(versionRelease().validate(), /explicit fork version/);
    }
    process.env.RELEASE_VERSION = originalVersion;
    process.env.CORE_RUN_ID = '1.5';
    await assert.rejects(versionRelease().validate(), /valid run ID/);
  } finally {
    process.env.RELEASE_VERSION = originalVersion;
    process.env.CORE_RUN_ID = originalId;
  }
});

test('release rejects missing and expired selected artifacts', async () => {
  for (const artifacts of [[], [{ id: 1, name: 'easytier-linux-x86_64', expired: true }]]) {
    await assert.rejects(versionRelease(undefined, { artifacts }).validate(), /missing or expired/);
  }
});

test('release accepts matching lightweight and annotated tags', async () => {
  await versionRelease(undefined, { tag: { type: 'commit', sha: versionSha } }).validate();
  await versionRelease(undefined, {
    tag: { type: 'tag', sha: 'annotation' }, tagTarget: { type: 'commit', sha: versionSha },
  }).validate();
});

test('release rejects existing tags targeting another commit', async () => {
  await assert.rejects(versionRelease(undefined, {
    tag: { type: 'commit', sha: 'b'.repeat(40) },
  }).validate(), /must point to validated commit/);
});

test('release protects published and immutable releases', async () => {
  for (const release of [
    { tag_name: 'v2.7.1-awg.1', id: 10, draft: false },
    { tag_name: 'v2.7.1-awg.1', id: 10, draft: true, immutable: true },
  ]) {
    await assert.rejects(versionRelease(undefined, { release }).validate(), /published or immutable/);
  }
});

async function draftDirectory(t) {
  const fs = require('node:fs/promises');
  const path = require('node:path');
  const directory = await fs.mkdtemp(path.join(require('node:os').tmpdir(), 'awg-release-test-'));
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  await fs.writeFile(path.join(directory, 'asset.zip'), 'built asset');
  await fs.writeFile(path.join(directory, 'SHA256SUMS'), 'checksum');
  return directory;
}

test('release draft pins the validated SHA and uploads the packaged files', async t => {
  const f = versionRelease();
  const build = await f.validate();
  build.assets = ['SHA256SUMS', 'asset.zip'];
  await f.publish(build, await draftDirectory(t));
  assert.equal(f.created[0].target_commitish, versionSha);
  assert.equal(f.created[0].tag_name, 'v2.7.1-awg.1');
  assert.equal(f.created[0].draft, true);
  assert.deepEqual(f.uploaded, build.assets);
  assert.equal(f.updated[0].target_commitish, versionSha);
  assert.equal(f.updated[0].draft, true);
  const linkedRuns = [...f.updated[0].body.matchAll(/actions\/runs\/(\d+)/g)].map(match => Number(match[1]));
  assert.deepEqual(linkedRuns, [1, 2, 3, 4]);
});

test('release draft refuses publication when a maintainer published during packaging', async t => {
  const f = versionRelease();
  const build = await f.validate();
  build.assets = ['SHA256SUMS', 'asset.zip'];
  f.release = { tag_name: build.version, id: 10, draft: false };
  await assert.rejects(f.publish(build, await draftDirectory(t)), /published or immutable/);
  assert.deepEqual(f.uploaded, []);
});

test('release draft can recover from an interrupted upload', async t => {
  const f = versionRelease();
  const directory = await draftDirectory(t);
  const build = await f.validate();
  build.assets = ['SHA256SUMS', 'asset.zip'];
  f.failUpload = true;
  await assert.rejects(f.publish(build, directory), /Upload interrupted/);
  const retry = await f.validate();
  retry.assets = build.assets;
  await f.publish(retry, directory);
  assert.equal(f.created.length, 1);
  assert.equal(f.updated.length, 1);
  assert.deepEqual(f.uploaded, ['SHA256SUMS', 'SHA256SUMS', 'asset.zip']);
});
