const fs = require('node:fs/promises');
const path = require('node:path');
const { selectArtifacts, hasSuccessfulAwgTests } = require('./nightly-release.js');

async function releaseTarget({ github, context, version, sha }) {
  const repository = context.repo;
  let ref;
  try {
    ({ data: ref } = await github.rest.git.getRef({ ...repository, ref: `tags/${version}` }));
  } catch (error) {
    if (error.status !== 404) throw error;
  }
  if (ref) {
    let object = ref.object;
    const seen = new Set();
    while (object.type === 'tag') {
      if (seen.has(object.sha)) throw new Error(`Tag ${version} contains a cycle.`);
      seen.add(object.sha);
      const { data: tag } = await github.rest.git.getTag({ ...repository, tag_sha: object.sha });
      object = tag.object;
    }
    if (object.type !== 'commit' || object.sha !== sha) {
      throw new Error(`Tag ${version} must point to validated commit ${sha}.`);
    }
  }

  const releases = await github.paginate(github.rest.repos.listReleases, {
    ...repository, per_page: 100,
  });
  const release = releases.find(item => item.tag_name === version);
  if (release && (!release.draft || release.immutable)) {
    throw new Error(`Release ${version} is already published or immutable.`);
  }
  return release;
}

async function validate({ github, context, core }) {
  const version = process.env.RELEASE_VERSION;
  if (!/^v\d+\.\d+\.\d+-awg(?:\.[0-9A-Za-z-]+)*$/.test(version || '')) {
    throw new Error('Version must be an explicit fork version such as v2.7.1-awg or v2.7.1-awg.1.');
  }
  const builds = [
    ['core', process.env.CORE_RUN_ID],
    ['gui', process.env.GUI_RUN_ID],
    ['mobile', process.env.MOBILE_RUN_ID],
    ['test', process.env.TEST_RUN_ID],
  ];
  const build = { version, runs: {}, artifacts: {} };
  const repositoryName = `${context.repo.owner}/${context.repo.repo}`;

  for (const [workflow, runId] of builds) {
    if (!/^[1-9]\d*$/.test(runId || '') || !Number.isSafeInteger(Number(runId))) {
      throw new Error(`${workflow}.yml: a valid run ID is required.`);
    }
    const { data: run } = await github.rest.actions.getWorkflowRun({
      ...context.repo, run_id: Number(runId),
    });
    const fullBuild = run.event === 'workflow_dispatch' ||
      (run.event === 'push' && run.head_branch?.startsWith('releases/'));
    if (run.path !== `.github/workflows/${workflow}.yml` || run.status !== 'completed' ||
        run.conclusion !== 'success' || !fullBuild ||
        run.head_repository?.full_name !== repositoryName ||
        run.repository?.full_name !== repositoryName || !/^[0-9a-f]{40}$/.test(run.head_sha)) {
      throw new Error(`${workflow}.yml: run ${runId} must be a successful full build from this repository.`);
    }
    if (build.sha && run.head_sha !== build.sha) {
      throw new Error('Core, GUI, Mobile and Test must be built from the same commit.');
    }
    build.sha = run.head_sha;
    build.runs[workflow] = Number(runId);
    if (workflow === 'test' && !await hasSuccessfulAwgTests({ github, repository: context.repo, runId: Number(runId) })) {
      throw new Error(`test.yml: run ${runId} must include successful Linux tests with AWG.`);
    }
    if (['core', 'gui', 'mobile'].includes(workflow)) {
      const uploaded = await github.paginate(github.rest.actions.listWorkflowRunArtifacts, {
        ...context.repo, run_id: Number(runId), per_page: 100,
      });
      build.artifacts[workflow] = selectArtifacts(uploaded, workflow);
    }
    core.info(`${workflow}.yml: validated full build ${runId} at ${build.sha}.`);
  }

  const release = await releaseTarget({ github, context, version, sha: build.sha });
  build.release_id = release?.id;
  return build;
}

async function publishDraft({ github, context, core, build, directory }) {
  const files = (await fs.readdir(directory)).sort();
  if (!build.assets?.length || JSON.stringify(files) !== JSON.stringify(build.assets)) {
    throw new Error('Packaged files do not match the validated release artifacts.');
  }
  for (const name of files) {
    if (!(await fs.stat(path.join(directory, name))).size) throw new Error(`Empty asset: ${name}`);
  }
  let release = await releaseTarget({ github, context, version: build.version, sha: build.sha });
  if ((release?.id || undefined) !== build.release_id) {
    throw new Error('The release changed during preparation; run the workflow again.');
  }
  const repository = context.repo;
  if (!release) {
    const { data } = await github.rest.repos.createRelease({
      ...repository, tag_name: build.version, target_commitish: build.sha,
      name: build.version, draft: true, prerelease: true, make_latest: 'false',
    });
    release = data;
  }
  const previousAssets = await github.paginate(github.rest.repos.listReleaseAssets, {
    ...repository, release_id: release.id, per_page: 100,
  });
  for (const name of files) {
    const previous = previousAssets.find(asset => asset.name === name);
    if (previous) await github.rest.repos.deleteReleaseAsset({ ...repository, asset_id: previous.id });
    await github.rest.repos.uploadReleaseAsset({
      ...repository, release_id: release.id, name,
      data: await fs.readFile(path.join(directory, name)),
      headers: { 'content-type': name.endsWith('.zip') ? 'application/zip' : 'application/octet-stream' },
    });
  }
  for (const asset of previousAssets.filter(asset => !files.includes(asset.name))) {
    await github.rest.repos.deleteReleaseAsset({ ...repository, asset_id: asset.id });
  }
  await releaseTarget({ github, context, version: build.version, sha: build.sha });
  const url = `https://github.com/${repository.owner}/${repository.repo}`;
  const body = [
    `EasyTier AWG ${build.version}`,
    '',
    `Commit: [${build.sha}](${url}/commit/${build.sha})`,
    `Builds: ${Object.entries(build.runs).map(([name, id]) => `[${name}](${url}/actions/runs/${id})`).join(' · ')}`,
    '',
    'SHA256SUMS contains the checksums of the packaged assets.',
  ].join('\n');
  await github.rest.repos.updateRelease({
    ...repository, release_id: release.id, target_commitish: build.sha,
    name: build.version, body, draft: true, prerelease: true, make_latest: 'false',
  });
  core.info(`Prepared draft ${build.version} at ${build.sha}: ${release.html_url}`);
}

module.exports = validate;
module.exports.publishDraft = publishDraft;
