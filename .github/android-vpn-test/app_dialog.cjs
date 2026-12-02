'use strict';

// Drive only the ordinary VPN apps dialog in the isolated Android release WebView.
const allowedOrigins = new Set(['http://tauri.localhost', 'https://tauri.localhost']);
const beta = 'org.easytier.tools.uidprobe.beta';
const modeLabels = {
  standard: 'EasyTier networks only',
  all: 'All IPv4 traffic from all apps',
  empty: 'All IPv4 traffic from selected apps',
  exclude: 'All IPv4 traffic except from selected apps',
  include: 'All IPv4 traffic from selected apps',
  recover: 'All IPv4 traffic except from selected apps',
};

class DialogFailure extends Error {}

function requireState(condition, message) {
  if (!condition) throw new DialogFailure(message);
}

function localPage(url) {
  try {
    return allowedOrigins.has(new URL(url).origin);
  } catch {
    return false;
  }
}

function automationError(error) {
  if (error instanceof DialogFailure) return error.message;
  if (error?.code === 'MODULE_NOT_FOUND') return 'The pinned playwright-core dependency is missing';

  const line = String(error?.message ?? '').split(/\r?\n/, 1)[0];
  if (/^(?:android\.|androidDevice\.|androidWebView\.|page\.|locator\.)\w+:/.test(line)
      && !/(?:network_secret|credential|private.key|password|preshared)/i.test(line)) {
    return line.replace(/["'\x60][^"'\x60]*["'\x60]/g, '[text]')
      .replace(/https?:\/\/[^\s]+/g, '[URL]')
      .replace(/[A-Za-z0-9+/_=-]{32,}/g, '[redacted]')
      .replace(/[\x00-\x1f\x7f]/g, '')
      .slice(0, 200);
  }
  return error?.name === 'TimeoutError' ? 'The expected control or state did not appear before timeout'
    : 'An Android WebView automation operation failed';
}

async function observe(dialog) {
  return dialog.evaluate((root) => {
    const visible = (element) => element.getClientRects().length > 0
      && getComputedStyle(element).visibility === 'visible';
    const textboxes = [...root.querySelectorAll('input:not([type]), input[type="text"], input[type="search"]')];
    const rows = [...root.querySelectorAll('input[type="checkbox"]')];
    const mode = root.querySelector('input[type="radio"][name="android-vpn-app-mode"]:checked')?.value;
    const save = [...root.querySelectorAll('button')].find((button) => button.textContent.trim() === 'Save');
    const messages = [...root.querySelectorAll('[data-pc-name="message"], .p-message')]
      .filter(visible)
      .slice(0, 3)
      .map((message) => message.innerText.replace(/\s+/g, ' ')
        .replace(/[A-Za-z0-9+/_=-]{32,}/g, '[redacted]')
        .trim().slice(0, 200));
    return {
      mode: ['standard', 'all', 'exclude', 'include'].includes(mode) ? mode : null,
      visibleTextboxes: textboxes.filter(visible).length,
      rows: rows.length,
      visibleRows: rows.filter(visible).length,
      checkedRows: rows.filter((row) => row.checked).length,
      saveEnabled: save ? !save.disabled : null,
      messages,
    };
  }, null, { timeout: 3000 });
}

async function run(serial, apkPackage, action, report) {
  requireState(/^emulator-\d+$/.test(serial), 'An emulator serial is required');
  requireState(/^com\.kkrainbow\.easytier\.awgpreview(?:\.routingtest)?$/.test(apkPackage),
    'An EasyTier Android preview package is required');
  requireState(Object.hasOwn(modeLabels, action), 'Unknown VPN apps test action');

  const { _android } = require('playwright-core');
  let device;
  let dialog;
  try {
    report.stage = 'find the isolated AVD';
    const devices = await _android.devices({ omitDriverInstall: true });
    device = devices.find((candidate) => candidate.serial() === serial);
    requireState(device, 'The requested AVD is unavailable on the local ADB server');
    const emulator = await device.shell('getprop ro.kernel.qemu');
    requireState(emulator.toString().trim() === '1', 'The target is not an Android emulator');
    report.stage = 'find the EasyTier WebView';
    const readPid = async () => (await device.shell(`pidof ${apkPackage}`)).toString().trim();
    const deadline = Date.now() + 12000;
    let pid = await readPid();
    while (!/^[1-9]\d*$/.test(pid) && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 250));
      pid = await readPid();
    }
    requireState(/^[1-9]\d*$/.test(pid), 'Expected one running EasyTier app process');
    report.webView = { pid: Number(pid), socketMatched: false };
    // Playwright infers pkg() from ps output, which can match a child's parent PID.
    const socketName = `webview_devtools_remote_${pid}`;
    const webView = await device.webView({ socketName }, { timeout: 12000 });
    report.webView.socketMatched = true;
    requireState(webView.pid() === Number(pid) && await readPid() === pid,
      'The WebView does not belong to the requested EasyTier process');
    report.stage = 'open the EasyTier WebView page';
    const page = await webView.page();
    report.stage = 'verify the local EasyTier origin';
    await page.waitForURL((url) => allowedOrigins.has(url.origin), { timeout: 12000 });
    const matchingPages = page.context().pages().filter((candidate) => localPage(candidate.url()));
    requireState(matchingPages.length === 1 && matchingPages[0] === page,
      'Expected exactly one local EasyTier WebView');
    page.setDefaultTimeout(12000);

    report.stage = 'open the VPN apps dialog';
    await page.getByText('VPN apps', { exact: true }).click();
    dialog = page.getByRole('dialog', { name: 'VPN apps', exact: true });
    await dialog.waitFor();
    report.before = await observe(dialog);

    report.stage = 'check the requested app routing mode';
    const radio = dialog.getByRole('radio', { name: modeLabels[action], exact: true });
    await radio.check();
    requireState(await radio.isChecked(), 'The requested app routing mode was not checked');
    report.selected = await observe(dialog);
    const save = dialog.getByRole('button', { name: 'Save', exact: true });

    if (action === 'empty') {
      report.stage = 'verify that an empty include draft disables Save';
      await save.and(dialog.locator('button:disabled')).waitFor();
    } else if (action === 'standard' || action === 'all') {
      requireState(report.selected.visibleTextboxes === 0 && report.selected.visibleRows === 0,
        'The app picker was visible for an all-apps mode');
    } else if (action === 'recover') {
      report.stage = 'remove the uninstalled beta package from the exclude draft';
      const missingPackage = dialog.getByText(beta, { exact: true });
      await missingPackage.waitFor();
      await dialog.getByRole('button', { name: 'Remove', exact: true }).click();
      await missingPackage.waitFor({ state: 'hidden' });
      requireState((await observe(dialog)).checkedRows === 0, 'Expected an empty exclude list');
    } else {
      report.stage = 'find the app search field';
      const search = dialog.getByRole('textbox', { name: 'Search apps or package names', exact: true });
      await search.fill(beta);

      report.stage = 'find the beta probe in the app list';
      const row = dialog.locator('label').filter({ has: page.getByText(beta, { exact: true }) });
      const checkbox = row.getByRole('checkbox');
      await checkbox.waitFor({ timeout: 18000 });
      await checkbox.check();
      requireState(await checkbox.isChecked(), 'The beta probe checkbox was not checked');
      report.filtered = await observe(dialog);
    }
    if (action !== 'empty') {
      report.stage = 'save and apply app routing to the running VPN';
      await save.click();
      await dialog.getByText('Applied to the running VPN.', { exact: true }).waitFor({ timeout: 48000 });
    }

    report.stage = 'close the VPN apps dialog';
    await dialog.getByRole('button', { name: 'Cancel', exact: true }).click();
    await dialog.waitFor({ state: 'hidden' });
    report.ok = true;
  } catch (error) {
    if (dialog) report.failure = await observe(dialog).catch(() => undefined);
    throw error;
  } finally {
    if (device) await device.close().catch(() => {});
  }
}

if (require.main === module) {
  const [serial, apkPackage, action] = process.argv.slice(2);
  const report = { action: Object.hasOwn(modeLabels, action) ? action : null, ok: false,
    stage: 'connect to the isolated EasyTier WebView' };
  run(serial, apkPackage, action, report).catch((error) => {
    report.error = automationError(error);
    process.exitCode = 1;
  }).finally(() => process.stdout.write(`${JSON.stringify(report)}\n`));
}
