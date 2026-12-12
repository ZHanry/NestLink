// Production console -> SDK -> actual session service. No substituted responses.
'use strict';
function check(value, message) { if (!value) throw new Error('Console UI: ' + message); }
const palette = require('../../config/ui-tokens.json');
const railPages = ['desktop', 'services', 'spaces', 'requests', 'general'];
const adminRecordButtons = '.admin-table tbody .admin-record-button';
const settingsPages = {
  devices: ['devices', 'devices'],
  security: ['account', 'security'],
  hosts: ['local-security', 'hosts'],
  diagnostics: ['local-security', 'hosts'],
  accounts: ['administration', 'accounts'],
  network: ['administration', 'accounts'],
  nodes: ['administration', 'accounts'],
  quotas: ['administration', 'accounts'],
  audit: ['administration', 'accounts'],
  about: ['about', 'about'],
};
async function openSection(page, section) {
  const current = () => page.$eval('#workspace-main', main => main.dataset.activeSection);
  const sectionButton = name => '[data-section="' + name + '"]';
  if (await current() !== section) {
    if (railPages.includes(section)) {
      await page.locator('#workspace-navigation ' + sectionButton(section)).click();
    } else {
      check(settingsPages[section], 'Unknown workspace section ' + section);
      const [group, landing] = settingsPages[section];
      // Settings only opens its General page from the left navigation. Use
      // the visible group and its subnavigation to reach a nested page.
      const groupButton = '.settings-nav [data-settings-group="' + group + '"]';
      if (!await page.$(groupButton)) {
        await page.locator('#workspace-navigation ' + sectionButton('general')).click();
      }
      if (!await page.$(groupButton + '[aria-current="page"]')) {
        await page.locator(groupButton).click();
      }
      if (landing !== section || await current() !== section) {
        const subpage = '.settings-subnav ' + sectionButton(section);
        if (['network', 'nodes', 'quotas'].includes(section) && !await page.$(subpage)) {
          await page.locator('.settings-subnav [data-action="open-network-settings"]').click();
        }
        if (await current() !== section) await page.locator(subpage).click();
      }
    }
  }
  await page.waitForSelector('#workspace-main[data-active-section="' + section + '"]', { visible: true });
}
async function selectAdminRecord(page, title) {
  await page.waitForSelector(adminRecordButtons, { visible: true, timeout: 8000 });
  for (const button of await page.$$(adminRecordButtons)) {
    if (await button.evaluate(element => element.textContent.trim()) === title) {
      await button.click();
      return;
    }
  }
  throw new Error('Administration record unavailable: ' + title);
}
const signInAction = '.entry-panel[aria-labelledby="signin-title"] button.primary';
async function entry(page, args, report) {
  const facts = report.console_ui ??= { passed: false };
  await page.waitForFunction(selector => document.querySelector(selector)?.disabled === false,
    { timeout: 12000 }, signInAction);
  check(await page.$('#trust-title') === null && await page.$('#username') && await page.$('#password'),
    'Landing page must verify the origin and present sign-in without another action');
  check(await page.$('.workspace') === null && await page.$('.setup-guide') === null,
    'Authentication must not render authenticated diagnostics or workspace');
  check(!/配置向导与运行状态|Setup and current status/.test(await page.$eval('body', element => element.innerText)),
    'Legacy technical setup leaked into the entry page');
  const action = await page.$eval('.entry-panel button.primary', element => {
    const rect = element.getBoundingClientRect();
    return { count: document.querySelectorAll('.entry-panel button.primary').length,
      visible: rect.width > 0 && rect.height > 0 && rect.left >= 0 && rect.right <= innerWidth && rect.bottom <= innerHeight };
  });
  check(action.count === 1 && action.visible, 'Entry primary action must be unique and visible');
  const previousLanguage = await page.$eval('.language-selector [aria-pressed="true"]', button => button.lang);
  await page.locator('.language-selector button[lang="zh-CN"]').click();
  try {
    await page.waitForFunction(() => document.querySelector('#signin-title')?.textContent === '账号登录');
    await page.screenshot({ path: args.report.replace(/\.json$/, '-signin.png'), fullPage: false });
  } finally {
    if (previousLanguage !== 'zh-CN') await page.locator('.language-selector button[lang="' + previousLanguage + '"]').click();
  }
  facts.entry_is_focused = true;
}
async function openDevices(page) {
  await openSection(page, 'devices');
  await page.waitForFunction(() => document.querySelector('.login-devices')?.getAttribute('aria-busy') === 'false'
    && document.querySelector('.login-device-card .current-device'), { timeout: 12000 });
}
async function sessions(page, sibling, args, report) {
  const facts = report.console_ui;
  check(JSON.stringify(await page.$$eval('.sidebar nav [data-section]', elements => elements.map(element => element.dataset.section))) === JSON.stringify(railPages),
    'The rail must show the five primary destinations');
  facts.navigation_matches_prototype = true;
  await openDevices(sibling);
  const siblingId = await sibling.$eval('.login-device-card:has(.current-device)', element => element.dataset.loginSession);
  check(/^[a-zA-Z0-9_-]{1,128}$/.test(siblingId), 'Actual sibling session identifier unavailable');
  await page.bringToFront();
  await openDevices(page);
  const card = '.login-device-card[data-login-session="' + siblingId + '"]';
  await page.waitForSelector(card, { visible: true });
  check(await page.$(card + ' .current-device') === null, 'Sibling must be a distinct account sign-in');
  check(await page.$$eval('.login-device-card', cards => cards.length) >= 3,
    'Real account must expose the native host and both independent browser sign-ins');
  facts.real_login_sessions = true;
  let deletes = 0;
  const path = '/api/v3/auth/sessions/' + siblingId;
  const observe = request => { if (request.method() === 'DELETE' && new URL(request.url()).pathname === path) deletes++; };
  page.on('request', observe);
  try {
    await page.locator(card + ' button').click();
    await page.waitForSelector('.task-dialog[open]', { visible: true });
    await page.screenshot({ path: args.report.replace(/\.json$/, '-dialog-signout-device.png'), fullPage: false });
    await page.locator('.confirmation-actions .secondary').click();
    check(deletes === 0 && await page.$(card), 'Cancel must preserve the actual session without a DELETE');
    facts.cancel_keeps_session = true;
    await page.locator(card + ' button').click();
    const revoked = page.waitForResponse(response => response.request().method() === 'DELETE' && new URL(response.url()).pathname === path);
    const readback = page.waitForResponse(response => response.request().method() === 'GET' && new URL(response.url()).pathname === '/api/v3/auth/me');
    await page.locator('.confirmation-actions .danger').click();
    check([200,204].includes((await revoked).status()) && (await readback).status() === 200,
      'Session revoke and account readback must both succeed on the real server');
    await page.waitForFunction(selector => !document.querySelector(selector)
      && document.querySelector('.login-devices')?.getAttribute('aria-busy') === 'false', {}, card);
    check(deletes === 1 && await page.$('.login-device-card .current-device'),
      'Exactly one other session must be revoked while the current session remains');
    facts.other_session_revoked_and_read_back = true;
    await sibling.bringToFront();
    const denied = sibling.waitForResponse(response => response.request().method() === 'GET'
      && new URL(response.url()).pathname === '/api/v3/auth/me' && response.status() === 401);
    await sibling.locator('.refresh-button').click();
    await denied;
    await sibling.waitForSelector(signInAction, { visible: true });
    check(await sibling.$('.workspace') === null, 'Revoked browser must lose authenticated controls');
    facts.revoked_browser_requires_signin = true;
    await page.bringToFront();
    await page.screenshot({ path: args.report.replace(/\.json$/, '-login-devices.png'), fullPage: false });
    await page.locator('[data-section="desktop"]').click();
    await page.waitForSelector('.desktop-directory .host-identity', { visible: true });
    facts.current_session_preserved = true;
    facts.passed = true;
  } finally { page.off('request', observe); }
}
async function pages(page, args, report) {
  const facts = report.console_ui;
  facts.pages = [];
  facts.card_layouts = [];
  await page.setViewport({ width: 1440, height: 1000 });
  await page.locator('.language-selector button[lang="zh-CN"]').click();
  for (const name of ['desktop','services','spaces','devices','accounts','network','nodes','audit']) {
    await openSection(page, name);
    await page.waitForFunction(() => {
      const refresh = document.querySelector('.page-head .refresh-button, .directory-controls .refresh-button, .tunnel-heading .refresh-button');
      return !refresh || !refresh.disabled;
    });
    if (name === 'services') await page.waitForFunction(() => document.querySelector('.tunnel-records')?.getAttribute('aria-busy') === 'false');
    if (name === 'devices') await page.waitForFunction(() => document.querySelector('.login-devices')?.getAttribute('aria-busy') === 'false');
    const layout = await page.evaluate(() => {
      const bar = document.querySelector('.app-topbar');
      const frame = bar.getBoundingClientRect();
      const items = [...bar.querySelectorAll('#workspace-navigation button')].map(button => button.getBoundingClientRect());
      return {
        horizontal_overflow: document.documentElement.scrollWidth > innerWidth + 1 || bar.scrollWidth > bar.clientWidth + 1,
        headings: document.querySelectorAll('.content > .page-head h1').length,
        bar_width: frame.width,
        horizontal_navigation: frame.left === 0 && frame.right === innerWidth && items.length === 5 &&
          items.every((box, i) => box.width > 0 && box.height > 0 && box.top === items[0].top &&
            box.top >= frame.top && box.bottom <= frame.bottom && box.left >= frame.left && box.right <= frame.right &&
            (!i || box.left >= items[i - 1].right)),
        dark: matchMedia('(prefers-color-scheme: dark)').matches,
        navigation_color: getComputedStyle(bar.querySelector('.sidebar')).backgroundColor,
      };
    });
    check(!layout.horizontal_overflow && layout.headings === 1 && layout.horizontal_navigation,
      'The five workspace tasks must fit in one full-width header: ' + name);
    const rail = palette[layout.dark ? 'dark' : 'light'].rail;
    const rgb = rail.slice(1).match(/../g).map(value => parseInt(value, 16));
    check(layout.navigation_color === 'rgb(' + rgb.join(', ') + ')', 'Navigation must use the shared rail token');
    await page.screenshot({ path: args.report.replace(/\.json$/, '-console-' + name + '.png'), fullPage: false });
    facts.pages.push({ name, ...layout });
    if (name === 'devices') {
      // Observe the real account cards at desktop, compact and phone widths.
      // Current-session badges, names and timestamps must not move their peers.
      for (const viewport of [{ width: 1440, height: 1000 }, { width: 900, height: 800 }, { width: 390, height: 844 }]) {
        await page.setViewport(viewport);
        const cards = await page.$$eval('.login-device-card', elements => elements.map(element => {
          const rect = element.getBoundingClientRect();
          const button = element.querySelector('button').getBoundingClientRect();
          const facts = element.querySelector('dl').getBoundingClientRect();
          const value = element.querySelector('dd').getBoundingClientRect();
          const title = element.querySelector('h3').getBoundingClientRect();
          return { x: rect.x, y: rect.y, width: rect.width, height: rect.height,
            action_top: button.top - rect.top, action_bottom: button.bottom - rect.top,
            facts_top: facts.top - rect.top, value_left: value.left - rect.left,
            title_top: title.top - rect.top, button_inside: button.left >= rect.left && button.right <= rect.right
              && button.top >= facts.bottom && button.bottom <= rect.bottom,
            current_in_footer: !element.querySelector('.current-device') || !!element.querySelector('.login-device-actions .current-device') };
        }));
        check(cards.length >= 3, 'Real login cards required for alignment review');
        for (const card of cards) {
          check(card.button_inside && card.current_in_footer, 'Device action or badge escaped its card');
          for (const field of ['width', 'height', 'action_top', 'action_bottom', 'facts_top', 'value_left', 'title_top'])
            check(Number.isFinite(card[field]) && Math.abs(card[field] - cards[0][field]) <= 1,
              'Login cards do not share the same ' + field + ' at ' + viewport.width);
        }
        check(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), 'Login cards overflow the page');
        facts.card_layouts.push({ viewport, cards });
        if (viewport.width !== 1440)
          await page.screenshot({ path: args.report.replace(/\.json$/, '-devices-' + viewport.width + '.png'), fullPage: false });
      }
      await page.setViewport({ width: 1440, height: 1000 });
      facts.login_cards_aligned = true;
    }
    if (name === 'spaces') {
      for (const action of ['create', 'join']) {
        await page.locator('[data-space-action="' + action + '"]').click();
        await page.waitForSelector('.task-dialog[open]', { visible: true });
        await page.screenshot({ path: args.report.replace(/\.json$/, '-dialog-space-' + action + '.png'), fullPage: false });
        await page.locator('.task-dialog[open] .confirmation-actions .secondary').click();
        await page.waitForFunction(() => !document.querySelector('.task-dialog[open]'));
      }
    }
    if (name === 'accounts') {
      const rows = adminRecordButtons;
      facts.account_directory_step = 'load_rows';
      await page.waitForSelector(rows, { visible: true });
      const count = await page.$$eval(rows, elements => elements.length);
      await (await page.$(rows)).click();
      facts.account_directory_step = 'filter_selected_row';
      await page.locator('#record-filter').fill('no-match-' + Date.now());
      await page.waitForFunction(selector => !document.querySelector(selector), {}, rows);
      check(await page.$('.detail-pane button.danger') === null, 'A hidden account kept its revocation action');
      facts.account_directory_step = 'clear_filter';
      // Clearing the DOM value directly can omit the input event. Exercise
      // the same keyboard edit that updates the user's reactive directory.
      await page.focus('#record-filter');
      await page.keyboard.down('Control');
      try { await page.keyboard.press('a'); } finally { await page.keyboard.up('Control'); }
      await page.keyboard.press('Backspace');
      await page.waitForFunction((selector, count) => document.querySelectorAll(selector).length === count, {}, rows, count);
      if (await page.$(rows + '[aria-pressed="true"]')) throw new Error('Filtering restored a stale account selection');
      let creates = 0;
      const observe = request => { if (request.method() === 'POST' && new URL(request.url()).pathname === '/api/v3/accounts') creates++; };
      page.on('request', observe);
      try {
        facts.account_directory_step = 'open_creation_dialog';
        await page.locator('[data-action="create-account"]').click();
        await page.waitForSelector('.task-dialog[open] .account-create-form', { visible: true });
        await page.locator('#new-account').fill('cancelled-review-draft');
        await page.locator('#new-account-password').fill('CancelledReviewOnly123!');
        await page.screenshot({ path: args.report.replace(/\.json$/, '-dialog-create-account.png'), fullPage: false });
        await page.locator('.account-create-form .confirmation-actions .secondary').click();
        await page.waitForFunction(() => !document.querySelector('.task-dialog[open]'));
        check(creates === 0 && await page.$eval('#new-account-password', element => element.value === ''), 'Cancelling account creation must clear the password without creating an account');
        facts.account_create_cancel_is_safe = true;
        facts.account_directory_step = 'complete';
      } finally { page.off('request', observe); }
    }
  }
  for (const [name, content] of [['security', '#security-password'], ['diagnostics', '.setup-guide > summary']]) {
    await openSection(page, name);
    await page.waitForSelector(content, { visible: true });
    check(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1),
      'Settings page overflows: ' + name);
    await page.screenshot({ path: args.report.replace(/\.json$/, '-console-' + name + '.png'), fullPage: false });
  }
  await page.locator('.language-selector button[lang="en"]').click();
  await page.locator('[data-section="desktop"]').click();
  await page.waitForSelector('.desktop-directory .host-identity', { visible: true });
  facts.all_pages_reviewable = true;
}
module.exports = { entry, sessions, pages, openSection, adminRecordButtons, selectAdminRecord };
