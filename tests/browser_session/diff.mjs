import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const [scenario, output] = process.argv.slice(2);
const cases = {
  'DIFF-01': recoverReplica,
  'DIFF-02': refusedCommit,
  'DIFF-03': reopenBeforeAcknowledgement,
  'DIFF-05': queuedApplication,
  'DIFF-07': retryPossiblyExposed,
};
if (!Object.hasOwn(cases, scenario) || !output) {
  throw Error('usage: diff.mjs DIFF-01|DIFF-02|DIFF-03|DIFF-05|DIFF-07 evidence-dir');
}

const fixtures = JSON.parse(await readFile(new URL('scenarios.json', import.meta.url), 'utf8'));
const { start_ms: startMs } = fixtures;
const { relays, replies, retry_ms: retryMs, delays_ms: delaysMs } = fixtures[scenario];
const evidence = path.resolve(output);
const nativePath = path.join(evidence, 'native.jsonl');
const browserPath = path.join(evidence, 'browser.jsonl');
const signer = required('MDK_TEST_SIGNER');
const dist = required('MDK_CONFORMANCE_DIST');
const app = required('ILCHON_APP_ROOT');
const require = createRequire(import.meta.url);
const { chromium } = require(required('ILCHON_PLAYWRIGHT_CORE'));
const { launch } = await import(pathToFileURL(path.join(app, 'tool/e2e_web/runtime.mjs')));
const attempts = [];
let nowMs = startMs;

function required(name) {
  const value = process.env[name];
  if (!value) throw Error(`missing ${name}`);
  return path.resolve(value);
}

function sign(operation, fields = {}) {
  return JSON.parse(execFileSync(signer, {
    input: JSON.stringify({ actor: 'A', operation, ...fields }),
  }));
}

function row(kind, target, value, at = startMs, obligation = 'O1') {
  return { actor: 'A', delay_ms: at - startMs, kind, obligation, target, value };
}

const outcomes = {
  accepted_after_offline: 'accepted',
  unreachable: 'not_sent',
  blocked: 'rejected',
  accepted: 'accepted',
  no_acknowledgement: 'unknown',
  duplicate: 'accepted_duplicate',
};

async function openPage(browser, origin, image = null) {
  const page = await browser.newPage();
  try {
    await page.route(url => url.origin !== origin, route => route.abort());
    await page.clock.setFixedTime(nowMs);
    await page.exposeFunction('fixtureSign', unsigned => sign('sign', { unsigned }));
    await page.goto(origin);
    await page.evaluate(async ({ identity, nowMs, image }) => {
      const { default: init, Facade } = await import('/ilchon_mdk_wasm.js');
      await init({ module_or_path: '/ilchon_mdk_wasm_bg.wasm' });
      const facade = new Facade();
      function call(method, input) {
        const result = JSON.parse(facade.call(method, JSON.stringify(input)));
        if (result.ok !== true) throw Error(`${method}: ${result.code}`);
        return result.value;
      }
      const info = call('info', {});
      if (!info.features.includes('conformance')) throw Error('WASM conformance build required');
      const opened = call('open', { identity_pubkey: identity, state: image === null ? null : JSON.parse(image), now_ms: nowMs });
      if (opened.hydration_rollbacks.length !== 0) throw Error('unexpected hydration rollback');
      const expectedSignatures = image === null ? 1 : 0;
      if (opened.sign_requests.length !== expectedSignatures) throw Error('unexpected open signature request count');
      if (expectedSignatures) {
        const [request] = opened.sign_requests;
        call('sign_complete', { results: [{
          request_id: request.request_id,
          sig: await globalThis.fixtureSign(request.unsigned),
        }] });
      }
      globalThis.runDiff = call;
    }, { identity: sign('public'), nowMs, image });
    return page;
  } catch (error) {
    await page.close();
    throw error;
  }
}

const call = (page, method, input = {}) =>
  page.evaluate(([name, args]) => globalThis.runDiff(name, args), [method, input]);

// Keep the byte array in the browser. Playwright wraps every element when crossing the page boundary.
const exportImage = page => page.evaluate(() => JSON.stringify(globalThis.runDiff('export_state', {})));

async function setTime(page, nextMs) {
  nowMs = nextMs;
  await page.clock.setFixedTime(nowMs);
  await call(page, 'set_clock_ms', { ms: nowMs });
}

async function startCommit(page) {
  const { room_id: roomId } = await call(page, 'room_create', {
    members_kp_events: [], name: 'comparison', description: '', relays,
    inbox_targets: {}, created_at: startMs / 1000,
  });
  const { epoch } = await call(page, 'room', { room_id: roomId });
  const { obligations } = await call(page, 'room_self_update', { room_id: roomId });
  assert.equal(obligations.length, 1);
  assert.equal(obligations[0].kind, 'commit');
  return { roomId, epoch, commit: obligations[0] };
}

async function beginDue(page, obligation, keepImage) {
  const targetIndexes = obligation.targets.flatMap((target, index) =>
    target.due_in_ms === 0 ? [index] : []);
  if (targetIndexes.length === 0) return [];
  const started = await call(page, 'attempts_begin', {
    obligation_id: obligation.id, target_indexes: targetIndexes,
  });
  assert.equal(started.targets.length, targetIndexes.length);
  if (started.persist_required) {
    const image = await exportImage(page);
    keepImage?.(image);
  }
  return started.targets.map(({ index, refused, held }) => {
    assert.equal(refused, false);
    assert.equal(held, false);
    assert.equal(obligation.targets[index].relay, relays[index]);
    const reply = replies.shift();
    assert.ok(reply === 'stored_without_ack' || Object.hasOwn(outcomes, reply), 'unexpected fixture publish');
    const attempt = {
      index, target: `R${index + 1}`, obligation, reply, at: nowMs,
    };
    attempts.push(attempt);
    return attempt;
  });
}

function report(page, attempt) {
  assert.ok(Object.hasOwn(outcomes, attempt.reply), 'publish has no acknowledgement to report');
  return call(page, 'attempt_report', {
    obligation_id: attempt.obligation.id, target_index: attempt.index,
    outcome: attempt.reply === 'blocked'
      ? { result: 'rejected', prefix: 'blocked' }
      : { result: outcomes[attempt.reply] },
  });
}

async function obligation(page, id) {
  const value = (await call(page, 'obligations')).find(candidate => candidate.id === id);
  assert.ok(value, 'expected outstanding fixture obligation');
  return value;
}

function confirm(effects, expected) {
  const resolved = effects.filter(effect => effect.type === 'pending_resolved');
  assert.deepEqual(resolved.map(effect => effect.result), expected ? ['confirmed'] : []);
}

function sameSignedPublication(original, retry) {
  assert.ok(original.obligation.id === retry.obligation.id, 'retry changed event ID');
  assert.ok(JSON.stringify(original.obligation.event) === JSON.stringify(retry.obligation.event),
    'retry changed signed bytes');
}

async function recoverReplica(browser, origin) {
  const page = await openPage(browser, origin);
  const { roomId, epoch, commit } = await startCommit(page);
  const [primary, offline] = await beginDue(page, commit);
  assert.deepEqual(attempts.map(attempt => attempt.target), ['R1', 'R2']);
  assert.equal(primary.reply, 'accepted_after_offline');
  assert.equal(offline.reply, 'unreachable');
  confirm((await report(page, offline)).effects, false);
  confirm((await report(page, primary)).effects, true);
  assert.equal((await call(page, 'room', { room_id: roomId })).epoch, epoch + 1);

  const delay = (await obligation(page, commit.id)).targets[1].due_in_ms;
  assert.equal(delay, retryMs);
  await setTime(page, startMs + delay - 1);
  assert.deepEqual(await beginDue(page, await obligation(page, commit.id)), []);
  assert.equal(attempts.length, 2);
  await setTime(page, startMs + delay);
  const [replica] = await beginDue(page, await obligation(page, commit.id));
  assert.deepEqual(attempts.map(attempt => attempt.target), ['R1', 'R2', 'R2']);
  assert.equal(replica.reply, 'accepted');
  sameSignedPublication(primary, replica);
  confirm((await report(page, replica)).effects, false);
  assert.equal((await call(page, 'room', { room_id: roomId })).epoch, epoch + 1);

  return [
    row('attempt', primary.target, ''), row('attempt', offline.target, ''),
    row('failed', offline.target, 'offline'), row('accepted', primary.target, ''),
    row('confirm', '', 'confirmed'), row('attempt', replica.target, 'same_signed_bytes', replica.at),
    row('accepted', replica.target, 'replicated', replica.at),
  ];
}

async function checkCommitState(page, roomId, lifecycle, epoch) {
  assert.equal((await call(page, 'room', { room_id: roomId })).lifecycle, lifecycle);
  assert.equal((await call(page, 'conformance_snapshot', { room_id: roomId })).epoch, epoch);
}

async function refusedCommit(browser, origin) {
  const page = await openPage(browser, origin);
  const { roomId, epoch, commit } = await startCommit(page);
  const pending = await beginDue(page, commit);
  assert.deepEqual(pending.map(attempt => attempt.target), ['R1', 'R2', 'R3']);
  const trace = pending.map(attempt => row('attempt', attempt.target, ''));
  for (const attempt of pending) {
    assert.equal(attempt.reply, 'blocked');
    const { effects } = await report(page, attempt);
    const results = effects.filter(effect => effect.type === 'pending_resolved').map(effect => effect.result);
    assert.deepEqual(results, attempt === pending.at(-1) ? ['rolled_back'] : []);
    trace.push(row('failed', attempt.target, attempt.reply));
    for (const result of results) trace.push(row('rollback', '', result));
  }
  await checkCommitState(page, roomId, 'stable', epoch);
  return trace;
}

async function reopenBeforeAcknowledgement(browser, origin) {
  let page = await openPage(browser, origin);
  const { roomId, epoch, commit } = await startCommit(page);
  let image;
  const [first] = await beginDue(page, commit, state => { image = state; });
  assert.equal(first.reply, 'stored_without_ack');
  assert.ok(image, 'first attempt must be persisted before sending');
  // The relay keeps the event while the browser stops before reporting a response.
  const relayEvents = new Map([[first.obligation.id, first]]);
  await checkCommitState(page, roomId, 'pending_publish', epoch);
  await page.close();

  page = await openPage(browser, origin, image);
  await checkCommitState(page, roomId, 'pending_publish', epoch);
  const restored = await obligation(page, commit.id);
  assert.equal(restored.targets[0].due_in_ms, 0);
  const [retry] = await beginDue(page, restored);
  assert.equal(retry.reply, 'duplicate');
  assert.equal(retry.at, first.at);
  const stored = relayEvents.get(retry.obligation.id);
  assert.ok(stored, 'relay did not store this event before the browser stopped');
  sameSignedPublication(stored, retry);
  confirm((await report(page, retry)).effects, true);
  await checkCommitState(page, roomId, 'stable', epoch + 1);
  assert.equal(attempts.length, 2);

  return [
    row('attempt', first.target, '', first.at),
    row('lifecycle', '', 'reopened', startMs),
    row('attempt', retry.target, 'same_signed_bytes', retry.at),
    row('accepted', retry.target, 'duplicate', retry.at),
    row('confirm', '', 'confirmed', retry.at),
  ];
}

async function retryPossiblyExposed(browser, origin) {
  const page = await openPage(browser, origin);
  const { roomId, epoch, commit } = await startCommit(page);
  const [first] = await beginDue(page, commit);
  const trace = [row('attempt', first.target, '', first.at)];
  let attempt = first;
  assert.equal(delaysMs.length, 8);
  assert.equal(delaysMs[0], retryMs);
  for (const expectedDelay of delaysMs) {
    assert.equal(attempt.reply, 'no_acknowledgement');
    confirm((await report(page, attempt)).effects, false);
    await checkCommitState(page, roomId, 'pending_publish', epoch);
    const [target] = (await obligation(page, commit.id)).targets;
    const delay = target.due_in_ms;
    assert.equal(delay, expectedDelay);
    assert.equal(target.attempts, attempts.length);
    trace.push(
      row('failed', attempt.target, 'possibly_exposed', attempt.at),
      row('retry_due', attempt.target, String(delay), attempt.at),
    );
    await setTime(page, attempt.at + delay - 1);
    assert.deepEqual(await beginDue(page, await obligation(page, commit.id)), []);
    await setTime(page, attempt.at + delay);
    [attempt] = await beginDue(page, await obligation(page, commit.id));
    sameSignedPublication(first, attempt);
    trace.push(row('attempt', attempt.target, 'same_signed_bytes', attempt.at));
  }
  assert.equal(attempt.reply, 'accepted');
  confirm((await report(page, attempt)).effects, true);
  await checkCommitState(page, roomId, 'stable', epoch + 1);
  assert.equal(attempts.length, 9);
  return [
    ...trace,
    row('accepted', attempt.target, '', attempt.at),
    row('confirm', '', 'confirmed', attempt.at),
  ];
}

async function queuedApplication(browser, origin) {
  let page = await openPage(browser, origin);
  const { roomId, epoch, commit } = await startCommit(page);
  const [first] = await beginDue(page, commit);
  assert.equal(first.reply, 'no_acknowledgement');
  confirm((await report(page, first)).effects, false);
  assert.equal((await call(page, 'room', { room_id: roomId })).lifecycle, 'pending_publish');
  // RoomView can show the staged epoch while the stored MLS GroupContext is still committed.
  assert.equal((await call(page, 'conformance_snapshot', { room_id: roomId })).epoch, epoch);

  const content = '{"t":"chat","id":"fixture","text":"queued"}';
  const createdAt = startMs / 1000;
  const kind = 4242;
  const sent = await call(page, 'app_send', {
    room_id: roomId, kind, content, tags: [], created_at: createdAt,
  });
  assert.equal(sent.queued, true);
  assert.equal((await call(page, 'room', { room_id: roomId })).queued_intents, true);
  assert.deepEqual(sent.obligations, []);
  assert.equal(attempts.length, 1);
  const delay = (await obligation(page, commit.id)).targets[0].due_in_ms;
  assert.equal(delay, retryMs);
  const image = await exportImage(page);
  await call(page, 'close');
  await page.close();
  page = await openPage(browser, origin, image);
  const reopened = await call(page, 'room', { room_id: roomId });
  assert.equal(reopened.lifecycle, 'pending_publish');
  assert.equal((await call(page, 'conformance_snapshot', { room_id: roomId })).epoch, epoch);
  assert.equal(reopened.queued_intents, true);
  assert.equal((await obligation(page, commit.id)).targets[0].due_in_ms, delay);
  assert.equal(attempts.length, 1);

  await setTime(page, startMs + delay);
  const [retry] = await beginDue(page, await obligation(page, commit.id));
  assert.equal(retry.reply, 'duplicate');
  sameSignedPublication(first, retry);
  confirm((await report(page, retry)).effects, true);
  assert.equal((await call(page, 'room', { room_id: roomId })).lifecycle, 'stable');
  assert.equal((await call(page, 'conformance_snapshot', { room_id: roomId })).epoch, epoch + 1);
  const advanced = await call(page, 'advance', { room_id: roomId });
  assert.equal(advanced.obligations.length, 1);
  const [generated] = advanced.obligations;
  const [application] = await beginDue(page, generated);
  assert.equal(application.reply, 'accepted');
  assert.equal(generated.kind, 'app');
  assert.ok(generated.id !== commit.id, 'application reused commit event');
  const appId = createHash('sha256')
    .update(JSON.stringify([0, sign('public'), createdAt, kind, [], content])).digest('hex');
  assert.ok(sent.app_event_id === appId && generated.app_event_id === appId, 'application ID changed');
  const published = (await report(page, application)).effects.filter(effect => effect.type === 'own_published');
  assert.equal(published.length, 1);
  assert.ok(published[0].app_event_id === appId, 'wrong application marked published');
  await call(page, 'app_published_ack', { event_ids: [generated.id] });
  assert.equal((await call(page, 'room', { room_id: roomId })).queued_intents, false);
  assert.deepEqual(attempts.map(attempt => attempt.target), ['R1', 'R1', 'R1']);

  return [
    row('attempt', first.target, ''), row('disposition', '', 'queued', startMs, 'O2'),
    row('attempt', retry.target, 'same_signed_bytes', retry.at),
    row('accepted', retry.target, 'duplicate', retry.at), row('confirm', '', 'confirmed', retry.at),
    row('attempt', application.target, 'regenerated_after_commit', application.at, 'O2'),
    row('accepted', application.target, 'published', application.at, 'O2'),
  ];
}

await mkdir(evidence, { recursive: true });
execFileSync(required('MDK_DIFF_NATIVE'), ['--scenario', scenario, '--out', nativePath]);
const fixture = await mkdtemp(path.join(tmpdir(), 'mdk-session-diff-'));
let server;
let browser;
try {
  await Promise.all([
    writeFile(path.join(fixture, 'index.html'), '<!doctype html><meta charset="UTF-8">'),
    ...['ilchon_mdk_wasm.js', 'ilchon_mdk_wasm_bg.wasm'].map(file =>
      copyFile(path.join(dist, file), path.join(fixture, file))),
  ]);
  server = await launch({ evidenceRoot: evidence, runId: 'browser', webRoot: fixture, build: false, core: 'real' });
  browser = await chromium.launch({ executablePath: process.env.E2E_CHROME });
  const trace = await cases[scenario](browser, server.baseURL);
  assert.deepEqual(replies, []);
  const browserTrace = trace.map(value => JSON.stringify(value)).join('\n') + '\n';
  await writeFile(browserPath, browserTrace);
  assert.equal(browserTrace, await readFile(nativePath, 'utf8'));
  console.log(`${scenario} PASS`);
} finally {
  await browser?.close();
  await server?.close();
  await rm(fixture, { recursive: true, force: true });
}
