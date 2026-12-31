// Dev-only interop test: the official @microsoft/agent-host-protocol 1.1.0 client and reducers against
// `a4sx agent-host` (run by tests/ahp_host_runner.py with the fake cell). Usage: node interop.mjs PORT < token
// Prints one JSON line {"ok": true, "checks": [...]} or {"ok": false, "error": ...}; exit code 0/1.
import { AhpClient } from '@microsoft/agent-host-protocol/client';
import { WebSocketTransport } from '@microsoft/agent-host-protocol/ws';
import { chatReducer, sessionReducer, rootReducer, PROTOCOL_VERSION } from '@microsoft/agent-host-protocol';

const port = Number(process.argv[2]);
const token = (await new Promise(res => { let b = ''; process.stdin.on('data', d => { b += d; });
  process.stdin.on('end', () => res(b.trim())); })).split('\n')[0];
const url = t => `ws://127.0.0.1:${port}/` + (t ? `?tkn=${encodeURIComponent(t)}` : '');
const checks = [];
const check = (name, cond, detail) => { if (!cond) throw new Error(`${name}: ${JSON.stringify(detail ?? null).slice(0, 800)}`); checks.push(name); };
const canon = v => JSON.stringify(v, (k, x) => (x && typeof x === 'object' && !Array.isArray(x))
  ? Object.fromEntries(Object.keys(x).sort().map(key => [key, x[key]])) : x);
const sleep = ms => new Promise(r => setTimeout(r, ms));

async function connect(t = token) {
  const tr = await WebSocketTransport.connect(url(t));
  const c = new AhpClient(tr, { requestTimeoutMs: 20000 });
  c.connect();
  const mirror = new Map(); const envs = []; const waiters = [];
  (async () => { for await (const e of c.events()) if (e.event.type === 'action') {
    const env = e.event.params; envs.push(env);
    if (env.rejectionReason === undefined) {
      const st = mirror.get(env.channel);
      if (st) mirror.set(env.channel, (env.channel.startsWith('ahp-chat:') ? chatReducer
        : env.channel.startsWith('ahp-session:') ? sessionReducer : rootReducer)(st, env.action));
    }
    for (const w of [...waiters]) if (w.pred(env)) { waiters.splice(waiters.indexOf(w), 1); w.res(env); }
  } })().catch(() => {});
  const waitFor = (pred, what, ms = 20000) => new Promise((res, rej) => {
    const hit = envs.find(pred); if (hit) return res(hit);
    const w = { pred, res }; waiters.push(w);
    setTimeout(() => { const i = waiters.indexOf(w); if (i >= 0) { waiters.splice(i, 1); rej(new Error(`timeout: ${what}`)); } }, ms);
  });
  return { c, mirror, envs, waitFor };
}

try {
  // the token
  let refused = false;
  try { const tr = await WebSocketTransport.connect(url('')); await tr.close(); } catch { refused = true; }
  check('no token is refused', refused);

  // a version mismatch
  const bad = await connect();
  let code = null;
  try { await bad.c.initialize({ clientId: 'bad', protocolVersions: ['2.0.0'] }); } catch (e) { code = e?.code ?? e?.error?.code ?? String(e); }
  check('version mismatch is -32005', String(code).includes('-32005') || code === -32005, code);
  await bad.c.shutdown().catch(() => {});

  // handshake
  const A = await connect();
  const init = await A.c.initialize({ clientId: 'interop-a', protocolVersions: [PROTOCOL_VERSION] });
  check('negotiated 1.1.0', init.protocolVersion === '1.1.0', init.protocolVersion);
  for (const sn of init.snapshots) A.mirror.set(sn.resource, sn.state);
  check('root lists the a4sx-cell agent', A.mirror.get('ahp-root://').agents[0].provider === 'a4sx-cell');
  const ls = await A.c.request('listSessions', { channel: 'ahp-root://' });
  const item = ls.items.find(i => i._meta?.['a4sx/cell'] === 'alpha');
  check('listSessions lists alpha', !!item, ls);
  const S = item.resource, C = item.defaultChat;
  const s1 = await A.c.subscribe(S); A.mirror.set(S, s1.result.snapshot.state);
  const c1 = await A.c.subscribe(C); A.mirror.set(C, c1.result.snapshot.state);
  if (A.mirror.get(S).lifecycle !== 'ready') await A.waitFor(e => e.channel === S && e.action.type === 'session/ready', 'ready');
  check('session ready', A.mirror.get(S).lifecycle === 'ready');

  const same = async (label) => {
    await sleep(300);
    const B = await connect();
    await B.c.initialize({ clientId: `probe-${label}`, protocolVersions: ['1.1.0'] });
    const hs = (await B.c.subscribe(S)).result.snapshot.state, hc = (await B.c.subscribe(C)).result.snapshot.state;
    await B.c.shutdown().catch(() => {});
    check(`${label}: official chatReducer mirror == host chat`, canon(A.mirror.get(C)) === canon(hc), { mine: A.mirror.get(C), host: hc });
    check(`${label}: official sessionReducer mirror == host session`, canon(A.mirror.get(S)) === canon(hs), { mine: A.mirror.get(S), host: hs });
  };
  const turn = async (text) => {
    const turnId = `t-${Math.random().toString(36).slice(2)}`;
    const end = A.waitFor(e => e.channel === C && e.action.turnId === turnId && ['chat/turnComplete', 'chat/error'].includes(e.action.type), 'turn end');
    A.c.dispatch(C, { type: 'chat/turnStarted', turnId, startedAt: new Date().toISOString(), message: { text, origin: { kind: 'user' } } });
    return { turnId, end };
  };

  // streaming
  { const { end } = await turn('hello'); const e = await end; check('turn completes', e.action.type === 'chat/turnComplete');
    const md = A.mirror.get(C).turns.at(-1).responseParts.filter(p => p.kind === 'markdown').map(p => p.content).join('');
    check('streamed reply', md === 'echo: hello', md); await same('after a turn'); }

  // tool approval
  { const { turnId, end } = await turn('TOOL ls -la');
    const r = await A.waitFor(e => e.channel === C && e.action.type === 'chat/toolCallReady' && !e.action.confirmed, 'pending tool');
    await A.waitFor(e => e.channel === S && e.action.type === 'session/inputNeededSet', 'inputNeeded');
    const tc = A.mirror.get(C).activeTurn.responseParts.find(p => p.kind === 'toolCall').toolCall;
    check('tool pending-confirmation', tc.status === 'pending-confirmation', tc);
    check('session inputNeeded has the tool', A.mirror.get(S).inputNeeded?.[0]?.kind === 'toolConfirmation', A.mirror.get(S));
    A.c.dispatch(C, { type: 'chat/toolCallConfirmed', turnId, toolCallId: r.action.toolCallId, approved: true, confirmed: 'user-action' });
    await end;
    const done = A.mirror.get(C).turns.at(-1).responseParts.find(p => p.kind === 'toolCall').toolCall;
    check('approved tool completed', done.status === 'completed' && done.content[0].text === 'ran: ls -la', done);
    await same('after a tool approval'); }

  // held mesh message → Deliver
  { const { end } = await turn('HOLD alice hello from alice'); await end;
    const req = await A.waitFor(e => e.channel === C && e.action.type === 'chat/inputRequested', 'held message');
    check('held message shown as Deliver / Decline', req.action.request.questions[0].message === 'Message from cell «alice» in mesh «testmesh» — Deliver / Decline', req.action.request);
    await same('while a message is held');
    const delivered = A.waitFor(e => e.channel === C && e.action.type === 'chat/turnStarted' && e.action.message.origin.kind === 'systemNotification' && e.action.message.text.includes('because you chose Deliver'), 'delivered turn');
    A.c.dispatch(C, { type: 'chat/inputCompleted', requestId: req.action.request.id, response: 'accept',
      answers: { decision: { state: 'submitted', value: { kind: 'selected', value: 'deliver' } } },
      _meta: { 'agentHost.inputResponseSource': 'human_response' } });
    const st = await delivered;
    await A.waitFor(e => e.channel === C && e.action.turnId === st.action.turnId && e.action.type === 'chat/turnComplete', 'delivered turn end');
    check('delivered turn is a systemNotification, not the user', st.action.message.origin.kind === 'systemNotification');
    await same('after a delivery'); }

  // reconnect: replay on top of the mirror == host
  { const seen = Math.max(...A.envs.map(e => e.serverSeq));
    const saved = structuredClone(A.mirror.get(C));
    await A.c.shutdown().catch(() => {});
    const O = await connect(); await O.c.initialize({ clientId: 'interop-other', protocolVersions: ['1.1.0'], initialSubscriptions: [S, C] });
    O.c.dispatch(C, { type: 'chat/draftChanged', draft: { text: 'typed elsewhere', origin: { kind: 'user' } } });
    await sleep(300); await O.c.shutdown().catch(() => {});
    const R = await connect();
    const rr = await R.c.reconnect({ clientId: 'interop-a', lastSeenServerSeq: seen, subscriptions: [S, C] });
    check('reconnect replays', rr.type === 'replay' && rr.actions.some(a => a.action.type === 'chat/draftChanged'), rr);
    let st = saved; for (const env of rr.actions) if (env.channel === C && env.rejectionReason === undefined) st = chatReducer(st, env.action);
    const host = (await R.c.subscribe(C)).result.snapshot.state;
    check('mirror + replay == host', canon(st) === canon(host), { st, host });
    await R.c.shutdown().catch(() => {}); }

  // a launch refusal → session/creationFailed
  { const F = await connect(); await F.c.initialize({ clientId: 'interop-f', protocolVersions: ['1.1.0'] });
    const ls2 = await F.c.request('listSessions', { channel: 'ahp-root://' });
    const it = ls2.items.find(i => i._meta?.['a4sx/cell'] === 'refuse-one');
    const sub = await F.c.subscribe(it.resource); F.mirror.set(it.resource, sub.result.snapshot.state);
    await F.waitFor(e => e.channel === it.resource && e.action.type === 'session/creationFailed', 'creationFailed');
    const fs = F.mirror.get(it.resource);
    check('launch refusal is session/creationFailed', fs.lifecycle === 'failed' && fs.creationError.message.includes('refusing to start the cell refuse-one'), fs);
    await F.c.shutdown().catch(() => {}); }

  console.log(JSON.stringify({ ok: true, checks }));
  process.exit(0);
} catch (e) {
  console.log(JSON.stringify({ ok: false, error: String(e?.stack || e).slice(0, 3000), checks }));
  process.exit(1);
}
