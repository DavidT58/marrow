#!/usr/bin/env node
// Proof of Marrow's built-in Ogmios v7.0.0 and Blockfrost interfaces through their public
// JavaScript SDKs. `node proof.mjs --help` tells how to run it and what the expected file holds.
// It only reads: no submit, no evaluation, no keys.
//
// Lab prep, once per scratch copy, on the host of the listeners: `npm ci` in this folder. It takes
// only the versions of package-lock.json from the npm registry and .npmrc keeps install scripts off.
// The proof itself needs no network.
//
// SDK versions: @cardano-ogmios/client 7.0.0 and its schema are published from the server commit
// that ../pins.json names. @blockfrost/blockfrost-js 6.2.0 takes its types from openapi 0.1.92,
// older than the pinned 0.1.93; 0.1.93 changes only the governance vote list, not read here.
import { readFileSync } from 'node:fs';
import http from 'node:http';
import { createRequire } from 'node:module';
import net from 'node:net';
import { isDeepStrictEqual, parseArgs } from 'node:util';

const HELP = `usage: node proof.mjs --ogmios http://127.0.0.1:PORT --blockfrost http://127.0.0.1:PORT
                      --expect FILE [--timeout SECONDS]

Checks the Ogmios and Blockfrost listeners of one Marrow node (--ogmios-port, --blockfrost-port)
against FILE. A URL other than http://127.0.0.1:PORT is refused, and no connection goes anywhere
else than these two ports. No environment variable gives credentials, a proxy or another
endpoint. --timeout (default 30) limits each check.

FILE is JSON with actual values from an independent source such as the reference cardano-node,
never from answers of Marrow:
  systemStart         systemStart of the Shelley genesis, UTC
  tip                 \`cardano-cli query tip\` at the tip that Marrow serves and keeps during the run
  block               {slot, hash, block} of a block on that chain, not older than the immutable
                      tip; "block" is its height, "epoch" is optional. A block below the tip shows
                      that the acquired state differs from the current one
  utxo                \`cardano-cli query utxo --tx-in TXID#IX --output-json\`: one output that
                      "block" created and that is unspent at the tip
  protocolParameters  \`cardano-cli query protocol-parameters\` at the tip

Exit status: 0 all checks pass, 1 a check failed, 2 refused URL or bad input.
`;

// The cardano-cli name of a parameter, how Ogmios gives it and its Blockfrost field.
const PARAMETERS = [
  ['txFeePerByte', (p) => p.minFeeCoefficient, 'min_fee_a'],
  ['txFeeFixed', (p) => p.minFeeConstant?.ada?.lovelace, 'min_fee_b'],
  ['maxBlockBodySize', (p) => p.maxBlockBodySize?.bytes, 'max_block_size'],
  ['maxBlockHeaderSize', (p) => p.maxBlockHeaderSize?.bytes, 'max_block_header_size'],
  ['maxTxSize', (p) => p.maxTransactionSize?.bytes, 'max_tx_size'],
  ['maxValueSize', (p) => p.maxValueSize?.bytes, 'max_val_size'],
  ['stakeAddressDeposit', (p) => p.stakeCredentialDeposit?.ada?.lovelace, 'key_deposit'],
  ['stakePoolDeposit', (p) => p.stakePoolDeposit?.ada?.lovelace, 'pool_deposit'],
  ['minPoolCost', (p) => p.minStakePoolCost?.ada?.lovelace, 'min_pool_cost'],
  ['poolRetireMaxEpoch', (p) => p.stakePoolRetirementEpochBound, 'e_max'],
  ['stakePoolTargetNum', (p) => p.desiredNumberOfStakePools, 'n_opt'],
  ['collateralPercentage', (p) => p.collateralPercentage, 'collateral_percent'],
  ['maxCollateralInputs', (p) => p.maxCollateralInputs, 'max_collateral_inputs'],
  ['utxoCostPerByte', (p) => p.minUtxoDepositCoefficient, 'coins_per_utxo_size'],
  ['major', (p) => p.version?.major, 'protocol_major_ver'],
  ['minor', (p) => p.version?.minor, 'protocol_minor_ver'],
];

function refuse(reason) {
  process.stderr.write(`proof: ${reason}\n`);
  process.exit(2);
}

function settings() {
  let values;
  try {
    ({ values } = parseArgs({
      options: {
        ogmios: { type: 'string' },
        blockfrost: { type: 'string' },
        expect: { type: 'string' },
        timeout: { type: 'string', default: '30' },
        help: { type: 'boolean', short: 'h' },
      },
    }));
  } catch (error) {
    refuse(error.message);
  }
  if (values.help) {
    process.stdout.write(HELP);
    process.exit(0);
  }
  for (const name of ['ogmios', 'blockfrost', 'expect']) {
    if (values[name] === undefined) refuse(`--${name} is required (see --help)`);
  }
  const ogmiosPort = loopbackPort('ogmios', values.ogmios);
  const blockfrostPort = loopbackPort('blockfrost', values.blockfrost);
  const seconds = Number(values.timeout);
  if (!(seconds >= 1 && seconds <= 600)) refuse('--timeout must be 1 to 600 seconds');
  return { ogmiosPort, blockfrostPort, seconds, expect: values.expect };
}

// Only the literal address that the listeners bind, with its port: no name that can resolve to
// another host, no other spelling of the address, no credentials, path or query.
function loopbackPort(name, url) {
  const port = Number(/^http:\/\/127\.0\.0\.1:([1-9]\d{0,4})\/?$/.exec(url)?.[1]);
  if (!(port <= 65535)) refuse(`refused --${name} ${url}: only http://127.0.0.1:PORT is allowed`);
  return port;
}

// Each TCP connection of both SDKs passes here, so no redirect can lead away from the listeners.
function onlyPorts(ports) {
  const connect = net.Socket.prototype.connect;
  net.Socket.prototype.connect = function (...args) {
    const first = Array.isArray(args[0]) ? args[0][0] : args[0];
    const target = typeof first === 'object' ? first : { port: first, host: args[1] };
    if (target.path || target.host !== '127.0.0.1' || !ports.has(Number(target.port))) {
      throw new Error(`refused connection to ${target.path || `${target.host}:${target.port}`}`);
    }
    return connect.apply(this, args);
  };
}

function readExpected(file, json) {
  let data;
  try {
    // Keeps integers above 2^53 exact, as BigInt.
    data = json.parse(readFileSync(file, 'utf8'));
  } catch (error) {
    refuse(`${file}: ${error.message}`);
  }
  const need = (condition, what) => condition || refuse(`${file}: ${what}`);
  const count = (value) => Number.isSafeInteger(value) && value >= 0;
  const { systemStart, tip, block, utxo, protocolParameters } = data ?? {};
  for (const [name, at] of Object.entries({ tip, block })) {
    need(
      /^[0-9a-f]{64}$/.test(at?.hash) && count(at.slot) && count(at.block),
      `${name} needs slot, hash (64 hex digits) and block (its height)`,
    );
  }
  need(count(tip.epoch), 'tip needs epoch');
  need(block.epoch === undefined || count(block.epoch), 'block.epoch must be a count');
  const startMs = Date.parse(systemStart);
  need(/^\d{4}-\d\d-\d\dT.*Z$/.test(systemStart) && !Number.isNaN(startMs), 'systemStart must be a UTC time');
  const entries = Object.entries(utxo ?? {});
  need(entries.length === 1, 'utxo needs exactly one TXID#IX entry');
  const [[reference, output]] = entries;
  const [, txId, index] = /^([0-9a-f]{64})#(\d+)$/.exec(reference) ?? [];
  need(
    txId && typeof output?.address === 'string' && output.value?.lovelace !== undefined,
    'the utxo entry needs a TXID#IX key, an address and value.lovelace',
  );
  const parameters = { ...protocolParameters, ...protocolParameters?.protocolVersion };
  need(
    ['txFeePerByte', 'txFeeFixed', 'maxTxSize', 'major', 'minor'].every((name) => parameters[name] !== undefined),
    'protocolParameters needs txFeePerByte, txFeeFixed, maxTxSize and protocolVersion',
  );
  return {
    tip,
    block,
    startMs,
    txId,
    index: Number(index),
    output: { address: output.address, value: cliValue(output.value) },
    parameters,
  };
}

// A value as {unit: quantity}; a unit is "lovelace" or the policy id followed by the hex asset name.
const units = (pairs) => Object.fromEntries(pairs.map(([unit, quantity]) => [unit, BigInt(quantity)]));
const assetPairs = (policies) =>
  Object.entries(policies).flatMap(([policy, assets]) =>
    Object.entries(assets).map(([name, quantity]) => [policy + name, quantity]),
  );
const cliValue = ({ lovelace, ...policies }) => units([['lovelace', lovelace], ...assetPairs(policies)]);
const ogmiosValue = ({ ada, ...policies }) => units([['lovelace', ada.lovelace], ...assetPairs(policies)]);
const blockfrostValue = (amount) => units(amount.map(({ unit, quantity }) => [unit, quantity]));

const show = (value) => JSON.stringify(value, (_, v) => (typeof v === 'bigint' ? `${v}` : v));

function same(actual, expected, what) {
  if (!isDeepStrictEqual(actual, expected)) {
    throw new Error(`${what}: expected ${show(expected)}, got ${show(actual)}`);
  }
}

function int(value, what) {
  if (value === undefined || value === null) throw new Error(`${what} is missing`);
  return BigInt(value);
}

function sameParameters(expected, read) {
  const wrong = [];
  for (const [name, fromOgmios, field] of PARAMETERS) {
    if (expected[name] === undefined) continue;
    const got = read(fromOgmios, field);
    if (got === undefined || got === null || BigInt(got) !== BigInt(expected[name])) {
      wrong.push(`${name} expected ${expected[name]}, got ${got}`);
    }
  }
  if (wrong.length > 0) throw new Error(wrong.join('; '));
}

const results = { checks: 0, failures: 0 };

async function check(name, body) {
  results.checks += 1;
  let timer;
  const late = new Promise((_, reject) => {
    timer = setTimeout(reject, run.seconds * 1000, new Error(`no answer in ${run.seconds} s`));
  });
  try {
    const value = await Promise.race([body(), late]);
    console.log(`ok   ${name}`);
    return value;
  } catch (error) {
    results.failures += 1;
    const detail = error?.status_code
      ? `HTTP ${error.status_code} ${error.message}`
      : typeof error?.code === 'number'
        ? `error ${error.code} ${error.message} ${show(error.data ?? null)}`
        : (error?.message ?? show(error));
    console.log(`FAIL ${name}: ${detail}`);
    return undefined;
  } finally {
    clearTimeout(timer);
  }
}

async function ogmiosChecks(sdk, port, expected) {
  const { tip, block, startMs, txId, index, output } = expected;
  const connection = { host: '127.0.0.1', port };
  const point = (at) => ({ slot: int(at?.slot, 'slot'), id: at.id });
  const wantedPoint = (at) => ({ slot: BigInt(at.slot), id: at.hash });
  const outputs = (found) =>
    found.map(({ transaction, index: i, address, value }) => ({
      reference: `${transaction.id}#${i}`,
      address,
      value: ogmiosValue(value),
    }));
  const wanted = { reference: `${txId}#${index}`, ...output };
  const byReference = { outputReferences: [{ transaction: { id: txId }, index }] };

  await check('ogmios health', async () => {
    const health = await sdk.getServerHealth({ connection: sdk.createConnectionObject(connection) });
    same(point(health.lastKnownTip), wantedPoint(tip), 'lastKnownTip');
    same(int(health.lastKnownTip.height, 'height'), BigInt(tip.block), 'lastKnownTip.height');
    same(int(health.currentEpoch, 'currentEpoch'), BigInt(tip.epoch), 'currentEpoch');
  });
  const client = await check('ogmios connect', async () => {
    const onError = (error) => console.log(`ogmios socket error: ${error.message}`);
    const context = await sdk.createInteractionContext(onError, () => {}, { connection });
    return sdk.createLedgerStateQueryClient(context);
  });
  if (!client) return;

  await check('ogmios network tip', async () => same(point(await client.networkTip()), wantedPoint(tip), 'tip'));
  await check('ogmios block height', async () =>
    same(int(await client.networkBlockHeight(), 'height'), BigInt(tip.block), 'height'),
  );
  await check('ogmios ledger tip', async () => same(point(await client.ledgerTip()), wantedPoint(tip), 'tip'));
  await check('ogmios epoch', async () => same(int(await client.epoch(), 'epoch'), BigInt(tip.epoch), 'epoch'));
  await check('ogmios system start', async () =>
    same((await client.networkStartTime()).getTime(), startMs, 'Unix milliseconds'),
  );
  await check('ogmios protocol parameters', async () => {
    const actual = await client.protocolParameters();
    sameParameters(expected.parameters, (fromOgmios) => fromOgmios(actual));
  });
  await check('ogmios UTxO by reference', async () =>
    same(outputs(await client.utxo(byReference)), [wanted], 'outputs'),
  );
  await check('ogmios UTxO by address', async () => {
    const found = outputs(await client.utxo({ addresses: [output.address] }));
    same(found.filter((o) => o.address !== output.address), [], 'outputs of other addresses');
    same(found.find((o) => o.reference === wanted.reference), wanted, 'output');
  });

  await check('ogmios acquired state at block', async () => {
    await client.acquireLedgerState({ slot: block.slot, id: block.hash });
    same(point(await client.ledgerTip()), wantedPoint(block), 'acquired ledger tip');
    if (block.epoch !== undefined) same(int(await client.epoch(), 'epoch'), BigInt(block.epoch), 'acquired epoch');
    same(outputs(await client.utxo(byReference)), [wanted], 'acquired outputs');
  });
  await check('ogmios release back to the tip', async () => {
    await client.releaseLedgerState();
    same(point(await client.ledgerTip()), wantedPoint(tip), 'tip');
  });
  await check('ogmios refuses a point off the chain', async () => {
    const id = (block.hash.startsWith('0') ? '1' : '0') + block.hash.slice(1);
    const refused = await client.acquireLedgerState({ slot: block.slot, id }).then(
      () => null,
      (error) => error,
    );
    if (refused === null) throw new Error('acquired a point that is not on the chain');
    if (refused.code !== 2000) throw refused;
    same(point(await client.ledgerTip()), wantedPoint(tip), 'tip after the refusal');
  });
  await check('ogmios close', () => client.shutdown());
}

async function blockfrostChecks(sdk, port, expected) {
  const { tip, block, startMs, txId, index, output } = expected;
  // Without projectId the client sends no key. No retry or redirect may hide an answer.
  const api = new sdk.BlockFrostAPI({
    customBackend: `http://127.0.0.1:${port}/api/v0`,
    debug: false,
    rateLimiter: false,
    requestTimeout: run.seconds * 1000,
    retrySettings: { limit: 0 },
    gotOptions: { followRedirect: false },
  });
  const facts = (b) => ({ hash: b.hash, height: int(b.height, 'height'), slot: int(b.slot, 'slot') });
  const wantedBlock = (at) => ({ hash: at.hash, height: BigInt(at.block), slot: BigInt(at.slot) });

  await check('blockfrost health', async () => {
    // Freshness against the wall clock, not a chain fact: false is right for a chain that stands still.
    const { is_healthy } = await api.health();
    same(typeof is_healthy, 'boolean', 'type of is_healthy');
    console.log(`     is_healthy: ${is_healthy}`);
  });
  await check('blockfrost latest block', async () => {
    const latest = await api.blocksLatest();
    same(facts(latest), wantedBlock(tip), 'block');
    same(int(latest.epoch, 'epoch'), BigInt(tip.epoch), 'epoch');
  });
  await check('blockfrost block by hash', async () =>
    same(facts(await api.blocks(block.hash)), wantedBlock(block), 'block'),
  );
  await check('blockfrost block by height', async () =>
    same(facts(await api.blocks(block.block)), wantedBlock(block), 'block'),
  );
  await check('blockfrost block transactions', async () => {
    const hashes = await api.blocksTxsAll(block.hash, { batchSize: 1 });
    if (!hashes.includes(txId)) throw new Error(`block ${block.hash} lacks transaction ${txId}`);
  });
  await check('blockfrost transaction outputs', async () => {
    const found = (await api.txsUtxos(txId)).outputs.find((o) => o.output_index === index);
    same(
      found && { address: found.address, value: blockfrostValue(found.amount), spentBy: found.consumed_by_tx ?? null },
      { ...output, spentBy: null },
      'output',
    );
  });
  await check('blockfrost address UTxOs', async () => {
    const all = await api.addressesUtxosAll(output.address, { batchSize: 1 });
    const found = all.find((o) => o.tx_hash === txId && o.output_index === index);
    same(
      found && { address: found.address, value: blockfrostValue(found.amount), block: found.block },
      { ...output, block: block.hash },
      'output',
    );
  });
  await check('blockfrost genesis', async () =>
    same(int((await api.genesis()).system_start, 'system_start'), BigInt(Math.floor(startMs / 1000)), 'seconds'),
  );
  await check('blockfrost latest epoch', async () =>
    same(int((await api.epochsLatest()).epoch, 'epoch'), BigInt(tip.epoch), 'epoch'),
  );
  await check('blockfrost latest parameters', async () => {
    const actual = await api.epochsLatestParameters();
    same(int(actual.epoch, 'epoch'), BigInt(tip.epoch), 'epoch');
    sameParameters(expected.parameters, (_, field) => actual[field]);
  });
}

const run = settings();
// The SDK code loads only after the arguments and URLs are accepted.
const { default: ogmios } = await import('@cardano-ogmios/client');
const { default: blockfrost } = await import('@blockfrost/blockfrost-js');
const expected = readExpected(run.expect, ogmios.safeJSON);
// The default agent of a new process can use a proxy of the environment (NODE_USE_ENV_PROXY).
http.globalAgent = new http.Agent();
onlyPorts(new Set([run.ogmiosPort, run.blockfrostPort]));

const require = createRequire(import.meta.url);
const version = (name) => require(`${name}/package.json`).version;
console.log(
  `clients: @cardano-ogmios/client ${version('@cardano-ogmios/client')}, ` +
    `@blockfrost/blockfrost-js ${version('@blockfrost/blockfrost-js')} (openapi ${version('@blockfrost/openapi')})`,
);
await ogmiosChecks(ogmios, run.ogmiosPort, expected);
await blockfrostChecks(blockfrost, run.blockfrostPort, expected);
const { checks, failures } = results;
console.log(failures === 0 ? `PASS: ${checks} checks` : `FAIL: ${failures} of ${checks} checks`);
// A hung request must not keep the process alive; exit once the report is written.
process.stdout.write('', () => process.exit(failures === 0 ? 0 : 1));
