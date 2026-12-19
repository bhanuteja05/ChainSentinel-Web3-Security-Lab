import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Interface, WebSocketProvider, getAddress, isAddress } from "ethers";

export function loadMonitorConfig(env = process.env) {
  const rpcUrl = env.CHAINSENTINEL_RPC_WS_URL?.trim();
  const contractAddress = env.CHAINSENTINEL_CONTRACT_ADDRESS?.trim();
  const abiPath = env.CHAINSENTINEL_ABI_PATH?.trim();
  const missing = [
    ["CHAINSENTINEL_RPC_WS_URL", rpcUrl],
    ["CHAINSENTINEL_CONTRACT_ADDRESS", contractAddress],
    ["CHAINSENTINEL_ABI_PATH", abiPath],
  ].filter(([, value]) => !value).map(([name]) => name);

  if (missing.length) {
    throw new Error(`Missing required environment variables: ${missing.join(", ")}`);
  }

  let endpoint;
  try {
    endpoint = new URL(rpcUrl);
  } catch {
    throw new Error("CHAINSENTINEL_RPC_WS_URL must be a valid WebSocket URL.");
  }
  if (endpoint.protocol !== "ws:" && endpoint.protocol !== "wss:") {
    throw new Error("CHAINSENTINEL_RPC_WS_URL must use ws:// or wss://.");
  }

  if (!isAddress(contractAddress)) {
    throw new Error("CHAINSENTINEL_CONTRACT_ADDRESS must be a valid EVM address.");
  }

  const resolvedAbiPath = path.resolve(abiPath);
  let document;
  try {
    document = JSON.parse(fs.readFileSync(resolvedAbiPath, "utf8"));
  } catch (error) {
    throw new Error(`Could not read ABI JSON at '${resolvedAbiPath}': ${error.message}`);
  }
  const abi = Array.isArray(document) ? document : document?.abi;
  if (!Array.isArray(abi)) {
    throw new Error("ABI JSON must contain an ABI array or an object with an 'abi' array.");
  }

  const eventNames = (env.CHAINSENTINEL_EVENT_NAMES ?? "")
    .split(",")
    .map((name) => name.trim())
    .filter(Boolean);

  return {
    rpcUrl,
    contractAddress: getAddress(contractAddress),
    abi,
    eventNames,
  };
}

export function createEventSubscriptions(abi, contractAddress, eventNames = []) {
  const iface = new Interface(abi);
  const events = iface.fragments.filter((fragment) => fragment.type === "event");
  const selected = eventNames.length
    ? events.filter(
        (fragment) =>
          eventNames.includes(fragment.name) ||
          eventNames.includes(fragment.format("sighash")),
      )
    : events;

  const unmatched = eventNames.filter(
    (name) =>
      !events.some(
        (fragment) => name === fragment.name || name === fragment.format("sighash"),
      ),
  );
  if (unmatched.length) {
    throw new Error(`Unknown event selector(s) in CHAINSENTINEL_EVENT_NAMES: ${unmatched.join(", ")}`);
  }
  if (selected.length === 0) {
    throw new Error("The ABI contains no events to monitor.");
  }
  if (selected.some((fragment) => fragment.anonymous)) {
    throw new Error("Anonymous events are not supported by the topic-based monitor.");
  }

  return selected.map((fragment) => ({
    iface,
    fragment,
    filter: {
      address: getAddress(contractAddress),
      topics: [fragment.topicHash],
    },
  }));
}

function jsonValue(value) {
  if (typeof value === "bigint") return value.toString();
  if (Array.isArray(value)) return value.map(jsonValue);
  return value;
}

export function decodeEventLog(iface, log, chainId) {
  const parsed = iface.parseLog({ topics: log.topics, data: log.data });
  if (!parsed) throw new Error("Log does not match the configured contract ABI.");

  const args = Object.fromEntries(
    parsed.fragment.inputs.map((input, index) => [
      input.name || String(index),
      jsonValue(parsed.args[index]),
    ]),
  );
  return {
    type: "contract_event",
    chainId: chainId.toString(),
    address: getAddress(log.address),
    event: parsed.name,
    args,
    blockNumber: log.blockNumber,
    blockHash: log.blockHash,
    transactionHash: log.transactionHash,
    transactionIndex: log.transactionIndex,
    logIndex: log.index,
    removed: Boolean(log.removed),
  };
}

export async function subscribeContractEvents(provider, options) {
  const subscriptions = createEventSubscriptions(
    options.abi,
    options.contractAddress,
    options.eventNames,
  );
  const handlers = [];
  try {
    for (const { iface, fragment, filter } of subscriptions) {
      const handler = (log) => {
        try {
          options.onEvent(decodeEventLog(iface, log, options.chainId));
        } catch (error) {
          options.onError(error);
        }
      };
      await provider.on(filter, handler);
      handlers.push({ filter, handler, event: fragment.format("sighash") });
    }
  } catch (error) {
    await Promise.all(handlers.map(({ filter, handler }) => provider.off(filter, handler)));
    throw error;
  }

  return {
    events: handlers.map(({ event }) => event),
    unsubscribe: async () => {
      await Promise.all(handlers.map(({ filter, handler }) => provider.off(filter, handler)));
    },
  };
}

async function main() {
  const config = loadMonitorConfig();
  const provider = new WebSocketProvider(config.rpcUrl);
  let unsubscribe = async () => {};
  let providerErrorListener;
  let stopping = false;

  const stop = async () => {
    if (stopping) return;
    stopping = true;
    try {
      await unsubscribe();
      if (providerErrorListener) {
        await provider.off("error", providerErrorListener);
      }
    } finally {
      await provider.destroy();
    }
  };
  const requestStop = () => {
    void stop().catch(() => {
      console.error("[ChainSentinel] Failed to close the WebSocket event monitor cleanly.");
      process.exitCode = 1;
    });
  };
  process.once("SIGINT", requestStop);
  process.once("SIGTERM", requestStop);

  try {
    providerErrorListener = () => {
      console.error("[ChainSentinel] WebSocket RPC error; stopping the event monitor.");
      process.exitCode = 1;
      requestStop();
    };
    await provider.on("error", providerErrorListener);
    const network = await provider.getNetwork();
    const subscription = await subscribeContractEvents(provider, {
      ...config,
      chainId: network.chainId,
      onEvent: (event) => console.log(JSON.stringify(event)),
      onError: (error) => console.error(`[ChainSentinel] Event decode failed: ${error.message}`),
    });
    unsubscribe = subscription.unsubscribe;
    console.log(JSON.stringify({
      type: "monitor_started",
      network: network.name,
      chainId: network.chainId.toString(),
      contractAddress: config.contractAddress,
      events: subscription.events,
      mode: "read-only",
    }));
  } catch (error) {
    await stop();
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(message.replaceAll(config.rpcUrl, "[redacted RPC URL]"));
  }
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  main().catch((error) => {
    console.error(`[ChainSentinel] ${error.message}`);
    process.exitCode = 1;
  });
}
