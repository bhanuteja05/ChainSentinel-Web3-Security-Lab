import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { Interface } from "ethers";
import {
  createEventSubscriptions,
  decodeEventLog,
  loadMonitorConfig,
  subscribeContractEvents,
} from "./watch_contract_events.mjs";

const address = "0x1000000000000000000000000000000000000001";
const abi = [
  "event Deposited(address indexed user, uint256 amount)",
  "event Withdrawn(address indexed user, uint256 amount)",
];

test("monitor config validates WebSocket URL, contract address, and ABI artifact", () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "chainsentinel-monitor-"));
  const abiPath = path.join(directory, "vault.json");
  fs.writeFileSync(abiPath, JSON.stringify({ abi }));

  try {
    const config = loadMonitorConfig({
      CHAINSENTINEL_RPC_WS_URL: "wss://rpc.example.test/ws",
      CHAINSENTINEL_CONTRACT_ADDRESS: address,
      CHAINSENTINEL_ABI_PATH: abiPath,
      CHAINSENTINEL_EVENT_NAMES: "Deposited,Withdrawn",
    });

    assert.equal(config.contractAddress, address);
    assert.equal(config.abi.length, 2);
    assert.deepEqual(config.eventNames, ["Deposited", "Withdrawn"]);
    assert.throws(
      () => loadMonitorConfig({
        CHAINSENTINEL_RPC_WS_URL: "https://rpc.example.test",
        CHAINSENTINEL_CONTRACT_ADDRESS: address,
        CHAINSENTINEL_ABI_PATH: abiPath,
      }),
      /must use ws:\/\/ or wss:\/\//,
    );
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test("event subscriptions select ABI events and reject unknown selectors", () => {
  const selected = createEventSubscriptions(abi, address, ["Deposited"]);
  assert.equal(selected.length, 1);
  assert.equal(selected[0].filter.address, address);
  assert.equal(selected[0].fragment.name, "Deposited");
  assert.throws(
    () => createEventSubscriptions(abi, address, ["AdminKeyRotated"]),
    /Unknown event selector/,
  );
});

test("decoded event logs are JSON-safe and subscriptions can be removed", async () => {
  const iface = new Interface(abi);
  const fragment = iface.getEvent("Deposited");
  const encoded = iface.encodeEventLog(fragment, [address, 123n]);
  const log = {
    address,
    topics: encoded.topics,
    data: encoded.data,
    blockNumber: 42,
    blockHash: `0x${"11".repeat(32)}`,
    transactionHash: `0x${"22".repeat(32)}`,
    transactionIndex: 1,
    index: 3,
    removed: false,
  };
  const decoded = decodeEventLog(iface, log, 11155111n);
  assert.equal(decoded.chainId, "11155111");
  assert.equal(decoded.event, "Deposited");
  assert.deepEqual(decoded.args, { user: address, amount: "123" });

  const listeners = [];
  const provider = {
    async on(filter, listener) {
      listeners.push({ filter, listener });
    },
    async off(filter, listener) {
      const index = listeners.findIndex(
        (entry) => entry.filter === filter && entry.listener === listener,
      );
      if (index !== -1) listeners.splice(index, 1);
    },
  };
  const events = [];
  const subscription = await subscribeContractEvents(provider, {
    contractAddress: address,
    abi,
    eventNames: ["Deposited"],
    chainId: 11155111n,
    onEvent: (event) => events.push(event),
    onError: (error) => {
      throw error;
    },
  });

  listeners[0].listener(log);
  assert.equal(events[0].args.amount, "123");
  await subscription.unsubscribe();
  assert.equal(listeners.length, 0);

  let registrationCount = 0;
  const partiallyConnected = [];
  const failingProvider = {
    async on(filter, listener) {
      registrationCount += 1;
      if (registrationCount === 2) throw new Error("subscription failed");
      partiallyConnected.push({ filter, listener });
    },
    async off(filter, listener) {
      const index = partiallyConnected.findIndex(
        (entry) => entry.filter === filter && entry.listener === listener,
      );
      if (index !== -1) partiallyConnected.splice(index, 1);
    },
  };
  await assert.rejects(
    subscribeContractEvents(failingProvider, {
      contractAddress: address,
      abi,
      chainId: 11155111n,
      onEvent: () => {},
      onError: () => {},
    }),
    /subscription failed/,
  );
  assert.equal(partiallyConnected.length, 0);
});
