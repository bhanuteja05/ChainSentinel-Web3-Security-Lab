import fs from "node:fs";
import path from "node:path";
import solc from "solc";

const rootDir = process.cwd();
const dirs = ["contracts", "test", "script"];
const sources = {};

function walk(dirPath) {
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    const full = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      walk(full);
    } else if (entry.name.endsWith(".sol")) {
      const rel = path.relative(rootDir, full).replace(/\\/g, "/");
      sources[rel] = { content: fs.readFileSync(full, "utf8") };
    }
  }
}

for (const d of dirs) {
  walk(path.join(rootDir, d));
}

function findImports(importPath) {
  const normalized = importPath.replace(/^\.\.\//, "").replace(/^\.\//, "");
  for (const key of Object.keys(sources)) {
    if (key === normalized || key.endsWith("/" + normalized)) {
      return { contents: sources[key].content };
    }
  }
  return { error: `Import not found: ${importPath}` };
}

const input = {
  language: "Solidity",
  sources,
  settings: {
    optimizer: { enabled: true, runs: 200 },
    outputSelection: { "*": { "*": ["abi", "evm.bytecode.object"] } },
  },
};

const output = JSON.parse(solc.compile(JSON.stringify(input), { import: findImports }));
const errors = (output.errors || []).filter((e) => e.severity === "error");

if (errors.length > 0) {
  for (const err of errors) {
    console.error(err.formattedMessage);
  }
  process.exit(1);
}

let contractCount = 0;
for (const [fileName, compiled] of Object.entries(output.contracts || {})) {
  for (const [contractName, artifact] of Object.entries(compiled)) {
    contractCount += 1;
    console.log(`[SOLC 0.8.24 OK] ${fileName} -> ${contractName} (bytecode=${artifact.evm.bytecode.object.length / 2} bytes)`);
  }
}
console.log(`Compiled ${contractCount} Solidity contracts cleanly with 0 errors.`);
