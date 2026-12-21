// Runs a wasm32-wasip1 binary under Node's WASI, as Cargo's runner
// (scripts/wasm.sh). The working directory is preopened under its own path
// too, for the absolute `CARGO_MANIFEST_DIR` paths the tests read.
import { readFile } from 'node:fs/promises';
import { argv, cwd, env, exit } from 'node:process';
import { WASI } from 'node:wasi';

const [file, ...args] = argv.slice(2);
const wasi = new WASI({
    version: 'preview1',
    args: [file, ...args],
    env,
    preopens: { '.': '.', [cwd()]: cwd() },
    returnOnExit: true,
});
const module = await WebAssembly.compile(await readFile(file));
const instance = await WebAssembly.instantiate(module, wasi.getImportObject());
exit(wasi.start(instance));
