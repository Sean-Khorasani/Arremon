// Schematic JavaScript guest for sdk/wit/arremon-filter.wit using
// jco/ComponentizeJS. The exact generated import/export binding names depend
// on the jco version; use this as a template and adapt to the generated types.
//
// Build (optional toolchain):
//   npm install
//   npm run build
//
// Host functions are capability-gated by `module wasm { allow ... }`.
import * as host from "arremon:filter/host@1.0.0";

export function onRequestHeaders() {
  host.log("info", "js component request filter");
  const path = host.reqPath();
  if (path === "/blocked") {
    host.reqRespond(403, "text/plain; charset=utf-8", new TextEncoder().encode("blocked by js component\n"));
    return { tag: "deny" };
  }
  host.reqHeaderSet("X-Wasm-Component", "js");
  return { tag: "modified" };
}

export function onRequestBodyChunk(data, endOfStream) {
  // Same-length in-place transform; return without data to leave unchanged.
  const out = new Uint8Array(data.length);
  let changed = false;
  for (let i = 0; i < data.length; i++) {
    const c = data[i];
    if (c >= 97 && c <= 122) {
      out[i] = c - 32;
      changed = true;
    } else {
      out[i] = c;
    }
  }
  return changed
    ? { flow: { tag: "modified" }, data: out }
    : { flow: { tag: "continue-flow" }, data: undefined };
}

export function onResponseHeaders() {
  host.respHeaderSet("X-Wasm-Resp", "js-component");
  return { tag: "modified" };
}

export function onResponseBodyChunk(data, endOfStream) {
  return { flow: { tag: "continue-flow" }, data: undefined };
}

export function onResponseEnd(status, bytes, latencyUs) {
  host.log("debug", `js response status=${status} bytes=${bytes} latency_us=${latencyUs}`);
  return { tag: "continue-flow" };
}
