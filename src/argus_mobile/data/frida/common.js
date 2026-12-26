// Shared by every Argus script. Each hook is attempted on its own: apps differ in which
// libraries they contain, and one that is missing must not stop the rest.
const seen = new Set();

function report(kind, value) {
  const text = String(value).slice(0, 500);
  const key = kind + '|' + text;
  if (seen.has(key) || seen.size > 5000) return;
  seen.add(key);
  send({ kind: kind, value: text });
}

function attempt(name, install) {
  try {
    if (install() !== false) report('hook', name);
  } catch (e) {
    report('no-hook', name);
  }
}

function findExport(module, name) {
  const m = Process.findModuleByName(module);
  return m === null ? null : m.findExportByName(name);
}

// Call back once for a module that is loaded now or later.
const waiting = [];
function whenLoaded(pattern, callback) {
  const now = Process.enumerateModules().find((m) => pattern.test(m.name));
  if (now) callback(now);
  else waiting.push({ pattern: pattern, callback: callback });
}

function checkLoaded() {
  if (waiting.length === 0) return;
  for (const m of Process.enumerateModules()) {
    for (let i = waiting.length - 1; i >= 0; i--) {
      if (waiting[i].pattern.test(m.name)) {
        const entry = waiting.splice(i, 1)[0];
        attempt('late:' + m.name, () => entry.callback(m));
      }
    }
  }
}

setInterval(checkLoaded, 250);
