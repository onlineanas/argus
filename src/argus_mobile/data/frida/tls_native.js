// Certificate checks in BoringSSL. This covers Flutter, whose engine carries a private copy of
// the library, ignores the system trust store and exports no symbols.
const SSL_VERIFY_OK = 0;

function acceptAll() {
  return new NativeCallback(() => SSL_VERIFY_OK, 'int', ['pointer', 'pointer']);
}
const alwaysOk = acceptAll();

function hookBoringSsl(module) {
  let hooked = 0;
  for (const name of ['SSL_CTX_set_custom_verify', 'SSL_set_custom_verify']) {
    const address = module.findExportByName(name);
    if (address === null) continue;
    Interceptor.attach(address, {
      onEnter(args) {
        report('native-verify', module.name + ' ' + name);
        args[2] = alwaysOk;
      }
    });
    hooked++;
  }
  return hooked > 0;
}

function toPattern(text) {
  return Array.from(text).map((c) => c.charCodeAt(0).toString(16).padStart(2, '0')).join(' ') + ' 00';
}

// ssl_crypto_x509_session_verify_cert_chain() is the only function in the engine that refers to both
// "ssl_client" and "ssl_server". Find those references, then the function that holds them.
function references(module, target) {
  const found = [];
  const arch = Process.arch;
  for (const range of module.enumerateRanges('r-x')) {
    if (arch === 'arm64') {
      // adrp xN, page ; add xN, xN, #offset, not always side by side
      const page = target.and(ptr(0xfff).not());
      const low = target.and(0xfff).toInt32();
      for (let at = 0; at + 4 <= range.size; at += 4) {
        const p = range.base.add(at);
        let word;
        try { word = p.readU32(); } catch (e) { at |= 0xffc; continue; }
        if ((word & 0x9f000000) >>> 0 !== 0x90000000) continue;
        const immediate = ((((word >>> 5) & 0x7ffff) << 2) | ((word >>> 29) & 3)) << 11 >> 11;
        if (!p.and(ptr(0xfff).not()).add(immediate * 4096).equals(page)) continue;
        const register = word & 31;
        for (let next = 4; next <= 32 && at + next + 4 <= range.size; next += 4) {
          const other = p.add(next).readU32();
          if ((other & 0xffc00000) >>> 0 === 0x91000000 && ((other >>> 5) & 31) === register && ((other >>> 10) & 0xfff) === low) {
            found.push(p);
            break;
          }
        }
      }
    } else if (arch === 'x64') {
      // lea r64, [rip + offset]
      for (const pattern of ['48 8d ?? ?? ?? ?? ??', '4c 8d ?? ?? ?? ?? ??']) {
        for (const match of Memory.scanSync(range.base, range.size, pattern)) {
          if ((match.address.add(2).readU8() & 0xc7) !== 0x05) continue;
          if (match.address.add(7).add(match.address.add(3).readS32()).equals(target)) found.push(match.address);
        }
      }
    }
  }
  return found;
}

// Compilers record where every function starts so that exceptions can be unwound.
function startFromUnwindTable(module, address) {
  const base = module.base;
  if (base.readU32() !== 0x464c457f) return null; // not ELF
  const headers = base.add(base.add(32).readU64().toNumber());
  const count = base.add(56).readU16();
  for (let i = 0; i < count; i++) {
    const header = headers.add(i * 56);
    if (header.readU32() !== 0x6474e550) continue; // PT_GNU_EH_FRAME
    const table = base.add(header.add(16).readU64().toNumber());
    if (table.add(2).readU8() !== 0x03 || table.add(3).readU8() !== 0x3b) return null;
    const entries = table.add(12);
    let low = 0;
    let high = table.add(8).readU32();
    while (high - low > 1) {
      const middle = (low + high) >>> 1;
      if (table.add(entries.add(middle * 8).readS32()).compare(address) <= 0) low = middle;
      else high = middle;
    }
    return table.add(entries.add(low * 8).readS32());
  }
  return null;
}

// Without that table (iOS), walk back to where the stack frame is set up.
function startFromPrologue(address) {
  if (Process.arch !== 'arm64') return null;
  for (let i = 0; i < 1024; i++) {
    const p = address.sub(i * 4);
    const word = p.readU32();
    if (word === 0xd503233f || word === 0xd503237f) return p; // paciasp, pacibsp
    const isSubSp = (word & 0xff8003ff) >>> 0 === 0xd10003ff;
    const isPush = (word & 0xffc003e0) >>> 0 === 0xa98003e0;
    if (!isSubSp && !isPush) continue;
    const before = p.sub(4).readU32();
    if (before === 0xd503233f || before === 0xd503237f) return p.sub(4);
    return p;
  }
  return null;
}

function functionStart(module, address) {
  return startFromUnwindTable(module, address) || startFromPrologue(address);
}

// The function begins by setting *out_alert to 80, "internal error". Its neighbours that use the same
// two strings do not.
function setsAlert(start) {
  if (Process.arch === 'x64') return Memory.scanSync(start, 128, 'c6 02 50').length > 0;
  for (let i = 0; i < 48; i++) {
    if ((start.add(i * 4).readU32() & 0xffffffe0) >>> 0 === 0x52800a00) return true;
  }
  return false;
}

function findString(module, text) {
  for (const protection of ['r--', 'r-x']) {
    for (const range of module.enumerateRanges(protection)) {
      const hit = Memory.scanSync(range.base, range.size, '00 ' + toPattern(text))[0];
      if (hit) return hit.address.add(1);
    }
  }
  return null;
}

function findFlutterVerify(module) {
  const client = findString(module, 'ssl_client');
  const server = findString(module, 'ssl_server');
  if (client === null || server === null) return null;
  const starts = (target) => references(module, target).map((p) => functionStart(module, p)).filter((p) => p !== null).map(String);
  const fromServer = starts(server);
  const both = Array.from(new Set(starts(client))).filter((s) => fromServer.includes(s) && setsAlert(ptr(s)));
  return both.length === 1 ? ptr(both[0]) : null;
}

function hookFlutter(module) {
  const address = findFlutterVerify(module);
  if (address === null) {
    report('flutter-unsupported', module.name + ' ' + Process.arch);
    return false;
  }
  // bool ssl_crypto_x509_session_verify_cert_chain(SSL_SESSION*, SSL_HANDSHAKE*, uint8_t* out_alert)
  Interceptor.replace(address, new NativeCallback(() => 1, 'int', ['pointer', 'pointer', 'pointer']));
  report('flutter-tls', module.name + ' +' + address.sub(module.base));
  return true;
}
