// The iOS half. It needs a jailbroken device that runs the Frida server; Argus drives it over USB.
function objcHook(cls, selector, callbacks) {
  const type = ObjC.classes[cls];
  if (!type || !type[selector]) throw new Error('missing');
  Interceptor.attach(type[selector].implementation, callbacks);
}

function replaceC(module, name, result, args, implementation) {
  const address = findExport(module, name);
  if (address === null) throw new Error('missing');
  Interceptor.replace(address, new NativeCallback(implementation, result, args));
}

const text = (pointer) => (pointer.isNull() ? '' : new ObjC.Object(pointer).toString());

function observe() {
  attempt('NSURLSession requests', () => objcHook('NSURLSession', '- dataTaskWithRequest:completionHandler:', {
    onEnter(args) { report('url', text(new ObjC.Object(args[2]).URL().handle)); }
  }));
  attempt('NSURLSession URLs', () => objcHook('NSURLSession', '- dataTaskWithURL:completionHandler:', {
    onEnter(args) { report('url', text(args[2])); }
  }));
  attempt('WKWebView', () => objcHook('WKWebView', '- loadRequest:', {
    onEnter(args) { report('webview-url', text(new ObjC.Object(args[2]).URL().handle)); }
  }));
  attempt('NSUserDefaults', () => objcHook('NSUserDefaults', '- setObject:forKey:', {
    onEnter(args) { report('user-default', text(args[3])); }
  }));
  attempt('UIPasteboard', () => objcHook('UIPasteboard', '- setString:', {
    onEnter() { report('pasteboard', 'setString:'); }
  }));
  attempt('CCCrypt', () => {
    const names = ['AES', 'DES', 'DESede', 'CAST', 'RC4', 'RC2', 'Blowfish'];
    const address = findExport('libcommonCrypto.dylib', 'CCCrypt');
    if (address === null) throw new Error('missing');
    Interceptor.attach(address, {
      onEnter(args) {
        const ecb = (args[2].toInt32() & 2) !== 0;
        report('cipher', (names[args[1].toInt32()] || 'unknown') + (ecb ? '/ECB/' : '/CBC/'));
      }
    });
  });
  for (const [name, label] of [['CC_MD5', 'MD5'], ['CC_SHA1', 'SHA1']]) {
    attempt(name, () => {
      const address = findExport('libcommonCrypto.dylib', name);
      if (address === null) throw new Error('missing');
      Interceptor.attach(address, { onEnter() { report('digest', label); } });
    });
  }
  attempt('SecItemAdd', () => {
    const address = findExport('Security', 'SecItemAdd');
    if (address === null) throw new Error('missing');
    Interceptor.attach(address, {
      onEnter(args) {
        // kSecAttrAccessible is stored under "pdmn"; dk and dku mean "always"
        const level = new ObjC.Object(args[0]).objectForKey_('pdmn');
        if (level !== null) report('keychain-accessible', level.toString());
      }
    });
  });
}

function bypassPinning() {
  attempt('SecTrustEvaluateWithError', () => replaceC('Security', 'SecTrustEvaluateWithError', 'bool', ['pointer', 'pointer'],
    (trust, error) => {
      if (!error.isNull()) error.writePointer(NULL);
      return 1;
    }));
  attempt('SecTrustEvaluate', () => replaceC('Security', 'SecTrustEvaluate', 'int', ['pointer', 'pointer'], (trust, result) => {
    if (!result.isNull()) result.writeU32(1);
    return 0;
  }));
  attempt('SecTrustGetTrustResult', () => replaceC('Security', 'SecTrustGetTrustResult', 'int', ['pointer', 'pointer'], (trust, result) => {
    if (!result.isNull()) result.writeU32(1);
    return 0;
  }));
  attempt('libboringssl', () => {
    const module = Process.findModuleByName('libboringssl.dylib');
    if (module === null) throw new Error('missing');
    return hookBoringSsl(module);
  });
  attempt('TrustKit', () => {
    const verifier = ObjC.classes.TSKPinningValidator;
    if (!verifier) throw new Error('missing');
    Interceptor.attach(verifier['- evaluateTrust:forHostname:'].implementation, {
      onEnter(args) { report('pinning', 'TrustKit for ' + text(args[3])); },
      onLeave(value) { value.replace(ptr(0)); }
    });
  });
  attempt('AFNetworking', () => objcHook('AFSecurityPolicy', '- evaluateServerTrust:forDomain:', {
    onEnter(args) { report('pinning', 'AFNetworking for ' + text(args[3])); },
    onLeave(value) { value.replace(ptr(1)); }
  }));
}

function hideJailbreak() {
  const hidden = /(Cydia|Sileo|Zebra|MobileSubstrate|\/bin\/bash|\/usr\/sbin\/sshd|\/etc\/apt|\/private\/var\/lib\/apt|\/var\/jb)/;
  attempt('jailbreak files', () => objcHook('NSFileManager', '- fileExistsAtPath:', {
    onEnter(args) {
      const path = text(args[2]);
      this.hide = hidden.test(path);
      if (this.hide) report('root-check', path);
    },
    onLeave(value) { if (this.hide) value.replace(ptr(0)); }
  }));
  attempt('jailbreak links', () => objcHook('UIApplication', '- canOpenURL:', {
    onEnter(args) {
      const url = text(args[2]);
      this.hide = /^(cydia|sileo|zbra|filza):/.test(url);
      if (this.hide) report('root-check', url);
    },
    onLeave(value) { if (this.hide) value.replace(ptr(0)); }
  }));
}

if (typeof ObjC === 'undefined' || !ObjC.available) {
  report('no-runtime', 'Objective-C');
} else {
  if (ARGUS.observe) observe();
  if (ARGUS.bypass) {
    bypassPinning();
    hideJailbreak();
    whenLoaded(/^Flutter$/, (m) => attempt('Flutter', () => hookFlutter(m)));
  }
  report('ready', 'ios');
}
