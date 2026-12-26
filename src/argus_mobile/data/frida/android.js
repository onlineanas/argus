// What the app does at run time, and, when ARGUS.bypass is set, a way past its certificate pinning.
function className(object) {
  return object === null ? 'null' : object.$className || String(object);
}

function hookAll(type, method, before, replace) {
  const cls = Java.use(type);
  if (!cls[method]) throw new Error('missing');
  cls[method].overloads.forEach((overload) => {
    overload.implementation = function (...args) {
      if (before) before.apply(this, args);
      return replace ? replace.call(this, overload, args) : overload.apply(this, args);
    };
  });
}

function observe() {
  attempt('Cipher', () => hookAll('javax.crypto.Cipher', 'getInstance', (name) => report('cipher', name)));
  attempt('MessageDigest', () => hookAll('java.security.MessageDigest', 'getInstance', (name) => report('digest', name)));
  attempt('URL', () => hookAll('java.net.URL', 'openConnection', function () { report('url', this.toString()); }));
  attempt('WebView.loadUrl', () => hookAll('android.webkit.WebView', 'loadUrl', (url) => report('webview-url', url)));
  attempt('WebView JavaScript bridge', () => hookAll('android.webkit.WebView', 'addJavascriptInterface',
    (object, name) => report('webview-bridge', name + ' (' + className(object) + ')')));
  attempt('WebView debugging', () => hookAll('android.webkit.WebView', 'setWebContentsDebuggingEnabled',
    (on) => { if (on) report('webview-debug', 'on'); }));
  attempt('WebView file access', () => hookAll('android.webkit.WebSettings', 'setAllowUniversalAccessFromFileURLs',
    (on) => { if (on) report('webview-file-access', 'on'); }));
  attempt('Runtime.exec', () => hookAll('java.lang.Runtime', 'exec',
    (command) => report('exec', Array.isArray(command) ? command.join(' ') : command)));
  attempt('SharedPreferences', () => hookAll('android.app.ContextImpl', 'getSharedPreferences',
    (name, mode) => { if (typeof mode === 'number' && (mode & 3) !== 0) report('world-accessible-prefs', name + ' mode ' + mode); }));
  attempt('openFileOutput', () => hookAll('android.app.ContextImpl', 'openFileOutput',
    (name, mode) => { if ((mode & 3) !== 0) report('world-accessible-file', name + ' mode ' + mode); }));
  attempt('SQLite', () => hookAll('android.database.sqlite.SQLiteDatabase', 'openDatabase', (path) => report('database', path)));
  attempt('DexClassLoader', () => {
    Java.use('dalvik.system.DexClassLoader').$init.implementation = function (path, ...rest) {
      report('dynamic-code', path);
      return this.$init(path, ...rest);
    };
  });
  const rootFiles = /(^|\/)(su|busybox|magisk|Superuser\.apk|daemonsu)$/;
  attempt('root checks', () => hookAll('java.io.File', 'exists', function () {
    const path = this.getAbsolutePath();
    if (rootFiles.test(path)) report('root-check', path);
  }));
}

function bypassPinning() {
  attempt('SSLContext.init', () => {
    const Manager = Java.registerClass({
      name: 'io.argus.TrustAll' + Process.id,
      implements: [Java.use('javax.net.ssl.X509TrustManager')],
      methods: {
        checkClientTrusted(chain, type) {},
        checkServerTrusted(chain, type) {},
        getAcceptedIssuers() { return []; }
      }
    });
    const managers = Java.array('javax.net.ssl.TrustManager', [Manager.$new()]);
    const init = Java.use('javax.net.ssl.SSLContext').init.overload(
      '[Ljavax.net.ssl.KeyManager;', '[Ljavax.net.ssl.TrustManager;', 'java.security.SecureRandom');
    init.implementation = function (keys, trust, random) {
      if (trust !== null && trust.length > 0 && !/^(com\.android\.org\.conscrypt|android\.security\.net)/.test(className(trust[0]))) {
        report('custom-trust-manager', className(trust[0]));
      }
      init.call(this, keys, managers, random);
    };
  });
  // The platform's own verification, used by everything that does not bring its own trust manager.
  attempt('TrustManagerImpl', () => {
    const ArrayList = Java.use('java.util.ArrayList');
    const impl = Java.use('com.android.org.conscrypt.TrustManagerImpl');
    let done = 0;
    for (const method of ['checkTrustedRecursive', 'verifyChain']) {
      if (!impl[method]) continue;
      impl[method].overloads.forEach((overload) => {
        overload.implementation = function (...args) {
          return method === 'verifyChain' ? args[0] : ArrayList.$new();
        };
      });
      done++;
    }
    if (done === 0) throw new Error('missing');
  });
  attempt('Network Security Config pins', () => hookAll('android.security.net.config.NetworkSecurityTrustManager', 'checkPins',
    null, function () { report('pinning', 'network security config'); }));
  for (const type of ['okhttp3.CertificatePinner', 'com.squareup.okhttp.CertificatePinner']) {
    for (const method of ['check', 'check$okhttp']) {
      attempt(type + '.' + method, () => hookAll(type, method, (host) => report('pinning', type + ' for ' + host), () => {}));
    }
  }
  attempt('OkHttp host names', () => hookAll('okhttp3.internal.tls.OkHostnameVerifier', 'verify', null, () => true));
  attempt('default host name verifier', () => hookAll('javax.net.ssl.HttpsURLConnection', 'setHostnameVerifier',
    (verifier) => report('custom-hostname-verifier', className(verifier)), () => {}));
  attempt('TrustKit', () => hookAll('com.datatheorem.android.trustkit.pinning.PinningTrustManager', 'checkServerTrusted',
    () => report('pinning', 'TrustKit'), () => {}));
  attempt('Cronet', () => hookAll('org.chromium.net.impl.CronetEngineBuilderImpl', 'enablePublicKeyPinningBypassForLocalTrustAnchors',
    null, function (overload) { return overload.call(this, true); }));
  attempt('Appcelerator', () => hookAll('appcelerator.https.PinningTrustManager', 'checkServerTrusted',
    () => report('pinning', 'Appcelerator'), () => {}));
  attempt('WebView TLS errors', () => {
    Java.use('android.webkit.WebViewClient').onReceivedSslError.implementation = function (view, handler) { handler.proceed(); };
  });
}

function hideRoot() {
  attempt('root files', () => {
    const hidden = /(^|\/)(su|busybox|magisk|Superuser\.apk|daemonsu)$/;
    const exists = Java.use('java.io.File').exists;
    exists.implementation = function () {
      const path = this.getAbsolutePath();
      if (!hidden.test(path)) return exists.call(this);
      report('root-check', path);
      return false;
    };
  });
  attempt('RootBeer', () => hookAll('com.scottyab.rootbeer.RootBeer', 'isRooted', () => report('root-check', 'RootBeer'), () => false));
}

if (typeof Java === 'undefined' || !Java.available) {
  report('no-runtime', 'Java');
} else {
  Java.perform(() => {
    if (ARGUS.observe) observe();
    if (ARGUS.bypass) {
      bypassPinning();
      hideRoot();
      whenLoaded(/^libflutter\.so$/, (m) => attempt('Flutter', () => hookFlutter(m)));
      whenLoaded(/^(libssl|libboringssl|stable_cronet_libssl|libcronet[^/]*)\.so$/, (m) => attempt(m.name, () => hookBoringSsl(m)));
    }
    report('ready', 'android');
  });
}
