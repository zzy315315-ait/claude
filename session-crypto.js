/*!
 * session-crypto.js — 小飞棍网盘 会话存储加密（共享模块 / 无外部依赖 / 原生 WebCrypto）
 * ---------------------------------------------------------------------------
 * 对外接口：window.XFGSession（文件加载时同步挂载）
 *   await XFGSession.read()  -> Object | null
 *   await XFGSession.write(obj) -> boolean（true=已写加密 v2；false=降级明文 v1）
 *   await XFGSession.clear() -> true（删除 v1+v2；保留密钥，供同标签页再次登录）
 *   await XFGSession.ready() -> 'encrypted' | 'plaintext-fallback'
 *   XFGSession.mode()        -> 'encrypted' | 'plaintext-fallback'
 *   XFGSession.LEGACY_MIRROR -> 默认 false；联调时可设 true 让 write() 同时双写 v1 明文
 *
 * 存储格式：
 *   sessionStorage['xfg_session_v2'] = JSON 字符串
 *     { "v": 2, "alg": "AES-GCM", "iv": "<base64 12B>", "ct": "<base64>" }
 *   AES-GCM 256 位；AAD 固定为 'xfg_session_v2|AES-GCM|256'，元数据随密文认证。
 *   每次写入使用全新随机 12 字节 IV，密文包含 16 字节 GCM tag。
 *
 * 密钥：
 *   IndexedDB 数据库 'xfg_secure'（version 1） / object store 'keys' / key 'session-key'
 *   值为不可导出（extractable:false）的 AES-GCM CryptoKey（AES-GCM 256）。
 *   同一 origin 的所有页面/标签页共用；首次访问自动生成；密钥绝不写入
 *   localStorage / sessionStorage，也不以可导出形式落盘。
 *
 * 兼容 / 迁移策略（与服务端无关，仅浏览器端存储）：
 *   - read() 优先读 v2；v2 不存在时读取旧 v1 明文并自动迁移为 v2。
 *     迁移成功后【保留 v1】，避免旧版主站（仍只读 v1）在回退/并行期间掉登录；
 *     v1 明文会在后续任一新版页面 write() 或 clear() 时被删除。
 *   - v2 存在但解密失败 / 数据损坏：read() 返回 null（不抛异常），且不删除 v1。
 *     调用方（recycle/profile）据此显示登录失效；v1 保留给旧版主站兼容。
 *   - write() 写 v2 后默认删除 v1；若设置 LEGACY_MIRROR=true 则同时写 v1 明文
 *     （仅用于旧版主站尚未升级时的联调，正式交付默认关闭）。
 *   - clear() 同时删除 v2 与 v1；不删除 IndexedDB 密钥。
 *   - v2 不存在且 v1 也不存在 -> read() 返回 null。
 *   - 绝不触碰 sessionStorage 其他 key（如 xfg_admin_verified、xfg_display_v1）。
 *
 * 降级：
 *   - crypto.subtle / IndexedDB / TextEncoder 等不可用（例如 file://、非安全上下文、
 *     隐私模式禁用 IndexedDB）：mode()='plaintext-fallback'，read() 读 v1 明文，
 *     write() 写 v1 明文并移除 v2（保证登录不丢），首次降级 console.warn 一次。
 *   - 加密/密钥/写入任一环节失败：write() 降级写回 v1 明文（并尽力移除陈旧 v2），
 *     console.warn 一次；警告不包含任何 token / 会话内容。
 *   - 所有加解密、JSON、base64、IndexedDB 操作均有 try/catch；read() 永不抛异常。
 *
 * 说明：这是浏览器端静态加密（防 sessionStorage 明文被直接读取/抓取），
 *   IndexedDB 中的不可导出密钥仍在同源 JS 可达范围内，不能防御 XSS / 恶意脚本。
 */
(function () {
  'use strict';

  if (typeof window === 'undefined') return;

  var V1_KEY = 'xfg_session_v1';
  var V2_KEY = 'xfg_session_v2';
  var DB_NAME = 'xfg_secure';
  var DB_VERSION = 1;
  var STORE_NAME = 'keys';
  var KEY_ID = 'session-key';
  var AAD_TEXT = 'xfg_session_v2|AES-GCM|256';
  var IV_BYTES = 12;
  var KEY_TIMEOUT_MS = 6000;

  var _supported = false;
  var _mode = 'plaintext-fallback';
  var _keyPromise = null;
  var _dbPromise = null;
  var _encoder = null;
  var _decoder = null;
  var _aad = null;
  var _warnedWrite = false;
  var _warnedRead = false;

  /* ---------- capability detection ---------- */
  try {
    var c = window.crypto;
    _supported = !!(
      c && c.subtle &&
      typeof c.subtle.encrypt === 'function' &&
      typeof c.subtle.decrypt === 'function' &&
      typeof c.subtle.generateKey === 'function' &&
      typeof c.getRandomValues === 'function' &&
      typeof window.indexedDB !== 'undefined' && window.indexedDB &&
      typeof TextEncoder !== 'undefined' &&
      typeof TextDecoder !== 'undefined' &&
      typeof btoa === 'function' &&
      typeof atob === 'function'
    );
    if (_supported) {
      _encoder = new TextEncoder();
      _decoder = new TextDecoder('utf-8', { fatal: true });
      _aad = _encoder.encode(AAD_TEXT);
      _mode = 'encrypted';
    }
  } catch (e) {
    _supported = false;
    _mode = 'plaintext-fallback';
  }

  /* ---------- logging (never log session content) ---------- */
  function _warnOnce(kind) {
    try {
      if (kind === 'write') {
        if (_warnedWrite) return;
        _warnedWrite = true;
        console.warn('[XFGSession] 会话加密不可用或写入失败，已降级为明文 v1 会话存储；未输出任何令牌内容。');
      } else {
        if (_warnedRead) return;
        _warnedRead = true;
        console.warn('[XFGSession] 已加密会话无法解密或数据损坏，读取返回 null；未输出任何令牌内容。');
      }
    } catch (e) {}
  }

  /* ---------- small helpers ---------- */
  function _b64enc(bytes) {
    var chunk = 0x8000;
    var parts = [];
    for (var i = 0; i < bytes.length; i += chunk) {
      parts.push(String.fromCharCode.apply(null, bytes.subarray(i, i + chunk)));
    }
    return btoa(parts.join(''));
  }

  function _b64dec(str) {
    var bin = atob(str);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function _withTimeout(promise, ms) {
    return new Promise(function (resolve, reject) {
      var done = false;
      var timer = setTimeout(function () {
        if (done) return;
        done = true;
        reject(new Error('timeout'));
      }, ms);
      promise.then(function (v) {
        if (done) return;
        done = true;
        clearTimeout(timer);
        resolve(v);
      }, function (e) {
        if (done) return;
        done = true;
        clearTimeout(timer);
        reject(e);
      });
    });
  }

  /* ---------- IndexedDB key storage ---------- */
  function _usableKey(k) {
    try {
      if (!k) return false;
      if (typeof CryptoKey !== 'undefined' && !(k instanceof CryptoKey)) return false;
      return k.type === 'secret' &&
        k.extractable === false &&
        !!k.algorithm && k.algorithm.name === 'AES-GCM' &&
        Number(k.algorithm.length) === 256;
    } catch (e) { return false; }
  }

  function _openDB() {
    if (_dbPromise) return _dbPromise;
    var p = new Promise(function (resolve, reject) {
      var req;
      try { req = window.indexedDB.open(DB_NAME, DB_VERSION); }
      catch (e) { reject(e); return; }
      req.onupgradeneeded = function () {
        try {
          var db = req.result;
          if (!db.objectStoreNames.contains(STORE_NAME)) db.createObjectStore(STORE_NAME);
        } catch (e) {}
      };
      req.onsuccess = function () {
        var db = req.result;
        try {
          db.onversionchange = function () {
            try { db.close(); } catch (e) {}
            _dbPromise = null;
          };
          db.onclose = function () { _dbPromise = null; };
        } catch (e) {}
        resolve(db);
      };
      req.onerror = function () { reject(req.error || new Error('idb open failed')); };
    });
    _dbPromise = p.catch(function (err) {
      _dbPromise = null;
      throw err;
    });
    return _dbPromise;
  }

  function _idbGet(db, key) {
    return new Promise(function (resolve, reject) {
      var tx;
      try { tx = db.transaction(STORE_NAME, 'readonly'); }
      catch (e) { reject(e); return; }
      var value;
      var req;
      try { req = tx.objectStore(STORE_NAME).get(key); }
      catch (e) { reject(e); return; }
      req.onsuccess = function () { value = req.result; };
      tx.oncomplete = function () { resolve(value); };
      tx.onerror = function () { reject(tx.error || new Error('idb read failed')); };
      tx.onabort = function () { reject(tx.error || new Error('idb read aborted')); };
    });
  }

  /* 在同一个 readwrite 事务里再查一次，避免多标签页并发首次生成时互相覆盖密钥 */
  function _idbPutIfAbsent(db, key, value) {
    return new Promise(function (resolve, reject) {
      var tx;
      try { tx = db.transaction(STORE_NAME, 'readwrite'); }
      catch (e) { reject(e); return; }
      var store;
      try { store = tx.objectStore(STORE_NAME); }
      catch (e) { reject(e); return; }
      var current = null;
      var req;
      try { req = store.get(key); }
      catch (e) { reject(e); return; }
      req.onsuccess = function () {
        current = req.result;
        if (_usableKey(current)) return;
        try { store.put(value, key); }
        catch (e) { try { tx.abort(); } catch (_) {} }
      };
      tx.oncomplete = function () { resolve(_usableKey(current) ? current : value); };
      tx.onerror = function () { reject(tx.error || new Error('idb write failed')); };
      tx.onabort = function () { reject(tx.error || new Error('idb write aborted')); };
    });
  }

  function _loadOrCreateKey() {
    return _openDB().then(function (db) {
      return _idbGet(db, KEY_ID).then(function (existing) {
        if (_usableKey(existing)) return existing;
        return window.crypto.subtle
          .generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
          .then(function (key) {
            if (!_usableKey(key)) throw new Error('generated key unusable');
            return _idbPutIfAbsent(db, KEY_ID, key);
          });
      });
    });
  }

  function _getKey() {
    if (!_supported) return Promise.reject(new Error('unsupported'));
    if (_keyPromise) return _keyPromise;
    _keyPromise = _withTimeout(_loadOrCreateKey(), KEY_TIMEOUT_MS).then(function (key) {
      _mode = 'encrypted';
      return key;
    }, function (err) {
      _keyPromise = null;
      _mode = 'plaintext-fallback';
      throw err;
    });
    return _keyPromise;
  }

  /* ---------- crypto ---------- */
  async function _encryptPayload(obj) {
    var key = await _getKey();
    var iv = new Uint8Array(IV_BYTES);
    window.crypto.getRandomValues(iv);
    var plain = _encoder.encode(JSON.stringify(obj));
    var buf = await window.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: iv, additionalData: _aad },
      key,
      plain
    );
    return JSON.stringify({
      v: 2,
      alg: 'AES-GCM',
      iv: _b64enc(iv),
      ct: _b64enc(new Uint8Array(buf))
    });
  }

  async function _decryptPayload(raw) {
    var env;
    try { env = JSON.parse(raw); } catch (e) { return null; }
    if (!env || typeof env !== 'object' || Array.isArray(env)) return null;
    if (env.v !== 2 || env.alg !== 'AES-GCM') return null;
    if (typeof env.iv !== 'string' || typeof env.ct !== 'string') return null;
    var iv, ct;
    try {
      iv = _b64dec(env.iv);
      ct = _b64dec(env.ct);
    } catch (e) { return null; }
    if (!iv || iv.length !== IV_BYTES || !ct || ct.length < 16) return null;
    var key = await _getKey();
    var buf = await window.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: iv, additionalData: _aad },
      key,
      ct
    );
    var text = _decoder.decode(new Uint8Array(buf));
    var obj = JSON.parse(text);
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return null;
    return obj;
  }

  function _parseV1(raw) {
    try {
      var obj = JSON.parse(raw);
      if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return null;
      return obj;
    } catch (e) { return null; }
  }

  /* ---------- public API ---------- */
  async function read() {
    var rawV2 = null;
    try { rawV2 = sessionStorage.getItem(V2_KEY); } catch (e) { rawV2 = null; }

    if (rawV2 !== null) {
      // v2 存在即以其为准：解密失败/损坏返回 null（不抛错、不删 v1、不回退 v1）
      try {
        if (!_supported) { _warnOnce('read'); return null; }
        var obj = await _decryptPayload(rawV2);
        if (!obj) { _warnOnce('read'); return null; }
        return obj;
      } catch (e) {
        _warnOnce('read');
        return null;
      }
    }

    var rawV1 = null;
    try { rawV1 = sessionStorage.getItem(V1_KEY); } catch (e) { rawV1 = null; }
    if (rawV1 === null) return null;

    var legacy = _parseV1(rawV1);
    if (!legacy) return null;

    // 旧明文自动迁移：写入加密 v2；迁移期间保留 v1，兼容尚未升级的旧版主站
    if (_supported) {
      try {
        var payload = await _encryptPayload(legacy);
        sessionStorage.setItem(V2_KEY, payload);
      } catch (e) {
        // 迁移失败不影响读取旧会话；保留 v1，调用方仍可正常使用
        _warnOnce('write');
      }
    }
    return legacy;
  }

  async function write(obj) {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return false;
    var plainText;
    try {
      plainText = JSON.stringify(obj);
      if (typeof plainText !== 'string') return false;
    } catch (e) {
      return false;
    }

    if (_supported) {
      var v2Stored = false;
      try {
        var payload = await _encryptPayload(obj);
        sessionStorage.setItem(V2_KEY, payload);
        v2Stored = true;
        if (api.LEGACY_MIRROR === true) sessionStorage.setItem(V1_KEY, plainText);
        else sessionStorage.removeItem(V1_KEY);
        return true;
      } catch (e) {
        _warnOnce('write');
        if (v2Stored) {
          // 密文已写入，仅 v1 清理/镜像步骤失败：重试一次，保持 v2 为权威副本
          try {
            if (api.LEGACY_MIRROR === true) sessionStorage.setItem(V1_KEY, plainText);
            else sessionStorage.removeItem(V1_KEY);
          } catch (_) {}
          return true;
        }
        // 加密或写 v2 失败：清掉可能残留的旧 v2，避免读到过期会话
        try { sessionStorage.removeItem(V2_KEY); } catch (_) {}
      }
    } else {
      _warnOnce('write');
      try { sessionStorage.removeItem(V2_KEY); } catch (e) {}
    }

    // 降级：写回 v1 明文，保证登录不丢
    try {
      sessionStorage.setItem(V1_KEY, plainText);
      return false;
    } catch (e) {
      return false;
    }
  }

  async function clear() {
    try { sessionStorage.removeItem(V2_KEY); } catch (e) {}
    try { sessionStorage.removeItem(V1_KEY); } catch (e) {}
    return true;
  }

  async function ready() {
    if (_supported) {
      try { await _getKey(); } catch (e) { _mode = 'plaintext-fallback'; }
    }
    return mode();
  }

  function mode() {
    return _mode === 'encrypted' ? 'encrypted' : 'plaintext-fallback';
  }

  var api = {
    VERSION: 2,
    // 仅联调期使用：true 时 write() 同时写 v1 明文。正式交付默认 false。
    LEGACY_MIRROR: false,
    read: read,
    write: write,
    clear: clear,
    ready: ready,
    mode: mode
  };

  window.XFGSession = api;
})();
