/* PBKDF2-SHA-256 + AES-GCM unlock for 推推的观测站. No analytics, no network except same-origin payload. */
(function () {
  const ITER = 310000;
  const form = document.getElementById("unlock-form");
  const input = document.getElementById("pw");
  const err = document.getElementById("unlock-err");
  const btn = document.getElementById("unlock-btn");

  function showErr() {
    err.hidden = false;
    err.textContent = "密码不对，请再试一次。";
    btn.disabled = false;
    input.focus();
    input.select();
  }

  function b64(s) {
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function extractPackedString(src, key) {
    const needle = '"' + key + '": "';
    const start = src.indexOf(needle);
    if (start < 0) return null;
    let i = start + needle.length;
    let body = "";
    let esc = false;
    for (; i < src.length; i++) {
      const ch = src[i];
      if (esc) {
        body += ch;
        esc = false;
        continue;
      }
      if (ch === "\\") {
        body += ch;
        esc = true;
        continue;
      }
      if (ch === '"') {
        let s = '"';
        for (let j = 0; j < body.length; j++) {
          const c = body[j];
          if (c === "\n") s += "\\n";
          else if (c === "\r") s += "\\r";
          else if (c === "\t") s += "\\t";
          else if (c.charCodeAt(0) < 32) {
            const h = c.charCodeAt(0).toString(16).padStart(4, "0");
            s += "\\u" + h;
          } else s += c;
        }
        s += '"';
        return JSON.parse(s);
      }
      body += ch;
    }
    return null;
  }

    function fetchHookSource() {
    return (
      "(function(){" +
      "const files=window.__PACKED_FILES__||{};" +
      "function norm(u){try{const url=new URL(u,location.href);let path=decodeURIComponent(url.pathname);" +
      "while(path.charAt(0)==='/')path=path.slice(1);" +
      "if(files[path])return path;" +
      "const keys=Object.keys(files);" +
      "for(const k of keys){if(path===k||path.endsWith('/'+k)||path.endsWith(k))return k;}" +
      "const base=path.split('/').slice(-2).join('/');" +
      "if(files[base])return base;}catch(e){}return null;}" +
      "function blobFor(k){const v=files[k];const mime=k.endsWith('.json')?'application/json':'text/plain';return new Blob([v],{type:mime+';charset=utf-8'});}" +
      "const orig=window.fetch.bind(window);" +
      "window.fetch=function(input,init){const raw=(typeof input==='string')?input:(input&&input.url);const k=raw?norm(raw):null;" +
      "if(k&&files[k]!==undefined)return Promise.resolve(new Response(blobFor(k)));return orig(input,init);};" +
      "})();"
    );
  }

  function repairHtml(html) {
    if (typeof html !== "string") return html;
    const scores = extractPackedString(html, "data/scores.json");
    const life = extractPackedString(html, "data/life.json");
    if (typeof scores !== "string" || typeof life !== "string") return html;
    try {
      JSON.parse(scores);
      JSON.parse(life);
    } catch (e) {
      return html;
    }
    const dumped = JSON.stringify({
      "data/scores.json": scores,
      "data/life.json": life
    }).replace(/</g, "\\u003c").replace(/>/g, "\\u003e");
    const shim =
      "<script>window.__PACKED_FILES__=" +
      dumped +
      ";" +
      fetchHookSource() +
      "</script>\n";
    const m = html.match(/<head[^>]*>/i);
    if (m) {
      const at = html.indexOf(m[0]) + m[0].length;
      return html.slice(0, at) + "\n" + shim + html.slice(at);
    }
    return shim + html;
  }

  async function deriveKey(password, salt) {
    const enc = new TextEncoder();
    const base = await crypto.subtle.importKey(
      "raw",
      enc.encode(password),
      "PBKDF2",
      false,
      ["deriveKey"]
    );
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", hash: "SHA-256", salt: salt, iterations: ITER },
      base,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );
  }

  async function unlock(password) {
    const res = await fetch("data/payload.json", { cache: "no-store" });
    if (!res.ok) throw new Error("payload");
    const pack = await res.json();
    if (pack.v !== 1 || pack.kdf !== "PBKDF2-SHA-256") throw new Error("format");
    const salt = b64(pack.salt);
    const iv = b64(pack.iv);
    const ct = b64(pack.ct);
    const key = await deriveKey(password, salt);
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: iv }, key, ct);
    const text = new TextDecoder().decode(plain);
    const html = repairHtml(JSON.parse(text).html);
    if (typeof html !== "string" || html.indexOf("<") === -1) throw new Error("html");
    sessionStorage.setItem("tuitui-observe-unlocked", "1");
    document.open();
    document.write(html);
    document.close();
  }

  if (form) {
    form.addEventListener("submit", async function (e) {
      e.preventDefault();
      err.hidden = true;
      const password = input.value;
      if (!password) {
        input.focus();
        return;
      }
      btn.disabled = true;
      try {
        await unlock(password);
      } catch (ex) {
        showErr();
      }
    });
    input.focus();
  }
})();
