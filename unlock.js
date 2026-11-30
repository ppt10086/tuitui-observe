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
    const html = JSON.parse(text).html;
    if (typeof html !== "string" || html.indexOf("<") === -1) throw new Error("html");
    sessionStorage.setItem("tuitui-observe-unlocked", "1");
    document.open();
    document.write(html);
    document.close();
  }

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
})();
