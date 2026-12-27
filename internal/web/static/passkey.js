// Passkeys on the sign-in pages: plain WebAuthn, no framework. Each
// form.passkey is hidden until this script finds that the browser can use
// it. Submitting one asks the server for a ceremony (data-options), runs it,
// and posts the answer as an ordinary form, so the server's pages and
// redirects follow as after any other form.
"use strict";

(() => {
  const toBytes = (s) =>
    Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

  const toText = (buffer) =>
    btoa(Array.from(new Uint8Array(buffer), (b) => String.fromCharCode(b)).join(""))
      .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

  const descriptors = (list) => (list || []).map((c) => ({ ...c, id: toBytes(c.id) }));

  const create = async (o) => {
    const c = await navigator.credentials.create({ publicKey: {
      ...o,
      challenge: toBytes(o.challenge),
      user: { ...o.user, id: toBytes(o.user.id) },
      excludeCredentials: descriptors(o.excludeCredentials),
    } });
    return answer(c, {
      attestationObject: toText(c.response.attestationObject),
      transports: c.response.getTransports ? c.response.getTransports() : [],
    });
  };

  const get = async (o) => {
    const c = await navigator.credentials.get({ publicKey: {
      ...o,
      challenge: toBytes(o.challenge),
      allowCredentials: descriptors(o.allowCredentials),
    } });
    return answer(c, {
      authenticatorData: toText(c.response.authenticatorData),
      signature: toText(c.response.signature),
      ...(c.response.userHandle ? { userHandle: toText(c.response.userHandle) } : {}),
    });
  };

  const answer = (c, response) => JSON.stringify({
    id: c.id, rawId: toText(c.rawId), type: c.type,
    response: { clientDataJSON: toText(c.response.clientDataJSON), ...response },
    clientExtensionResults: {},
  });

  const run = async (form) => {
    const res = await fetch(form.dataset.options, {
      method: "POST", body: new URLSearchParams(new FormData(form)), credentials: "same-origin",
    });
    if (!res.ok) throw new Error("options: " + res.status);
    const o = await res.json();
    if (o.next) { // the step is done, e.g. in another tab
      location.assign(o.next);
      return;
    }
    // Only a new passkey names the user it is for.
    form.elements.credential.value = await (o.publicKey.user ? create(o.publicKey) : get(o.publicKey));
    form.elements.ceremony.value = o.ceremony;
    form.submit();
  };

  if (!window.PublicKeyCredential) return;
  for (const el of document.querySelectorAll(".passkey-missing")) el.hidden = true;
  for (const form of document.querySelectorAll("form.passkey")) {
    const button = form.querySelector("button");
    const failed = form.querySelector(".error");
    form.hidden = false;
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      button.disabled = true;
      failed.hidden = true;
      run(form).catch((err) => { // cancelled, timed out, or no passkey here
        console.warn("passkey:", err);
        failed.hidden = false;
        button.disabled = false;
      });
    });
  }
})();
