const { chromium } = require("playwright-core");
const assert = require("node:assert/strict");
const readline = require("node:readline");
const replies = readline.createInterface({ input: process.stdin })[Symbol.asyncIterator]();
const origin = "https://localhost:8443";

// The baseline delegates to Chromium. The second run replaces the platform
// boundary only, keeping Bitwarden's actual PRF key wrapping and decryption.
async function scenario(browser, native) {
  const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: "en-US" });
  const page = await context.newPage();
  page.setDefaultTimeout(18000);
  const label = native ? "SteadKey BLE host" : "Chromium virtual key";
  const events = [];
  let cached = false;
  if (native) {
    await page.exposeBinding("nativeRequest", async ({ frame }, request) => {
      assert.equal(new URL(frame.url()).origin, origin);
      // stdout is the private request pipe to the host adapter, never a test log.
      process.stdout.write(JSON.stringify({ ...request, cached }) + "\n");
      return JSON.parse((await replies.next()).value);
    });
  } else {
    const cdp = await context.newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    await cdp.send("WebAuthn.addVirtualAuthenticator", { options: {
      protocol: "ctap2", ctap2Version: "ctap2_1", transport: "usb", hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true,
    } });
  }
  await page.exposeFunction("recordCeremony", event => {
    events.push(event);
  });
  await page.addInitScript(useNative => {
    const encode = data => btoa(String.fromCharCode(...new Uint8Array(data)))
      .replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
    const decode = str => Uint8Array.from(atob(str.replaceAll("-", "+").replaceAll("_", "/")),
      c => c.charCodeAt(0)).buffer;
    for (const method of ["create", "get"]) {
      const original = navigator.credentials[method].bind(navigator.credentials);
      navigator.credentials[method] = async options => {
        const q = options.publicKey;
        if (!q) return original(options);
        const create = method === "create";
        const uv = create ? q.authenticatorSelection?.userVerification : q.userVerification;
        const allow = (q.allowCredentials ?? []).map(x => encode(x.id));
        const salt = q.extensions?.prf?.eval?.first;
        let credential;
        if (useNative) {
          const data = await window.nativeRequest({ method, uv, allow,
            rp: q.rp?.id ?? q.rpId ?? location.hostname, challenge: encode(q.challenge),
            user: create ? encode(q.user.id) : undefined, algorithms: q.pubKeyCredParams?.map(x => x.alg),
            salt: encode(salt) });
          const response = Object.create(create ? AuthenticatorAttestationResponse.prototype :
                                                  AuthenticatorAssertionResponse.prototype);
          for (const [key, value] of Object.entries(data.response)) {
            Object.defineProperty(response, key, { value: value && decode(value) });
          }
          if (create) response.getTransports = () => ["ble"];
          const extensions = { prf: { enabled: true, results: { first: decode(data.prf) } } };
          credential = Object.create(PublicKeyCredential.prototype);
          const fields = { id: data.id, type: "public-key", rawId: decode(data.id), response,
            authenticatorAttachment: "cross-platform", getClientExtensionResults: () => extensions };
          for (const [key, value] of Object.entries(fields)) Object.defineProperty(credential, key, { value });
        } else {
          credential = await original(options);
        }
        const result = credential.getClientExtensionResults().prf?.results?.first;
        const flags = create ? null : new Uint8Array(credential.response.authenticatorData)[32] & 5;
        await window.recordCeremony({ method, uv, count: allow.length, input: !!salt,
                                      bytes: result?.byteLength, flags });
        return credential;
      };
    }
  }, native);

  const text = name => page.getByText(name, { exact: true }).last();
  const click = name => text(name).click();
  const wait = name => text(name).waitFor();
  const password = "111111a".repeat(2); // Web Vault requires at least 12 characters.
  const verify = (method, uv, count, flags) => {
    assert.deepEqual(events.shift(), { method, uv, count, input: true, bytes: 32, flags });
  };
  async function lock() {
    await click("SK");
    await click("Lock now");
    await wait("Your vault is locked");
    await wait("Unlock with passkey");
  }
  let phase = "account creation";
  try {
    await page.goto(origin + "/#/register");
    await page.locator('input[type=email]').fill(native ? "sk-native@example.org" : "sk@example.org");
    await click("Continue");
    await page.locator("#input-password-form_new-password").fill(password);
    await page.locator("#input-password-form_new-password-confirm").fill(password);
    await page.locator("#input-password-form_check-for-breaches").uncheck();
    await click("Create account");
    await click("Yes");
    await click("Add it later");
    await click("Skip to web app");
    await click("Skip");
    phase = "passkey registration";
    await page.goto(origin + "/#/settings/security/password");
    await click("Turn on");
    await page.locator("#masterPassword").fill(password);
    await click("Continue");
    await wait("Passkey successfully created!");
    verify("create", "required", 0, null);
    await page.locator("input[type=text]:visible").last().fill("SteadKey");
    await page.locator("input[type=checkbox]").last().check();
    await click("Turn on");
    await wait("Used for encryption");
    // Start a new session so the vault has the server's updated decryption options.
    phase = "passkey login";
    await click("SK");
    await click("Log out");
    await click("Log in with passkey");
    await wait("No items in the vault");
    verify("get", "required", 0, 5);
    console.error("PASS", label, "passkey login and decryption");
    phase = "vault unlock";
    await lock();
    await click("Unlock with passkey");
    await wait("No items in the vault");
    verify("get", "preferred", 1, 5);
    console.error("PASS", label, "vault unlocked with UV");
    if (native) {
      phase = "PRF cache bypass";
      await lock();
      cached = true;
      await click("Unlock with passkey");
      await wait("No items in the vault");
      verify("get", "preferred", 1, 5);
      console.error("PASS PRF bypassed link cache, PIN_REQUIRED followed by verified unlock");
    }
    assert.equal(events.length, 0);
  } catch (error) {
    console.error("FAIL", label, phase);
    throw error;
  } finally {
    await context.close();
  }
}

(async () => {
  const browser = await chromium.launch({ executablePath: "/usr/bin/chromium" });
  try {
    console.error("Chromium", browser.version());
    await scenario(browser, false);
    await scenario(browser, true);
  } finally {
    await browser.close();
    process.stdin.destroy();
  }
})().catch(() => { console.error("Web Vault driver failed"); process.exit(1); });
