let opened = [];
async function call(name, arg) {
  opened.push([name, arg]);
  return { ok: true };
}
function showToast() {}

/*SAFE_URL*/
/*OPEN_HTTPS*/

(async () => {
  const failures = [];

  for (const bad of [
    "https://.session-exchange.com/download",
    "https://evil..session-exchange.com/download",
    "https://session-exchange.com:8443/download",
    "https://user:pass@session-exchange.com/download",
    "http://session-exchange.com/download",
    "javascript:alert(1)",
  ]) {
    const got = safeSessionExchangeURL(bad);
    if (got !== "") failures.push(`safeSessionExchangeURL(${JSON.stringify(bad)}) = ${JSON.stringify(got)}, want ""`);
  }

  for (const good of [
    "https://session-exchange.com/download",
    "https://www.session-exchange.com/download",
  ]) {
    const got = safeSessionExchangeURL(good);
    if (got !== good) failures.push(`safeSessionExchangeURL(${JSON.stringify(good)}) = ${JSON.stringify(got)}, want ${JSON.stringify(good)}`);
  }

  for (const bad of [
    "https://:443/foo",
    "https://user:pass@session-exchange.com/foo",
    "https://session-exchange.com/\x0bfoo",
    "https://session-exchange.com/\nfoo",
    "http://session-exchange.com/foo",
  ]) {
    opened = [];
    await openHttpsURL(bad);
    if (opened.length !== 0) failures.push(`openHttpsURL(${JSON.stringify(bad)}) called OpenURL: ${JSON.stringify(opened)}`);
  }

  opened = [];
  await openHttpsURL("https://session-exchange.com/meshes");
  if (opened.length !== 1 || opened[0][0] !== "OpenURL") {
    failures.push(`openHttpsURL valid failed: ${JSON.stringify(opened)}`);
  }

  if (failures.length) {
    console.error(failures.join("\n"));
    process.exit(1);
  }
})();
