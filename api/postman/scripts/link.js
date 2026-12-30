// Waits until the message to `mailbox` is in Mailpit (the worker sends it),
// and keeps the link of the Invitation in it. An SMS to a number is an email
// to <digits>@sms.invalid there.
const alive = setInterval(() => {}, 100);
(async () => {
  try {
    pm.collectionVariables.unset('link');
    const mailpit = pm.variables.get('mailpitUrl');
    const query = encodeURIComponent(`to:"${pm.variables.get('mailbox')}"`);
    for (let i = 0; i < 60; i++) {
      const found = (await pm.sendRequest(`${mailpit}/api/v1/search?query=${query}`)).json();
      if (found.messages && found.messages.length) {
        const message = (await pm.sendRequest(`${mailpit}/api/v1/message/${found.messages[0].ID}`)).json();
        const link = message.Text.match(/https?:\/\/\S+\/invite\/[A-Za-z0-9_-]{43}/);
        if (!link) throw new Error(`no link in: ${message.Text}`);
        pm.collectionVariables.set('link', link[0]);
        return;
      }
      await new Promise((done) => setTimeout(done, 500));
    }
    throw new Error(`no message to ${pm.variables.get('mailbox')} in 30 s`);
  } finally {
    clearInterval(alive);
  }
})();
