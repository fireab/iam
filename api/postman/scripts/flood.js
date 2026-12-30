// Uses up the rate limit of the Service Client that has nothing else to do.
const alive = setInterval(() => {}, 100);
(async () => {
  try {
    const request = { url: `${pm.variables.get('baseUrl')}/api/v1/members?limit=1`, header: { Authorization: `Bearer ${pm.variables.get('limited_token')}` } };
    let left = Number((await pm.sendRequest(request)).headers.get('RateLimit-Remaining'));
    if (!(left <= 2000)) throw new Error(`the limit has ${left} requests left`);
    for (; left > 0; left -= 20) {
      await Promise.all(Array.from({ length: Math.min(left, 20) }, () => pm.sendRequest(request)));
    }
  } finally {
    clearInterval(alive);
  }
})();
