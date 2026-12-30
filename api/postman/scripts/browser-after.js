const cookies = JSON.parse(pm.collectionVariables.get('cookies'));
pm.response.headers.filter((h) => h.key.toLowerCase() === 'set-cookie').forEach((h) => {
  const [, name, value] = h.value.match(/^([^=]+)=([^;]*)/);
  if (value && !/max-age=0/i.test(h.value)) cookies[name] = value;
  else delete cookies[name];
});
pm.collectionVariables.set('cookies', JSON.stringify(cookies));
const csrf = pm.response.text().match(/name="csrf" value="([^"]+)"/);
if (csrf) pm.collectionVariables.set('csrf', csrf[1]);
