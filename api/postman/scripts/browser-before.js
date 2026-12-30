// The IAM's cookies are Secure: a browser sends them to http://localhost,
// Postman does not. So the steps carry them.
pm.variables.set('cookie_header', Object.entries(JSON.parse(pm.collectionVariables.get('cookies'))).map(([k, v]) => `${k}=${v}`).join('; '));
