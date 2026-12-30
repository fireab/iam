// Runs after every request: the answer must be one that the contract
// documents for the operation, with its schema and headers.
const operation = pm.variables.get('contract');
if (operation) {
  const contract = JSON.parse(pm.collectionVariables.get('contract_answers'))[operation];
  const answer = contract.statuses[pm.response.code];
  pm.test(`contract: ${operation} documents ${pm.response.code}`, () => pm.expect(answer).to.be.an('object'));
  if (answer) {
    const types = Object.keys(answer.content);
    const type = (pm.response.headers.get('Content-Type') || '').split(';')[0];
    pm.test('contract: content type', () => {
      if (types.length) pm.expect(types).to.include(type);
      else pm.expect(pm.response.text()).to.equal('');
    });
    if (/json$/.test(type) && answer.content[type]) {
      pm.test('contract: schema', () => {
        const Ajv = require('ajv');
        const defs = JSON.parse(pm.collectionVariables.get('contract_schemas'))[contract.schemas];
        const validate = new Ajv({ allErrors: true }).compile({ $defs: defs, allOf: [answer.content[type]] });
        const body = pm.response.json();
        // The IAM of a dev or test stack has an http address, and so have its
        // problem types; the contract is about the real one.
        if (/^http:/.test(pm.variables.get('baseUrl')) && type === 'application/problem+json') {
          body.type = String(body.type).replace(/^http:/, 'https:');
        }
        if (!validate(body)) {
          pm.expect.fail(validate.errors.map((e) => `${e.dataPath || '/'} ${e.message}`).join('; '));
        }
      });
    }
    if (answer.headers.length) {
      pm.test('contract: headers', () => answer.headers.forEach((name) => {
        pm.response.to.have.header(name);
        const value = pm.response.headers.get(name);
        if (/^(RateLimit-|Retry-After$)/.test(name)) pm.expect(value, name).to.match(/^[0-9]+$/);
        if (name === 'ETag') pm.expect(value, name).to.equal(pm.response.json().etag);
      }));
    }
  }
}
