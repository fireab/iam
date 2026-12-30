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
        if (!validate(pm.response.json())) {
          pm.expect.fail(validate.errors.map((e) => `${e.dataPath || '/'} ${e.message}`).join('; '));
        }
      });
    }
    // The others are not in every answer.
    const always = answer.headers.filter((h) => /^(RateLimit-|ETag$|Location$|Retry-After$|Content-Disposition$)/.test(h));
    if (always.length && pm.response.code !== 500) {
      pm.test('contract: headers', () => always.forEach((h) => pm.response.to.have.header(h)));
    }
  }
}
