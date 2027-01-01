-- +goose Up
-- '' is an Account that chose no language (123ru7v3chg): its pages and messages
-- follow the Client, the browser and the Tenant. Until now it got 'en' without
-- being asked. An Account whose profile never changed did not choose it.
ALTER TABLE accounts ALTER COLUMN locale SET DEFAULT '';
UPDATE accounts SET locale = '' WHERE locale = 'en' AND version = 1;

-- +goose Down
UPDATE accounts SET locale = 'en' WHERE locale = '';
ALTER TABLE accounts ALTER COLUMN locale SET DEFAULT 'en';
