-- +goose Up
-- '' is an Account that chose no language (123ru7v3chg): its pages and messages
-- follow the Client, the browser and the Tenant. Until now it got 'en' without
-- being asked. Those Accounts keep it, as do the ones the previous release
-- still creates: nothing tells them from Accounts that chose English.
ALTER TABLE accounts ALTER COLUMN locale SET DEFAULT '';

-- +goose Down
UPDATE accounts SET locale = 'en' WHERE locale = '';
ALTER TABLE accounts ALTER COLUMN locale SET DEFAULT 'en';
