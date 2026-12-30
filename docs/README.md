# Central IAM: Documentation

A central, multi-tenant identity and access management (IAM) platform. People and machines authenticate once, and many applications learn who they are and what they may do, using **OpenID Connect (OIDC)** and **OAuth 2.0**.

> Status: **Design approved through the grilling session (2026-11-21). Version 1 is not built yet.**
> Terms used in these docs have exact meanings; see [GLOSSARY.md](../GLOSSARY.md).

## Contents

| # | Document | What it answers |
|---|---|---|
| 01 | [Overview & Scope](01-overview.md) | What we are building, for whom, what's in v1 and later |
| 02 | [Architecture](02-architecture.md) | Components, modules, runtime, deployment |
| 03 | [Protocols & Standards](03-protocols.md) | Every protocol and spec used, endpoints, grants, tokens, claims |
| 04 | [Flows](04-flows.md) | Step-by-step sequence diagrams for every interaction |
| 05 | [Data Model](05-data-model.md) | Entity-relationship diagram, PostgreSQL schema, row-level security, Redis keys |
| 06 | [Policy Model](06-policy.md) | Tenant Policy, Client Policy, how they combine, Step-up |
| 07 | [Management API](07-management-api.md) | REST API for Tenants and Platform Admins, webhooks |
| 08 | [Security](08-security.md) | Security baseline, key management, threat model |
| 09 | [Tech Stack & Tools](09-tech-stack.md) | Languages, libraries, infrastructure, tooling |
| 10 | [Integration Guide](10-integration-guide.md) | How applications and APIs connect |
| 11 | [Deployment & Operations](11-operations.md) | Docker deployment, backups, monitoring, runbooks |
| 12 | [Delivery Plan](12-plan.md) | Milestones, order of work, open questions |
| 13 | [Resource-Server Contract](13-resource-server-contract.md) | The normative rules every API accepting IAM tokens follows, and its test vectors |
| ADR | [Architecture Decision Records](adr/) | Why the hard-to-reverse choices were made |
