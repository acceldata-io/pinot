<!--

    Licensed to the Apache Software Foundation (ASF) under one
    or more contributor license agreements.  See the NOTICE file
    distributed with this work for additional information
    regarding copyright ownership.  The ASF licenses this file
    to you under the Apache License, Version 2.0 (the
    "License"); you may not use this file except in compliance
    with the License.  You may obtain a copy of the License at

      http://www.apache.org/licenses/LICENSE-2.0

    Unless required by applicable law or agreed to in writing,
    software distributed under the License is distributed on an
    "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
    KIND, either express or implied.  See the License for the
    specific language governing permissions and limitations
    under the License.

-->
# Pinot authentication and authorization plug-ins

| Module | What it is |
|---|---|
| `pinot-auth-spi` | The authentication SPI (`OAuthTokenHandler`, token sources) and the authorizer contract. |
| `pinot-auth-oauth2` | The `oauth2` method: `jwt`, `google`, `introspection` and `http` handlers, `java` handlers, outbound token sources. |
| `pinot-auth-ldap` | The `ldap` method: search-then-bind or direct bind, groups by search or `memberOf`. |
| `pinot-auth-samples` | Sample `java` handlers to copy (see its README). |

The settings of each handler are documented in the class Javadoc (`JwtTokenHandler`, `IntrospectionTokenHandler`,
`HttpTokenHandler`, `LdapDirectory`, `LdapAuthenticator`, ...). This page lists what an administrator must know
beyond the settings: how long a revoked credential can still work, one rule about identity mapping, and what changes
when a cluster is upgraded to the release with the security review fixes.

## How long a revoked token or key can still work

Pinot caches validation results so that the identity provider is not called for every query. A token or key the
provider revokes therefore keeps working for a short time:

| Cache | Default | Setting | What it means |
|---|---|---|---|
| Accepted tokens | 60 s, never beyond the token's `exp` | `handler.<name>.cache.ttl.seconds` (0 turns it off) | A token revoked at the provider is still accepted for up to this long. |
| Refused tokens (introspection, http) | short | `handler.<name>.negative.cache.seconds` | A token refused once is refused again without a call. |
| Signing keys (`jwt`, `google`) | 900 s | `handler.<name>.jwks.cache.ttl.seconds` | A key removed from the provider's key set (for example after a key compromise) is still trusted for up to this long. |
| LDAP sign-ins | 300 s | `cache.ttl.seconds` | A password changed or an account disabled in the directory still signs in for up to this long. |

Shorten them where revocation must take effect faster, at the cost of more calls to the provider. After a signing
key compromise, restart the Pinot roles to drop the key at once.

## Identity mapping: never map two identities to the same name

`user.rules` (and `map.user.transform` of the `http` handler) turn the name a provider sends into the Pinot user
name. Authorization rules, Ranger policies, row filters and stored cursor results all work on the mapped name, so a
rule that maps two different identities to the same name gives both the same access. Strip only what is unique
anyway (for example the domain of one company domain), and use `user.rules.unmatched=reject` so that names from other
domains are refused instead of passed through.

Service accounts (`service.users`) are matched on the name the provider sends, before `user.rules`, so a mapping
rule can never turn a user into a service account. In the `ldap` method `service.users` is compared the same way as
user names (lower-cased unless `user.name.lowercase=false`).

## Upgrade notes

### Authorization (native rules, Ranger)

- When `pinot.authz.mode` is not set the mode is `native`; Basic users keep their table lists and permissions. A Basic
  user without a permissions list and without a table list is still an administrator.
- Native rules: log files, loggers, the cluster and application configuration and resource-usage debugging (the
  actions Ranger maps to `manage_cluster_config`) need the `ADMIN` (or `ALL`) permission, reads and changes alike.
  Users with an explicit `permissions=read` lose access to them. The controller UI then cannot read the query-console
  settings for non-admin users, and `/timeseries/languages` answers 403 for readers (as with Ranger).
- Database endpoints (`/databases/{db}`, database quotas) are checked against the database: a native rule for
  `<db>.*` or a Ranger database policy is enough, no cluster-wide grant is needed.
- Native table globs: `*` and `?` stop at the database dot (`orders_*` covers the default database only, `db.*` one
  database, `*.*` every table); a bare `*` still means all tables.
- Row filters:
  - Row-filtered users cannot download segments (controller and servers) or read valid-doc bitmaps.
  - Direct server gRPC queries (Spark connector) apply the user's row filters on the server, with the new action
    `ServerQuery`; LOOKUP dimension tables and `tableSegmentsInfo` tables of such queries need READ too, and a
    row-filtered dimension table cannot be read through LOOKUP.
  - Queries on logical tables, LOOKUP on a row-filtered dimension table and time-series queries are refused for
    users with row filters on the tables involved; the refusals are audited as denied in Pinot's audit log and, with
    Ranger, in Ranger's audit (needs the Ranger plug-in and shim of the same release).
  - Server data access and segment download of a row-filtered user are refused by the Ranger plug-in itself and
    audited as denied, with the reason in the audit record's request data.
- Stored cursor results (`getCursor=true`) carry the user who ran the query: only that user reads them; the owner
  or an administrator deletes them. Brokers of earlier builds read stored results with the owner field, so a rolling
  upgrade needs no special order.
- Broker with the upstream Basic access control (`BasicAuthAccessControlFactory`, ZooKeeper Basic): cluster-level
  APIs need the permission of the action and no table restriction: READ for `/uptime`, `/start-time`,
  `/instance/tags`, `GET /queries`, the list of stored cursor results and the routing/quota debug pages; UPDATE for
  cancelling queries and deleting other users' cursor results; ADMIN for loggers, `/appconfigs` and resource-usage
  debugging (static principals need `admin` in their permissions list for those; ZooKeeper users with role
  `ADMIN`). The controller's broker identity (`controller.broker.auth.*`) must therefore have READ and UPDATE
  without a table list, or expired cursor results are no longer cleaned up.
- The Ranger audit of server data access shows the action `ServerDataAccess` (was `query`).

### OAuth 2.0 (`oauth2` method)

- Identity provider URLs (token, introspection, http, JWKS and discovery) must use https. For a test provider over
  http set `allow.insecure=true` on that handler or outbound namespace; a warning is logged at start.
- `introspection` and `http` handlers need `audiences` (the `http` handler reads the token's audience with
  `map.audience`), or `require.audience=false` for a provider whose answers carry no audience.
- `handler.threads.max` limits parallel identity provider calls; when all are busy, sign-ins get 401 "Identity
  provider unavailable" instead of waiting without limit.
- `jwks.cache.ttl.seconds` defaults to 900 (was 21600).
- `service.users` lists the user names as the identity provider sends them (before `user.rules`).
- Several handlers without an issuer: a token refused by one is tried on the next; a provider failure still refuses.
- `http` handler `success.condition`: parsed at start (an invalid condition refuses to start); a path missing from
  the answer never meets the condition, for `==` and `!=` alike; `${secret: alias}` with a space is read like
  `${secret:alias}`, and an unknown alias refuses to start.
- The `google` handler accepts both Google issuer forms (`https://accounts.google.com` and `accounts.google.com`).
- `required.claims` entries `name=value` on a list claim (for example `groups` or `amr`) are met when the list
  contains the value (`jwt`, `http` and the samples).
- Outbound tokens with a short lifetime are refreshed at 80% of it; a token without a usable lifetime is refreshed
  every 30 s (no refresh loop). Unused shared token sources are closed about 10 minutes after their last user is
  gone (logged at INFO).
- Batch ingestion: secret values of `authConfig` are masked in the logged job spec; segment push and consistent push
  renew a rejected token once on 401.
- Java / JDBC clients: a header from `headersSupplier` replaces a fixed header of the same name (case-insensitive),
  so only one `Authorization` header is sent; in the JDBC driver an explicit `headers.authorization` also wins over
  `user` / `password` whatever its case.
- gRPC broker (`pinot.broker.request.handler.type=grpc`): queries to servers carry `pinot.broker.server.admin.auth.*`,
  which should be a service account. The credential travels in the gRPC metadata of every server query: enable TLS
  between brokers and servers when the network is not trusted. A server answering UNAUTHENTICATED makes the broker
  renew the credential for the next query.

### Sample handlers (`pinot-auth-samples`)

- `CustomIdpTokenHandler` without `hmac.secret.alias` takes the user, groups and scopes only from the provider's
  answers: `user.field` is required and `user.claim`, `groups.claim` and `scopes.claim` are refused at start.
  `required.claims` entries `name=value` on a list claim are met when the list contains the value.
- `GoogleTokenHandler` with `hosted.domain` checks the Workspace domain (`hd`) through Google's user-info endpoint
  (`userinfo.url`): one more call per token not in the cache, and hosts must reach
  `openidconnect.googleapis.com`. Consumer Google accounts with a corporate address are refused.

### LDAP (`ldap` method)

- Direct bind: a Bind DN, when set, looks up the user's groups (recommended with groups). Bind DN and bind password
  must be set together (both modes); a wrong bind password answers "Directory unavailable".
- Direct bind without a bind account refuses a sign-in when the directory hides the user's groups but the user's
  entry lists memberships under the group search base.
  Without a bind account Pinot cannot tell when the directory hides only some of the user's groups, or when
  `memberOf` is not maintained: set a bind account in direct mode whenever groups are used for authorization
  (deny rules in particular).
- Direct bind with a principal-name pattern confirms the entry by userPrincipalName or WhoAmI.
- Wrong passwords sent by others no longer lock out a user whose known-good password is cached; parallel sign-ins
  share one bind.
- `read.timeout.ms` also bounds the whole StartTLS handshake.
- `referral=follow`: referred servers are checked against `truststore.path` (LDAPS and StartTLS); with StartTLS, a
  referral to a plain `ldap://` server is refused (it would send the password in clear text).
- A warning is logged at start when `allow.insecure=true` allows plain `ldap://`.
- Logged user names are escaped and cut to 128 characters; a throttled user is logged once per failure window.
