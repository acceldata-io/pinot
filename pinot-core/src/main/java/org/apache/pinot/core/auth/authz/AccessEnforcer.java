/**
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
package org.apache.pinot.core.auth.authz;

import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArraySet;
import javax.annotation.Nullable;
import org.apache.pinot.core.auth.Actions;
import org.apache.pinot.core.auth.TargetType;
import org.apache.pinot.plugin.auth.spi.AccessRequest;
import org.apache.pinot.plugin.auth.spi.AuthMethod;
import org.apache.pinot.plugin.auth.spi.AuthMethodSelector;
import org.apache.pinot.plugin.auth.spi.AuthenticationException;
import org.apache.pinot.plugin.auth.spi.AuthorizationDecision;
import org.apache.pinot.plugin.auth.spi.AuthorizationMode;
import org.apache.pinot.plugin.auth.spi.AuthorizerSelector;
import org.apache.pinot.plugin.auth.spi.ConfigSecretResolver;
import org.apache.pinot.plugin.auth.spi.Permission;
import org.apache.pinot.plugin.auth.spi.PinotAuthenticator;
import org.apache.pinot.plugin.auth.spi.PinotAuthorizer;
import org.apache.pinot.plugin.auth.spi.PinotPrincipal;
import org.apache.pinot.plugin.auth.spi.ResourceType;
import org.apache.pinot.plugin.auth.spi.SingleMethodAuthentication;
import org.apache.pinot.spi.env.PinotConfiguration;
import org.apache.pinot.spi.utils.CommonConstants;
import org.apache.pinot.spi.utils.builder.TableNameBuilder;
import org.apache.pinot.sql.parsers.rewriter.RlsUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


/// Authentication and authorization for one Pinot component, shared by the controller, broker, server and Minion
/// access controls: the cluster's one authentication method ([AuthMethodSelector], `pinot.auth.*`) identifies the
/// caller, then the cluster's one authorizer ([AuthorizerSelector], `pinot.authz.*`) decides.
///
/// - Service accounts (`pinot.authz.service.accounts`, or principals the method marks as service accounts) are always
///   allowed, so Pinot's own calls between components never depend on the rules.
/// - An action without a mapping in [ActionPermissions] is denied.
/// - An authorizer failure denies the request.
/// - With `pinot.authz.enforce=false` every decision is evaluated and a denial is logged as `would deny`, but the
///   request is allowed.
///
/// Thread-safe.
public final class AccessEnforcer implements AutoCloseable {
  /// Action of the security audit event recording the row filters a query of a table is restricted to.
  public static final String ROW_FILTER_ACTION = "RowFilter";
  /// Action of a data access on a server that hands out whole segments or segment data (segment and valid-doc-id
  /// downloads). Row filters cannot be applied to it, so it is refused to principals whose queries of the table are
  /// row-filtered: their rows can only be read through a query.
  public static final String SERVER_DATA_ACCESS_ACTION = "ServerDataAccess";
  /// Action of a query sent straight to a server over gRPC (e.g. by the Spark connector). The server restricts it to
  /// the principal's row filters ([#getRowFilters]) like the broker does, so it is not refused to row-filtered
  /// principals.
  public static final String SERVER_QUERY_ACTION = "ServerQuery";
  /// Action of the security audit event recording a logical table query that the broker refused because row filters
  /// apply to one of its tables: the rewrite that applies them works on one table, not on a logical table.
  public static final String LOGICAL_TABLE_QUERY_ACTION = "LogicalTableQuery";
  /// Action of the security audit event recording a query that the broker refused because row filters apply to a
  /// dimension table it reads through `lookup()`, which never filters that table's rows.
  public static final String LOOKUP_TABLE_QUERY_ACTION = "LookupTableQuery";
  /// Action of the security audit event recording a time-series query that the broker refused because row filters
  /// apply to a table it reads, which the time-series engine cannot apply.
  public static final String TIME_SERIES_QUERY_ACTION = "TimeSeriesQuery";
  /// Action of the security audit event recording a query that the broker refused because row filters apply to a
  /// table it reads while the broker does not apply row filters (`pinot.broker.enable.row.column.level.auth` off).
  public static final String ROW_FILTERED_TABLE_QUERY_ACTION = "RowFilteredTableQuery";
  private static final Logger LOGGER = LoggerFactory.getLogger(AccessEnforcer.class);

  private final PinotAuthenticator _authenticator;
  private final SingleMethodAuthentication _authentication;
  private final PinotAuthorizer _authorizer;
  private final boolean _enforce;
  private final Set<String> _serviceAccounts;
  private final boolean _auditAllowed;
  private final Set<String> _unknownActionsReported = ConcurrentHashMap.newKeySet();
  private final AuthAuditLog _audit;
  /// Enforcers of this process, for the request audit ([PinotAuthAuditTokenResolver]).
  private static final Set<AccessEnforcer> ACTIVE = new CopyOnWriteArraySet<>();

  public AccessEnforcer(PinotAuthenticator authenticator, PinotAuthorizer authorizer, boolean enforce,
      Set<String> serviceAccounts) {
    this(authenticator, authorizer, enforce, serviceAccounts, false, new AuthAuditLog());
  }

  /// @param auditAllowed whether allowed decisions are audited too (`pinot.authz.audit=all`), not only denials
  public AccessEnforcer(PinotAuthenticator authenticator, PinotAuthorizer authorizer, boolean enforce,
      Set<String> serviceAccounts, boolean auditAllowed) {
    this(authenticator, authorizer, enforce, serviceAccounts, auditAllowed, new AuthAuditLog());
  }

  AccessEnforcer(PinotAuthenticator authenticator, PinotAuthorizer authorizer, boolean enforce,
      Set<String> serviceAccounts, boolean auditAllowed, AuthAuditLog audit) {
    _audit = audit;
    _auditAllowed = auditAllowed;
    _authenticator = Objects.requireNonNull(authenticator, "authenticator");
    _authentication = new SingleMethodAuthentication(authenticator);
    _authorizer = Objects.requireNonNull(authorizer, "authorizer");
    _enforce = enforce;
    _serviceAccounts = Set.copyOf(serviceAccounts);
    ACTIVE.add(this);
  }

  /// Creates the enforcer from a component configuration holding the `pinot.auth.*` and `pinot.authz.*` settings.
  /// Secret aliases of the method are resolved by [ConfigSecretResolver].
  ///
  /// @throws IllegalStateException if `pinot.auth.method` is not set, or the method or authorizer cannot be created
  public static AccessEnforcer create(PinotConfiguration config) {
    return create(config, null);
  }

  /// Like [#create(PinotConfiguration)], and takes over the component's BasicAuth principals, so a BasicAuth cluster
  /// keeps its users and access when it moves to this framework: with the `basic` method they become its principals
  /// (unless `pinot.auth.basic.principals` is set), and in `native` mode they become rules
  /// (`pinot.authz.native.legacy.principals`, passwords left out).
  ///
  /// @param basicAuthPrincipalsPrefix where this component's BasicAuth principals are configured, e.g.
  ///     `controller.admin.access.control.principals`, or `null`
  public static AccessEnforcer create(PinotConfiguration config, @Nullable String basicAuthPrincipalsPrefix) {
    if (basicAuthPrincipalsPrefix != null && config.getProperty(basicAuthPrincipalsPrefix) != null) {
      config = config.clone();
      PinotConfiguration principals = config.subset(basicAuthPrincipalsPrefix);
      String basicTarget = AuthMethodSelector.CONFIG_PREFIX + "." + AuthMethod.BASIC.getConfigValue() + ".principals";
      boolean basicMethod = AuthMethodSelector.getConfiguredMethod(config) == AuthMethod.BASIC;
      if (basicMethod && config.getProperty(basicTarget) == null) {
        copy(config, basicAuthPrincipalsPrefix, principals, basicTarget, true);
      }
      if (AuthorizerSelector.getConfiguredMode(config) == AuthorizationMode.NATIVE) {
        copy(config, basicAuthPrincipalsPrefix, principals,
            AuthorizerSelector.CONFIG_PREFIX + ".native." + NativeAuthorizer.LEGACY_PRINCIPALS, false);
      }
    }
    PinotAuthenticator authenticator = AuthMethodSelector.create(config, new ConfigSecretResolver(config));
    if (authenticator == null) {
      throw new IllegalStateException(AuthMethodSelector.METHOD_CONFIG + " must be set to use this access control");
    }
    PinotAuthorizer authorizer;
    try {
      authorizer = AuthorizerSelector.create(config);
    } catch (RuntimeException e) {
      authenticator.close();
      throw e;
    }
    boolean enforce;
    boolean auditAllowed;
    try {
      enforce = AuthorizerSelector.isEnforced(config);
      auditAllowed = AuthorizerSelector.auditsAllowedDecisions(config);
    } catch (RuntimeException e) {
      authenticator.close();
      throw e;
    }
    Set<String> serviceAccounts = AuthorizerSelector.getServiceAccounts(config);
    LOGGER.info("Access enforcement: authentication {}, authorization {}{}, {} service account(s), audit of {} "
            + "decisions",
        authenticator.getMethod().getConfigValue(), authorizer.getMode().getConfigValue(),
        enforce ? "" : " in audit-only mode (pinot.authz.enforce=false: denials are logged, not enforced)",
        serviceAccounts.size(), auditAllowed ? "all" : "denied");
    return new AccessEnforcer(authenticator, authorizer, enforce, serviceAccounts, auditAllowed);
  }

  public AuthMethod getMethod() {
    return _authentication.getMethod();
  }

  /// The `WWW-Authenticate` value for this cluster's method.
  public String getChallenge() {
    return _authentication.getChallenge();
  }

  /// @param authorizationHeader value of the `Authorization` header or gRPC metadata entry
  /// @throws AuthenticationException (HTTP 401) when the credential is missing, of another type, or rejected
  public PinotPrincipal authenticate(@Nullable String authorizationHeader) {
    PinotPrincipal principal;
    try {
      principal = _authentication.authenticate(authorizationHeader);
    } catch (AuthenticationException e) {
      _audit.authenticationFailed(getMethod(), e.getMessage());
      throw e;
    }
    _audit.authenticationSucceeded(principal, isServiceAccount(principal), authorizationHeader);
    return principal;
  }

  /// The principal that an enforcer of this process recently authenticated for the credential, or `null`.
  @Nullable
  static PinotPrincipal recentPrincipal(@Nullable String authorizationHeader) {
    if (authorizationHeader == null || authorizationHeader.trim().isEmpty()) {
      return null;
    }
    for (AccessEnforcer enforcer : ACTIVE) {
      PinotPrincipal principal = enforcer._audit.recentPrincipal(authorizationHeader);
      if (principal != null) {
        return principal;
      }
    }
    return null;
  }

  /// Decides a request of an authenticated principal.
  public boolean isAllowed(PinotPrincipal principal, AccessRequest request) {
    if (isServiceAccount(principal)) {
      if (_auditAllowed) {
        _audit.authorization(principal, true, request, _authorizer.getMode().getConfigValue(), "allowed",
            "service account");
      }
      return true;
    }
    AuthorizationDecision decision;
    try {
      decision = _authorizer.authorize(principal, request);
    } catch (RuntimeException e) {
      LOGGER.error("Authorizer failed for user '{}' on {}; denying", principal.getUser(), request, e);
      decision = AuthorizationDecision.deny("authorizer error");
    }
    if (decision.isAllowed() && exposesRows(request)) {
      decision = denyIfRowFiltered(principal, request, decision);
    }
    String mode = _authorizer.getMode().getConfigValue();
    if (decision.isAllowed()) {
      if (_auditAllowed) {
        _audit.authorization(principal, false, request, mode, "allowed", decision.getReason());
      }
      return true;
    }
    if (!_enforce) {
      _audit.authorization(principal, false, request, mode, "wouldDeny", decision.getReason());
      return true;
    }
    _audit.authorization(principal, false, request, mode, "denied", decision.getReason());
    LOGGER.debug("Denied user '{}' (groups {}) {}: {}", principal.getUser(), principal.getGroups(), request,
        decision.getReason());
    return false;
  }

  /// Whether the request hands out a table's rows where row filters cannot be applied: a segment download from the
  /// controller, or a segment data access on a server ([#SERVER_DATA_ACCESS_ACTION]). A server query
  /// ([#SERVER_QUERY_ACTION]) is restricted to the row filters instead.
  private static boolean exposesRows(AccessRequest request) {
    return request.getResourceType() == ResourceType.TABLE
        && (Actions.Table.DOWNLOAD_SEGMENT.equals(request.getAction())
        || SERVER_DATA_ACCESS_ACTION.equals(request.getAction()));
  }

  /// A principal whose queries of a table are restricted by row filters must not get the table's rows another way,
  /// whatever the authorizer grants; an error while reading the filters denies as well.
  private AuthorizationDecision denyIfRowFiltered(PinotPrincipal principal, AccessRequest request,
      AuthorizationDecision allowed) {
    try {
      if (_authorizer.getRowFilters(principal, request.getDatabase(), request.getTable()).isEmpty()) {
        return allowed;
      }
    } catch (RuntimeException e) {
      LOGGER.error("Reading the row filters of user '{}' on {} failed; denying", principal.getUser(), request, e);
      return AuthorizationDecision.deny("row filters could not be read");
    }
    return AuthorizationDecision.deny("row filters apply to " + request.describeResource()
        + ", which " + request.getAction() + " would bypass; its data can only be read through the broker");
  }

  /// Records a query of a table that Pinot refused itself after the authorizer allowed it, e.g. a logical table query
  /// refused because row filters apply to one of its tables: a `denied` security audit event, and the authorizer's
  /// own audit ([PinotAuthorizer#auditDenied], used by the `ranger` mode). Only audits, never throws: the caller
  /// refuses the query whatever happens here.
  ///
  /// @param tableName the table that caused the refusal, with or without database and type suffix
  /// @param action what was refused, e.g. [#LOGICAL_TABLE_QUERY_ACTION]
  public void auditDenied(PinotPrincipal principal, String tableName, String action, String reason) {
    AccessRequest request;
    try {
      request = request(TargetType.TABLE, tableName, action, Permission.READ, "query");
      _audit.authorization(principal, isServiceAccount(principal), request, _authorizer.getMode().getConfigValue(),
          "denied", reason);
    } catch (RuntimeException e) {
      LOGGER.warn("Failed to audit the refusal of {} on {} for user '{}': {}", action, tableName, principal.getUser(),
          reason, e);
      return;
    }
    try {
      _authorizer.auditDenied(principal, request, reason);
    } catch (RuntimeException e) {
      LOGGER.warn("Authorizer failed to audit the refusal of {} for user '{}': {}", request, principal.getUser(),
          reason, e);
    }
  }

  /// A service account by its credential (e.g. a Basic principal marked as such) or by `pinot.authz.service.accounts`.
  private boolean isServiceAccount(PinotPrincipal principal) {
    return principal.isServiceAccount() || _serviceAccounts.contains(principal.getUser());
  }

  /// Decides a fine-grained action on a target.
  ///
  /// @param targetId table name (with or without database and type suffix), database name, or ignored for the cluster
  public boolean isAllowed(PinotPrincipal principal, TargetType targetType, @Nullable String targetId,
      String action) {
    ActionPermissions.Requirement requirement = ActionPermissions.get(targetType, action);
    if (requirement == null) {
      if (_unknownActionsReported.add(targetType + ":" + action)) {
        LOGGER.warn("Denying action '{}' on {}: it has no permission mapping", action, targetType);
      }
      return false;
    }
    if (requirement.isAuthenticatedOnly()) {
      return true;
    }
    return isAllowed(principal, request(targetType, targetId, action, requirement.getPermission(),
        requirement.getAccessType()));
  }

  /// Builds a request for a target. A table or database target without a name is a cluster-wide request.
  public static AccessRequest request(TargetType targetType, @Nullable String targetId, @Nullable String action,
      Permission permission, String accessType) {
    if (targetType == TargetType.TABLE && targetId != null && !targetId.isEmpty()) {
      String rawTableName = TableNameBuilder.extractRawTableName(targetId);
      int dot = rawTableName.indexOf('.');
      String database = dot > 0 ? rawTableName.substring(0, dot) : CommonConstants.DEFAULT_DATABASE;
      String table = dot > 0 ? rawTableName.substring(dot + 1) : rawTableName;
      return new AccessRequest(ResourceType.TABLE, database, table, action, permission, accessType);
    }
    if (targetType == TargetType.DATABASE && targetId != null && !targetId.isEmpty()) {
      return new AccessRequest(ResourceType.DATABASE, targetId, null, action, permission, accessType);
    }
    return new AccessRequest(ResourceType.CLUSTER, null, null, action, permission, accessType);
  }

  private static void copy(PinotConfiguration config, String sourcePrefix, PinotConfiguration source, String target,
      boolean withPasswords) {
    config.setProperty(target, config.getProperty(sourcePrefix));
    for (String key : source.getKeys()) {
      if (withPasswords || !key.endsWith(".password")) {
        config.setProperty(target + "." + key, source.getRawProperty(key, null));
      }
    }
  }

  /// Row filters for a principal querying a table: none for service accounts, otherwise the authorizer's. The broker,
  /// and a server for a query sent to it directly, requires every returned filter.
  ///
  /// The security audit records them as a [#ROW_FILTER_ACTION] decision on the table: `allowed` with the filters the
  /// query is restricted to (with allowed decisions audited), or `denied` when a filter does not parse, for which the
  /// broker refuses the query.
  ///
  /// @param tableName table name with or without database and type suffix
  public List<String> getRowFilters(PinotPrincipal principal, String tableName) {
    if (isServiceAccount(principal)) {
      return List.of();
    }
    AccessRequest table = request(TargetType.TABLE, tableName, null, Permission.READ, "query");
    List<String> filters = _authorizer.getRowFilters(principal, table.getDatabase(), table.getTable());
    if (filters.isEmpty()) {
      return filters;
    }
    AccessRequest rowFilter = new AccessRequest(ResourceType.TABLE, table.getDatabase(), table.getTable(),
        ROW_FILTER_ACTION, Permission.READ, "query");
    String mode = _authorizer.getMode().getConfigValue();
    String combined;
    try {
      combined = RlsUtils.combineRowFilters(table.getTable(), filters);
    } catch (RlsUtils.InvalidRowFilterException e) {
      _audit.authorization(principal, false, rowFilter, mode, "denied",
          "row filter does not parse, the query is refused: " + e.getRowFilter());
      return filters;
    }
    if (_auditAllowed) {
      _audit.authorization(principal, false, rowFilter, mode, "allowed", "rows restricted to " + combined);
    }
    return filters;
  }

  public PinotAuthorizer getAuthorizer() {
    return _authorizer;
  }

  @Override
  public void close() {
    ACTIVE.remove(this);
    try {
      _authorizer.close();
    } finally {
      _authenticator.close();
    }
  }
}
