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
package org.apache.pinot.broker.broker;

import com.google.common.base.Preconditions;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import javax.annotation.Nullable;
import javax.ws.rs.NotAuthorizedException;
import javax.ws.rs.core.HttpHeaders;
import org.apache.pinot.broker.api.AccessControl;
import org.apache.pinot.common.auth.BasicAuthTokenUtils;
import org.apache.pinot.common.request.BrokerRequest;
import org.apache.pinot.core.auth.BasicAuthPrincipal;
import org.apache.pinot.core.auth.BasicAuthPrincipalUtils;
import org.apache.pinot.core.auth.TargetType;
import org.apache.pinot.core.auth.authz.ActionPermissions;
import org.apache.pinot.plugin.auth.spi.Permission;
import org.apache.pinot.spi.auth.AuthorizationResult;
import org.apache.pinot.spi.auth.TableAuthorizationResult;
import org.apache.pinot.spi.auth.TableRowColAccessResult;
import org.apache.pinot.spi.auth.TableRowColAccessResultImpl;
import org.apache.pinot.spi.auth.broker.RequesterIdentity;
import org.apache.pinot.spi.env.PinotConfiguration;


/**
 * Basic Authentication based on http headers. Configured via the "pinot.broker.access.control" family of properties.
 *
 * <pre>
 *     Example:
 *     pinot.broker.access.control.principals=admin123,user456
 *     pinot.broker.access.control.principals.admin123.password=verysecret
 *     pinot.broker.access.control.principals.user456.password=kindasecret
 *     pinot.broker.access.control.principals.user456.tables=stuff,lessImportantStuff
 * </pre>
 *
 * <p>Cluster-level broker APIs (see {@link #hasClusterAccess}) need the permission native authorization requires for
 * them. The administrative ones (loggers, log files, application configs, resource-usage debug and any API without a
 * permission mapping) need {@code admin}: a principal with a {@code permissions} list must include {@code admin} (or
 * {@code all}) in it to use them, for example
 * {@code pinot.broker.access.control.principals.ops.permissions=read,admin}. A principal without a
 * {@code permissions} list keeps every permission.
 */
public class BasicAuthAccessControlFactory extends AccessControlFactory {
  private static final String PREFIX = "principals";

  private AccessControl _accessControl;

  public BasicAuthAccessControlFactory() {
    // left blank
  }

  @Override
  public void init(PinotConfiguration configuration) {
    _accessControl = new BasicAuthAccessControl(
        BasicAuthPrincipalUtils.extractBasicAuthPrincipals(configuration, PREFIX));
  }

  @Override
  public AccessControl create() {
    return _accessControl;
  }

  /// Whether a principal may perform a cluster-level action (an API with `@Authorize(targetType = CLUSTER)`, such as
  /// listing stored cursor results or deleting another user's). The action requires the permission that native
  /// authorization requires for it ([ActionPermissions]); an action without a mapping requires `admin`. The principal
  /// must not be limited to some tables, since these APIs act on the whole broker, and must hold the required
  /// permission, `admin` or `all`, or have no `permissions` list (which has always meant every permission). An action
  /// that native authorization grants to any authenticated principal is allowed.
  static boolean hasClusterAccess(BasicAuthPrincipal principal, String action) {
    return hasClusterAccess(principal, false, action);
  }

  /// Same as [#hasClusterAccess(BasicAuthPrincipal, String)], where `adminRole` is whether the principal holds the
  /// administrator role outside its permissions list (a ZooKeeper user with role `ADMIN`, whose permissions list can
  /// only hold CREATE, READ, UPDATE and DELETE). The role counts as the `admin` permission; it does not lift the table
  /// scope rule.
  static boolean hasClusterAccess(BasicAuthPrincipal principal, boolean adminRole, String action) {
    ActionPermissions.Requirement requirement = ActionPermissions.get(TargetType.CLUSTER, action);
    if (requirement != null && requirement.isAuthenticatedOnly()) {
      return true;
    }
    if (!principal.hasUnrestrictedTableAccess()) {
      return false;
    }
    Permission required = requirement != null ? requirement.getPermission() : Permission.ADMIN;
    // hasPermission is also true for a principal without a permissions list
    return adminRole || principal.hasPermission(Permission.ADMIN.name())
        || principal.hasPermission(Permission.ALL.name())
        || principal.hasPermission(required.name());
  }

  /// Authorization header values of a REST request; empty when there are none.
  static Collection<String> authorizationTokens(@Nullable HttpHeaders httpHeaders) {
    List<String> tokens = httpHeaders != null ? httpHeaders.getRequestHeader(HttpHeaders.AUTHORIZATION) : null;
    return tokens != null ? tokens : List.of();
  }

  /**
   * Access Control using header-based basic http authentication
   */
  private static class BasicAuthAccessControl implements AccessControl {
    private final Map<String, BasicAuthPrincipal> _token2principal;

    public BasicAuthAccessControl(Collection<BasicAuthPrincipal> principals) {
      _token2principal = principals.stream().collect(Collectors.toMap(BasicAuthPrincipal::getToken, p -> p));
    }

    @Override
    public AuthorizationResult authorize(RequesterIdentity requesterIdentity) {
      return authorize(requesterIdentity, (BrokerRequest) null);
    }

    @Override
    public AuthorizationResult authorize(RequesterIdentity requesterIdentity, BrokerRequest brokerRequest) {
      Optional<BasicAuthPrincipal> principalOpt = getPrincipalOpt(requesterIdentity);

      if (!principalOpt.isPresent()) {
        throw new NotAuthorizedException("Basic");
      }

      BasicAuthPrincipal principal = principalOpt.get();
      if (brokerRequest == null || !brokerRequest.isSetQuerySource() || !brokerRequest.getQuerySource()
          .isSetTableName()) {
        // no table restrictions? accept
        return TableAuthorizationResult.success();
      }

      Set<String> failedTables = new HashSet<>();

      if (!principal.hasTable(brokerRequest.getQuerySource().getTableName())) {
        failedTables.add(brokerRequest.getQuerySource().getTableName());
      }
      if (failedTables.isEmpty()) {
        return TableAuthorizationResult.success();
      }
      return new TableAuthorizationResult(failedTables);
    }

    @Override
    public TableAuthorizationResult authorize(RequesterIdentity requesterIdentity, Set<String> tables) {
      Optional<BasicAuthPrincipal> principalOpt = getPrincipalOpt(requesterIdentity);

      if (!principalOpt.isPresent()) {
        throw new NotAuthorizedException("Basic");
      }

      if (tables == null || tables.isEmpty()) {
        return TableAuthorizationResult.success();
      }
      BasicAuthPrincipal principal = principalOpt.get();
      Set<String> failedTables = new HashSet<>();
      for (String table : tables) {
        if (!principal.hasTable(table)) {
          failedTables.add(table);
        }
      }
      if (failedTables.isEmpty()) {
        return TableAuthorizationResult.success();
      }
      return new TableAuthorizationResult(failedTables);
    }

    @Override
    public TableRowColAccessResult getRowColFilters(RequesterIdentity requesterIdentity, String table) {
      Optional<BasicAuthPrincipal> principalOpt = getPrincipalOpt(requesterIdentity);

      Preconditions.checkState(principalOpt.isPresent(), "Principal is not authorized");
      Preconditions.checkState(table != null, "Table cannot be null");

      TableRowColAccessResult tableRowColAccessResult = new TableRowColAccessResultImpl();
      BasicAuthPrincipal principal = principalOpt.get();

      //precondition: The principal should have the table.
      Preconditions.checkArgument(principal.hasTable(table),
          "Principal: " + principal.getName() + " does not have access to table: " + table);

      Optional<List<String>> rlsFiltersMaybe = principal.getRLSFilters(table);
      rlsFiltersMaybe.ifPresent(tableRowColAccessResult::setRLSFilters);

      return tableRowColAccessResult;
    }

    /// Cluster-level actions are decided by [#hasClusterAccess]. Table access is decided by the authorize methods.
    @Override
    public boolean hasAccess(@Nullable HttpHeaders httpHeaders, TargetType targetType, String targetId,
        String action) {
      if (targetType != TargetType.CLUSTER) {
        return true;
      }
      return hasClusterAccess(getPrincipalOpt(authorizationTokens(httpHeaders))
          .orElseThrow(() -> new NotAuthorizedException("Basic")), action);
    }

    /// Each configured principal has its own name and password, so the name identifies the authenticated principal.
    @Override
    public String getPrincipalName(RequesterIdentity requesterIdentity) {
      return getPrincipalOpt(requesterIdentity).orElseThrow(() -> new NotAuthorizedException("Basic")).getName();
    }

    private Optional<BasicAuthPrincipal> getPrincipalOpt(RequesterIdentity requesterIdentity) {
      return getPrincipalOpt(extractAuthorizationTokens(requesterIdentity));
    }

    private Optional<BasicAuthPrincipal> getPrincipalOpt(Collection<String> tokens) {
      if (tokens == null || tokens.isEmpty()) {
        return Optional.empty();
      }
      return tokens.stream().map(BasicAuthTokenUtils::normalizeBase64Token)
          .map(_token2principal::get).filter(Objects::nonNull)
          .findFirst();
    }
  }
}
