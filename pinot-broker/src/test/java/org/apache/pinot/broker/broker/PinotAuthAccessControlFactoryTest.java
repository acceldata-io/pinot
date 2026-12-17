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

import com.google.common.collect.ArrayListMultimap;
import com.google.common.collect.Multimap;
import java.util.AbstractMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import javax.ws.rs.NotAuthorizedException;
import javax.ws.rs.core.HttpHeaders;
import org.apache.pinot.broker.api.AccessControl;
import org.apache.pinot.broker.api.HttpRequesterIdentity;
import org.apache.pinot.broker.grpc.GrpcRequesterIdentity;
import org.apache.pinot.common.request.BrokerRequest;
import org.apache.pinot.common.request.QuerySource;
import org.apache.pinot.core.auth.Actions;
import org.apache.pinot.core.auth.TargetType;
import org.apache.pinot.core.auth.authz.AccessEnforcer;
import org.apache.pinot.core.auth.authz.RangerAuthorizerTest;
import org.apache.pinot.core.auth.authz.TestAuth;
import org.apache.pinot.plugin.auth.spi.AuthCredential;
import org.apache.pinot.plugin.auth.spi.PinotPrincipal;
import org.apache.pinot.spi.auth.TableAuthorizationResult;
import org.apache.pinot.spi.auth.broker.RequesterIdentity;
import org.apache.pinot.spi.env.PinotConfiguration;
import org.apache.pinot.spi.utils.CommonConstants;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.expectThrows;


/// [PinotAuthAccessControlFactory] on the broker: callers of HTTP and gRPC queries are authenticated by the cluster's
/// method (401 otherwise) and each table read by a query is authorized.
public class PinotAuthAccessControlFactoryTest {

  @BeforeMethod
  public void reset() {
    TestAuth.Authorizer.ALLOWED.clear();
    TestAuth.Authorizer.SEEN.clear();
  }

  private static AccessControl accessControl() {
    PinotAuthAccessControlFactory factory = new PinotAuthAccessControlFactory();
    factory.init(new PinotConfiguration(TestAuth.settings()));
    return factory.create();
  }

  private static RequesterIdentity http(String authorization) {
    HttpRequesterIdentity identity = new HttpRequesterIdentity();
    Multimap<String, String> headers = ArrayListMultimap.create();
    if (authorization != null) {
      headers.put("authorization", authorization);
    }
    identity.setHttpHeaders(headers);
    return identity;
  }

  private static RequesterIdentity grpc(String authorization) {
    GrpcRequesterIdentity identity = new GrpcRequesterIdentity();
    Multimap<String, String> metadata = ArrayListMultimap.create();
    metadata.put("authorization", authorization);
    identity.setMetadata(metadata);
    return identity;
  }

  /// Counts the credential checks of the authentication method.
  public static class CountingAuthenticator extends TestAuth.Authenticator {
    static final AtomicInteger CHECKS = new AtomicInteger();

    @Override
    public PinotPrincipal authenticate(AuthCredential credential) {
      CHECKS.incrementAndGet();
      return super.authenticate(credential);
    }
  }

  /// A query is checked several times with the same request identity (entry, table check, row filters): the credential
  /// is validated once per request; another request, even with the same credential, is validated again; a rejected
  /// credential is never remembered.
  @Test
  public void testCredentialCheckedOncePerRequest() {
    Map<String, Object> settings = TestAuth.settings();
    settings.put("pinot.auth.oauth2.authenticator.class", CountingAuthenticator.class.getName());
    settings.put(CommonConstants.Broker.CONFIG_OF_BROKER_ENABLE_ROW_COLUMN_LEVEL_AUTH, "true");
    PinotAuthAccessControlFactory factory = new PinotAuthAccessControlFactory();
    factory.init(new PinotConfiguration(settings));
    AccessControl accessControl = factory.create();
    CountingAuthenticator.CHECKS.set(0);

    RequesterIdentity request = http("Bearer alice");
    accessControl.authorize(request);
    accessControl.authorize(request, Set.of("orders"));
    accessControl.getRowColFilters(request, "orders");
    assertEquals(CountingAuthenticator.CHECKS.get(), 1);

    accessControl.authorize(http("Bearer alice"));
    assertEquals(CountingAuthenticator.CHECKS.get(), 2);

    RequesterIdentity rejected = http("Bearer bad");
    expectThrows(NotAuthorizedException.class, () -> accessControl.authorize(rejected));
    expectThrows(NotAuthorizedException.class, () -> accessControl.authorize(rejected));
    assertEquals(CountingAuthenticator.CHECKS.get(), 4);
  }

  /// The principal is reused only while the request carries the credential it was validated from: a request whose
  /// credential changes is validated again (and a now-invalid credential is refused).
  @Test
  public void testReusedPrincipalIsBoundToTheCredential() {
    Map<String, Object> settings = TestAuth.settings();
    settings.put("pinot.auth.oauth2.authenticator.class", CountingAuthenticator.class.getName());
    settings.put(CommonConstants.Broker.CONFIG_OF_BROKER_ENABLE_ROW_COLUMN_LEVEL_AUTH, "true");
    PinotAuthAccessControlFactory factory = new PinotAuthAccessControlFactory();
    factory.init(new PinotConfiguration(settings));
    AccessControl accessControl = factory.create();
    CountingAuthenticator.CHECKS.set(0);
    TestAuth.Authorizer.ROW_FILTERS.put("bob default.orders", List.of("region = 'north'"));

    HttpRequesterIdentity request = (HttpRequesterIdentity) http("Bearer alice");
    accessControl.authorize(request);
    assertTrue(accessControl.getRowColFilters(request, "orders").getRLSFilters().isEmpty());
    assertEquals(CountingAuthenticator.CHECKS.get(), 1);

    Multimap<String, String> changed = ArrayListMultimap.create();
    changed.put("authorization", "Bearer bob");
    request.setHttpHeaders(changed);
    assertEquals(accessControl.getRowColFilters(request, "orders").getRLSFilters().orElseThrow(),
        List.of("region = 'north'"));
    assertEquals(CountingAuthenticator.CHECKS.get(), 2);

    Multimap<String, String> bad = ArrayListMultimap.create();
    bad.put("authorization", "Bearer bad");
    request.setHttpHeaders(bad);
    expectThrows(NotAuthorizedException.class, () -> accessControl.authorize(request));
    TestAuth.Authorizer.ROW_FILTERS.clear();
  }

  /// A query the broker refuses after its tables were allowed (a logical table query with row filters on a table
  /// behind it) is audited by the authorizer: through the Ranger plug-in in `ranger` mode, on the refused table.
  @Test
  public void testRefusalByTheBrokerIsAuditedInRanger() {
    RangerAuthorizerTest.FakeRangerPlugin.reset();
    AccessControl accessControl = rangerAccessControl(RangerAuthorizerTest.FakeRangerPluginWithAudit.class);
    accessControl.auditDenied(http("Bearer alice:analysts"), "physB_OFFLINE", AccessEnforcer.LOGICAL_TABLE_QUERY_ACTION,
        "row filters apply to table physB_OFFLINE");
    assertEquals(RangerAuthorizerTest.FakeRangerPlugin._audits, List.of(List.of("alice", Set.of("analysts"), "TABLE",
        "default", "physB", "query", "LogicalTableQuery", "row filters apply to table physB_OFFLINE")));

    // A plug-in without auditDenied, a caller that cannot be identified: nothing audited in Ranger, nothing thrown
    RangerAuthorizerTest.FakeRangerPlugin.reset();
    rangerAccessControl(RangerAuthorizerTest.FakeRangerPlugin.class).auditDenied(http("Bearer alice"), "physB",
        AccessEnforcer.LOGICAL_TABLE_QUERY_ACTION, "row filters apply");
    accessControl.auditDenied(http("Bearer bad"), "physB", AccessEnforcer.LOGICAL_TABLE_QUERY_ACTION, "x");
    assertTrue(RangerAuthorizerTest.FakeRangerPlugin._audits.isEmpty());

    // Native mode: no authorizer audit, nothing decided
    accessControl().auditDenied(http("Bearer alice"), "physB", AccessEnforcer.LOGICAL_TABLE_QUERY_ACTION, "x");
    assertTrue(TestAuth.Authorizer.SEEN.isEmpty());
  }

  /// A Ranger plug-in that allows every request and has a row filter on `orders`.
  public static class AllowingRangerPlugin extends RangerAuthorizerTest.FakeRangerPluginWithAudit {
    @Override
    public Map.Entry<Boolean, String> checkAccess(String user, Set<String> groups, String resourceType,
        String database, String table, String accessType, String action) {
      return new AbstractMap.SimpleImmutableEntry<>(true, "Ranger policy 1");
    }
  }

  /// With row filters not applied by the broker, a query of a row-filtered table that the authorizer allowed is
  /// refused, and the refusal is audited as a denial once per request, although each table of the query is checked
  /// through the identity and through the headers.
  @Test
  public void testRowFilterRefusalIsAuditedOncePerRequest() {
    RangerAuthorizerTest.FakeRangerPlugin.reset();
    AccessControl accessControl = rangerAccessControl(AllowingRangerPlugin.class, false);
    RequesterIdentity request = http("Bearer alice:analysts");
    HttpHeaders headers = mock(HttpHeaders.class);
    when(headers.getRequestHeader(AccessControlFactory.HEADER_AUTHORIZATION))
        .thenReturn(List.of("Bearer alice:analysts"));

    // The checks of one query (as BaseBrokerRequestHandler.hasTableAccess makes them), and a repeated one
    assertEquals(accessControl.authorize(request, Set.of("orders_OFFLINE", "customers")).getFailedTables(),
        Set.of("orders_OFFLINE"));
    assertFalse(accessControl.hasAccess(headers, TargetType.TABLE, "orders_OFFLINE", Actions.Table.QUERY));
    assertTrue(accessControl.hasAccess(headers, TargetType.TABLE, "customers", Actions.Table.QUERY));
    assertFalse(accessControl.authorize(request, Set.of("orders")).hasAccess());
    String reason = "row filters apply to table orders, which the broker does not apply ("
        + CommonConstants.Broker.CONFIG_OF_BROKER_ENABLE_ROW_COLUMN_LEVEL_AUTH + " is off)";
    List<Object> audit = List.of("alice", Set.of("analysts"), "TABLE", "default", "orders", "query",
        "RowFilteredTableQuery", reason);
    assertEquals(RangerAuthorizerTest.FakeRangerPlugin._audits, List.of(audit));

    // Another request is audited again, also on the single-table path
    BrokerRequest brokerRequest = new BrokerRequest();
    QuerySource querySource = new QuerySource();
    querySource.setTableName("orders");
    brokerRequest.setQuerySource(querySource);
    assertFalse(accessControl.authorize(http("Bearer alice:analysts"), brokerRequest).hasAccess());
    assertEquals(RangerAuthorizerTest.FakeRangerPlugin._audits, List.of(audit, audit));

    // With the broker applying row filters nothing is refused, nothing audited
    RangerAuthorizerTest.FakeRangerPlugin.reset();
    assertTrue(rangerAccessControl(AllowingRangerPlugin.class, true).authorize(http("Bearer alice:analysts"),
        Set.of("orders")).hasAccess());
    assertTrue(RangerAuthorizerTest.FakeRangerPlugin._audits.isEmpty());
  }

  private static AccessControl rangerAccessControl(Class<?> pluginClass) {
    return rangerAccessControl(pluginClass, true);
  }

  private static AccessControl rangerAccessControl(Class<?> pluginClass, boolean rowFiltersApplied) {
    Map<String, Object> settings = TestAuth.settings();
    settings.put("pinot.authz.mode", "ranger");
    settings.put("pinot.authz.ranger.plugin.class", pluginClass.getName());
    settings.put(CommonConstants.Broker.CONFIG_OF_BROKER_ENABLE_ROW_COLUMN_LEVEL_AUTH,
        String.valueOf(rowFiltersApplied));
    PinotAuthAccessControlFactory factory = new PinotAuthAccessControlFactory();
    factory.init(new PinotConfiguration(settings));
    return factory.create();
  }

  @Test
  public void testAuthentication() {
    AccessControl accessControl = accessControl();
    NotAuthorizedException missing = expectThrows(NotAuthorizedException.class,
        () -> accessControl.authorize(http(null)));
    assertEquals(missing.getChallenges().get(0), "Bearer realm=\"pinot\"");
    expectThrows(NotAuthorizedException.class, () -> accessControl.authorize(http("Bearer bad")));
    expectThrows(NotAuthorizedException.class, () -> accessControl.authorize(grpc("Basic YWRtaW46YWRtaW4=")));
    assertTrue(accessControl.authorize(http("Bearer alice")).hasAccess());
    assertTrue(accessControl.authorize(grpc("Bearer alice")).hasAccess());
  }

  /// The principal name recorded with stored cursor results is the authenticated user
  @Test
  public void testPrincipalName() {
    AccessControl accessControl = accessControl();
    assertEquals(accessControl.getPrincipalName(http("Bearer alice")), "alice");
    assertEquals(accessControl.getPrincipalName(grpc("Bearer bob")), "bob");
    expectThrows(NotAuthorizedException.class, () -> accessControl.getPrincipalName(http("Bearer bad")));
  }

  @Test
  public void testRowFiltersFromNativeRules() {
    Map<String, Object> settings = TestAuth.settings();
    settings.remove("pinot.authz.native.authorizer.class");
    settings.put("pinot.authz.native.rules", "south,all");
    settings.put("pinot.authz.native.rule.south.groups", "south");
    settings.put("pinot.authz.native.rule.south.permissions", "READ");
    settings.put("pinot.authz.native.rule.south.tables", "orders");
    settings.put("pinot.authz.native.rule.south.rowFilter.orders", "region = 'south'");
    settings.put("pinot.authz.native.rule.all.users", "auditor");
    settings.put("pinot.authz.native.rule.all.permissions", "READ");
    settings.put("pinot.authz.native.rule.all.tables", "*");
    // The broker applies row filters
    settings.put(CommonConstants.Broker.CONFIG_OF_BROKER_ENABLE_ROW_COLUMN_LEVEL_AUTH, "true");
    PinotAuthAccessControlFactory factory = new PinotAuthAccessControlFactory();
    factory.init(new PinotConfiguration(settings));
    AccessControl accessControl = factory.create();
    assertEquals(accessControl.getRowColFilters(http("Bearer alice:south"), "orders").getRLSFilters().get(),
        List.of("region = 'south'"));
    assertFalse(accessControl.getRowColFilters(http("Bearer auditor"), "orders").getRLSFilters().isPresent());
    assertTrue(accessControl.authorize(http("Bearer alice:south"), Set.of("orders")).hasAccess());
    assertFalse(accessControl.authorize(http("Bearer alice:south"), Set.of("payments")).hasAccess());
  }

  @Test
  public void testRowFiltersNotAppliedByTheBrokerFailClosed() {
    // Row filters exist, but the broker's request handlers do not apply them
    // (pinot.broker.enable.row.column.level.auth off, the broker's default): refuse instead of returning all rows
    Map<String, Object> settings = TestAuth.settings();
    settings.remove("pinot.authz.native.authorizer.class");
    settings.put("pinot.authz.native.rules", "south,all");
    settings.put("pinot.authz.native.rule.south.groups", "south");
    settings.put("pinot.authz.native.rule.south.permissions", "READ");
    settings.put("pinot.authz.native.rule.south.tables", "orders,customers");
    settings.put("pinot.authz.native.rule.south.rowFilter.orders", "region = 'south'");
    settings.put("pinot.authz.native.rule.all.users", "auditor");
    settings.put("pinot.authz.native.rule.all.permissions", "READ");
    settings.put("pinot.authz.native.rule.all.tables", "*");
    for (Object flag : new Object[]{null, "false"}) {
      if (flag != null) {
        settings.put(CommonConstants.Broker.CONFIG_OF_BROKER_ENABLE_ROW_COLUMN_LEVEL_AUTH, flag);
      }
      PinotAuthAccessControlFactory factory = new PinotAuthAccessControlFactory();
      factory.init(new PinotConfiguration(settings));
      AccessControl accessControl = factory.create();
      // The filtered table is refused, by every query path
      TableAuthorizationResult result = accessControl.authorize(http("Bearer alice:south"), Set.of("orders"));
      assertFalse(result.hasAccess());
      assertEquals(result.getFailedTables(), Set.of("orders"));
      assertFalse(accessControl.authorize(grpc("Bearer alice:south"), Set.of("orders", "customers")).hasAccess());
      BrokerRequest brokerRequest = new BrokerRequest();
      QuerySource querySource = new QuerySource();
      querySource.setTableName("orders");
      brokerRequest.setQuerySource(querySource);
      assertFalse(accessControl.authorize(http("Bearer alice:south"), brokerRequest).hasAccess());
      // A table without a filter for the caller, and a caller without filters, are unaffected
      assertTrue(accessControl.authorize(http("Bearer alice:south"), Set.of("customers")).hasAccess());
      assertTrue(accessControl.authorize(http("Bearer auditor"), Set.of("orders")).hasAccess());
    }
  }

  @Test
  public void testQueryWithoutHttpHeaders() {
    AccessControl accessControl = accessControl();
    // gRPC queries: tables are decided through the identity, the header-based query check has nothing to add
    assertTrue(accessControl.hasAccess(null, TargetType.TABLE, "orders", Actions.Table.QUERY));
    assertFalse(accessControl.authorize(grpc("Bearer alice"), Set.of("orders")).hasAccess());
    // Any other action still needs a credential
    expectThrows(NotAuthorizedException.class,
        () -> accessControl.hasAccess(null, TargetType.TABLE, "orders", Actions.Table.GET_SCHEMA));
  }

  @Test
  public void testTablesOfAQuery() {
    AccessControl accessControl = accessControl();
    TestAuth.Authorizer.ALLOWED.add("alice READ on default.orders");
    TableAuthorizationResult result = accessControl.authorize(grpc("Bearer alice"), Set.of("orders", "payments"));
    assertFalse(result.hasAccess());
    assertEquals(result.getFailedTables(), Set.of("payments"));
    assertTrue(accessControl.authorize(http("Bearer alice"), Set.of("orders_OFFLINE")).hasAccess());

    BrokerRequest brokerRequest = new BrokerRequest();
    QuerySource querySource = new QuerySource();
    querySource.setTableName("payments");
    brokerRequest.setQuerySource(querySource);
    assertFalse(accessControl.authorize(http("Bearer alice"), brokerRequest).hasAccess());
    querySource.setTableName("orders");
    assertTrue(accessControl.authorize(http("Bearer alice"), brokerRequest).hasAccess());
  }
}
