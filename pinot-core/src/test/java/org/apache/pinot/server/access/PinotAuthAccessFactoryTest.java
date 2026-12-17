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
package org.apache.pinot.server.access;

import java.util.List;
import java.util.Map;
import javax.ws.rs.NotAuthorizedException;
import javax.ws.rs.core.HttpHeaders;
import javax.ws.rs.core.MultivaluedHashMap;
import javax.ws.rs.core.MultivaluedMap;
import org.apache.pinot.core.auth.authz.TestAuth;
import org.apache.pinot.spi.env.PinotConfiguration;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNull;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.expectThrows;


/// [PinotAuthAccessFactory] on the server and Minion: 401 with the method's challenge, admin API needs cluster ADMIN,
/// data access needs READ on the table and is refused where row filters apply.
public class PinotAuthAccessFactoryTest {

  @BeforeMethod
  public void reset() {
    TestAuth.Authorizer.ALLOWED.clear();
    TestAuth.Authorizer.SEEN.clear();
    TestAuth.Authorizer.ROW_FILTERS.clear();
  }

  private static AccessControl accessControl() {
    return accessControl(TestAuth.settings());
  }

  private static AccessControl accessControl(Map<String, Object> settings) {
    PinotAuthAccessFactory factory = new PinotAuthAccessFactory();
    factory.init(new PinotConfiguration(settings));
    return factory.create();
  }

  private static HttpRequesterIdentity httpBearer(String token) {
    MultivaluedMap<String, String> headers = new MultivaluedHashMap<>();
    headers.putSingle("Authorization", "Bearer " + token);
    HttpHeaders httpHeaders = mock(HttpHeaders.class);
    when(httpHeaders.getRequestHeaders()).thenReturn(headers);
    return new HttpRequesterIdentity(httpHeaders);
  }

  private static GrpcRequesterIdentity bearer(String token) {
    return new GrpcRequesterIdentity(Map.of("authorization", "Bearer " + token));
  }

  @Test
  public void testUnauthenticated() {
    AccessControl accessControl = accessControl();
    NotAuthorizedException missing = expectThrows(NotAuthorizedException.class,
        () -> accessControl.authorizeAdminAccess(new GrpcRequesterIdentity(Map.of())));
    assertEquals(missing.getChallenges().get(0), "Bearer realm=\"pinot\"");
    NotAuthorizedException rejected = expectThrows(NotAuthorizedException.class,
        () -> accessControl.hasDataAccess(bearer("bad"), "orders_OFFLINE"));
    assertTrue(String.valueOf(rejected.getChallenges().get(0)).contains("invalid_token"));
  }

  @Test
  public void testAdminAndDataAccess() {
    AccessControl accessControl = accessControl();
    TestAuth.Authorizer.ALLOWED.add("ops ADMIN on cluster");
    TestAuth.Authorizer.ALLOWED.add("alice ServerDataAccess on default.orders");
    assertTrue(accessControl.authorizeAdminAccess(bearer("ops")).hasAccess());
    assertFalse(accessControl.authorizeAdminAccess(bearer("alice")).hasAccess());
    assertTrue(accessControl.hasDataAccess(bearer("alice"), "orders_REALTIME"));
    assertFalse(accessControl.hasDataAccess(bearer("alice"), "payments_OFFLINE"));
    assertTrue(accessControl.isAuthorizedChannel(null));
  }

  @Test
  public void testDataAccessIsRefusedWhereRowFiltersApply() {
    // The native authorizer, which decides on the permission whatever the action
    Map<String, Object> settings = TestAuth.settings();
    settings.remove("pinot.authz.native.authorizer.class");
    settings.put("pinot.authz.mode", "native");
    settings.put("pinot.authz.service.accounts", "svc-pinot");
    settings.put("pinot.authz.native.rules", "filtered,all");
    settings.put("pinot.authz.native.rule.filtered.users", "alice,svc-pinot");
    settings.put("pinot.authz.native.rule.filtered.permissions", "READ");
    settings.put("pinot.authz.native.rule.filtered.tables", "orders,customers");
    settings.put("pinot.authz.native.rule.filtered.rowFilter.orders", "region = 'south'");
    settings.put("pinot.authz.native.rule.all.users", "bob");
    settings.put("pinot.authz.native.rule.all.permissions", "READ");
    settings.put("pinot.authz.native.rule.all.tables", "*");
    AccessControl accessControl = accessControl(settings);

    // The server applies no row filters: a filtered user gets no segment download, valid-doc-id download (HTTP) or
    // gRPC query of the table, although a rule grants READ on it
    assertFalse(accessControl.hasDataAccess(httpBearer("alice"), "orders_OFFLINE"));
    assertFalse(accessControl.hasDataAccess(bearer("alice"), "orders_REALTIME"));
    assertTrue(accessControl.hasDataAccess(bearer("alice"), "customers_OFFLINE"), "no filter on that table");
    assertTrue(accessControl.hasDataAccess(httpBearer("bob"), "orders_OFFLINE"), "unfiltered user");
    assertTrue(accessControl.hasDataAccess(bearer("bob"), "orders_REALTIME"), "unfiltered user");
    assertTrue(accessControl.hasDataAccess(bearer("svc-pinot"), "orders_OFFLINE"),
        "service accounts are not filtered");
    assertTrue(accessControl.hasDataAccess(httpBearer("svc-pinot"), "orders_REALTIME"),
        "service accounts are not filtered");

    // A gRPC query is allowed, restricted to the row filters, which the server applies
    assertEquals(accessControl.authorizeQuery(bearer("alice"), "orders_REALTIME").getRLSFilters().orElseThrow(),
        List.of("region = 'south'"));
    assertTrue(accessControl.authorizeQuery(bearer("alice"), "customers_OFFLINE").getRLSFilters().isEmpty(),
        "no filter on that table");
    assertTrue(accessControl.authorizeQuery(bearer("bob"), "orders_OFFLINE").getRLSFilters().isEmpty(),
        "unfiltered user");
    assertTrue(accessControl.authorizeQuery(bearer("svc-pinot"), "orders_OFFLINE").getRLSFilters().isEmpty(),
        "service accounts are not filtered");
    assertNull(accessControl.authorizeQuery(bearer("alice"), "payments_OFFLINE"), "no rule grants that table");
    expectThrows(NotAuthorizedException.class, () -> accessControl.authorizeQuery(bearer("bad"), "orders_OFFLINE"));
  }

  @Test
  public void testQueryRefusedWhenRowFiltersCannotBeRead() {
    AccessControl accessControl = accessControl();
    TestAuth.Authorizer.ALLOWED.add("rowboom ServerQuery on default.orders");
    assertNull(accessControl.authorizeQuery(bearer("rowboom"), "orders_OFFLINE"));
  }
}
