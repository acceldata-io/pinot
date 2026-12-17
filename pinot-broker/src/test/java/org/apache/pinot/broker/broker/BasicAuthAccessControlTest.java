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
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.ws.rs.WebApplicationException;
import javax.ws.rs.core.HttpHeaders;
import org.apache.pinot.broker.api.AccessControl;
import org.apache.pinot.broker.api.HttpRequesterIdentity;
import org.apache.pinot.common.auth.BasicAuthTokenUtils;
import org.apache.pinot.common.request.BrokerRequest;
import org.apache.pinot.common.request.QuerySource;
import org.apache.pinot.core.auth.Actions;
import org.apache.pinot.core.auth.TargetType;
import org.apache.pinot.spi.auth.AuthorizationResult;
import org.apache.pinot.spi.env.PinotConfiguration;
import org.mockito.Mockito;
import org.testng.Assert;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.Test;


public class BasicAuthAccessControlTest {
  private static final String TOKEN_USER = "Basic dXNlcjpzZWNyZXQ"; // user:secret
  private static final String TOKEN_ADMIN = "Basic YWRtaW46dmVyeXNlY3JldA"; // admin:verysecret

  private static final String HEADER_AUTHORIZATION = "authorization";

  private AccessControl _accessControl;

  Set<String> _tableNames;

  @BeforeClass
  public void setup() {
    Map<String, Object> config = new HashMap<>();
    config.put("principals", "admin,user,reader,boss,updater,scopedReader,scopedAdmin,crud");
    config.put("principals.crud.password", "crud");
    config.put("principals.crud.permissions", "read,create,update,delete");
    config.put("principals.updater.password", "updater");
    config.put("principals.updater.permissions", "update");
    config.put("principals.scopedReader.password", "scopedReader");
    config.put("principals.scopedReader.permissions", "read");
    config.put("principals.scopedReader.tables", "lessImportantStuff");
    config.put("principals.scopedAdmin.password", "scopedAdmin");
    config.put("principals.scopedAdmin.permissions", "admin");
    config.put("principals.scopedAdmin.tables", "lessImportantStuff");
    config.put("principals.reader.password", "reader");
    config.put("principals.reader.permissions", "read");
    config.put("principals.boss.password", "boss");
    config.put("principals.boss.permissions", "read,admin");
    config.put("principals.admin.password", "verysecret");
    config.put("principals.user.password", "secret");
    config.put("principals.user.tables", "lessImportantStuff,lesserImportantStuff,leastImportantStuff");

    _tableNames = new HashSet<>();
    _tableNames.add("lessImportantStuff");
    _tableNames.add("lesserImportantStuff");
    _tableNames.add("leastImportantStuff");

    AccessControlFactory factory = new BasicAuthAccessControlFactory();
    factory.init(new PinotConfiguration(config));

    _accessControl = factory.create();
  }

  @Test(expectedExceptions = IllegalArgumentException.class)
  public void testNullEntity() {
    _accessControl.authorize(null, (BrokerRequest) null);
  }

  @Test
  public void testNullToken() {
    Multimap<String, String> headers = ArrayListMultimap.create();

    HttpRequesterIdentity identity = new HttpRequesterIdentity();
    identity.setHttpHeaders(headers);

    try {
      _accessControl.authorize(identity, (BrokerRequest) null);
    } catch (WebApplicationException e) {
      Assert.assertEquals(e.getResponse().getStatus(), 401, "must return 401");
    }
  }

  @Test
  public void testAllow() {
    Multimap<String, String> headers = ArrayListMultimap.create();
    headers.put(HEADER_AUTHORIZATION, TOKEN_USER);

    HttpRequesterIdentity identity = new HttpRequesterIdentity();
    identity.setHttpHeaders(headers);

    QuerySource source = new QuerySource();
    source.setTableName("lessImportantStuff");

    BrokerRequest request = new BrokerRequest();
    request.setQuerySource(source);

    Assert.assertTrue(_accessControl.authorize(identity, request).hasAccess());
    Assert.assertTrue(_accessControl.authorize(identity, _tableNames).hasAccess());
  }

  @Test
  public void testDeny() {
    Multimap<String, String> headers = ArrayListMultimap.create();
    headers.put(HEADER_AUTHORIZATION, TOKEN_USER);

    HttpRequesterIdentity identity = new HttpRequesterIdentity();
    identity.setHttpHeaders(headers);

    QuerySource source = new QuerySource();
    source.setTableName("veryImportantStuff");

    BrokerRequest request = new BrokerRequest();
    request.setQuerySource(source);
    AuthorizationResult authorizationResult = _accessControl.authorize(identity, request);
    Assert.assertFalse(authorizationResult.hasAccess());
    Assert.assertEquals(authorizationResult.getFailureMessage(),
        "Authorization Failed for tables: [veryImportantStuff]");

    Set<String> tableNames = new HashSet<>();
    tableNames.add("veryImportantStuff");
    authorizationResult = _accessControl.authorize(identity, tableNames);
    Assert.assertFalse(authorizationResult.hasAccess());
    Assert.assertEquals(authorizationResult.getFailureMessage(),
        "Authorization Failed for tables: [veryImportantStuff]");
    tableNames.add("lessImportantStuff");
    authorizationResult = _accessControl.authorize(identity, tableNames);
    Assert.assertFalse(authorizationResult.hasAccess());
    Assert.assertEquals(authorizationResult.getFailureMessage(),
        "Authorization Failed for tables: [veryImportantStuff]");
    tableNames.add("lesserImportantStuff");
    authorizationResult = _accessControl.authorize(identity, tableNames);
    Assert.assertFalse(authorizationResult.hasAccess());
    Assert.assertEquals(authorizationResult.getFailureMessage(),
        "Authorization Failed for tables: [veryImportantStuff]");
  }

  @Test
  public void testAllowAll() {
    Multimap<String, String> headers = ArrayListMultimap.create();
    headers.put(HEADER_AUTHORIZATION, TOKEN_ADMIN);

    HttpRequesterIdentity identity = new HttpRequesterIdentity();
    identity.setHttpHeaders(headers);

    QuerySource source = new QuerySource();
    source.setTableName("veryImportantStuff");

    BrokerRequest request = new BrokerRequest();
    request.setQuerySource(source);
    AuthorizationResult authorizationResult = _accessControl.authorize(identity, request);
    Assert.assertTrue(authorizationResult.hasAccess());
    Assert.assertEquals(authorizationResult.getFailureMessage(), "");

    Set<String> tableNames = new HashSet<>();
    tableNames.add("lessImportantStuff");
    tableNames.add("veryImportantStuff");
    tableNames.add("lesserImportantStuff");

    authorizationResult = _accessControl.authorize(identity, tableNames);
    Assert.assertTrue(authorizationResult.hasAccess());
    Assert.assertEquals(authorizationResult.getFailureMessage(), "");
  }

  @Test
  public void testAllowNonTable() {
    Multimap<String, String> headers = ArrayListMultimap.create();
    headers.put(HEADER_AUTHORIZATION, TOKEN_USER);

    HttpRequesterIdentity identity = new HttpRequesterIdentity();
    identity.setHttpHeaders(headers);

    BrokerRequest request = new BrokerRequest();
    AuthorizationResult authorizationResult = _accessControl.authorize(identity, request);
    Assert.assertTrue(authorizationResult.hasAccess());

    Set<String> tableNames = new HashSet<>();
    authorizationResult = _accessControl.authorize(identity, tableNames);
    Assert.assertTrue(authorizationResult.hasAccess());
  }

  @Test
  public void testNormalizeToken() {
    Multimap<String, String> headers = ArrayListMultimap.create();
    headers.put(HEADER_AUTHORIZATION, "  " + TOKEN_USER + "== ");

    HttpRequesterIdentity identity = new HttpRequesterIdentity();
    identity.setHttpHeaders(headers);

    QuerySource source = new QuerySource();
    source.setTableName("lessImportantStuff");

    BrokerRequest request = new BrokerRequest();
    request.setQuerySource(source);

    Assert.assertTrue(_accessControl.authorize(identity, request).hasAccess());
    Assert.assertTrue(_accessControl.authorize(identity, _tableNames).hasAccess());
  }
  @Test
  public void testPrincipalName() {
    Assert.assertEquals(_accessControl.getPrincipalName(identity(TOKEN_USER)), "user");
    Assert.assertEquals(_accessControl.getPrincipalName(identity(TOKEN_ADMIN)), "admin");

    // Unknown credentials are not a principal
    WebApplicationException e = Assert.expectThrows(WebApplicationException.class,
        () -> _accessControl.getPrincipalName(identity("Basic dXNlcjp3cm9uZw"))); // user:wrong
    Assert.assertEquals(e.getResponse().getStatus(), 401);
  }

  private static HttpRequesterIdentity identity(String token) {
    Multimap<String, String> headers = ArrayListMultimap.create();
    headers.put(HEADER_AUTHORIZATION, token);
    HttpRequesterIdentity identity = new HttpRequesterIdentity();
    identity.setHttpHeaders(headers);
    return identity;
  }
  /// Cluster-level actions need the permission native authorization requires for them, and cluster scope.
  @Test
  public void testClusterAccess() {
    String legacy = TOKEN_ADMIN; // no permissions list, no table restriction
    String tableScoped = TOKEN_USER; // no permissions list, limited to some tables
    String reader = token("reader");
    String updater = token("updater");
    String admin = token("boss"); // read,admin
    String scopedReader = token("scopedReader");
    String scopedAdmin = token("scopedAdmin");

    List<String> readActions = List.of(Actions.Cluster.GET_HEALTH, Actions.Cluster.GET_INSTANCE,
        Actions.Cluster.GET_RUNNING_QUERY, Actions.Cluster.GET_RESPONSE_STORE, Actions.Cluster.GET_SERVER_ROUTING_STATS,
        Actions.Cluster.GET_APPLICATION_QUERY_QUOTA);
    List<String> updateActions = List.of(Actions.Cluster.DELETE_RESPONSE_STORE, Actions.Cluster.CANCEL_QUERY);
    List<String> adminActions = List.of(Actions.Cluster.GET_LOGGER, Actions.Cluster.UPDATE_LOGGER,
        Actions.Cluster.GET_LOG_FILE, Actions.Cluster.GET_APP_CONFIG, Actions.Cluster.DEBUG_RESOURCE_USAGE,
        "SomeUnmappedAction");
    for (String action : readActions) {
      assertClusterAccess(action, true, legacy, reader, admin);
      assertClusterAccess(action, false, tableScoped, updater, scopedReader, scopedAdmin);
    }
    for (String action : updateActions) {
      assertClusterAccess(action, true, legacy, updater, admin);
      assertClusterAccess(action, false, tableScoped, reader, scopedReader, scopedAdmin);
    }
    for (String action : adminActions) {
      assertClusterAccess(action, true, legacy, admin);
      // a static principal needs admin (or all) in its permissions list: read,create,update,delete is not enough
      assertClusterAccess(action, false, tableScoped, reader, updater, scopedReader, scopedAdmin, token("crud"));
    }

    // Table-level checks are left to the authorize methods
    Assert.assertTrue(_accessControl.hasAccess(httpHeaders(TOKEN_USER), TargetType.TABLE, "veryImportantStuff",
        Actions.Table.QUERY));

    WebApplicationException e = Assert.expectThrows(WebApplicationException.class,
        () -> hasClusterAccess("Basic dXNlcjp3cm9uZw", Actions.Cluster.GET_HEALTH)); // user:wrong
    Assert.assertEquals(e.getResponse().getStatus(), 401);
  }

  private static String token(String name) {
    return BasicAuthTokenUtils.toBasicAuthToken(name, name);
  }

  private void assertClusterAccess(String action, boolean expected, String... tokens) {
    for (String token : tokens) {
      Assert.assertEquals(hasClusterAccess(token, action), expected, action + " for " + token);
    }
  }

  private boolean hasClusterAccess(String token, String action) {
    return _accessControl.hasAccess(httpHeaders(token), TargetType.CLUSTER, null, action);
  }

  static HttpHeaders httpHeaders(String token) {
    HttpHeaders headers = Mockito.mock(HttpHeaders.class);
    Mockito.when(headers.getRequestHeader(HttpHeaders.AUTHORIZATION)).thenReturn(List.of(token));
    return headers;
  }
}
