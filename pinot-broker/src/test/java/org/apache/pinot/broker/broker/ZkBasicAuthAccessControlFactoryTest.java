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
import java.util.ArrayList;
import java.util.List;
import javax.ws.rs.WebApplicationException;
import javax.ws.rs.core.HttpHeaders;
import org.apache.helix.AccessOption;
import org.apache.helix.store.zk.ZkHelixPropertyStore;
import org.apache.helix.zookeeper.datamodel.ZNRecord;
import org.apache.pinot.broker.api.AccessControl;
import org.apache.pinot.broker.api.HttpRequesterIdentity;
import org.apache.pinot.common.auth.BasicAuthTokenUtils;
import org.apache.pinot.common.utils.BcryptUtils;
import org.apache.pinot.common.utils.config.AccessControlUserConfigUtils;
import org.apache.pinot.core.auth.Actions;
import org.apache.pinot.core.auth.TargetType;
import org.apache.pinot.spi.config.user.AccessType;
import org.apache.pinot.spi.config.user.ComponentType;
import org.apache.pinot.spi.config.user.RoleType;
import org.apache.pinot.spi.config.user.UserConfig;
import org.apache.pinot.spi.env.PinotConfiguration;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.Test;

import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.expectThrows;


public class ZkBasicAuthAccessControlFactoryTest {
  private static final String USER_PATH = "/CONFIGS/USER";

  private AccessControl _accessControl;

  private static final List<AccessType> CRUD =
      List.of(AccessType.READ, AccessType.CREATE, AccessType.UPDATE, AccessType.DELETE);

  @BeforeClass
  public void setUp()
      throws Exception {
    List<UserConfig> users = List.of(user("alice", "alicesecret"), user("bob", "bobsecret"),
        user("carol", "carolsecret", List.of("myTable"), null), user("dave", "davesecret", null,
            List.of(AccessType.READ)), user("erin", "erinsecret", null, List.of(AccessType.UPDATE)),
        user("frank", "franksecret", List.of("myTable"), List.of(AccessType.READ)),
        user("grace", "gracesecret", RoleType.ADMIN, null, CRUD),
        user("henry", "henrysecret", RoleType.USER, null, CRUD),
        user("ivan", "ivansecret", RoleType.ADMIN, List.of("myTable"), CRUD));
    List<String> userNames = users.stream().map(UserConfig::getUsernameWithComponent).toList();
    List<String> userPaths = userNames.stream().map(name -> USER_PATH + "/" + name).toList();
    List<ZNRecord> userRecords = new ArrayList<>();
    for (UserConfig user : users) {
      userRecords.add(AccessControlUserConfigUtils.toZNRecord(user));
    }

    @SuppressWarnings("unchecked")
    ZkHelixPropertyStore<ZNRecord> propertyStore = mock(ZkHelixPropertyStore.class);
    when(propertyStore.getChildNames(USER_PATH, AccessOption.PERSISTENT)).thenReturn(userNames);
    when(propertyStore.get(eq(userPaths), isNull(), eq(AccessOption.PERSISTENT), eq(false))).thenReturn(userRecords);

    ZkBasicAuthAccessControlFactory factory = new ZkBasicAuthAccessControlFactory();
    factory.init(new PinotConfiguration(), propertyStore);
    _accessControl = factory.create();
  }

  private static UserConfig user(String name, String password) {
    return user(name, password, null, null);
  }

  private static UserConfig user(String name, String password, List<String> tables, List<AccessType> permissions) {
    return user(name, password, RoleType.USER, tables, permissions);
  }

  private static UserConfig user(String name, String password, RoleType role, List<String> tables,
      List<AccessType> permissions) {
    return new UserConfig(name, BcryptUtils.encrypt(password), ComponentType.BROKER.name(), role.name(),
        tables, null, permissions);
  }

  private static HttpRequesterIdentity identity(String user, String password) {
    Multimap<String, String> headers = ArrayListMultimap.create();
    headers.put("authorization", BasicAuthTokenUtils.toBasicAuthToken(user, password));
    HttpRequesterIdentity identity = new HttpRequesterIdentity();
    identity.setHttpHeaders(headers);
    return identity;
  }

  @Test
  public void testPrincipalName() {
    assertEquals(_accessControl.getPrincipalName(identity("alice", "alicesecret")), "alice");
    assertEquals(_accessControl.getPrincipalName(identity("bob", "bobsecret")), "bob");

    // A wrong password is not a principal
    WebApplicationException e = expectThrows(WebApplicationException.class,
        () -> _accessControl.getPrincipalName(identity("alice", "bobsecret")));
    assertEquals(e.getResponse().getStatus(), 401);
  }
  /// Cluster-level actions need the permission native authorization requires for them, and cluster scope. The role
  /// is not used.
  @Test
  public void testClusterAccess() {
    for (String action : List.of(Actions.Cluster.GET_HEALTH, Actions.Cluster.GET_RUNNING_QUERY,
        Actions.Cluster.GET_RESPONSE_STORE)) {
      assertTrue(hasClusterAccess("alice", "alicesecret", action), action);
      assertTrue(hasClusterAccess("dave", "davesecret", action), action);
      assertFalse(hasClusterAccess("erin", "erinsecret", action), action);
      assertFalse(hasClusterAccess("carol", "carolsecret", action), action);
      assertFalse(hasClusterAccess("frank", "franksecret", action), action);
    }
    for (String action : List.of(Actions.Cluster.DELETE_RESPONSE_STORE, Actions.Cluster.CANCEL_QUERY)) {
      assertTrue(hasClusterAccess("alice", "alicesecret", action), action);
      assertTrue(hasClusterAccess("erin", "erinsecret", action), action);
      assertFalse(hasClusterAccess("dave", "davesecret", action), action);
      assertFalse(hasClusterAccess("carol", "carolsecret", action), action);
    }
    for (String action : List.of(Actions.Cluster.GET_LOGGER, Actions.Cluster.GET_APP_CONFIG,
        Actions.Cluster.DEBUG_RESOURCE_USAGE, "SomeUnmappedAction")) {
      // ZooKeeper users cannot be granted the admin permission: a USER needs no permissions list and no table
      // restriction (the ADMIN role is covered by testClusterAccessAdminRole)
      assertTrue(hasClusterAccess("alice", "alicesecret", action), action);
      assertFalse(hasClusterAccess("dave", "davesecret", action), action);
      assertFalse(hasClusterAccess("erin", "erinsecret", action), action);
      assertFalse(hasClusterAccess("carol", "carolsecret", action), action);
    }
    // Table-level checks are left to the authorize methods
    assertTrue(_accessControl.hasAccess(headers("carol", "carolsecret"), TargetType.TABLE, "otherTable",
        Actions.Table.QUERY));

    WebApplicationException e = expectThrows(WebApplicationException.class,
        () -> hasClusterAccess("alice", "bobsecret", Actions.Cluster.GET_HEALTH));
    assertEquals(e.getResponse().getStatus(), 401);
  }

  /// A ZooKeeper permissions list cannot hold admin, so the ADMIN role grants the administrative cluster-level APIs
  /// (with cluster scope); a USER with the same permissions list is refused them.
  @Test
  public void testClusterAccessAdminRole() {
    for (String action : List.of(Actions.Cluster.GET_LOGGER, Actions.Cluster.UPDATE_LOGGER,
        Actions.Cluster.GET_LOG_FILE, Actions.Cluster.GET_APP_CONFIG, Actions.Cluster.DEBUG_RESOURCE_USAGE,
        "SomeUnmappedAction")) {
      assertTrue(hasClusterAccess("grace", "gracesecret", action), action);
      assertFalse(hasClusterAccess("henry", "henrysecret", action), action);
      assertFalse(hasClusterAccess("ivan", "ivansecret", action), action);
    }
    for (String action : List.of(Actions.Cluster.GET_RESPONSE_STORE, Actions.Cluster.DELETE_RESPONSE_STORE)) {
      assertTrue(hasClusterAccess("grace", "gracesecret", action), action);
      assertTrue(hasClusterAccess("henry", "henrysecret", action), action);
      assertFalse(hasClusterAccess("ivan", "ivansecret", action), action);
    }
  }

  private boolean hasClusterAccess(String user, String password, String action) {
    return _accessControl.hasAccess(headers(user, password), TargetType.CLUSTER, null, action);
  }

  private static HttpHeaders headers(String user, String password) {
    HttpHeaders headers = mock(HttpHeaders.class);
    when(headers.getRequestHeader(HttpHeaders.AUTHORIZATION)).thenReturn(
        List.of(BasicAuthTokenUtils.toBasicAuthToken(user, password)));
    return headers;
  }
}
