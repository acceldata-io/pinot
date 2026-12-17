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
import org.apache.helix.AccessOption;
import org.apache.helix.store.zk.ZkHelixPropertyStore;
import org.apache.helix.zookeeper.datamodel.ZNRecord;
import org.apache.pinot.broker.api.AccessControl;
import org.apache.pinot.broker.api.HttpRequesterIdentity;
import org.apache.pinot.common.auth.BasicAuthTokenUtils;
import org.apache.pinot.common.utils.BcryptUtils;
import org.apache.pinot.common.utils.config.AccessControlUserConfigUtils;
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
import static org.testng.Assert.expectThrows;


public class ZkBasicAuthAccessControlFactoryTest {
  private static final String USER_PATH = "/CONFIGS/USER";

  private AccessControl _accessControl;

  @BeforeClass
  public void setUp()
      throws Exception {
    List<UserConfig> users = List.of(user("alice", "alicesecret"), user("bob", "bobsecret"));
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
    return new UserConfig(name, BcryptUtils.encrypt(password), ComponentType.BROKER.name(), RoleType.USER.name(),
        null, null, null);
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
}
