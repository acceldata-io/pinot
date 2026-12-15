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

import java.util.Map;
import org.apache.pinot.common.auth.BasicAuthTokenUtils;
import org.apache.pinot.spi.env.PinotConfiguration;
import org.testng.annotations.Test;

import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertTrue;


/// [BasicAuthAccessFactory] admin API decisions: a principal without a `permissions` list keeps meaning every
/// permission, while a principal with a list needs `admin` in it.
public class BasicAuthAccessFactoryTest {

  private static AccessControl accessControl() {
    BasicAuthAccessFactory factory = new BasicAuthAccessFactory();
    factory.init(new PinotConfiguration(Map.of(
        "principals", "legacy,reader,admin,scoped",
        "principals.legacy.password", "legacyPw",
        "principals.reader.password", "readerPw",
        "principals.reader.permissions", "READ",
        "principals.admin.password", "adminPw",
        "principals.admin.permissions", "READ,ADMIN",
        "principals.scoped.password", "scopedPw",
        "principals.scoped.tables", "orders")));
    return factory.create();
  }

  private static GrpcRequesterIdentity identity(String user, String password) {
    return new GrpcRequesterIdentity(Map.of("authorization", BasicAuthTokenUtils.toBasicAuthToken(user, password)));
  }

  @Test
  public void testAdminAccess() {
    AccessControl accessControl = accessControl();
    assertTrue(accessControl.authorizeAdminAccess(identity("legacy", "legacyPw")).hasAccess(),
        "no permissions list means every permission");
    assertFalse(accessControl.authorizeAdminAccess(identity("reader", "readerPw")).hasAccess(),
        "a permissions list without admin");
    assertTrue(accessControl.authorizeAdminAccess(identity("admin", "adminPw")).hasAccess());
    assertFalse(accessControl.authorizeAdminAccess(identity("scoped", "scopedPw")).hasAccess(),
        "a principal limited to some tables does not administer the server");
    // Data access is unchanged
    assertTrue(accessControl.hasDataAccess(identity("legacy", "legacyPw"), "orders_OFFLINE"));
    assertTrue(accessControl.hasDataAccess(identity("scoped", "scopedPw"), "orders_OFFLINE"));
    assertFalse(accessControl.hasDataAccess(identity("scoped", "scopedPw"), "payments_OFFLINE"));
  }
}
